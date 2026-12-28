"""Wave 1 (DNS core) tests: non-blocking startup, SERVFAIL safety net, DoT pooling, upstream guards,
incremental allow/block, file locking, manifest 'checked', dashboard hardening, config, local forwarding,
IPv6 listening, popularity guard. No real network, no real ports (everything binds 127.0.0.1:0 / ::1)."""
import datetime
import http.client
import http.server
import json
import os
import pathlib
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))
os.environ.setdefault("NETBLOCK_ONLINE", "0")

from dnslib import A, DNSHeader, DNSRecord, QTYPE, RCODE, RR  # noqa: E402
from dnslib.server import BaseResolver, DNSServer  # noqa: E402

import os as _os, sys as _sys  # noqa: E401
_sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  (temp NETBLOCK_USER_DIR: tests never touch the real data/user files)
from netblock import admin as admin_mod  # noqa: E402
from netblock import config, dashboard, dns_server, fetch, fsutil, lists, safety  # noqa: E402
from netblock.admin import AdminError, probe_upstream, upstream_problem  # noqa: E402
from netblock.config import ConfigError, load_config  # noqa: E402
from netblock.dns_server import DotPool, FilterResolver, is_private_reverse  # noqa: E402
from netblock.querylog import QueryLog  # noqa: E402
from test_admin import TempSettings, make_admin  # noqa: E402
from test_features import make_matcher  # noqa: E402
from test_hardening import _Handler, _StubMatcher, ask, free_port, make_resolver  # noqa: E402


def tmpdir():
    return pathlib.Path(tempfile.mkdtemp())


# ------------------------------------------------------------------------------------ fsutil
class FsUtilTests(unittest.TestCase):
    def test_atomic_write_replaces_and_leaves_no_temp_files(self):
        d = tmpdir()
        p = d / "a.txt"
        fsutil.atomic_write_text(p, "one\n")
        fsutil.atomic_write_text(p, "two\n")
        self.assertEqual(p.read_text(), "two\n")
        self.assertEqual([x.name for x in d.iterdir()], ["a.txt"])

    def test_replace_retries_while_a_reader_holds_the_file(self):
        calls = []
        real = os.replace

        def flaky(a, b):
            calls.append(1)
            if len(calls) < 3:
                raise PermissionError("in use")
            return real(a, b)
        p = tmpdir() / "r.txt"
        with mock.patch.object(os, "replace", flaky):
            fsutil.atomic_write_text(p, "x\n")
        self.assertEqual((p.read_text(), len(calls)), ("x\n", 3))

    def test_edit_lines_only_rewrites_on_change(self):
        d = tmpdir()
        p = d / "l.txt"
        p.write_text("a\nb\n")
        m = p.stat().st_mtime_ns
        fsutil.edit_lines(p, lambda ls: ls)
        self.assertEqual(p.stat().st_mtime_ns, m)
        fsutil.edit_lines(p, lambda ls: ls + ["c"])
        self.assertEqual(p.read_text().split(), ["a", "b", "c"])
        fsutil.edit_lines(d / "missing.txt", lambda ls: ls)                    # no file, no change: no file
        self.assertFalse((d / "missing.txt").exists())

    def test_lock_is_reentrant_in_a_thread(self):
        p = tmpdir() / "x"
        t = time.monotonic()
        with fsutil.file_lock(p) as outer:
            with fsutil.file_lock(p, timeout=5) as inner:
                self.assertTrue(outer)                      # the OS lock really was taken ...
                self.assertTrue(inner)                      # ... and the nested use sees it (it used to time out: False)
        self.assertLess(time.monotonic() - t, 2)            # ... without stalling

    def test_threads_do_not_lose_appends(self):
        p = tmpdir() / "t.txt"
        ths = [threading.Thread(target=lambda i=i: [fsutil.edit_lines(p, lambda ls, i=i, j=j: ls + ["%d-%d" % (i, j)])
                                                    for j in range(15)]) for i in range(6)]
        [t.start() for t in ths]
        [t.join() for t in ths]
        self.assertEqual(len(p.read_text().split()), 90)

    def test_processes_do_not_lose_appends(self):
        """The DNS server and the proxy are separate processes writing the same files."""
        p = tmpdir() / "p.txt"
        code = ("import sys; sys.path.insert(0, r'%s'); from netblock import fsutil\n"
                "for j in range(25): fsutil.edit_lines(r'%s', lambda ls, j=j: ls + [sys.argv[1] + '-' + str(j)])"
                % (ROOT, p))
        procs = [subprocess.Popen([sys.executable, "-I", "-c", code, str(i)]) for i in range(4)]
        for pr in procs:
            self.assertEqual(pr.wait(60), 0)
        self.assertEqual(len(set(p.read_text().split())), 100)


# ------------------------------------------------------------------------------------ fetch manifest
class _EtagServer(http.server.BaseHTTPRequestHandler):
    body = ("\n".join("host%d.example.com" % i for i in range(400)) + "\n").encode()

    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.headers.get("If-None-Match") == '"v1"':
            self.send_response(304)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("ETag", '"v1"')
        self.send_header("Content-Length", str(len(self.body)))
        self.end_headers()
        self.wfile.write(self.body)


class ManifestTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tmpdir()
        self._m = fetch.MANIFEST
        fetch.MANIFEST = self.tmp / "manifest.json"
        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _EtagServer)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.url = "http://127.0.0.1:%d/list" % self.srv.server_address[1]

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        fetch.MANIFEST = self._m

    def go(self):
        return fetch.fetch("t", self.url, self.tmp / "l.txt", lists.count_entries, {"allow_http": True})

    def test_304_updates_checked_but_not_fetched(self):
        self.assertEqual(self.go()[0], "updated")
        e = fetch.load_manifest()[self.url]
        self.assertEqual(e["fetched"], e["checked"])
        old = dict(e, fetched=e["fetched"] - 5000, checked=e["checked"] - 5000)
        fetch.update_manifest(self.url, lambda _e: old)
        self.assertEqual(self.go(), ("unchanged", "304"))
        e2 = fetch.load_manifest()[self.url]
        self.assertEqual(e2["fetched"], old["fetched"])               # content did not change
        self.assertGreater(e2["checked"], old["checked"])             # but we looked just now

    def test_identical_content_without_etag_also_marks_checked(self):
        self.assertEqual(self.go()[0], "updated")
        fetch.update_manifest(self.url, lambda e: dict(e, etag=None, checked=1, fetched=2))
        self.assertEqual(self.go(), ("unchanged", "identical content"))
        e = fetch.load_manifest()[self.url]
        self.assertEqual(e["fetched"], 2)
        self.assertGreater(e["checked"], 1000)

    def test_concurrent_manifest_updates_are_not_lost(self):
        urls = ["https://example.com/%d" % i for i in range(30)]
        ths = [threading.Thread(target=fetch.update_manifest, args=(u, lambda _e, u=u: {"name": u}))
               for u in urls]
        [t.start() for t in ths]
        [t.join() for t in ths]
        self.assertEqual(set(fetch.load_manifest()), set(urls))

    def test_admin_lists_exposes_updated_and_checked(self):
        a, m, r = make_admin(self.tmp)
        url = a.cfg["categories"]["ads"]["sources"][0]
        fetch.update_manifest(url, lambda _e: {"name": "ads", "fetched": 1700000000, "checked": 1700005000})
        ads = [c for c in a.lists()["categories"] if c["id"] == "ads"][0]
        self.assertEqual((ads["updated"], ads["checked"]), (1700000000, 1700005000))
        none = [c for c in a.lists()["categories"] if c["id"] == "push_notifications"][0]
        self.assertEqual((none["updated"], none["checked"]), (0, 0))


# ------------------------------------------------------------------------------------ config
class ConfigWave1Tests(unittest.TestCase):
    def test_invalid_json_gives_a_clear_error_naming_file_and_line(self):
        p = tmpdir() / "config.json"
        p.write_text('{\n  "dns": {"port": }\n}')
        with self.assertRaises(ConfigError) as cm:
            load_config(p)
        msg = str(cm.exception)
        self.assertIn(str(p), msg)
        self.assertIn("line 2", msg)

    def test_non_object_config_is_refused(self):
        p = tmpdir() / "config.json"
        p.write_text("[1, 2]")
        with self.assertRaises(ConfigError):
            load_config(p)

    def test_load_config_or_exit_exits_2(self):
        p = tmpdir() / "config.json"
        p.write_text("{nope")
        with self.assertRaises(SystemExit) as cm:
            with mock.patch("sys.stderr"):
                config.load_config_or_exit(p)
        self.assertEqual(cm.exception.code, 2)

    def test_unknown_keys_reported_but_not_fatal(self):
        found = config.unknown_keys({"dns": {"upstrem": [], "port": 53}, "zzz": 1, "categories": {"mine": {}},
                                     "dashboard": {"allowed_hosts": ["x"]}, "proxy": {"enabled": True}})
        self.assertEqual(sorted(found), ["dns.upstrem", "zzz"])
        p = tmpdir() / "c.json"
        p.write_text(json.dumps({"dns": {"upstrem": ["9.9.9.9"], "port": 5300}}))
        with self.assertLogs("netblock.config", "WARNING") as cm:
            c = load_config(p)
        self.assertIn("dns.upstrem", cm.output[0])
        self.assertEqual(c["dns"]["port"], 5300)

    def test_token_from_env_then_dotenv_then_config(self):
        d = tmpdir()
        p = d / "c.json"
        p.write_text(json.dumps({"dashboard": {"token": "from-config"}}))
        env_file = d / ".env"
        env_file.write_text('# secrets\nNETBLOCK_DASHBOARD_TOKEN="from-dotenv"\n')
        clean = {k: v for k, v in os.environ.items() if k != config.TOKEN_ENV}
        with mock.patch.dict(os.environ, clean, clear=True), mock.patch.object(config, "ENV_FILE", d / "none"):
            self.assertEqual(load_config(p)["dashboard"]["token"], "from-config")
        with mock.patch.dict(os.environ, clean, clear=True), mock.patch.object(config, "ENV_FILE", env_file):
            self.assertEqual(load_config(p)["dashboard"]["token"], "from-dotenv")
        with mock.patch.dict(os.environ, dict(clean, **{config.TOKEN_ENV: "from-env"}), clear=True), \
                mock.patch.object(config, "ENV_FILE", env_file):
            self.assertEqual(load_config(p)["dashboard"]["token"], "from-env")

    def test_new_defaults(self):
        c = load_config(tmpdir() / "absent.json")
        for h in ("gov.uk", "gov.au", "gov.in", "nic.in", "gob.mx", "go.jp", "paypal.com", "gov", "bank"):
            self.assertIn(h, c["proxy"]["bypass_hosts"])
        for h in ("mil", "edu"):
            self.assertNotIn(h, c["proxy"]["bypass_hosts"])
        self.assertEqual(c["dns"]["local_forward"], {"domains": [], "server": ""})
        self.assertEqual(c["dns"]["listen6"], "")

    def test_tailscale_is_never_decrypted(self):
        """Its service runs as LocalSystem, which does not trust a CA installed for the user: decrypting cuts it off."""
        hosts = load_config(tmpdir() / "absent.json")["proxy"]["bypass_hosts"]
        self.assertIn("tailscale.com", hosts)
        self.assertIn("tailscale.io", hosts)

    def test_github_is_never_decrypted(self):
        """Git for Windows trusts its own list of certificates, not the Windows one: decrypting breaks push and pull."""
        self.assertIn("github.com", load_config(tmpdir() / "absent.json")["proxy"]["bypass_hosts"])

    def test_bad_config_makes_the_dns_server_exit_2(self):
        p = tmpdir() / "config.json"
        p.write_text("{broken")
        r = subprocess.run([sys.executable, "-m", "netblock.dns_server", "--no-update", "--no-dashboard",
                            "--port", str(free_port()), "--listen", "127.0.0.1"], cwd=ROOT, capture_output=True,
                           text=True, timeout=60, env=dict(os.environ, NETBLOCK_CONFIG=str(p)))
        self.assertEqual(r.returncode, 2)
        self.assertIn("not valid JSON", r.stderr)
        self.assertNotIn("Traceback", r.stderr)


# ------------------------------------------------------------------------------------ safety
class PopularityGuardTests(unittest.TestCase):
    def tearDown(self):
        safety.set_popular_domains([])

    def test_popular_exact_entries_are_refused(self):
        self.assertIsNone(safety.unsafe_reason("ads.popular-site.com"))
        safety.set_popular_domains(["Popular-Site.com.", "other.org"])
        self.assertEqual(safety.unsafe_reason("popular-site.com"), "popular")
        self.assertIsNone(safety.unsafe_reason("ads.popular-site.com"))          # exact match only
        self.assertIsNone(safety.user_entry_unsafe_reason("popular-site.com"))   # your own entries stay yours
        safety.set_popular_domains(None)
        self.assertIsNone(safety.unsafe_reason("popular-site.com"))

    def test_matcher_drops_popular_list_entries(self):
        d = tmpdir()
        (d / "ads.txt").write_text("popular-site.com\ntracker.example.net\n")
        cfg = load_config(d / "absent.json")
        cfg["categories"] = {"ads": {"enabled": True, "sources": ["https://x.test/l"]}}
        safety.set_popular_domains(["popular-site.com"])
        with mock.patch.object(lists, "cache_path", lambda c, u: d / "ads.txt"), \
                mock.patch.object(lists, "ALLOWLIST_FILE", d / "a.txt"), \
                mock.patch.object(lists, "CUSTOM_BLOCK_FILE", d / "c.txt"), \
                mock.patch.dict(os.environ, {"NETBLOCK_SETTINGS": str(d / "s.json")}):
            m = lists.Matcher(cfg)
        self.assertIsNone(m.check("popular-site.com"))
        self.assertEqual(m.check("tracker.example.net"), "ads")
        self.assertEqual(m.dropped.get("popular"), 1)


# ------------------------------------------------------------------------------------ matcher
class MatcherIncrementalTests(unittest.TestCase):
    def test_allow_unallow(self):
        m = make_matcher({"ads.example.com": "ads"})
        self.assertEqual(m.check("ads.example.com"), "ads")
        self.assertEqual(m.allow_domain("ADS.Example.com."), "ads.example.com")
        self.assertIsNone(m.check("ads.example.com"))
        m.unallow_domain("ads.example.com")
        self.assertEqual(m.check("ads.example.com"), "ads")

    def test_block_then_unblock_restores_the_list_category(self):
        m = make_matcher({"ads.example.com": "ads"})
        m.block_domain("new.example.org")
        self.assertEqual(m.check("x.new.example.org"), "custom")
        m.block_domain("ads.example.com")
        self.assertEqual(m.check("ads.example.com"), "custom")
        m.unblock_domain("ads.example.com")
        self.assertEqual(m.check("ads.example.com"), "ads")              # back to what the list said
        m.unblock_domain("new.example.org")
        self.assertIsNone(m.check("new.example.org"))
        m.unblock_domain("never-blocked.example.org")                    # harmless no-op

    def test_block_removes_an_allow_entry_and_refuses_broad_names(self):
        m = make_matcher({})
        m.allow_domain("x.example.com")
        m.block_domain("x.example.com")
        self.assertEqual(m.check("x.example.com"), "custom")
        for bad in ("co.uk", "com", "bad domain", "x;y.com"):
            with self.assertRaises(ValueError, msg=bad):
                m.block_domain(bad)
        with self.assertRaises(ValueError):
            m.allow_domain("not a domain")

    def test_unblock_never_removes_list_entries(self):
        m = make_matcher({"ads.example.com": "ads"})
        m.unblock_domain("ads.example.com")
        self.assertEqual(m.check("ads.example.com"), "ads")

    def test_concurrent_edits(self):
        m = make_matcher({})
        ths = [threading.Thread(target=lambda i=i: [m.block_domain("h%d-%d.example.com" % (i, j))
                                                    for j in range(50)]) for i in range(6)]
        [t.start() for t in ths]
        [t.join() for t in ths]
        self.assertEqual(len(m.block), 300)

    def test_quick_start_skips_cached_lists_until_reload(self):
        d = tmpdir()
        (d / "ads.txt").write_text("tracker.example.net\n")
        (d / "c.txt").write_text("mine.example.org\n")
        (d / "a.txt").write_text("fine.example.com\n")
        cfg = load_config(d / "absent.json")
        cfg["categories"] = {"ads": {"enabled": True, "sources": ["https://x.test/l"]},
                             "social_tracking": {"enabled": True, "sources": []}}
        with mock.patch.object(lists, "cache_path", lambda c, u: d / "ads.txt"), \
                mock.patch.object(lists, "ALLOWLIST_FILE", d / "a.txt"), \
                mock.patch.object(lists, "CUSTOM_BLOCK_FILE", d / "c.txt"), \
                mock.patch.dict(os.environ, {"NETBLOCK_SETTINGS": str(d / "s.json")}):
            m = lists.Matcher(cfg, quick=True)
            self.assertIsNone(m.check("tracker.example.net"))               # cached list not read yet
            self.assertEqual(m.check("connect.facebook.net"), "social_tracking")   # built-ins are there
            self.assertEqual(m.check("mine.example.org"), "custom")         # so are your own rules
            self.assertIn("fine.example.com", m.hard_allow)
            m.reload()
            self.assertEqual(m.check("tracker.example.net"), "ads")


# ------------------------------------------------------------------------------------ resolver safety net
class ServfailSafetyNetTests(unittest.TestCase):
    def test_request_without_question_gets_servfail(self):
        r = make_resolver()
        out = r.resolve(DNSRecord(DNSHeader(id=77, rd=1)), _Handler("192.168.1.2"))
        self.assertEqual((out.header.id, out.header.rcode), (77, RCODE.SERVFAIL))

    def test_unexpected_exception_gets_servfail(self):
        class Boom(_StubMatcher):
            def check(self, name, policy=None):
                raise RuntimeError("bug")
        cfg = load_config(tmpdir() / "absent.json")
        r = FilterResolver(cfg, Boom(), QueryLog())
        out, req = ask(r, "example.com")
        self.assertEqual((out.header.rcode, out.header.id), (RCODE.SERVFAIL, req.header.id))

    def test_normal_queries_still_work(self):
        out, _ = ask(make_resolver(), "ads.example.com")
        self.assertEqual([str(x.rdata) for x in out.rr], ["0.0.0.0"])


# ------------------------------------------------------------------------------------ DoT pool
def _self_signed(d):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    import ipaddress
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=2))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False)
            .sign(key, hashes.SHA256()))
    (d / "c.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (d / "k.pem").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                                serialization.NoEncryption()))
    return d / "c.pem", d / "k.pem"


class _DotServer:
    """Tiny DNS-over-TLS server: answers every query with A 10.9.8.7. `per_conn` = queries served before it
    hangs up (None = keep the connection open)."""

    def __init__(self, certdir, per_conn=None):
        c, k = _self_signed(certdir)
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(c, k)
        self.client_ctx = ssl.create_default_context(cafile=str(c))
        self.per_conn, self.accepted = per_conn, 0
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            try:
                raw, _ = self.sock.accept()
            except OSError:
                return
            self.accepted += 1
            threading.Thread(target=self._serve, args=(raw,), daemon=True).start()

    def _serve(self, raw):
        s = raw
        try:
            s = self.ctx.wrap_socket(raw, server_side=True)
            n = 0
            while self.per_conn is None or n < self.per_conn:
                hdr = dns_server._recv_exact(s, 2)
                q = DNSRecord.parse(dns_server._recv_exact(s, int.from_bytes(hdr, "big")))
                a = q.reply()
                a.add_answer(RR(q.q.qname, QTYPE.A, rdata=A("10.9.8.7"), ttl=60))
                p = a.pack()
                s.sendall(len(p).to_bytes(2, "big") + p)
                n += 1
        except Exception:  # noqa: BLE001
            pass
        finally:
            try:
                s.close()
            except OSError:
                pass

    def close(self):
        self.sock.close()


class DotPoolTests(unittest.TestCase):
    def setUp(self):
        self.d = tmpdir()

    def query(self, pool, srv):
        raw = DNSRecord.question("example.com").pack()
        with mock.patch.object(dns_server, "_tls_context", lambda: srv.client_ctx):
            return DNSRecord.parse(pool.query("127.0.0.1", srv.port, raw, 3))

    def test_ssl_context_is_cached(self):
        self.assertIs(dns_server._tls_context(), dns_server._tls_context())
        self.assertEqual(dns_server._tls_context().verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(dns_server._tls_context().check_hostname)

    def test_connection_is_reused(self):
        srv, pool = _DotServer(self.d), DotPool()
        try:
            for _ in range(4):
                self.assertEqual(str(self.query(pool, srv).rr[0].rdata), "10.9.8.7")
            self.assertEqual((pool.opened, srv.accepted), (1, 1))
        finally:
            srv.close()
            pool.close_all()

    def test_dead_idle_connection_is_replaced_transparently(self):
        srv, pool = _DotServer(self.d, per_conn=1), DotPool()       # server hangs up after every answer
        try:
            for _ in range(3):
                self.assertEqual(str(self.query(pool, srv).rr[0].rdata), "10.9.8.7")
            self.assertEqual(pool.opened, 3)
        finally:
            srv.close()
            pool.close_all()

    def test_idle_timeout_drops_old_connections(self):
        srv, pool = _DotServer(self.d), DotPool(idle_seconds=0.0)
        try:
            self.query(pool, srv)
            time.sleep(0.05)
            self.query(pool, srv)
            self.assertEqual(pool.opened, 2)
        finally:
            srv.close()
            pool.close_all()

    def test_pool_size_is_capped_and_concurrent_queries_work(self):
        srv, pool = _DotServer(self.d), DotPool(max_idle=2)
        try:
            res = []
            ths = [threading.Thread(target=lambda: res.append(self.query(pool, srv))) for _ in range(6)]
            with mock.patch.object(dns_server, "_tls_context", lambda: srv.client_ctx):
                [t.start() for t in ths]
                [t.join() for t in ths]
            self.assertEqual(len(res), 6)
            self.assertLessEqual(sum(len(v) for v in pool.idle.values()), 2)
        finally:
            srv.close()
            pool.close_all()

    def test_untrusted_certificate_is_still_refused(self):
        srv, pool = _DotServer(self.d), DotPool()
        try:
            raw = DNSRecord.question("example.com").pack()
            with self.assertRaises((ssl.SSLError, OSError)):          # default context does not trust our cert
                pool.query("127.0.0.1", srv.port, raw, 3)
        finally:
            srv.close()

    def test_resolver_uses_the_pool_for_tls_upstreams(self):
        srv = _DotServer(self.d)
        cfg = load_config(tmpdir() / "absent.json")
        cfg["dns"].update(upstream=["tls://127.0.0.1:%d" % srv.port], cache=False)
        r = FilterResolver(cfg, _StubMatcher(), QueryLog())
        before = dns_server.DOT_POOL.opened
        try:
            with mock.patch.object(dns_server, "_tls_context", lambda: srv.client_ctx):
                for _ in range(3):
                    out, _req = ask(r, "example.com")
                    self.assertEqual([str(x.rdata) for x in out.rr], ["10.9.8.7"])
            self.assertEqual(dns_server.DOT_POOL.opened - before, 1)
        finally:
            srv.close()
            dns_server.DOT_POOL.close_all()


# ------------------------------------------------------------------------------------ upstream guards
class _FakeDns(BaseResolver):
    def resolve(self, request, handler):
        r = request.reply()
        r.add_answer(RR(request.q.qname, QTYPE.A, rdata=A("93.184.216.34"), ttl=30))
        return r


class UpstreamGuardTests(TempSettings):
    def test_loop_and_unspecified_addresses_rejected(self):
        with mock.patch.object(admin_mod, "own_ips", lambda: {"127.0.0.1", "192.168.9.9"}):
            self.assertIn("loop", upstream_problem("127.0.0.1", 53))
            self.assertIn("loop", upstream_problem("127.1.2.3", 53))
            self.assertIn("loop", upstream_problem("192.168.9.9:53", 53))
            self.assertIn("loop", upstream_problem("::1", 53))
            self.assertIsNone(upstream_problem("127.0.0.1:5353", 53))        # a local dnscrypt/unbound is fine
            self.assertIsNone(upstream_problem("192.168.9.9:5353", 53))
            self.assertIsNone(upstream_problem("9.9.9.9", 53))
            self.assertIsNone(upstream_problem("tls://dns.quad9.net", 53))
            self.assertIn("not a resolver", upstream_problem("0.0.0.0", 53))
            self.assertIn("not a resolver", upstream_problem("::", 53))
            self.assertIn("not a valid", upstream_problem("bad value", 53))
            self.assertIn("loop", upstream_problem("127.0.0.1:5300", 5300))   # relative to the configured port

    def test_set_upstream_refuses_loops_and_changes_nothing(self):
        a, m, r = make_admin(self.tmp)
        before = list(a.cfg["dns"]["upstream"])
        with self.assertRaises(AdminError) as cm:
            a.set_upstream(servers=["127.0.0.1"])
        self.assertIn("loop", str(cm.exception))
        self.assertEqual(a.cfg["dns"]["upstream"], before)

    def test_preflight_refuses_when_no_server_answers(self):
        a, m, r = make_admin(self.tmp)
        a.probe = lambda servers: {s: "no answer (timed out)" for s in servers}
        before = list(a.cfg["dns"]["upstream"])
        with self.assertRaises(AdminError) as cm:
            a.set_upstream(servers=["203.0.113.9", "203.0.113.10"])
        self.assertIn("none of these resolvers answered", str(cm.exception))
        self.assertIn("nothing was changed", str(cm.exception))
        self.assertEqual(a.cfg["dns"]["upstream"], before)
        self.assertEqual(config.load_settings()["upstream"], None)

    def test_preflight_accepts_when_at_least_one_answers(self):
        a, m, r = make_admin(self.tmp)
        a.probe = lambda servers: {servers[0]: None, servers[1]: "no answer"}
        with self.assertLogs("netblock.admin", "WARNING"):
            a.set_upstream(servers=["9.9.9.9", "203.0.113.10"])
        self.assertEqual(a.cfg["dns"]["upstream"], ["9.9.9.9", "203.0.113.10"])

    def test_probe_asks_a_real_question(self):
        fake = DNSServer(_FakeDns(), port=0, address="127.0.0.1")
        fake.start_thread()
        try:
            self.assertIsNone(probe_upstream("127.0.0.1:%d" % fake.server.server_address[1], timeout=2))
        finally:
            fake.stop()
            fake.server.server_close()
        self.assertIn("no answer", probe_upstream("127.0.0.1:%d" % free_port(), timeout=0.5))

    def test_probe_upstreams_runs_in_parallel_and_maps_servers(self):
        fake = DNSServer(_FakeDns(), port=0, address="127.0.0.1")
        fake.start_thread()
        good, bad = "127.0.0.1:%d" % fake.server.server_address[1], "127.0.0.1:%d" % free_port()
        try:
            res = admin_mod.probe_upstreams([good, bad], timeout=0.8)
        finally:
            fake.stop()
            fake.server.server_close()
        self.assertIsNone(res[good])
        self.assertIsNotNone(res[bad])


# ------------------------------------------------------------------------------------ dashboard
class DashboardWave1Tests(TempSettings):
    def setUp(self):
        super().setUp()
        self.pause = self.tmp / "pause_until.txt"
        os.environ["NETBLOCK_PAUSE_FILE"] = str(self.pause)
        self._df = (dashboard.ALLOWLIST_FILE, dashboard.CUSTOM_BLOCK_FILE)
        dashboard.ALLOWLIST_FILE, dashboard.CUSTOM_BLOCK_FILE = self.tmp / "allow.txt", self.tmp / "block.txt"
        self.port = free_port()
        cfg = load_config(self.tmp / "absent.json")
        cfg["dashboard"].update(port=self.port, host="127.0.0.1", token="")
        self.a, self.m, self.r = make_admin(self.tmp)
        self.reloads = []
        self.m.reload = lambda: self.reloads.append(1)
        self.m.cfg = cfg
        self.m.block = {"ads.example.com": "ads"}
        self.pause.write_text("9999999999\n")                      # stale pause from a previous run
        self.srv = dashboard.start_dashboard(cfg, self.m, self.r, self.r.qlog)

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        dashboard.ALLOWLIST_FILE, dashboard.CUSTOM_BLOCK_FILE = self._df
        os.environ.pop("NETBLOCK_PAUSE_FILE", None)
        super().tearDown()

    def call(self, method, path, body=None, raw=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        data = raw if raw is not None else (json.dumps(body) if body is not None else None)
        c.request(method, path, data, {"X-Netblock": "1", "Host": "localhost:%d" % self.port})
        r = c.getresponse()
        return r.status, json.loads(r.read())

    def test_non_object_json_body_is_a_400_not_a_crash(self):
        for raw in ("[1, 2]", '"text"', "42", "null"):
            st, d = self.call("POST", "/api/allow", raw=raw)
            self.assertEqual(st, 400, raw)
            self.assertIn("object", d["error"])
        self.assertEqual(self.call("POST", "/api/allow", {"domain": "ok.example.com"})[0], 200)   # server alive

    def test_pause_state_is_shared_through_a_file(self):
        self.assertFalse(self.pause.exists())                      # stale file removed at start
        t = time.time()
        self.assertEqual(self.call("POST", "/api/pause", {"minutes": 5})[0], 200)
        until = int(self.pause.read_text().strip())                # exact plain-epoch format the proxy reads
        self.assertTrue(t + 290 < until < t + 310, until)
        self.assertEqual(self.call("POST", "/api/resume", {})[0], 200)
        self.assertFalse(self.pause.exists())

    def test_allow_and_block_update_memory_in_place_without_reload(self):
        self.assertEqual(self.call("POST", "/api/allow", {"domain": "ads.example.com"})[0], 200)
        self.assertIsNone(self.m.check("ads.example.com"))
        self.assertEqual(dashboard.ALLOWLIST_FILE.read_text().split(), ["ads.example.com"])
        self.assertEqual(self.call("POST", "/api/unallow", {"domain": "ads.example.com"})[0], 200)
        self.assertEqual(self.m.check("ads.example.com"), "ads")
        self.assertEqual(self.call("POST", "/api/block", {"domain": "new.example.org"})[0], 200)
        self.assertEqual(self.m.check("new.example.org"), "custom")
        self.assertEqual(dashboard.CUSTOM_BLOCK_FILE.read_text().split(), ["new.example.org"])
        self.assertEqual(self.call("POST", "/api/unblock", {"domain": "new.example.org"})[0], 200)
        self.assertIsNone(self.m.check("new.example.org"))
        time.sleep(0.2)
        self.assertEqual(self.reloads, [])                          # not a single full reload

    def test_block_of_a_public_suffix_is_refused_and_writes_nothing(self):
        st, d = self.call("POST", "/api/block", {"domain": "co.uk"})
        self.assertEqual(st, 400)
        self.assertIn("too broad", d["error"])
        self.assertFalse(dashboard.CUSTOM_BLOCK_FILE.exists())

    def test_files_are_written_atomically_without_leftovers(self):
        for i in range(5):
            self.call("POST", "/api/allow", {"domain": "h%d.example.com" % i})
        self.assertEqual(len(dashboard.ALLOWLIST_FILE.read_text().split()), 5)
        leftovers = [p.name for p in self.tmp.iterdir() if p.name.endswith(".tmp")]
        self.assertEqual(leftovers, [])


# ------------------------------------------------------------------------------------ local forwarding + IPv6
class LocalForwardTests(unittest.TestCase):
    def setUp(self):
        class Router(BaseResolver):
            def resolve(self, request, handler):
                r = request.reply()
                if request.q.qtype == QTYPE.A:
                    r.add_answer(RR(request.q.qname, QTYPE.A, rdata=A("10.0.0.5"), ttl=60))
                return r
        self.router = DNSServer(Router(), port=0, address="127.0.0.1")
        self.router.start_thread()
        self.rport = self.router.server.server_address[1]

    def tearDown(self):
        self.router.stop()
        self.router.server.server_close()

    def resolver(self, blocked=(), **lf):
        cfg = load_config(tmpdir() / "absent.json")
        cfg["dns"].update(upstream=["127.0.0.1:%d" % free_port()], upstream_mode="failover",   # dead public upstream
                          local_forward=dict({"domains": ["lan", ".Home.Arpa"], "server": "127.0.0.1:%d" % self.rport}, **lf))
        return FilterResolver(cfg, _StubMatcher(blocked), QueryLog())

    def test_reverse_zone_detection(self):
        for yes in ("5.1.168.192.in-addr.arpa", "9.0.0.10.in-addr.arpa", "1.0.16.172.in-addr.arpa",
                    "1.0.31.172.in-addr.arpa", "1.1.254.169.in-addr.arpa", "10.in-addr.arpa",
                    "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.d.f.ip6.arpa",
                    "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.c.f.ip6.arpa",
                    "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.e.f.ip6.arpa"):
            self.assertTrue(is_private_reverse(yes), yes)
        for no in ("8.8.8.8.in-addr.arpa", "1.0.15.172.in-addr.arpa", "1.0.32.172.in-addr.arpa",
                   "1.1.169.192.in-addr.arpa", "1.0.0.127.in-addr.arpa", "example.com", "lan",
                   "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.1.0.0.2.ip6.arpa"):
            self.assertFalse(is_private_reverse(no), no)

    def test_is_local_and_disabled_without_a_server(self):
        r = self.resolver()
        for n in ("nas.lan", "lan", "printer.home.arpa", "5.1.168.192.in-addr.arpa"):
            self.assertTrue(r.is_local(n), n)
        for n in ("example.com", "lan.example.com", "notlan", "8.8.8.8.in-addr.arpa"):
            self.assertFalse(r.is_local(n), n)
        off = self.resolver(server="")
        self.assertFalse(off.is_local("nas.lan"))
        self.assertFalse(off.is_local("5.1.168.192.in-addr.arpa"))

    def test_local_names_go_to_the_router_only_and_are_never_blocked(self):
        r = self.resolver(blocked={"nas.lan"})
        out, _ = ask(r, "nas.lan")
        self.assertEqual([str(x.rdata) for x in out.rr], ["10.0.0.5"])             # answered by the router
        out, _ = ask(r, "nas.lan", "AAAA")
        self.assertEqual((out.header.rcode, out.rr), (RCODE.NOERROR, []))
        out, _ = ask(r, "5.1.168.192.in-addr.arpa", "PTR")
        self.assertEqual(out.header.rcode, RCODE.NOERROR)
        # the dead public upstream is never consulted for local names, and IS used for everything else
        self.assertEqual(ask(r, "example.com")[0].header.rcode, RCODE.SERVFAIL)

    def test_local_answers_are_cached(self):
        r = self.resolver()
        ask(r, "nas.lan")
        self.router.stop()                                                          # router goes away
        out, _ = ask(r, "nas.lan")
        self.assertEqual([str(x.rdata) for x in out.rr], ["10.0.0.5"])
        self.assertIn("cached", [e["verdict"] for e in r.qlog.recent(5)])

    def test_router_down_gives_servfail(self):
        r = self.resolver()
        self.router.stop()
        self.assertEqual(ask(r, "other.lan")[0].header.rcode, RCODE.SERVFAIL)

    def test_stale_refresh_of_local_names_goes_to_the_router(self):
        r = self.resolver()
        r.cfg["optimistic_cache"], r.cfg["stale_seconds"] = True, 60
        ask(r, "nas.lan")
        key = next(iter(r.cache))
        _fresh, stale, resp = r.cache[key]
        r.cache[key] = (time.time() - 1, stale, resp)                               # expired but servable
        out, _ = ask(r, "nas.lan")
        self.assertEqual([str(x.rdata) for x in out.rr], ["10.0.0.5"])
        for _ in range(50):                                                         # background refresh finishes
            if key not in r.refreshing:
                break
            time.sleep(0.05)
        self.assertGreater(r.cache[key][0], time.time())                            # refreshed from the router


class ListenTests(unittest.TestCase):
    def test_listen_addresses(self):
        self.assertEqual(dns_server.listen_addresses({"listen": "0.0.0.0", "listen6": ""}), ["0.0.0.0"])
        self.assertEqual(dns_server.listen_addresses({"listen": "0.0.0.0", "listen6": "::"}), ["0.0.0.0", "::"])
        self.assertEqual(dns_server.listen_addresses({"listen": ["10.0.0.1", "::"], "listen6": "::"}), ["10.0.0.1", "::"])
        self.assertEqual(dns_server.listen_addresses({"listen": "::"}), ["::"])

    def _query(self, addr, port, v6=False, tcp=False):
        return DNSRecord.parse(DNSRecord.question("ads.example.com").send(addr, port, tcp=tcp, timeout=3, ipv6=v6))

    def test_ipv4_servers_answer_over_udp_and_tcp(self):
        servers = dns_server.start_servers(make_resolver(), ["127.0.0.1"], 0)
        try:
            self.assertEqual(len(servers), 2)
            udp, tcp = (s.server.server_address[1] for s in servers)
            self.assertEqual([str(x.rdata) for x in self._query("127.0.0.1", udp).rr], ["0.0.0.0"])
            self.assertEqual([str(x.rdata) for x in self._query("127.0.0.1", tcp, tcp=True).rr], ["0.0.0.0"])
        finally:
            for s in servers:
                s.stop()
                s.server.server_close()

    def test_ipv6_server_answers_and_is_v6_only(self):
        try:
            servers = dns_server.start_servers(make_resolver(), ["::1"], 0)
        except OSError:
            self.skipTest("IPv6 loopback not available")
        try:
            udp, tcp = (s.server.server_address[1] for s in servers)
            self.assertEqual([str(x.rdata) for x in self._query("::1", udp, v6=True).rr], ["0.0.0.0"])
            self.assertEqual([str(x.rdata) for x in self._query("::1", tcp, v6=True, tcp=True).rr], ["0.0.0.0"])
            self.assertEqual(servers[0].server.socket.getsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY), 1)
        finally:
            for s in servers:
                s.stop()
                s.server.server_close()

    def test_extra_address_that_cannot_bind_is_skipped_but_the_first_must_bind(self):
        taken = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        taken.bind(("127.0.0.1", 0))
        port = taken.getsockname()[1]
        try:
            with self.assertLogs("netblock.dns", "WARNING") as cm:        # (assertLogs also isolates us from
                servers = dns_server.start_servers(                      # log handlers other tests leave behind)
                    make_resolver(), ["127.0.0.1", "203.0.113.77"], 0)   # 203.0.113.77 is not our address
            self.assertIn("203.0.113.77", cm.output[0])
            self.assertEqual(len(servers), 2)                                    # the extra one was skipped
            for s in servers:
                s.stop()
                s.server.server_close()
            with self.assertRaises(OSError):
                dns_server.start_servers(make_resolver(), ["203.0.113.77"], port)
        finally:
            taken.close()


# ------------------------------------------------------------------------------------ non-blocking startup
class StartupTests(unittest.TestCase):
    def test_background_loader_loads_cache_first_then_downloads_then_reloads(self):
        calls = []
        m = types.SimpleNamespace(reload=lambda: calls.append("reload"))
        with mock.patch.object(dns_server, "download_sources", lambda cfg: (calls.append("download"), (3, 1))[1]):
            dns_server._lists_in_background(m, {}, skip_download=False)
            self.assertEqual(calls, ["reload", "download", "reload"])
            calls.clear()
            dns_server._lists_in_background(m, {}, skip_download=True)
            self.assertEqual(calls, ["reload"])

    def test_background_loader_survives_errors(self):
        def boom(cfg):
            raise RuntimeError("network down")
        m = types.SimpleNamespace(reload=lambda: None)
        with mock.patch.object(dns_server, "download_sources", boom), self.assertLogs("netblock.dns", "ERROR"):
            dns_server._lists_in_background(m, {}, skip_download=False)         # must not raise

    def test_server_answers_while_the_list_download_hangs(self):
        """A hanging list download (no network after boot) must not keep the network without DNS."""
        hang = threading.Event()

        class Hang(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                hang.wait(120)

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Hang)
        srv.daemon_threads = True
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        d = tmpdir()
        cats = {name: {"enabled": False, "sources": []} for name in config.DEFAULTS["categories"]}
        cats["ads"] = {"enabled": True, "sources": ["http://127.0.0.1:%d/list" % srv.server_address[1]]}
        cats["social_tracking"] = {"enabled": True, "sources": []}
        (d / "config.json").write_text(json.dumps({"categories": cats, "safety": {"allow_http": True},
                                                   "dns": {"upstream": ["127.0.0.1:1"]}}))
        port = free_port()
        proc = subprocess.Popen([sys.executable, "-m", "netblock.dns_server", "--no-dashboard", "--port", str(port),
                                 "--listen", "127.0.0.1"], cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                env=dict(os.environ, NETBLOCK_CONFIG=str(d / "config.json"),
                                         NETBLOCK_SETTINGS=str(d / "settings.json"),
                                         NETBLOCK_PAUSE_FILE=str(d / "pause.txt")))
        try:
            got, deadline = None, time.time() + 30
            while time.time() < deadline and got is None:
                try:
                    r = DNSRecord.parse(DNSRecord.question("connect.facebook.net").send("127.0.0.1", port, timeout=1))
                    got = [str(x.rdata) for x in r.rr]
                except Exception:  # noqa: BLE001
                    time.sleep(0.3)
            self.assertEqual(got, ["0.0.0.0"])                          # built-in list active, download still hanging
            self.assertIsNone(proc.poll())
        finally:
            hang.set()
            proc.terminate()
            proc.wait(10)
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
