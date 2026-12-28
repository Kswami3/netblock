"""Tests for the safety / hardening layer and the features borrowed from AdAway, AdGuardHome and
Shadowrocket-ADBlock-Rules-Forever.   Run:  .venv\\Scripts\\python.exe -m unittest discover -s tests -v
"""
import http.client
import http.server
import json
import os
import pathlib
import sys
import tempfile
import threading
import time
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from dnslib import A, DNSRecord, QTYPE, RCODE, RR  # noqa: E402

import os as _os, sys as _sys  # noqa: E401
_sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  (temp NETBLOCK_USER_DIR: tests never touch the real data/user files)
from netblock import dashboard, fetch, safety  # noqa: E402
from netblock.config import load_config  # noqa: E402
from netblock.dns_server import FilterResolver, RateLimiter, Rewrites  # noqa: E402
from netblock.lists import Matcher, parse_rules  # noqa: E402
from netblock.querylog import QueryLog  # noqa: E402


def free_port():
    import random
    import socket
    excl = getattr(socket, "SO_EXCLUSIVEADDRUSE", None)

    def _try(port):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            if excl is not None:
                udp.setsockopt(socket.SOL_SOCKET, excl, 1)
            udp.bind(("127.0.0.1", port))
            picked = udp.getsockname()[1]
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tcp:
                if excl is not None:
                    tcp.setsockopt(socket.SOL_SOCKET, excl, 1)
                tcp.bind(("127.0.0.1", picked))
            return picked

    for i in range(128):
        try:
            return _try(0 if i < 8 else random.randint(20000, 60000))
        except OSError:
            continue
    raise OSError("no port free for both TCP and UDP on 127.0.0.1")


# ------------------------------------------------------------------------------- parsing
class ParserTests(unittest.TestCase):
    def test_adaway_rule_only_null_ip_lines_are_blocks(self):
        b, a = parse_rules("0.0.0.0 ads.example.com\n127.0.0.1 t.example.com\n"
                           "93.184.216.34 redirected.example.com\n::1 v6.example.com\n")
        self.assertEqual(sorted(b), ["ads.example.com", "t.example.com", "v6.example.com"])

    def test_hosts_line_with_several_names(self):
        b, _ = parse_rules("0.0.0.0 a.example.com b.example.com # trailing comment")
        self.assertEqual(sorted(b), ["a.example.com", "b.example.com"])

    def test_shadowrocket_only_reject_rules(self):
        text = ("DOMAIN-SUFFIX,ad.example.com,Reject\nDOMAIN,exact.example.com,REJECT\n"
                "DOMAIN-SUFFIX,video.example.com,Proxy\nDOMAIN-SUFFIX,cn.example.com,Direct\n"
                "IP-CIDR,1.2.3.0/24,Reject,no-resolve\nRULE-SET,https://evil.example/x.list,PROXY\n"
                "[URL Rewrite]\n^https?://x\\.example/ https://attacker.example/ 302\n")
        b, a = parse_rules(text)
        self.assertEqual(sorted(b), ["ad.example.com", "exact.example.com"])
        self.assertEqual(a, [])

    def test_exceptions_collected_and_no_wildcards(self):
        b, a = parse_rules("||ads.example.com^\n@@||ok.example.com^\n@@||path.example.com/x^\n"
                           "||wild*.example.com^\n||ads.example.net^$third-party\n||opt.example.net^$script\n")
        self.assertEqual(sorted(b), ["ads.example.com", "ads.example.net"])
        self.assertEqual(a, ["ok.example.com"])

    def test_garbage_ignored(self):
        b, _ = parse_rules("<html><body>oops</body></html>\n\x00\x01binary\nnot a domain\n-bad-.com\n")
        self.assertEqual(b, [])


# ------------------------------------------------------------------------------- safety
class SafetyTests(unittest.TestCase):
    def test_rejects_dangerous_entries(self):
        for d, why in (("com", "tld"), ("co.uk", "public-suffix"), ("com.au", "public-suffix"),
                       ("google.com", "protected-apex"), ("blogspot.com", "protected-apex"),
                       ("windowsupdate.com", "protected"), ("x.y.windowsupdate.com", "protected"),
                       ("raw.githubusercontent.com", "protected"), ("msftconnecttest.com", "protected")):
            self.assertEqual(safety.unsafe_reason(d), why, d)

    def test_allows_legitimate_targeted_blocks(self):
        for d in ("ads.google.com", "pagead2.googlesyndication.com", "collector.github.com",
                  "copilot-telemetry.githubusercontent.com", "doubleclick.net", "co.cc"):
            self.assertIsNone(safety.unsafe_reason(d), d)

    def test_extra_protected_hosts(self):
        self.assertEqual(safety.unsafe_reason("lists.example.org", {"lists.example.org"}), "protected")

    def test_user_entries_only_refuse_tlds(self):
        self.assertIsNone(safety.user_entry_unsafe_reason("google.com"))
        self.assertEqual(safety.user_entry_unsafe_reason("co.uk"), "public-suffix")


class MatcherAllowTiers(unittest.TestCase):
    def setUp(self):
        self.m = Matcher.__new__(Matcher)
        self.m.block = {"ads.example.com": "ads", "evil.example.org": "threats", "mine.example.net": "custom"}
        self.m.hard_allow, self.m.soft_allow = set(), set()

    def test_list_exception_unblocks_ordinary_block(self):
        self.m.soft_allow = {"ads.example.com"}
        self.assertIsNone(self.m.check("ads.example.com"))

    def test_list_exception_never_unblocks_threats_or_custom(self):
        self.m.soft_allow = {"evil.example.org", "mine.example.net"}
        self.assertEqual(self.m.check("evil.example.org"), "threats")
        self.assertEqual(self.m.check("mine.example.net"), "custom")

    def test_user_allowlist_beats_everything(self):
        self.m.hard_allow = {"evil.example.org"}
        self.assertIsNone(self.m.check("evil.example.org"))
        self.assertIsNone(self.m.check("sub.evil.example.org"))


# ------------------------------------------------------------------------------- downloads
class _Srv(http.server.BaseHTTPRequestHandler):
    routes = {}

    def do_GET(self):
        r = self.routes.get(self.path)
        if r is None:
            self.send_response(404)
            self.end_headers()
            return
        body, ctype, etag = r
        if etag and self.headers.get("If-None-Match") == etag:
            self.send_response(304)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        if etag:
            self.send_header("ETag", etag)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


def _domains(n, prefix="d"):
    return "\n".join("%s%d.example.com" % (prefix, i) for i in range(n)).encode()


class FetchTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.port = free_port()
        cls.srv = http.server.ThreadingHTTPServer(("127.0.0.1", cls.port), _Srv)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.tmp = pathlib.Path(tempfile.mkdtemp())
        cls._manifest = fetch.MANIFEST
        fetch.MANIFEST = cls.tmp / "manifest.json"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()
        fetch.MANIFEST = cls._manifest

    def run_fetch(self, path, **safety_kw):
        s = dict({"allow_http": True}, **safety_kw)
        dest = self.tmp / (path.strip("/") + ".txt")
        from netblock.lists import count_entries
        return fetch.fetch("t", "http://127.0.0.1:%d%s" % (self.port, path), dest, count_entries, s), dest

    def test_https_only_by_default(self):
        from netblock.lists import count_entries
        st, why = fetch.fetch("t", "http://example.com/list", self.tmp / "x.txt", count_entries, {})
        self.assertEqual((st, why), ("rejected", "not https"))

    def test_good_list_then_unchanged(self):
        _Srv.routes["/good"] = (_domains(500), "text/plain", '"v1"')
        (st, _), dest = self.run_fetch("/good")
        self.assertEqual(st, "updated")
        self.assertEqual(len(dest.read_text().splitlines()), 500)
        (st, _), _ = self.run_fetch("/good")
        self.assertEqual(st, "unchanged")                 # 304 via ETag

    def test_html_page_rejected(self):
        _Srv.routes["/html"] = (b"<!doctype html><html><body>" + _domains(500) + b"</body></html>", "text/html", None)
        (st, why), dest = self.run_fetch("/html")
        self.assertEqual(st, "rejected")
        self.assertFalse(dest.exists())

    def test_html_body_with_plain_content_type_rejected(self):
        _Srv.routes["/html2"] = (b"<html>\n" + _domains(500), "text/plain", None)
        (st, _), _ = self.run_fetch("/html2")
        self.assertEqual(st, "rejected")

    def test_too_few_entries_rejected(self):
        _Srv.routes["/tiny"] = (_domains(3), "text/plain", None)
        (st, why), _ = self.run_fetch("/tiny")
        self.assertEqual(st, "rejected")
        self.assertIn("entries", why)

    def test_shrink_guard_keeps_previous_good_copy(self):
        _Srv.routes["/shrink"] = (_domains(3000), "text/plain", None)
        (st, _), dest = self.run_fetch("/shrink")
        self.assertEqual(st, "updated")
        _Srv.routes["/shrink"] = (_domains(400, "x"), "text/plain", None)   # lost 87% of entries
        (st, why), _ = self.run_fetch("/shrink")
        self.assertEqual(st, "rejected")
        self.assertIn("shrank", why)
        self.assertEqual(len(dest.read_text().splitlines()), 3000)           # old copy untouched

    def test_oversize_rejected(self):
        _Srv.routes["/big"] = (_domains(500), "text/plain", None)
        (st, why), _ = self.run_fetch("/big", max_list_mb=0)
        self.assertEqual(st, "rejected")

    def test_http_error_is_an_error_not_a_crash(self):
        (st, _), _ = self.run_fetch("/missing")
        self.assertEqual(st, "error")


# ------------------------------------------------------------------------------- DNS behaviour
class _Handler:
    def __init__(self, ip):
        self.client_address = (ip, 12345)


class _StubMatcher:
    def __init__(self, blocked=()):
        self.blocked = set(blocked)

    def check(self, name, policy=None):
        if policy is not None and not policy.filtering:
            return None
        return "ads" if name in self.blocked else None


def make_resolver(**dns_over):
    cfg = load_config()
    cfg["dns"].update(dns_over)
    return FilterResolver(cfg, _StubMatcher({"ads.example.com"}), QueryLog())


def ask(resolver, name, qtype="A", client="192.168.1.20"):
    req = DNSRecord.question(name, qtype)
    return resolver.resolve(req, _Handler(client)), req


class DnsBehaviourTests(unittest.TestCase):
    def test_access_control_refuses_public_clients(self):
        r = make_resolver()
        self.assertEqual(ask(r, "ads.example.com", client="8.8.8.8")[0].header.rcode, RCODE.REFUSED)
        self.assertEqual(ask(r, "ads.example.com", client="::ffff:192.168.1.5")[0].header.rcode, RCODE.NOERROR)
        self.assertTrue(r.client_allowed("fe80::1%12"))
        self.assertFalse(r.client_allowed("not-an-ip"))

    def test_rate_limiter(self):
        rl = RateLimiter(10)                  # burst 20
        results = [rl.allow("1.1.1.1") for _ in range(40)]
        self.assertTrue(all(results[:20]))
        self.assertFalse(all(results))
        self.assertTrue(rl.allow("2.2.2.2"))  # other clients unaffected
        self.assertTrue(RateLimiter(0).allow("x"))

    def test_rate_limit_applies_in_resolver(self):
        r = make_resolver(ratelimit_qps=5)
        codes = [ask(r, "ads.example.com")[0].header.rcode for _ in range(30)]
        self.assertIn(RCODE.REFUSED, codes)

    def test_block_modes_and_short_ttl(self):
        a = ask(make_resolver(), "ads.example.com")[0]
        self.assertEqual([str(x.rdata) for x in a.rr], ["0.0.0.0"])
        self.assertEqual(a.rr[0].ttl, 10)
        a6 = ask(make_resolver(), "ads.example.com", "AAAA")[0]
        self.assertEqual([str(x.rdata) for x in a6.rr], ["::"])
        self.assertEqual(ask(make_resolver(block_mode="nxdomain"), "ads.example.com")[0].header.rcode, RCODE.NXDOMAIN)
        self.assertEqual(ask(make_resolver(block_mode="refused"), "ads.example.com")[0].header.rcode, RCODE.REFUSED)
        txt = ask(make_resolver(), "ads.example.com", "TXT")[0]
        self.assertEqual((txt.header.rcode, len(txt.rr)), (RCODE.NOERROR, 0))

    def test_pause_disables_blocking(self):
        r = make_resolver()
        r.paused_until = time.time() + 60
        r._forward = lambda req: self._fake_reply(req, "9.9.9.9")
        out = ask(r, "ads.example.com")[0]
        self.assertEqual([str(x.rdata) for x in out.rr], ["9.9.9.9"])

    @staticmethod
    def _fake_reply(req, ip, ttl=300):
        rep = req.reply()
        rep.add_answer(RR(req.q.qname, QTYPE.A, rdata=A(ip), ttl=ttl))
        return rep

    def test_cache_and_optimistic_refresh(self):
        r = make_resolver()
        calls = []

        def fwd(req):
            calls.append(1)
            return self._fake_reply(req, "1.2.3.4", ttl=300)

        r._forward = fwd
        ask(r, "site.example.org")
        ask(r, "site.example.org")
        self.assertEqual(len(calls), 1)                         # second answer came from the cache
        key = ("site.example.org", QTYPE.A, 1)
        fresh, stale, resp = r.cache[key]
        r.cache[key] = (time.time() - 5, time.time() + 600, resp)   # expired but within the stale window
        out = ask(r, "site.example.org")[0]
        self.assertEqual([str(x.rdata) for x in out.rr], ["1.2.3.4"])
        self.assertEqual(out.rr[0].ttl, 10)                     # served stale instantly ...
        for _ in range(40):
            if len(calls) >= 2:
                break
            time.sleep(0.05)
        self.assertEqual(len(calls), 2)                         # ... and refreshed in the background

    def test_servfail_when_all_upstreams_down(self):
        r = make_resolver()
        r._forward = lambda req: None
        self.assertEqual(ask(r, "down.example.org")[0].header.rcode, RCODE.SERVFAIL)

    def test_capacity_evicts_only_the_least_recently_used_answer(self):
        r = make_resolver(cache=True)
        r.cache_max = 2
        r._forward = lambda req: self._fake_reply(req, "192.0.2.1")
        for name in ("hot", "cold", "hot", "new"):
            ask(r, name + ".example.org")
        self.assertEqual([key[0] for key in r.cache], ["hot.example.org", "new.example.org"])

    def test_late_answer_after_provider_change_is_not_cached(self):
        r = make_resolver(cache=True)

        def late_reply(req):
            r.set_upstreams(["192.0.2.2"])
            return self._fake_reply(req, "192.0.2.1")

        r._forward = late_reply
        req = ask(r, "site.example.org")[1]
        self.assertFalse(r.cache)
        r._refresh(("site.example.org", QTYPE.A, 1), req.pack())
        self.assertFalse(r.cache)
        r._forward = lambda req: self._fake_reply(req, "192.0.2.2")
        answer, _ = ask(r, "site.example.org")
        self.assertEqual(str(answer.rr[0].rdata), "192.0.2.2")

    def test_cached_verdict_belongs_to_the_answer_before_a_concurrent_refresh(self):
        r = make_resolver(cache=True)
        req = DNSRecord.question("site.example.org")
        key = ("site.example.org", QTYPE.A, 1)
        old = self._fake_reply(req, "192.0.2.1")
        r._store(key, old)

        def replace_while_copying(resp, ttl):
            self.assertFalse(r.cache_lock.locked())
            r._store(key, self._fake_reply(req, "192.0.2.2"))
            return FilterResolver._with_ttl(resp, ttl)

        r._with_ttl = replace_while_copying
        answer, holder = r._cached(key, req)
        self.assertIs(holder, old)
        self.assertEqual(str(answer.rr[0].rdata), "192.0.2.1")
        self.assertEqual(str(r.cache[key][2].rr[0].rdata), "192.0.2.2")

    def test_rewrites(self):
        p = pathlib.Path(tempfile.mkdtemp()) / "rewrites.txt"
        p.write_text("nas.home 192.168.1.10\n*.lab.home 10.0.0.5  # wildcard\nv6.home fd00::1\nbad.home not-an-ip\n",
                     encoding="utf-8-sig")
        rw = Rewrites(p)
        self.assertEqual(rw.lookup("nas.home"), ["192.168.1.10"])
        self.assertEqual(rw.lookup("x.y.lab.home"), ["10.0.0.5"])
        self.assertIsNone(rw.lookup("lab.home"))
        self.assertIsNone(rw.lookup("bad.home"))
        r = make_resolver()
        r.rewrites = rw
        out = ask(r, "nas.home")[0]
        self.assertEqual([str(x.rdata) for x in out.rr], ["192.168.1.10"])
        self.assertEqual(len(ask(r, "nas.home", "AAAA")[0].rr), 0)       # no v6 for a v4-only rewrite
        self.assertEqual([str(x.rdata) for x in ask(r, "v6.home", "AAAA")[0].rr], ["fd00::1"])

    def test_upstream_parsing(self):
        from netblock.dns_server import _parse_upstream
        self.assertEqual(_parse_upstream("1.1.1.1"), ("1.1.1.1", 53, False))
        self.assertEqual(_parse_upstream("1.1.1.1:5353"), ("1.1.1.1", 5353, False))
        self.assertEqual(_parse_upstream("tls://dns.quad9.net"), ("dns.quad9.net", 853, True))
        self.assertEqual(_parse_upstream("tls://1.1.1.1:8853"), ("1.1.1.1", 8853, True))


@unittest.skipUnless(os.environ.get("NETBLOCK_ONLINE", "1") == "1", "online tests disabled")
class UpstreamLiveTests(unittest.TestCase):
    """Real network: plain UDP and DNS-over-TLS upstreams."""

    def test_plain_and_tls_upstreams_answer(self):
        # (tls://1.1.1.1 is deliberately not asserted: on some networks Cloudflare's DoT is intercepted and
        #  certificate verification - correctly - refuses it.)
        for ups in (["1.1.1.1"], ["tls://9.9.9.9"], ["tls://8.8.8.8"]):
            r = make_resolver(upstream=ups, upstream_mode="failover", cache=False)
            out, _ = ask(r, "example.com")
            self.assertEqual(out.header.rcode, RCODE.NOERROR, ups)
            self.assertTrue(out.rr, ups)

    def test_parallel_survives_a_dead_upstream(self):
        r = make_resolver(upstream=["127.0.0.1:1", "1.1.1.1"], upstream_mode="parallel", cache=False)
        out, _ = ask(r, "example.com")
        self.assertEqual(out.header.rcode, RCODE.NOERROR)
        self.assertTrue(out.rr)

    def test_failover_survives_a_dead_upstream(self):
        r = make_resolver(upstream=["127.0.0.1:1", "9.9.9.9"], upstream_mode="failover", cache=False)
        out, _ = ask(r, "example.com")
        self.assertEqual(out.header.rcode, RCODE.NOERROR)

    def test_tls_upstream_with_bad_certificate_is_refused(self):
        """A DoT server presenting an untrusted chain must never be used (no silent downgrade of checks)."""
        import ssl
        import socket
        import threading
        from netblock.dns_server import _tcp
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]
        threading.Thread(target=lambda: srv.accept()[0].close(), daemon=True).start()
        with self.assertRaises((ssl.SSLError, OSError)):
            _tcp(b"\x00" * 12, "127.0.0.1", port, 2, tls=True)
        srv.close()


# ------------------------------------------------------------------------------- dashboard
class DashboardTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = pathlib.Path(tempfile.mkdtemp())
        os.environ["NETBLOCK_PAUSE_FILE"] = str(cls.tmp / "pause_until.txt")
        cls._files = (dashboard.ALLOWLIST_FILE, dashboard.CUSTOM_BLOCK_FILE)
        dashboard.ALLOWLIST_FILE = cls.tmp / "allowlist.txt"
        dashboard.CUSTOM_BLOCK_FILE = cls.tmp / "custom.txt"
        cls.port = free_port()
        cfg = load_config()
        cfg["dashboard"].update(port=cls.port, host="127.0.0.1", token="")
        cls.reloads = []
        matcher = types.SimpleNamespace(block={"a.example.com": "ads"}, reload=lambda: cls.reloads.append(1))
        cls.resolver = types.SimpleNamespace(paused_until=0.0)
        cls.qlog = QueryLog()
        cls.qlog.add("192.168.1.2", "<img src=x onerror=alert(1)>.example.com", "A", "allowed")
        cls.qlog.add("192.168.1.2", "ads.example.com", "A", "blocked", "ads")
        cls.srv = dashboard.start_dashboard(cfg, matcher, cls.resolver, cls.qlog)

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()
        os.environ.pop("NETBLOCK_PAUSE_FILE", None)
        dashboard.ALLOWLIST_FILE, dashboard.CUSTOM_BLOCK_FILE = cls._files

    def req(self, method, path, body=None, headers=None, host=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        h = {"Host": host or "127.0.0.1:%d" % self.port}
        h.update(headers or {})
        c.request(method, path, body=json.dumps(body) if body is not None else None, headers=h)
        r = c.getresponse()
        data = r.read()
        return r.status, dict(r.getheaders()), data

    API = {"X-Netblock": "1"}

    def test_page_assets_and_security_headers(self):
        st, h, body = self.req("GET", "/")
        self.assertEqual(st, 200)
        self.assertIn("script-src 'self'", h["Content-Security-Policy"])
        self.assertEqual(h["X-Content-Type-Options"], "nosniff")
        st, _, js = self.req("GET", "/app.js")
        self.assertEqual(st, 200)
        self.assertNotIn(b"innerHTML", js)              # attacker-controlled names only ever via textContent
        self.assertNotIn(b"document.write", js)

    def test_api_requires_custom_header(self):
        self.assertEqual(self.req("GET", "/api/stats")[0], 403)
        self.assertEqual(self.req("GET", "/api/stats", headers=self.API)[0], 200)

    def test_dns_rebinding_host_header_rejected(self):
        self.assertEqual(self.req("GET", "/", host="evil.example.com")[0], 421)
        self.assertEqual(self.req("GET", "/api/stats", headers=self.API, host="evil.example.com:%d" % self.port)[0], 421)

    def test_stats_and_log_data(self):
        _, _, body = self.req("GET", "/api/stats", headers=self.API)
        s = json.loads(body)
        self.assertEqual(s["total"], 2)
        self.assertEqual(s["blocked"], 1)
        self.assertEqual(s["domains"], 1)
        _, _, body = self.req("GET", "/api/log?limit=10&q=ads", headers=self.API)
        self.assertEqual([e["name"] for e in json.loads(body)], ["ads.example.com"])
        _, h, body = self.req("GET", "/api/log", headers=self.API)
        self.assertEqual(h["Content-Type"], "application/json")        # not sniffable as HTML

    def test_allow_block_validate_input_and_edit_files(self):
        st, _, _ = self.req("POST", "/api/allow", {"domain": "x;rm -rf /"}, self.API)
        self.assertEqual(st, 400)
        st, _, _ = self.req("POST", "/api/allow", {"domain": "ok.example.com\nevil.example.com"}, self.API)
        self.assertEqual(st, 400)
        before = len(self.reloads)
        st, _, _ = self.req("POST", "/api/allow", {"domain": "Fine.Example.com"}, self.API)
        self.assertEqual(st, 200)
        self.assertEqual(dashboard.ALLOWLIST_FILE.read_text().split(), ["fine.example.com"])
        st, _, _ = self.req("POST", "/api/block", {"domain": "fine.example.com"}, self.API)
        self.assertEqual(st, 200)
        self.assertEqual(dashboard.CUSTOM_BLOCK_FILE.read_text().split(), ["fine.example.com"])
        self.assertEqual(dashboard.ALLOWLIST_FILE.read_text().split(), [])     # block removes the allow entry
        time.sleep(0.2)
        self.assertGreater(len(self.reloads), before)

    def test_pause_and_resume(self):
        self.req("POST", "/api/pause", {"minutes": 5}, self.API)
        self.assertGreater(self.resolver.paused_until, time.time() + 200)
        self.req("POST", "/api/pause", {"minutes": 99999}, self.API)
        self.assertLess(self.resolver.paused_until, time.time() + 3601)       # capped at 60 min
        self.req("POST", "/api/resume", {}, self.API)
        self.assertEqual(self.resolver.paused_until, 0.0)

    def test_non_loopback_requires_token(self):
        cfg = load_config()
        cfg["dashboard"].update(host="0.0.0.0", port=free_port(), token="")
        self.assertIsNone(dashboard.start_dashboard(cfg, None, None, None))

    def test_token_enforced(self):
        cfg = load_config()
        port = free_port()
        cfg["dashboard"].update(host="127.0.0.1", port=port, token="s3cret")
        srv = dashboard.start_dashboard(cfg, types.SimpleNamespace(block={}, reload=lambda: None),
                                        types.SimpleNamespace(paused_until=0.0), QueryLog())
        try:
            def get(tok):
                c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                h = {"X-Netblock": "1"}
                if tok is not None:
                    h["X-Netblock-Token"] = tok
                c.request("GET", "/api/stats", headers=h)
                return c.getresponse().status
            self.assertEqual(get(None), 401)
            self.assertEqual(get("wrong"), 401)
            self.assertEqual(get("s3cret"), 200)
        finally:
            srv.shutdown()
            srv.server_close()


# ------------------------------------------------------------------------------- proxy TLS policy
class TlsPolicyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from mitmproxy.test import taddons
        from netblock import proxy_addon
        cls.pa = proxy_addon
        cls._file = proxy_addon.AUTO_BYPASS_FILE
        proxy_addon.AUTO_BYPASS_FILE = pathlib.Path(tempfile.mkdtemp()) / "auto_bypass.json"
        cfg = pathlib.Path(tempfile.mkdtemp()) / "c.json"
        cfg.write_text(json.dumps({"filters": {"enabled": False}}))
        os.environ["NETBLOCK_CONFIG"] = str(cfg)
        cls.addon = proxy_addon.Netblock()
        cls.ctx = taddons.context(cls.addon)
        cls.ctx.__enter__()

    @classmethod
    def tearDownClass(cls):
        cls.ctx.__exit__(None, None, None)
        os.environ.pop("NETBLOCK_CONFIG", None)
        cls.pa.AUTO_BYPASS_FILE = cls._file

    def hello(self, sni):
        return types.SimpleNamespace(client_hello=types.SimpleNamespace(sni=sni), ignore_connection=False)

    def tls(self, sni, peer, error=None):
        # `error` is what mitmproxy puts on the connection when a client handshake fails
        client = types.SimpleNamespace(sni=sni, peername=(peer, 5555), error=error)
        return types.SimpleNamespace(context=types.SimpleNamespace(client=client), conn=client)

    def test_bypass_list_is_tunnelled_not_decrypted(self):
        for host in ("www.paypal.com", "login.microsoftonline.com", "secure.mybank.bank", "tax.agency.gov"):
            d = self.hello(host)
            self.addon.tls_clienthello(d)
            self.assertTrue(d.ignore_connection, host)
        d = self.hello("news.example.org")
        self.addon.tls_clienthello(d)
        self.assertFalse(d.ignore_connection)
        d = self.hello(None)                      # no SNI: must not crash
        self.addon.tls_clienthello(d)
        self.assertFalse(d.ignore_connection)

    def test_pinned_app_auto_bypassed_only_when_client_trusts_our_ca(self):
        # a device that never completed a handshake (no CA installed) must not poison the list
        rej = "The client does not trust the proxy's certificate for pinned-app.example.org:443 (tlsv1 alert unknown ca)"
        for _ in range(5):
            self.addon.tls_failed_client(self.tls("noca.example.org", "192.168.1.50", rej))
        d = self.hello("noca.example.org")
        self.addon.tls_clienthello(d)
        self.assertFalse(d.ignore_connection)
        # devices that trust the CA but REJECT our certificate for one host: pinned once TWO DIFFERENT devices did
        # (a single device repeating itself - or a hostile LAN host - is not enough, see PinHardeningTests)
        for _ in range(3):                       # "trusts our CA" = several real handshakes for intercepted hosts
            self.addon.tls_established_client(self.tls("ok.example.org", "192.168.1.60"))
            self.addon.tls_established_client(self.tls("ok.example.org", "192.168.1.61"))
        self.addon.tls_failed_client(self.tls("pinned-app.example.org", "192.168.1.60", rej))
        d = self.hello("pinned-app.example.org")
        self.addon.tls_clienthello(d)
        self.assertFalse(d.ignore_connection)     # one failure is not enough
        self.addon.tls_failed_client(self.tls("pinned-app.example.org", "192.168.1.60", rej))
        d = self.hello("pinned-app.example.org")
        self.addon.tls_clienthello(d)
        self.assertFalse(d.ignore_connection)     # the same device twice is still not enough
        self.addon.tls_failed_client(self.tls("pinned-app.example.org", "192.168.1.61", rej))
        for host in ("pinned-app.example.org", "api.pinned-app.example.org"):
            d = self.hello(host)
            self.addon.tls_clienthello(d)
            self.assertTrue(d.ignore_connection, host)
        self.assertTrue(self.pa.AUTO_BYPASS_FILE.exists())            # persisted across restarts

    def test_pin_expires(self):
        self.addon.pinned["old.example.org"] = {"count": 9, "ts": time.time() - 40 * 86400}
        self.assertFalse(self.addon._is_pinned("old.example.org"))


class ConfigRobustness(unittest.TestCase):
    def test_bom_tolerant_config(self):
        p = pathlib.Path(tempfile.mkdtemp()) / "config.json"
        p.write_bytes(b"\xef\xbb\xbf" + json.dumps({"dns": {"port": 5300}}).encode())
        self.assertEqual(load_config(p)["dns"]["port"], 5300)

    def test_user_list_replaces_default_list_but_other_keys_merge(self):
        p = pathlib.Path(tempfile.mkdtemp()) / "config.json"
        p.write_text(json.dumps({"dns": {"upstream": ["9.9.9.9"]}}))
        c = load_config(p)
        self.assertEqual(c["dns"]["upstream"], ["9.9.9.9"])
        self.assertEqual(c["dns"]["port"], 53)

    def test_defaults_file_matches_code(self):
        from netblock.config import DEFAULTS
        ref = json.loads((ROOT / "config.defaults.json").read_text(encoding="utf-8"))
        self.assertEqual(ref, json.loads(json.dumps(DEFAULTS)), "run setup.ps1 -RefreshDefaults to refresh config.defaults.json")


def tearDownModule():
    _isolate.drop_mitm_log_handlers()          # taddons.context() leaves a dead log handler on the root logger


if __name__ == "__main__":
    unittest.main()
