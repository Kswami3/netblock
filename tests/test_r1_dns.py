"""Regression tests for the round-1 review of the DNS / lists / fetch side (D1-D14, L1, L2, S9).

Every test fails on the code as it was at commit 7438433. No real network, no real ports (everything binds
127.0.0.1), nothing is written outside temp directories."""
import contextlib
import http.server
import io
import json
import os
import pathlib
import socket
import struct
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))
os.environ.setdefault("NETBLOCK_ONLINE", "0")

import _isolate  # noqa: E402,F401  (temp NETBLOCK_USER_DIR: tests never touch the real data/user files)
from dnslib import A, DNSHeader, DNSQuestion, DNSRecord, QTYPE, RR, TXT  # noqa: E402
from dnslib.server import BaseResolver  # noqa: E402
from dnslib.dns import EDNS0  # noqa: E402

from netblock import config, dns_server, engine, fetch, fsutil, lists  # noqa: E402
from netblock.devices import DeviceTracker  # noqa: E402
from netblock.history import History  # noqa: E402
from netblock.querylog import QueryLog  # noqa: E402
from test_hardening import free_port, make_resolver  # noqa: E402


def tmpdir():
    return pathlib.Path(tempfile.mkdtemp())


# ------------------------------------------------------------------------------------ fake servers
class FakeDns:
    """UDP + TCP DNS server on one ephemeral 127.0.0.1 port; `udp(data) -> bytes | None`, `tcp(data) -> bytes`."""

    def __init__(self, udp=None, tcp=None):
        self.udp_fn, self.tcp_fn = udp, tcp
        self.tsock = None
        self.stop = False
        for attempt in range(30):   # the same number must be free for UDP and TCP; on Windows that is not guaranteed
            self.usock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.usock.bind(("127.0.0.1", 0))
            self.port = self.usock.getsockname()[1]
            if not tcp:
                break
            ts = socket.socket()
            try:
                ts.bind(("127.0.0.1", self.port))
            except OSError:
                ts.close()
                self.usock.close()
                if attempt == 29:
                    raise
                continue
            ts.listen(5)
            self.tsock = ts
            break
        threading.Thread(target=self._udp_loop, daemon=True).start()
        if self.tsock:
            threading.Thread(target=self._tcp_loop, daemon=True).start()

    def _udp_loop(self):
        while not self.stop:
            try:
                data, addr = self.usock.recvfrom(4096)
            except OSError:
                return
            if self.udp_fn:
                for out in (self.udp_fn(data) or ()):
                    self.usock.sendto(out, addr)

    def _tcp_loop(self):
        while not self.stop:
            try:
                c, _ = self.tsock.accept()
            except OSError:
                return
            try:
                n = struct.unpack("!H", c.recv(2))[0]
                data = c.recv(n)
                out = self.tcp_fn(data)
                c.sendall(struct.pack("!H", len(out)) + out)
            finally:
                c.close()

    def close(self):
        self.stop = True
        self.usock.close()
        if self.tsock:
            self.tsock.close()


def answer_for(data, qname=None, tc=False, ip="1.2.3.4"):
    req = DNSRecord.parse(data)
    rep = DNSRecord(DNSHeader(id=req.header.id, qr=1, ra=1, tc=1 if tc else 0),
                    q=DNSQuestion(qname or str(req.q.qname), req.q.qtype, req.q.qclass))
    if not tc:
        rep.add_answer(RR(qname or str(req.q.qname), QTYPE.A, rdata=A(ip), ttl=60))
    return rep.pack()


def up_of(port):
    return ("test", "127.0.0.1", port, False)


# ------------------------------------------------------------------------------------ D1 / D8 / D9: fetch
class _Drip(http.server.BaseHTTPRequestHandler):
    """Announces `announce` bytes of Content-Length but only sends `send` of them, then drops the connection."""
    full = ("\n".join("host%d.example.com" % i for i in range(1000)) + "\n").encode()
    send = len(full) // 2
    announce = len(full)

    def log_message(self, *a):
        pass

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("ETag", '"cut"')
        self.send_header("Content-Length", str(self.announce))
        self.end_headers()
        self.wfile.write(self.full[:self.send])
        self.wfile.flush()
        self.close_connection = True


class _Full(_Drip):
    send = announce = len(_Drip.full)


class FetchBase(unittest.TestCase):
    handler = _Drip

    def setUp(self):
        self.tmp = tmpdir()
        self._m = fetch.MANIFEST
        fetch.MANIFEST = self.tmp / "manifest.json"
        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), self.handler)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.url = "http://127.0.0.1:%d/list" % self.srv.server_address[1]
        self.dest = self.tmp / "l.txt"

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        fetch.MANIFEST = self._m

    def go(self, **safety):
        s = {"allow_http": True}
        s.update(safety)
        return fetch.fetch("t", self.url, self.dest, lists.count_entries, s)


class TruncatedDownloadTests(FetchBase):
    handler = _Drip

    def test_cut_short_download_is_rejected_and_never_remembered(self):
        status, why = self.go()
        self.assertEqual(status, "rejected", why)
        self.assertIn("incomplete", why)
        self.assertFalse(self.dest.exists())
        self.assertNotIn(self.url, fetch.load_manifest())          # no ETag that would make later GETs 304 forever

    def test_download_bytes_rejects_a_cut_short_body(self):
        class R:
            headers = {"Content-Type": "text/plain", "Content-Length": "100"}

            def __init__(self):
                self.parts = [b"x" * 40, b""]

            def read1(self, n):
                return self.parts.pop(0)

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False
        with mock.patch.object(fetch._opener, "open", lambda req, timeout=None: R()):
            with self.assertRaises(ValueError) as cm:
                fetch.download_bytes("https://example.com/x")
        self.assertIn("incomplete", str(cm.exception))


class CompleteDownloadTests(FetchBase):
    handler = _Full

    def test_complete_download_still_works(self):
        self.assertEqual(self.go()[0], "updated")
        self.assertEqual(fetch.load_manifest()[self.url]["etag"], '"cut"')


class ShrinkGuardTests(FetchBase):
    handler = _Full

    def test_guard_ignored_when_the_stored_copy_is_gone(self):
        fetch.update_manifest(self.url, lambda e: {"name": "t", "sha256": "x", "entries": 5000,
                                                   "fetched": 1, "checked": 1})
        self.assertFalse(self.dest.exists())
        self.assertEqual(self.go()[0], "updated")                 # was: rejected "shrank from 5000 to 1000" forever

    def test_guard_still_applies_when_the_copy_exists(self):
        fetch.update_manifest(self.url, lambda e: {"name": "t", "sha256": "x", "entries": 5000,
                                                   "fetched": 1, "checked": 1})
        self.dest.write_text("x.example.com\n" * 5000)
        self.assertEqual(self.go()[0], "rejected")


class ManifestPruneTests(unittest.TestCase):
    def test_unknown_urls_are_pruned_only_with_a_full_configuration(self):
        tmp = tmpdir()
        with mock.patch.object(fetch, "MANIFEST", tmp / "m.json"):
            for u in ("https://a/x", "https://b/y", "https://old/z"):
                fetch.update_manifest(u, lambda e: {"name": "n", "entries": 1})
            cfg = {"categories": {"ads": {"sources": ["https://a/x"]}},
                   "filters": {"lists": {"el": {"url": "https://b/y", "enabled": False}}, "resources_url": "https://r"}}
            self.assertEqual(fetch.configured_urls(cfg), {"https://a/x", "https://b/y", "https://r"})
            self.assertEqual(fetch.prune_manifest(fetch.configured_urls({"categories": cfg["categories"]})), 0)
            self.assertEqual(len(fetch.load_manifest()), 3)       # half a config: nothing is touched
            self.assertEqual(fetch.prune_manifest(fetch.configured_urls(cfg)), 1)
            self.assertEqual(sorted(fetch.load_manifest()), ["https://a/x", "https://b/y"])

    def test_download_sources_prunes_stale_entries(self):
        tmp = tmpdir()
        cfg = config.load_config()
        with mock.patch.object(fetch, "MANIFEST", tmp / "m.json"), \
                mock.patch.object(fetch, "fetch", lambda *a, **k: ("unchanged", "")), \
                mock.patch.object(lists, "_prune_cache", lambda c: []):
            fetch.update_manifest("https://gone.example/list.txt", lambda e: {"name": "n", "entries": 1})
            lists.download_sources(cfg)
            self.assertNotIn("https://gone.example/list.txt", fetch.load_manifest())


class CountFilterLinesTests(unittest.TestCase):
    def test_blank_and_comment_lines_are_not_entries(self):
        text = "[Adblock Plus 2.0]\n! comment\n\n   \n\t\n||a.example^\n##.ad\n  ! indented comment\n"
        self.assertEqual(fetch.count_filter_lines(text), 2)


# ------------------------------------------------------------------------------------ D2: upstream question
class UpstreamQuestionTests(unittest.TestCase):
    def setUp(self):
        self.r = make_resolver()
        self.srv = None

    def tearDown(self):
        if self.srv:
            self.srv.close()

    def test_reply_for_another_name_is_ignored_and_the_real_one_is_used(self):
        self.srv = FakeDns(udp=lambda d: [answer_for(d, "evil.example.com.", ip="6.6.6.6"), answer_for(d)])
        raw = DNSRecord.question("good.example.com").pack()
        resp = self.r._ask(up_of(self.srv.port), raw)
        self.assertEqual([str(x.rdata) for x in resp.rr], ["1.2.3.4"])

    def test_mixed_case_echo_is_accepted(self):
        self.srv = FakeDns(udp=lambda d: [answer_for(d, "GoOd.ExAmPlE.com.")])
        resp = self.r._ask(up_of(self.srv.port), DNSRecord.question("good.example.com").pack())
        self.assertEqual(len(resp.rr), 1)

    def test_wrong_type_is_ignored(self):
        def udp(d):
            req = DNSRecord.parse(d)
            wrong = DNSRecord(DNSHeader(id=req.header.id, qr=1), q=DNSQuestion(str(req.q.qname), QTYPE.AAAA))
            return [wrong.pack(), answer_for(d)]
        self.srv = FakeDns(udp=udp)
        resp = self.r._ask(up_of(self.srv.port), DNSRecord.question("good.example.com").pack())
        self.assertEqual(resp.q.qtype, QTYPE.A)

    def test_tcp_retry_after_tc_still_works_and_is_checked(self):
        self.srv = FakeDns(udp=lambda d: [answer_for(d, tc=True)], tcp=lambda d: answer_for(d, ip="9.9.9.9"))
        resp = self.r._ask(up_of(self.srv.port), DNSRecord.question("good.example.com").pack())
        self.assertEqual([str(x.rdata) for x in resp.rr], ["9.9.9.9"])
        self.srv.tcp_fn = lambda d: answer_for(d, "evil.example.com.")
        with self.assertRaises(ValueError):
            self.r._ask(up_of(self.srv.port), DNSRecord.question("good.example.com").pack())


# ------------------------------------------------------------------------------------ D3: pool backlog
class UpstreamBacklogTests(unittest.TestCase):
    def test_unfinished_work_is_cancelled_when_forward_gives_up(self):
        import concurrent.futures
        r = make_resolver(upstream=["192.0.2.1", "192.0.2.2", "192.0.2.3"], upstream_mode="parallel")
        r.pool = concurrent.futures.ThreadPoolExecutor(max_workers=1)
        r.FORWARD_TIMEOUT = 0.3
        gate, calls = threading.Event(), []

        def slow(up, raw):
            calls.append(up[1])
            gate.wait(5)
            raise OSError("no answer")
        r._ask = slow
        t0 = time.monotonic()
        self.assertIsNone(r._forward(DNSRecord.question("example.com")))
        self.assertLess(time.monotonic() - t0, 2)
        gate.set()
        r.pool.shutdown(wait=True)
        self.assertEqual(len(calls), 1)                           # was 3: the queued asks ran after the caller left

    def test_full_backlog_gives_servfail_instead_of_queueing(self):
        r = make_resolver(upstream=["192.0.2.1"], upstream_mode="parallel")
        r.FORWARD_TIMEOUT = 1.5
        r.up_max_pending = 2                                      # queries in flight (was: asks)
        gate, results = threading.Event(), []
        r._ask = lambda up, raw: (gate.wait(3), (_ for _ in ()).throw(OSError("x")))[1]
        threads = [threading.Thread(target=lambda: results.append(r._forward(DNSRecord.question("example.com"))))
                   for _ in range(2)]
        try:
            for t in threads:
                t.start()
            time.sleep(0.3)
            self.assertEqual(r._up_queries, 2)
            t0 = time.monotonic()
            self.assertIsNone(r._forward(DNSRecord.question("example.com")))
            self.assertLess(time.monotonic() - t0, 0.1)           # refused at once, no wait
            self.assertEqual(r._up_queries, 2)
        finally:
            gate.set()
            for t in threads:
                t.join(5)
        self.assertEqual(r._up_queries, 0)


# ------------------------------------------------------------------------------------ D4: soft allow
class SoftAllowTests(unittest.TestCase):
    def matcher(self):
        m = lists.Matcher.__new__(lists.Matcher)
        m.block = {"ads.example.com": "ads", "porn.example.com": "adult", "dns.google": "doh_bypass",
                   "t.example.com": "trackers", "r.example.com": "regional_ads", "bad.example.com": "threats",
                   "mine.example.com": "custom"}
        m.hard_allow = set()
        m.soft_allow = set(m.block)
        m.client_only = {"adult"}
        m.generation = 0
        return m

    def test_exception_lines_lift_only_public_filter_categories(self):
        m = self.matcher()
        pol = mock.Mock(skip=(), extra=("adult",), services=())
        for name in ("ads.example.com", "t.example.com", "r.example.com"):
            self.assertIsNone(m.check(name, pol), name)
        for name, cat in (("porn.example.com", "adult"), ("dns.google", "doh_bypass"),
                          ("bad.example.com", "threats"), ("mine.example.com", "custom")):
            self.assertEqual(m.check(name, pol), cat, name)

    def test_temp_allow_still_beats_everything(self):
        m = self.matcher()
        with mock.patch.object(lists.tempallow, "is_allowed", lambda n: n == "dns.google"):
            self.assertIsNone(m.check("dns.google"))


# ------------------------------------------------------------------------------------ D5 / D6 / L1: sockets
class _BigResolver(BaseResolver):
    """Answers every query with a ~6.4 kB TXT answer; counts what it was asked."""

    def __init__(self, big=True):
        self.big = big

    def resolve(self, request, handler):
        reply = request.reply()
        reply.add_answer(RR(request.q.qname, QTYPE.TXT, rdata=TXT(["x" * 200] * 32 if self.big else "hi"), ttl=60))
        return reply


def udp_query(port, q, timeout=3):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        s.sendto(q.pack(), ("127.0.0.1", port))
        return s.recv(65535)


def tcp_query(port, q, timeout=3):
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as s:
        raw = q.pack()
        s.sendall(struct.pack("!H", len(raw)) + raw)
        n = struct.unpack("!H", s.recv(2))[0]
        buf = b""
        while len(buf) < n:
            buf += s.recv(n - len(buf))
        return buf


def edns_query(name, size, qtype="TXT"):
    q = DNSRecord.question(name, qtype)
    q.add_ar(EDNS0(udp_len=size))
    return q


class ListenerTests(unittest.TestCase):
    def start(self, resolver):
        self.port = free_port()
        self.servers = dns_server.start_servers(resolver, ["127.0.0.1"], self.port)
        self.addCleanup(self.stop)

    def stop(self):
        for s in self.servers:
            s.stop()
            s.server.server_close()

    def test_udp_reply_is_truncated_to_the_clients_size(self):
        self.start(_BigResolver())
        for q, limit in ((DNSRecord.question("big.example.com", "TXT"), 512),
                         (edns_query("big.example.com", 512), 512),
                         (edns_query("big.example.com", 1232), 1232),
                         (edns_query("big.example.com", 4096), 1232)):
            data = udp_query(self.port, q)
            self.assertLessEqual(len(data), limit)
            self.assertTrue(DNSRecord.parse(data).header.tc)
        # TCP is never truncated
        full = DNSRecord.parse(tcp_query(self.port, DNSRecord.question("big.example.com", "TXT")))
        self.assertFalse(full.header.tc)
        self.assertEqual(len(full.rr), 1)

    def test_small_udp_reply_is_untouched(self):
        self.start(_BigResolver(big=False))
        rep = DNSRecord.parse(udp_query(self.port, DNSRecord.question("small.example.com", "TXT")))
        self.assertFalse(rep.header.tc)
        self.assertEqual(len(rep.rr), 1)

    def test_idle_tcp_connection_is_closed(self):
        with mock.patch.object(dns_server.NetblockTcpHandler, "timeout", 0.4):
            self.start(_BigResolver(big=False))
            with socket.create_connection(("127.0.0.1", self.port), timeout=3) as s:
                t0 = time.monotonic()
                self.assertEqual(s.recv(10), b"")                 # server hung up
                self.assertLess(time.monotonic() - t0, 2.5)

    def test_tcp_connections_are_capped(self):
        self.start(_BigResolver(big=False))
        tcp = [s.server for s in self.servers if s.server.socket_type == socket.SOCK_STREAM][0]
        tcp.max_connections = 2
        idle = [socket.create_connection(("127.0.0.1", self.port), timeout=3) for _ in range(2)]
        try:
            time.sleep(0.3)
            with socket.create_connection(("127.0.0.1", self.port), timeout=3) as s:
                raw = DNSRecord.question("small.example.com", "TXT").pack()
                try:
                    s.sendall(struct.pack("!H", len(raw)) + raw)
                    got = s.recv(10)
                except OSError:
                    got = b""
                self.assertEqual(got, b"")                        # refused: no answer
        finally:
            for s in idle:
                s.close()
        time.sleep(0.5)
        self.assertTrue(tcp_query(self.port, DNSRecord.question("small.example.com", "TXT")))   # slots came back

    def test_tcp_client_outside_the_acl_is_dropped_before_parsing(self):
        r = make_resolver(allowed_networks=["10.0.0.0/8"])
        parsed = []
        with mock.patch.object(dns_server.NetblockTcpHandler, "get_reply",
                               lambda self, data: parsed.append(data) or b""):
            self.start(r)
            with socket.create_connection(("127.0.0.1", self.port), timeout=3) as s:
                raw = DNSRecord.question("example.com").pack()
                try:
                    s.sendall(struct.pack("!H", len(raw)) + raw)
                    got = s.recv(10)
                except ConnectionError:                           # closed before the query arrived: a reset is as good as a FIN
                    got = b""
                self.assertEqual(got, b"")
        self.assertEqual(parsed, [])

    @unittest.skipUnless(os.name == "nt", "Windows-only: SO_REUSEADDR lets a second bind succeed there")
    def test_second_instance_on_the_same_port_cannot_bind_on_windows(self):
        r = make_resolver()
        self.start(r)
        with self.assertRaises(OSError):
            dns_server.start_servers(r, ["127.0.0.1"], self.port)


class CliValidationTests(unittest.TestCase):
    def run_main(self, *argv):
        class Reached(Exception):
            pass
        err = io.StringIO()
        with mock.patch.object(sys, "argv", ["dns_server"] + list(argv)), mock.patch.object(sys, "stderr", err), \
                mock.patch.object(dns_server, "setup_logging", side_effect=Reached("startup began")):
            try:
                dns_server.main()
            except SystemExit as e:
                return e.code, err.getvalue()
            except Reached:
                return "started", err.getvalue()

    def test_bad_ports_are_a_usage_error(self):
        for argv in (["--port", "70000"], ["--port", "-1"], ["--dashboard-port", "99999"], ["--port", "0"],
                     ["--port", "5300", "--dashboard-port", "5300"]):
            code, err = self.run_main(*argv)
            self.assertEqual(code, 2, argv)
            self.assertIn("port", err.lower())

    def test_good_ports_pass_validation(self):
        self.assertEqual(self.run_main("--port", "5353", "--dashboard-port", "5354")[0], "started")


# ------------------------------------------------------------------------------------ D6 helper / D11 / D12
class CloakAndTunnelTests(unittest.TestCase):
    def test_cloak_uses_the_matchers_category_set(self):
        r = make_resolver()
        r.matcher = mock.Mock(check_cname=lambda target, policy=None: "regional_ads", generation=1,
                              is_allowed=lambda n: False)
        resp = DNSRecord.question("www.shop.example")
        resp = resp.reply()
        resp.add_answer(RR("www.shop.example", QTYPE.CNAME, rdata=__import__("dnslib").CNAME("t.adnet.example"), ttl=60))
        hit = r._cloak_scan("www.shop.example", resp, mock.Mock(skip=()))
        self.assertEqual(hit, ("regional_ads", "t.adnet.example"))

    def test_tunnel_block_is_per_tenant_not_per_hosting_suffix(self):
        r = make_resolver()
        r.det["tunnel"] = "block"
        r.tunnel.observe = lambda client, name, qtype="A", now=None: "looks like tunnelling"
        self.assertEqual(r._tunnel_check("192.168.1.5", "x.evil.github.io", "TXT"), "tunnel")
        self.assertIsNone(r._pre_detect("192.168.1.5", "innocent.github.io"))
        self.assertEqual(r._pre_detect("192.168.1.5", "www.evil.github.io"), "tunnel")


# ------------------------------------------------------------------------------------ D7 / D14: engine
class EngineTests(unittest.TestCase):
    def test_one_failing_download_does_not_stop_the_others(self):
        cfg = config.load_config()
        cfg["filters"]["lists"] = {"a": {"url": "https://a/x", "enabled": True},
                                   "b": {"url": "https://b/x", "enabled": True}}
        seen = []

        def fake(name, url, dest, counter, safety=None, min_entries=None):
            seen.append(name)
            if name == "a":
                raise PermissionError("manifest replace failed")
            return "updated", "ok"
        tmp = tmpdir()
        with mock.patch.object(engine, "FILTER_DIR", tmp), mock.patch.object(fetch, "fetch", fake), \
                mock.patch.object(fetch, "MANIFEST", tmp / "m.json"):
            ok, fail = engine.download_filters(cfg)
        self.assertEqual(seen, ["a", "b", "resources"])
        self.assertEqual((ok, fail), (2, 1))

    def make(self, cfg=None):
        fe = engine.FilterEngine.__new__(engine.FilterEngine)
        fe.cfg = cfg or config.load_config()
        fe.engine, fe.rule_files, fe.rules_loaded = None, 0, 0
        return fe

    def test_query_errors_fail_open_but_are_logged_once(self):
        fe = self.make()
        fe.engine = mock.Mock(check_network_urls=mock.Mock(side_effect=RuntimeError("engine bug")),
                              url_cosmetic_resources=mock.Mock(side_effect=RuntimeError("engine bug")))
        with self.assertLogs("netblock.engine", "WARNING") as cm:
            self.assertIsNone(fe.check("https://a.example/x", "https://b.example/", "script"))
            self.assertIsNone(fe.check("https://a.example/y", "https://b.example/", "script"))
            self.assertIsNone(fe.cosmetic("https://a.example/"))
        self.assertEqual(len([m for m in cm.output if "check" in m]), 1)
        self.assertTrue(any("cosmetic" in m for m in cm.output))

    def test_reload_survives_an_unreadable_list_file(self):
        tmp = tmpdir()
        cfg = config.load_config()
        cfg["filters"]["lists"] = {"good": {"url": "https://g/x", "enabled": True},
                                   "bad": {"url": "https://b/x", "enabled": True}}
        (tmp / "good.txt").write_text("||ads.example^\n")
        (tmp / "bad.txt").write_text("||x.example^\n")
        real = pathlib.Path.read_bytes

        def flaky(self, *a, **k):
            if self.name == "bad.txt":
                raise PermissionError("sharing violation")
            return real(self, *a, **k)
        with mock.patch.object(engine, "FILTER_DIR", tmp), mock.patch.object(engine, "RESOURCES_FILE", tmp / "r.json"), \
                mock.patch.object(engine, "CUSTOM_FILE", tmp / "c.txt"), \
                mock.patch.object(pathlib.Path, "read_bytes", flaky), self.assertLogs("netblock.engine", "WARNING"):
            fe = engine.FilterEngine(cfg)
        self.assertEqual(fe.rule_files, 1)


# ------------------------------------------------------------------------------------ D10: docstring
class DocTests(unittest.TestCase):
    def test_allowlist_docstring_matches_the_behaviour(self):
        m = lists.Matcher.__new__(lists.Matcher)
        m.block, m.hard_allow, m.soft_allow, m.client_only, m.generation = {"ads.example.com": "ads"}, {"example.com"}, set(), set(), 0
        self.assertEqual(m.check("ads.example.com"), "ads")      # behaviour (unchanged): the more specific block wins
        self.assertNotIn("always wins", lists.Matcher.__doc__)
        self.assertNotIn("Allow-lists always win", lists.Matcher.check.__doc__)


# ------------------------------------------------------------------------------------ D13: persistence
class HistoryPersistenceTests(unittest.TestCase):
    def test_one_bad_day_does_not_discard_the_rest(self):
        p = tmpdir() / "h.json"
        p.write_text(json.dumps({"2026-01-01": {"total": 5, "blocked": 2},
                                 "2026-01-02": {"total": 7},                       # missing key
                                 "2026-01-03": {"total": "x", "blocked": 1},
                                 "2026-01-04": {"total": 9, "blocked": 3}}))
        h = History(QueryLog(), p)
        self.assertEqual([d["day"] for d in h.last()], ["2026-01-01", "2026-01-04"])

    def test_save_goes_through_the_retrying_atomic_write(self):
        p = tmpdir() / "h.json"
        h = History(QueryLog(), p)
        with mock.patch.object(fsutil, "atomic_write_text") as w:
            h.tick("2026-01-01")
        w.assert_called_once()

    def test_failed_save_is_a_warning(self):
        h = History(QueryLog(), tmpdir() / "h.json")
        with mock.patch.object(fsutil, "atomic_write_text", side_effect=PermissionError("locked")), \
                self.assertLogs("netblock.history", "WARNING"):
            h.tick("2026-01-01")


class DevicePersistenceTests(unittest.TestCase):
    def doc(self):
        good = {"mac": "aa:bb:cc:dd:ee:01", "first_seen": 1.0, "last_seen": 2.0, "last_ip": "192.168.1.5",
                "ips": ["192.168.1.5"], "label": "Kitchen"}
        return {"version": 1, "devices": {"aa:bb:cc:dd:ee:01": good, "broken": {"mac": "x"},
                                          "aa:bb:cc:dd:ee:02": dict(good, mac="aa:bb:cc:dd:ee:02", label="Den",
                                                                    ips=["192.168.1.6"], last_ip="192.168.1.6")}}

    def test_one_malformed_device_does_not_cost_all_labels(self):
        p = tmpdir() / "devices.json"
        p.write_text(json.dumps(self.doc()))
        t = DeviceTracker(str(p))
        self.assertEqual(sorted(d["label"] for d in t.devices()), ["Den", "Kitchen"])

    def test_failed_save_is_reported(self):
        p = tmpdir() / "devices.json"
        p.write_text(json.dumps(self.doc()))
        t = DeviceTracker(str(p))
        with mock.patch.object(fsutil, "atomic_write_text", side_effect=PermissionError("locked")), \
                self.assertLogs("netblock.devices", "WARNING"):
            with self.assertRaises(PermissionError):              # an unsaved label is an error, not "unknown device"
                t.set_label("aa:bb:cc:dd:ee:01", "Hall")
        self.assertFalse(t.set_label("aa:bb:cc:dd:ee:99", "Hall"))   # False only for an unknown device
        self.assertTrue(t.set_label("aa:bb:cc:dd:ee:01", "Hall"))
        self.assertEqual(json.loads(p.read_text())["devices"]["aa:bb:cc:dd:ee:01"]["label"], "Hall")


# ------------------------------------------------------------------------------------ L2: encodings / S9
class TolerantReadTests(unittest.TestCase):
    def setUp(self):
        self.d = tmpdir()
        fsutil._warned_encoding.clear()

    def test_utf16_with_bom(self):
        p = self.d / "a.txt"
        p.write_bytes("ads.example.com\r\nmore.example.com\r\n".encode("utf-16"))
        self.assertEqual(fsutil.read_text(p).split(), ["ads.example.com", "more.example.com"])

    def test_utf8_bom_and_plain(self):
        p = self.d / "a.txt"
        p.write_bytes(b"\xef\xbb\xbfads.example.com\n")
        self.assertEqual(fsutil.read_text(p), "ads.example.com\n")

    def test_ansi_text_warns_once(self):
        p = self.d / "a.txt"
        p.write_bytes("# café\nads.example.com\n".encode("cp1252"))
        with self.assertLogs("netblock.fsutil", "WARNING") as cm:
            self.assertIn("ads.example.com", fsutil.read_text(p))
            fsutil.read_text(p)
        self.assertEqual(len(cm.output), 1)

    def test_edit_lines_works_on_a_utf16_file_and_writes_utf8(self):
        p = self.d / "a.txt"
        p.write_bytes("a.example.com\r\n".encode("utf-16"))
        fsutil.edit_lines(p, lambda ls: ls + ["b.example.com"])
        self.assertEqual(p.read_bytes(), b"a.example.com\nb.example.com\n")

    def test_the_list_loader_reads_the_same_files(self):
        p = self.d / "custom.txt"
        p.write_bytes("blocked.example.com\r\n".encode("utf-16"))
        self.assertEqual(lists._read(p)[0], ["blocked.example.com"])

    def test_rewrites_file_in_utf16(self):
        p = self.d / "rewrites.txt"
        p.write_bytes("nas.home 192.168.1.10\r\n".encode("utf-16"))
        self.assertEqual(dns_server.Rewrites(p).lookup("nas.home"), ["192.168.1.10"])


class ValidDomainTests(unittest.TestCase):
    def test_trailing_newline_is_not_a_valid_domain(self):
        self.assertIsNone(lists._valid("example.com\n"))
        self.assertIsNone(lists._valid("example.com\r\n"))
        self.assertEqual(lists._valid("Example.com."), "example.com")


# ================================================================================== fix cycle 2 (items A-J)
def _label_query(name_labels):
    """A raw query whose QNAME has the given labels (built by hand: dnslib refuses to pack an over-long name)."""
    qname = b"".join(bytes([len(x)]) + x for x in name_labels) + b"\x00"
    return struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + qname + struct.pack("!HH", 1, 1)


class _Srv:
    """The bits of a dnslib server a handler touches."""

    def __init__(self, resolver):
        self.resolver, self.logger, self.socket_type = resolver, dns_server._QuietLogger(), socket.SOCK_DGRAM


def _handler(cls, resolver, ip="127.0.0.1"):
    h = cls.__new__(cls)
    h.server, h.client_address = _Srv(resolver), (ip, 5555)
    return h


class _H:
    def __init__(self, ip):
        self.client_address = (ip, 53000)


class OverlongNameTests(unittest.TestCase):
    LONG = _label_query([b"a" * 63] * 4)

    def test_udp_handler_answers_formerr_instead_of_raising(self):
        h = _handler(dns_server.NetblockUdpHandler, make_resolver())
        rep = DNSRecord.parse(h.get_reply(self.LONG))
        self.assertEqual((rep.header.id, rep.header.qr, rep.header.rcode), (0x1234, 1, dns_server.RCODE.FORMERR))

    def test_tcp_handler_answers_formerr_instead_of_raising(self):
        h = _handler(dns_server.NetblockTcpHandler, make_resolver())
        rep = DNSRecord.parse(h.get_reply(self.LONG))
        self.assertEqual(rep.header.rcode, dns_server.RCODE.FORMERR)

    def test_a_resolver_crash_is_servfail(self):
        class Boom(BaseResolver):
            def resolve(self, request, handler):
                raise RuntimeError("bug")
        h = _handler(dns_server.NetblockUdpHandler, Boom())
        rep = DNSRecord.parse(h.get_reply(DNSRecord.question("example.com").pack()))
        self.assertEqual(rep.header.rcode, dns_server.RCODE.SERVFAIL)

    def test_junk_is_dropped_quietly(self):
        h = _handler(dns_server.NetblockUdpHandler, make_resolver())
        with self.assertRaises(dns_server.DNSError):
            h.get_reply(b"\x01\x02\x03")
        response = DNSRecord.question("example.com").reply().pack()
        with self.assertRaises(dns_server.DNSError):                  # never answer a response (reflection loops)
            h.get_reply(response + b"\x00")

    def test_over_the_wire_the_client_gets_an_answer_and_no_traceback(self):
        port = free_port()
        servers = dns_server.start_servers(make_resolver(), ["127.0.0.1"], port)
        self.addCleanup(lambda: [(s.stop(), s.server.server_close()) for s in servers])
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s, mock.patch.object(sys, "stderr", io.StringIO()) as err:
            s.settimeout(3)
            s.sendto(self.LONG, ("127.0.0.1", port))
            rep = DNSRecord.parse(s.recv(512))
        self.assertEqual(rep.header.rcode, dns_server.RCODE.FORMERR)
        self.assertNotIn("Traceback", err.getvalue())

    def test_the_warning_is_rate_limited(self):
        dns_server._warn_at.clear()
        h = _handler(dns_server.NetblockUdpHandler, make_resolver())
        with self.assertLogs("netblock.dns", "WARNING") as cm:
            for _ in range(20):
                h.get_reply(self.LONG)
        self.assertEqual(len(cm.output), 1)


class TcpSlotTests(unittest.TestCase):
    def server(self, resolver=None, **attrs):
        srv = dns_server._TCP4(("127.0.0.1", 0), dns_server.NetblockTcpHandler)
        srv.resolver = resolver or make_resolver()
        for k, v in attrs.items():
            setattr(srv, k, v)
        self.addCleanup(srv.server_close)
        return srv

    def test_one_source_cannot_use_more_than_its_share(self):
        srv = self.server(max_per_client=2)
        started = []
        with mock.patch("socketserver.ThreadingMixIn.process_request", lambda self, r, a: started.append(a)):
            for _ in range(5):
                srv.process_request(mock.Mock(), ("192.168.1.5", 1000))
            srv.process_request(mock.Mock(), ("192.168.1.6", 1000))      # another source still gets in
        self.assertEqual([a[0] for a in started], ["192.168.1.5"] * 2 + ["192.168.1.6"])
        self.assertEqual(srv._open, 3)

    def test_a_disallowed_client_never_takes_a_slot(self):
        srv = self.server(make_resolver(allowed_networks=["10.0.0.0/8"]), max_connections=2)
        started = []
        with mock.patch("socketserver.ThreadingMixIn.process_request", lambda self, r, a: started.append(a)):
            for _ in range(10):
                srv.process_request(mock.Mock(), ("203.0.113.9", 1000))
            srv.process_request(mock.Mock(), ("10.1.1.1", 1000))
        self.assertEqual(started, [("10.1.1.1", 1000)])
        self.assertEqual(srv._open, 1)

    def test_the_slot_comes_back_when_the_thread_cannot_start(self):
        srv = self.server()
        with mock.patch("socketserver.ThreadingMixIn.process_request", side_effect=RuntimeError("can't start thread")):
            with self.assertRaises(RuntimeError):
                srv.process_request(mock.Mock(), ("192.168.1.5", 1000))
        self.assertEqual((srv._open, dict(srv._open_by)), (0, {}))

    def test_the_slot_comes_back_when_handling_raises(self):
        srv = self.server()
        srv.max_per_client = 5
        with mock.patch("socketserver.ThreadingMixIn.process_request_thread", side_effect=ValueError("boom")):
            srv._open, srv._open_by["192.168.1.5"] = 1, 1                # as process_request leaves it before the thread runs
            with self.assertRaises(ValueError):
                srv.process_request_thread(mock.Mock(), ("192.168.1.5", 1000))
        self.assertEqual((srv._open, dict(srv._open_by)), (0, {}))

    def test_the_reply_is_sent_with_a_fresh_time_allowance(self):
        class Sock:
            timeout = None

            def settimeout(self, t):
                self.timeout = t

            def recv(self, n):
                return b"x"

            def sendall(self, data):
                if self.timeout < 1:
                    raise socket.timeout("send timed out")
        dl = dns_server._DeadlineSocket(Sock(), 5.0, 10.0)
        dl._end = time.monotonic() + 0.1                       # the query came in at the very end of the read phase
        dl.recv(1)
        dl.sendall(b"answer")                                  # used to inherit the ~0.1 s that were left

    def test_a_late_query_still_gets_a_complete_large_answer(self):
        with mock.patch.object(dns_server.NetblockTcpHandler, "timeout", 1.5), \
                mock.patch.object(dns_server.NetblockTcpHandler, "total_timeout", 2.0):
            port = free_port()
            servers = dns_server.start_servers(_BigResolver(), ["127.0.0.1"], port)
            self.addCleanup(lambda: [(s.stop(), s.server.server_close()) for s in servers])
            with socket.create_connection(("127.0.0.1", port), timeout=5) as c:
                time.sleep(1.4)
                raw = DNSRecord.question("big.example.com", "TXT").pack()
                c.sendall(struct.pack("!H", len(raw)) + raw)
                n = struct.unpack("!H", c.recv(2))[0]
                buf = b""
                while len(buf) < n:
                    time.sleep(0.2)                            # a slow reader
                    buf += c.recv(n - len(buf))
            self.assertEqual(len(DNSRecord.parse(buf).rr), 1)

    def test_a_client_that_trickles_is_cut_at_the_total_deadline(self):
        with mock.patch.object(dns_server.NetblockTcpHandler, "timeout", 0.5), \
                mock.patch.object(dns_server.NetblockTcpHandler, "total_timeout", 1.0):
            port = free_port()
            servers = dns_server.start_servers(_BigResolver(), ["127.0.0.1"], port)
            self.addCleanup(lambda: [(s.stop(), s.server.server_close()) for s in servers])
            with socket.create_connection(("127.0.0.1", port), timeout=5) as c:
                t0 = time.monotonic()
                c.sendall(b"\x00\x40")                          # promises 64 bytes, then one byte per 0.3 s
                gone = None
                for _ in range(20):
                    time.sleep(0.3)
                    try:
                        c.sendall(b"x")
                        c.settimeout(0.01)
                        if c.recv(1) == b"":
                            gone = time.monotonic() - t0
                            break
                    except socket.timeout:
                        continue
                    except OSError:
                        gone = time.monotonic() - t0
                        break
            self.assertIsNotNone(gone)
            self.assertLess(gone, 2.6)

    def test_ipv6_and_mapped_addresses_share_one_slot_pool(self):
        srv = self.server(max_per_client=2)
        started = []
        with mock.patch("socketserver.ThreadingMixIn.process_request", lambda self, r, a: started.append(a)):
            for addr in ("192.168.1.5", "::ffff:192.168.1.5", "::ffff:192.168.1.5"):
                srv.process_request(mock.Mock(), (addr, 1000))
            for addr in ("fe80::1%12", "fe80::dead:beef%12", "fe80::2"):    # the same /64
                srv.process_request(mock.Mock(), (addr, 1000))
        self.assertEqual(len(started), 4)
        self.assertEqual(dict(srv._open_by), {"192.168.1.5": 2, "fe80::/64": 2})

    def test_a_denied_tcp_source_is_counted_and_logged_once(self):
        dns_server._warn_at.clear()
        r = make_resolver(allowed_networks=["10.0.0.0/8"])
        srv = self.server(r)
        with self.assertLogs("netblock.dns", "WARNING") as cm:
            for _ in range(5):
                srv.process_request(mock.Mock(), ("203.0.113.9", 1000))
        self.assertEqual((r.acl_denied, len(cm.output)), (5, 1))

    def test_real_sockets_a_hog_does_not_starve_another_source(self):
        port = free_port()
        servers = dns_server.start_servers(_BigResolver(big=False), ["127.0.0.1"], port)
        self.addCleanup(lambda: [(s.stop(), s.server.server_close()) for s in servers])
        tcp = [s.server for s in servers if s.server.socket_type == socket.SOCK_STREAM][0]
        tcp.max_per_client = 3
        hog = []
        try:
            for _ in range(6):
                hog.append(socket.create_connection(("127.0.0.1", port), timeout=3))
            time.sleep(0.3)
            self.assertLessEqual(tcp._open, 3)
            try:
                other = socket.create_connection(("127.0.0.1", port), timeout=3, source_address=("127.0.0.2", 0))
            except OSError:
                self.skipTest("no second loopback address here")
            with other:
                raw = DNSRecord.question("small.example.com", "TXT").pack()
                other.sendall(struct.pack("!H", len(raw)) + raw)
                self.assertTrue(other.recv(512))
        finally:
            for s in hog:
                s.close()


class UpstreamFairnessTests(unittest.TestCase):
    def resolver(self, **kw):
        r = make_resolver(upstream=["192.0.2.1", "192.0.2.2", "192.0.2.3"], upstream_mode="parallel", **kw)
        r.FORWARD_TIMEOUT = 1.0
        self.gate = threading.Event()
        self.addCleanup(self.gate.set)
        r._ask = lambda up, raw: (self.gate.wait(2), (_ for _ in ()).throw(OSError("never answers")))[1]
        return r

    def test_a_hundred_concurrent_lookups_are_all_attempted(self):
        r = self.resolver()
        took = []

        def one(i):
            t0 = time.monotonic()
            r._forward(DNSRecord.question("u%d.example.com" % i))
            took.append(time.monotonic() - t0)
        threads = [threading.Thread(target=one, args=(i,)) for i in range(100)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(10)
        self.assertEqual(len(took), 100)
        self.assertGreater(min(took), 0.5)             # none shed at once (3 asks each hit the old 256 cap at ~85 lookups)

    def fake_upstream(self, r, hang_for=3.0, latency=0.0):
        """_ask stand-in: names starting with 'hang' never get an answer (until `hang_for`), the rest answer."""
        def ask(up, raw):
            q = DNSRecord.parse(raw)
            if str(q.q.qname).startswith("hang"):
                self.gate.wait(hang_for)
                raise OSError("zone never answers")
            time.sleep(latency)
            rep = q.reply()
            rep.add_answer(RR(q.q.qname, QTYPE.A, rdata=A("93.184.216.34"), ttl=60))
            return rep
        r._ask = ask

    def lookups(self, r, client, names):
        out = {}

        def one(n):
            t0 = time.monotonic()
            rep = r.resolve(DNSRecord.question(n), _H(client))
            out[n] = (rep.header.rcode, len(rep.rr), time.monotonic() - t0)
        threads = [threading.Thread(target=one, args=(n,)) for n in names]
        for t in threads:
            t.start()
        return threads, out

    def assert_idle(self, r):
        for _ in range(60):                                                 # asks of finished lookups may still be winding down
            if not r._up_asks:
                break
            time.sleep(0.05)
        self.assertEqual((r._up_queries, r._up_asks, dict(r._up_ca), dict(r._up_cq)), (0, 0, {}, {}))

    def test_a_healthy_burst_is_never_shed_because_another_client_is_around(self):
        r = self.resolver()
        r.FORWARD_TIMEOUT = 6.5
        self.fake_upstream(r, latency=0.2)
        ok = r.resolve(DNSRecord.question("warm.example.com"), _H("192.168.1.60"))
        self.assertEqual(len(ok.rr), 1)                                     # another client used the pool a moment ago
        threads, out = self.lookups(r, "192.168.1.50", ["n%d.example.com" % i for i in range(60)])
        for t in threads:
            t.join(15)
        self.assertEqual({(v[0], v[1]) for v in out.values()}, {(0, 1)})    # a browser-sized burst: every lookup answered
        self.assert_idle(r)

    def test_an_abuser_under_a_dead_zone_stops_delaying_another_client_once_it_is_known(self):
        r = self.resolver()
        r.FORWARD_TIMEOUT = 0.6
        self.fake_upstream(r, hang_for=3.0)
        first, _ = self.lookups(r, "192.168.1.50", ["hang%d.example.com" % i for i in range(10)])
        for t in first:
            t.join(10)                                                      # its lookups timed out: it is known to fail
        # (a first burst of 16+ lookups could still hold every worker until the upstream timeout: a known, one-off limit)
        flood, fout = self.lookups(r, "192.168.1.50", ["hang%d.example.org" % i for i in range(100)])
        time.sleep(0.3)
        t0 = time.monotonic()
        rep = r.resolve(DNSRecord.question("normal.example.com"), _H("192.168.1.60"))
        took = time.monotonic() - t0
        self.assertEqual((rep.header.rcode, len(rep.rr)), (0, 1))
        self.assertLess(took, 1.0)
        shed = [v for v in fout.values() if v[2] < 0.5]
        self.assertGreater(len(shed), 40, "the abuser was not shed")         # instant SERVFAIL, not queued
        self.assertTrue(all(v[0] == 2 for v in shed))
        self.gate.set()
        for t in flood:
            t.join(10)
        self.assert_idle(r)

    def test_a_client_whose_lookups_keep_timing_out_is_shed_even_when_alone(self):
        r = self.resolver()
        r.FORWARD_TIMEOUT = 0.6
        self.fake_upstream(r)
        first, _ = self.lookups(r, "192.168.1.50", ["hang%d.example.com" % i for i in range(10)])
        for t in first:
            t.join(10)                                                      # all timed out: it is known to be failing
        second, out = self.lookups(r, "192.168.1.50", ["hang%d.example.org" % i for i in range(10)])
        for t in second:
            t.join(10)
        self.assertGreaterEqual(len([v for v in out.values() if v[2] < 0.3]), 4)
        self.gate.set()

    def test_one_source_with_a_hundred_slow_lookups_is_fully_served(self):
        r = self.resolver()
        r.FORWARD_TIMEOUT = 6.5
        self.fake_upstream(r, latency=0.5)
        threads, out = self.lookups(r, "192.168.1.9", ["n%d.example.com" % i for i in range(100)])
        for t in threads:
            t.join(15)
        self.assertEqual(len(out), 100)
        self.assertEqual({(v[0], v[1]) for v in out.values()}, {(0, 1)})    # every one answered, none shed
        self.assertLess(max(v[2] for v in out.values()), 6.5)
        self.assert_idle(r)

    def test_the_hard_ceiling_applies_to_a_lone_client(self):
        r = self.resolver()
        r.up_client_hard = 2
        self.fake_upstream(r)
        threads, out = self.lookups(r, "192.168.1.50", ["hang%d.example.com" % i for i in range(6)])
        time.sleep(0.3)
        self.assertEqual(len([v for v in out.values() if v[2] < 0.3]), 4)
        self.gate.set()
        for t in threads:
            t.join(10)
        self.assert_idle(r)

    def test_a_clients_addresses_count_as_one(self):
        r = self.resolver()
        r.up_client_hard = 2
        self.fake_upstream(r)
        names = ["hang%d.example.com" % i for i in range(3)]
        threads = []
        for addr, n in zip(("192.168.1.50", "::ffff:192.168.1.50", "192.168.1.50"), names):
            t = threading.Thread(target=r.resolve, args=(DNSRecord.question(n), _H(addr)))
            t.start()
            threads.append(t)
            time.sleep(0.1)
        self.assertEqual(dict(r._up_cq), {"192.168.1.50": 2})
        self.gate.set()
        for t in threads:
            t.join(10)

    def test_the_rate_limit_counts_a_mapped_address_with_its_ipv4_form(self):
        r = make_resolver(ratelimit_qps=5)
        codes = [r.resolve(DNSRecord.question("ads.example.com"), _H(addr)).header.rcode
                 for addr in ("192.168.1.5", "::ffff:192.168.1.5") * 8]
        self.assertIn(dns_server.RCODE.REFUSED, codes)                      # 16 queries > the burst of 10

    def test_client_key(self):
        k = dns_server.client_key
        self.assertEqual(k("fe80::1%12"), k("fe80::2"))
        self.assertEqual(k("::ffff:10.1.2.3"), "10.1.2.3")
        self.assertEqual(k("2001:db8:1:2:aaaa::1"), k("2001:db8:1:2:bbbb::9"))
        self.assertNotEqual(k("2001:db8:1:2::1"), k("2001:db8:1:3::1"))
        self.assertEqual(k("not an ip"), "not an ip")

    def test_a_cap_hit_is_logged_once(self):
        dns_server._warn_at.clear()
        r = self.resolver()
        r.up_max_pending = 1
        t = threading.Thread(target=r._forward, args=(DNSRecord.question("a.example.com"),))
        t.start()
        time.sleep(0.2)
        with self.assertLogs("netblock.dns", "WARNING") as cm:
            for _ in range(5):
                self.assertIsNone(r._forward(DNSRecord.question("b.example.com")))
        t.join(5)
        self.assertEqual(len(cm.output), 1)

    def test_refresh_never_waits_on_the_main_pool(self):
        import concurrent.futures
        r = make_resolver(upstream=["192.0.2.1", "192.0.2.2"], upstream_mode="parallel")
        r.FORWARD_TIMEOUT = 4.0
        r.pool = concurrent.futures.ThreadPoolExecutor(max_workers=1)
        block = threading.Event()
        self.addCleanup(block.set)
        r.pool.submit(block.wait, 5)                                   # the main pool is completely busy
        ans = DNSRecord.question("example.com").reply()
        ans.add_answer(RR("example.com", QTYPE.A, rdata=A("93.184.216.34"), ttl=60))
        r._ask = lambda up, raw: ans
        key = ("example.com", QTYPE.A, 1)
        t0 = time.monotonic()
        r.refreshing.add(key)
        r._refresh(key, DNSRecord.question("example.com").pack())
        self.assertLess(time.monotonic() - t0, 1.5)
        self.assertIn(key, r.cache)
        self.assertEqual(r.refreshing, set())

    def test_stale_hit_refreshes_on_its_own_executor(self):
        import concurrent.futures
        r = make_resolver(upstream=["192.0.2.1"], upstream_mode="parallel", cache=True, optimistic_cache=True,
                          stale_seconds=600)
        r.pool = concurrent.futures.ThreadPoolExecutor(max_workers=1)
        block = threading.Event()
        self.addCleanup(block.set)
        r.pool.submit(block.wait, 5)
        old = DNSRecord.question("example.com").reply()
        old.add_answer(RR("example.com", QTYPE.A, rdata=A("1.1.1.1"), ttl=60))
        new = DNSRecord.question("example.com").reply()
        new.add_answer(RR("example.com", QTYPE.A, rdata=A("2.2.2.2"), ttl=60))
        r._ask = lambda up, raw: new
        key = ("example.com", QTYPE.A, 1)
        now = time.time()
        r.cache[key] = (now - 5, now + 500, old)
        r._cached(key, DNSRecord.question("example.com"))
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline and r.cache[key][2] is old:
            time.sleep(0.05)
        self.assertIs(r.cache[key][2], new)


class UdpAclTests(unittest.TestCase):
    def test_disallowed_udp_source_gets_no_reply_and_no_parsing(self):
        r = make_resolver(allowed_networks=["10.0.0.0/8"])
        h = _handler(dns_server.NetblockUdpHandler, r, ip="203.0.113.9")
        raw = DNSRecord.question("example.com").pack()
        with mock.patch.object(dns_server.DNSRecord, "parse", side_effect=AssertionError("parsed")):
            with self.assertRaises(dns_server.DNSError):
                h.get_reply(raw)

    def test_allowed_udp_source_is_still_answered(self):
        h = _handler(dns_server.NetblockUdpHandler, make_resolver(allowed_networks=["127.0.0.0/8"]))
        self.assertEqual(DNSRecord.parse(h.get_reply(DNSRecord.question("ads.example.com").pack())).header.rcode, 0)

    def test_resolver_itself_still_says_refused_to_direct_callers(self):
        from test_hardening import ask
        self.assertEqual(ask(make_resolver(), "x.example.com", client="8.8.8.8")[0].header.rcode,
                         dns_server.RCODE.REFUSED)

    def test_udp_sockets_never_set_reuseaddr_on_any_os(self):
        for name in ("nt", "posix"):
            self.assertFalse(dns_server._reuse_address(socket.SOCK_DGRAM, name), name)
        srv = dns_server._UDP4(("127.0.0.1", 0), dns_server.NetblockUdpHandler)
        self.addCleanup(srv.server_close)
        self.assertFalse(srv.allow_reuse_address)

    def test_tcp_keeps_reuseaddr_on_posix_only(self):
        self.assertTrue(dns_server._reuse_address(socket.SOCK_STREAM, "posix"))
        self.assertFalse(dns_server._reuse_address(socket.SOCK_STREAM, "nt"))

    @unittest.skipIf(os.name == "nt", "POSIX only")
    def test_tcp_server_class_on_posix(self):
        srv = dns_server._TCP4(("127.0.0.1", 0), dns_server.NetblockTcpHandler)
        self.addCleanup(srv.server_close)
        self.assertTrue(srv.allow_reuse_address)


class EngineReloadTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tmpdir()
        self.cfg = config.load_config()
        self.cfg["filters"]["lists"] = {"good": {"url": "https://g/x", "enabled": True},
                                        "bad": {"url": "https://b/x", "enabled": True}}
        (self.tmp / "good.txt").write_text("||ads.example^\n")
        (self.tmp / "bad.txt").write_text("||x.example^\n")
        for p in (mock.patch.object(engine, "FILTER_DIR", self.tmp),
                  mock.patch.object(engine, "RESOURCES_FILE", self.tmp / "r.json"),
                  mock.patch.object(engine, "CUSTOM_FILE", self.tmp / "c.txt"),
                  mock.patch.object(fsutil.time, "sleep", lambda s: None)):
            p.start()
            self.addCleanup(p.stop)

    def locked(self, name, exc=PermissionError("sharing violation")):
        real_text, real_bytes = pathlib.Path.read_text, pathlib.Path.read_bytes

        def wrap(real):
            def read(path, *a, **k):
                if path.name == name:
                    raise exc
                return real(path, *a, **k)
            return read
        stack = contextlib.ExitStack()
        stack.enter_context(mock.patch.object(pathlib.Path, "read_text", wrap(real_text)))
        stack.enter_context(mock.patch.object(pathlib.Path, "read_bytes", wrap(real_bytes)))
        return stack

    def test_a_transient_sharing_violation_is_retried(self):
        real, calls = pathlib.Path.read_bytes, []

        def flaky(path, *a, **k):
            if path.name == "bad.txt" and len(calls) < 2:
                calls.append(1)
                raise PermissionError("sharing violation")
            return real(path, *a, **k)
        with mock.patch.object(pathlib.Path, "read_bytes", flaky):
            fe = engine.FilterEngine(self.cfg)
        self.assertEqual(fe.rule_files, 2)

    def test_a_list_that_stays_unreadable_keeps_the_previous_engine_on_reload(self):
        fe = engine.FilterEngine(self.cfg)
        before = fe.engine
        with self.locked("bad.txt"), self.assertLogs("netblock.engine", "WARNING"):
            self.assertIs(fe.reload(), False)
        self.assertIs(fe.engine, before)
        self.assertEqual(fe.rule_files, 2)
        self.assertIs(fe.reload(), True)                                # readable again: replaced
        self.assertIsNot(fe.engine, before)

    def test_first_start_continues_without_the_list(self):
        with self.locked("bad.txt"), self.assertLogs("netblock.engine", "WARNING"):
            fe = engine.FilterEngine(self.cfg)
        self.assertEqual(fe.rule_files, 1)

    def test_an_unreadable_custom_file_keeps_the_previous_engine(self):
        fe = engine.FilterEngine(self.cfg)
        (self.tmp / "c.txt").write_text("||mine.example^\n")
        with self.locked("c.txt"), self.assertLogs("netblock.engine", "WARNING"):
            self.assertIs(fe.reload(), False)

    def test_custom_filters_in_utf16_are_read(self):
        (self.tmp / "c.txt").write_bytes("||mine.example^\r\n".encode("utf-16"))
        fe = engine.FilterEngine(self.cfg)
        self.assertEqual(fe.rules_loaded, 3)

    def test_manual_update_reloads_once_even_when_downloads_are_disabled(self):
        fe = engine.FilterEngine(self.cfg)
        (self.tmp / "c.txt").write_text("||mine.example^\n")
        engine.request_reload()
        stop = mock.Mock()
        stop.wait.side_effect = [False, False, True]
        with mock.patch.object(engine, "download_filters") as dl, mock.patch.object(fe, "reload", wraps=fe.reload) as reload:
            engine._update_loop(fe, 0, stop)
        dl.assert_not_called()
        reload.assert_called_once_with()
        self.assertEqual(fe.rules_loaded, 3)

    def test_filter_worker_can_be_retired_without_waiting_for_the_next_download(self):
        stopped = threading.Event()

        def wait_until_stopped(fe, hours, stop):
            if stop.wait(2):
                stopped.set()

        with mock.patch.object(engine, "_update_loop", wait_until_stopped):
            stop = engine.start_auto_update(None, 24)
            stop.set()
            self.assertTrue(stopped.wait(3))

    def test_the_update_loop_retries_a_failed_reload_soon(self):
        fe = engine.FilterEngine(self.cfg)
        with mock.patch.object(engine, "download_filters") as dl, mock.patch.object(fe, "reload", return_value=False):
            self.assertTrue(engine.auto_update_step(fe, True))
            self.assertEqual(dl.call_count, 1)
            self.assertTrue(engine.auto_update_step(fe, False))
            self.assertEqual(dl.call_count, 1)                          # the retry only re-reads, no new download
        with mock.patch.object(engine, "download_filters"), mock.patch.object(fe, "reload", return_value=True):
            self.assertFalse(engine.auto_update_step(fe, True))
        self.assertLessEqual(engine.RELOAD_RETRY_SECONDS, 600)


class DecodeTextTests(unittest.TestCase):
    TEXT = "ads.example.com\nmore.example.com\n"

    def setUp(self):
        fsutil._warned_encoding.clear()

    def test_bomless_utf16_le_and_be(self):
        for enc in ("utf-16-le", "utf-16-be"):
            with self.assertLogs("netblock.fsutil", "WARNING") as cm:
                self.assertEqual(fsutil.decode_text(self.TEXT.encode(enc), "f-" + enc), self.TEXT)
            self.assertIn("UTF-16", cm.output[0])

    def test_the_warning_is_once_per_file(self):
        with self.assertLogs("netblock.fsutil", "WARNING") as cm:
            for _ in range(3):
                fsutil.decode_text(self.TEXT.encode("utf-16-le"), "same")
        self.assertEqual(len(cm.output), 1)

    def test_utf32_boms_come_before_utf16(self):
        import codecs
        for enc, bom in (("utf-32-le", codecs.BOM_UTF32_LE), ("utf-32-be", codecs.BOM_UTF32_BE)):
            self.assertEqual(fsutil.decode_text(bom + self.TEXT.encode(enc)), self.TEXT, enc)

    def test_utf16_with_bom_and_utf8_still_work(self):
        self.assertEqual(fsutil.decode_text(self.TEXT.encode("utf-16")), self.TEXT)
        self.assertEqual(fsutil.decode_text(b"\xef\xbb\xbf" + self.TEXT.encode()), self.TEXT)
        self.assertEqual(fsutil.decode_text(self.TEXT.encode()), self.TEXT)

    def test_read_text_handles_a_bomless_utf16_file(self):
        p = tmpdir() / "x.txt"
        p.write_bytes(self.TEXT.encode("utf-16-le"))
        with self.assertLogs("netblock.fsutil", "WARNING"):
            self.assertEqual(fsutil.read_text(p), self.TEXT)

    def test_read_text_handles_a_utf32_file(self):
        import codecs
        p = tmpdir() / "x.txt"
        p.write_bytes(codecs.BOM_UTF32_LE + self.TEXT.encode("utf-32-le"))
        self.assertEqual(fsutil.read_text(p), self.TEXT)


class SetLabelContractTests(unittest.TestCase):
    def test_true_false_and_raise(self):
        from test_w2a_devices import nb
        t = DeviceTracker(str(tmpdir() / "devices.json"))
        t.update([nb("192.168.1.5", "aa:bb:cc:00:00:05")])
        self.assertTrue(t.set_label("aa:bb:cc:00:00:05", "Kitchen"))
        self.assertFalse(t.set_label("aa:bb:cc:00:00:99", "ghost"))
        with mock.patch.object(fsutil, "atomic_write_text", side_effect=OSError("disk full")):
            with self.assertLogs("netblock.devices", "WARNING"), self.assertRaises(OSError):
                t.set_label("aa:bb:cc:00:00:05", "Hall")
            with self.assertRaises(OSError):                            # the sticky flag no longer decides
                t.set_label("aa:bb:cc:00:00:05", "Den")
            self.assertFalse(t.set_label("aa:bb:cc:00:00:99", "ghost"))   # unknown stays False even while saves fail
        self.assertTrue(t.set_label("aa:bb:cc:00:00:05", "Den"))


class ListsExitStatusTests(unittest.TestCase):
    def run_main(self, ok, fail):
        with mock.patch.object(lists, "download_sources", return_value=lists.DownloadResult(ok, fail)), \
                mock.patch.object(lists, "Matcher", return_value=mock.Mock(block={}, counts={})), \
                mock.patch.object(sys, "stdout", io.StringIO()):
            return lists.main()

    def test_exit_status(self):
        self.assertEqual(self.run_main(0, 5), 1)                         # nothing could be downloaded
        self.assertEqual(self.run_main(3, 2), 0)                         # partial success is fine
        self.assertEqual(self.run_main(5, 0), 0)
        self.assertEqual(self.run_main(0, 0), 0)                         # nothing configured is not a failure


class CliPortWithoutDashboardTests(unittest.TestCase):
    run_main = CliValidationTests.run_main

    def test_same_port_is_fine_without_the_dashboard(self):
        self.assertEqual(self.run_main("--port", "5300", "--dashboard-port", "5300", "--no-dashboard")[0], "started")

    def test_same_port_is_still_an_error_with_the_dashboard(self):
        self.assertEqual(self.run_main("--port", "5300", "--dashboard-port", "5300")[0], 2)


class TruncationAndSoftAllowGapTests(unittest.TestCase):
    start, stop = ListenerTests.start, ListenerTests.stop

    def test_edns_1232_gets_the_full_reply_between_513_and_1232(self):
        class Mid(BaseResolver):
            def resolve(self, request, handler):
                reply = request.reply()
                reply.add_answer(RR(request.q.qname, QTYPE.TXT, rdata=TXT(["x" * 200] * 3), ttl=60))
                return reply
        self.start(Mid())
        data = udp_query(self.port, edns_query("mid.example.com", 1232))
        self.assertTrue(512 < len(data) <= 1232, len(data))
        rep = DNSRecord.parse(data)
        self.assertFalse(rep.header.tc)
        self.assertEqual(len(rep.rr), 1)
        plain = DNSRecord.parse(udp_query(self.port, DNSRecord.question("mid.example.com", "TXT")))
        self.assertTrue(plain.header.tc)                                 # no EDNS: classic 512 limit
        self.assertEqual(plain.rr, [])

    def test_nrd_is_exempt_from_soft_allow(self):
        m = SoftAllowTests().matcher()
        m.block["new.example.com"] = "nrd"
        m.soft_allow.add("new.example.com")
        self.assertEqual(m.check("new.example.com", mock.Mock(skip=(), extra=(), services=())), "nrd")


class FilterListDecodingTests(unittest.TestCase):
    RAW = b"##.\xd1\x80\xd0\xb5\n! caf\xe9\n||ads.example^\n"

    def test_one_bad_byte_costs_that_byte_only(self):
        p = tmpdir() / "list.txt"
        p.write_bytes(self.RAW)
        text = fsutil.read_list_text(p)
        self.assertIn("##.\u0440\u0435\n", text)                    # the Cyrillic rule is intact
        self.assertIn("||ads.example^", text)
        self.assertIn("\ufffd", text)

    def test_a_list_with_a_bom_is_still_decoded(self):
        p = tmpdir() / "list.txt"
        p.write_bytes("||ads.example^\r\n".encode("utf-16"))
        self.assertEqual(fsutil.read_list_text(p).split(), ["||ads.example^"])

    def test_a_missing_list_is_not_an_empty_one(self):
        self.assertIsNone(fsutil.read_list_text(tmpdir() / "gone.txt"))

    def test_the_engine_keeps_the_good_rules_of_a_list_with_a_bad_byte(self):
        tmp = tmpdir()
        cfg = config.load_config()
        cfg["filters"]["lists"] = {"x": {"url": "https://x/x", "enabled": True}}
        (tmp / "x.txt").write_bytes(b"||blocked.example^\n! caf\xe9\n")
        with mock.patch.object(engine, "FILTER_DIR", tmp), mock.patch.object(engine, "RESOURCES_FILE", tmp / "r.json"), \
                mock.patch.object(engine, "CUSTOM_FILE", tmp / "c.txt"):
            fe = engine.FilterEngine(cfg)
        self.assertTrue(fe.check("https://blocked.example/a.js", "https://site.example/", "script").matched)


class NulHeuristicTests(unittest.TestCase):
    def setUp(self):
        fsutil._warned_encoding.clear()

    def test_a_stray_nul_in_utf8_is_not_utf16(self):
        raw = b"||a.example^\n" + bytes([0]) + b"\n||b.example^\n"
        with self.assertNoLogs("netblock.fsutil", "WARNING"):
            self.assertEqual(fsutil.decode_text(raw), raw.decode())

    def test_zero_filled_and_empty_and_bom_only(self):
        with self.assertNoLogs("netblock.fsutil", "WARNING"):
            self.assertEqual(fsutil.decode_text(bytes(100)), "\x00" * 100)
            self.assertEqual(fsutil.decode_text(b""), "")
            self.assertEqual(fsutil.decode_text(b"\xef\xbb\xbf"), "")
            self.assertEqual(fsutil.decode_text(b"\xff\xfe"), "")

    def test_odd_length_is_never_bomless_utf16(self):
        raw = "ads.example.com\n".encode("utf-16-le") + b"x"
        self.assertNotEqual(fsutil.decode_text(raw), "ads.example.com\n")     # not claimed as UTF-16

    def test_real_bomless_utf16_is_still_recognised(self):
        for enc in ("utf-16-le", "utf-16-be"):
            with self.assertLogs("netblock.fsutil", "WARNING"):
                self.assertEqual(fsutil.decode_text("||a.example^\n||b.example^\n".encode(enc), enc),
                                 "||a.example^\n||b.example^\n")

    def test_read_text_of_a_utf8_file_with_a_nul_is_not_garbled(self):
        p = tmpdir() / "a.txt"
        p.write_bytes(b"||a.example^\n" + bytes([0]) + b"\n||b^\n")
        self.assertEqual(fsutil.read_text(p).splitlines()[0], "||a.example^")


class EngineGiveUpTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tmpdir()
        self.cfg = config.load_config()
        self.cfg["filters"]["lists"] = {"good": {"url": "https://g/x", "enabled": True},
                                        "other": {"url": "https://o/x", "enabled": True}}
        (self.tmp / "good.txt").write_text("||ads.example^\n")
        (self.tmp / "other.txt").write_text("||x.example^\n")
        for p in (mock.patch.object(engine, "FILTER_DIR", self.tmp),
                  mock.patch.object(engine, "RESOURCES_FILE", self.tmp / "r.json"),
                  mock.patch.object(engine, "CUSTOM_FILE", self.tmp / "c.txt"),
                  mock.patch.object(fsutil.time, "sleep", lambda s: None)):
            p.start()
            self.addCleanup(p.stop)

    def test_a_permanently_unreadable_custom_file_does_not_freeze_the_engine(self):
        fe = engine.FilterEngine(self.cfg)
        before = fe.engine
        (self.tmp / "c.txt").mkdir()                                       # a directory where the file should be
        with self.assertLogs("netblock.engine", "WARNING"):
            self.assertIs(fe.reload(), False)
            self.assertIs(fe.reload(), False)
            self.assertIs(fe.engine, before)
            self.assertIs(fe.reload(), True)                               # third time: load what is readable
        self.assertIsNot(fe.engine, before)
        self.assertEqual(fe.rule_files, 2)
        self.assertIs(fe.reload(), False)                                  # the count starts again

    def test_the_update_cycle_resumes_its_normal_schedule_after_giving_up(self):
        fe = engine.FilterEngine(self.cfg)
        (self.tmp / "c.txt").mkdir()
        with mock.patch.object(engine, "download_filters"), self.assertLogs("netblock.engine", "WARNING"):
            results = [engine.auto_update_step(fe, True), engine.auto_update_step(fe, False),
                       engine.auto_update_step(fe, False)]
        self.assertEqual(results, [True, True, False])                     # False: no more quick retries

    def test_a_list_that_vanishes_between_exists_and_read_is_unreadable(self):
        fe = engine.FilterEngine(self.cfg)
        before = fe.engine
        real = pathlib.Path.read_bytes

        def vanish(path, *a, **k):
            if path.name == "other.txt":
                raise FileNotFoundError("gone")
            return real(path, *a, **k)
        with mock.patch.object(pathlib.Path, "read_bytes", vanish), self.assertLogs("netblock.engine", "WARNING"):
            self.assertIs(fe.reload(), False)
        self.assertIs(fe.engine, before)
        self.assertEqual(fe.rule_files, 2)


class UdpFloodTests(unittest.TestCase):
    def test_a_flood_is_dropped_before_it_is_parsed(self):
        dns_server._warn_at.clear()
        r = make_resolver(ratelimit_qps=5)                                 # the pre-check allows a burst of 20
        h = _handler(dns_server.NetblockUdpHandler, r, ip="192.168.1.9")
        raw = DNSRecord.question("ads.example.com").pack()
        parsed = []
        real = dns_server.DNSRecord.parse
        dropped = answered = 0
        with mock.patch.object(dns_server.DNSRecord, "parse", lambda d: parsed.append(1) or real(d)):
            for _ in range(200):
                try:
                    h.get_reply(raw)
                    answered += 1
                except dns_server.DNSError:
                    dropped += 1
        self.assertGreater(dropped, 150)
        self.assertLessEqual(len(parsed), 40)
        self.assertEqual(r.pre_dropped, dropped)

    def test_a_legitimate_burst_is_not_dropped(self):
        h = _handler(dns_server.NetblockUdpHandler, make_resolver(ratelimit_qps=300), ip="192.168.1.9")
        raw = DNSRecord.question("ads.example.com").pack()
        for _ in range(300):
            h.get_reply(raw)

    def test_unlimited_means_unlimited(self):
        h = _handler(dns_server.NetblockUdpHandler, make_resolver(ratelimit_qps=0), ip="192.168.1.9")
        raw = DNSRecord.question("ads.example.com").pack()
        for _ in range(300):
            h.get_reply(raw)

    def test_flood_sources_are_counted_by_their_normalised_key(self):
        r = make_resolver(ratelimit_qps=5)
        raw = DNSRecord.question("ads.example.com").pack()
        n = 0
        for ip in ("192.168.1.9", "::ffff:192.168.1.9") * 20:
            try:
                _handler(dns_server.NetblockUdpHandler, r, ip=ip).get_reply(raw)
            except dns_server.DNSError:
                n += 1
        self.assertGreater(n, 0)                                           # 40 queries > the burst of 20


class DeniedAndWarnTableTests(unittest.TestCase):
    def test_probing_udp_sources_are_counted_and_logged_once(self):
        dns_server._warn_at.clear()
        r = make_resolver(allowed_networks=["10.0.0.0/8"])
        h = _handler(dns_server.NetblockUdpHandler, r, ip="203.0.113.9")
        raw = DNSRecord.question("example.com").pack()
        with self.assertLogs("netblock.dns", "WARNING") as cm:
            for _ in range(20):
                with self.assertRaises(dns_server.DNSError):
                    h.get_reply(raw)
        self.assertEqual((r.acl_denied, len(cm.output)), (20, 1))
        self.assertIn("203.0.113.9", cm.output[0])

    def test_the_warning_table_is_bounded(self):
        dns_server._warn_at.clear()
        with mock.patch.object(dns_server.log, "warning"):
            for i in range(5000):
                dns_server._warn_limited("k%d" % i, "x")
        self.assertLessEqual(len(dns_server._warn_at), dns_server.WARN_KEYS_MAX)


if __name__ == "__main__":
    unittest.main()
