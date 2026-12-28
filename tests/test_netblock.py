"""Run:  .venv\\Scripts\\python.exe -m unittest discover -s tests -v   (from the project root)"""
import http.server
import json
import os
import pathlib
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from dnslib import DNSRecord, QTYPE, RCODE  # noqa: E402

import os as _os, sys as _sys  # noqa: E401
_sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  (temp NETBLOCK_USER_DIR: tests never touch the real data/user files)
from netblock import cosmetic, youtube  # noqa: E402
from netblock.config import load_config  # noqa: E402
from netblock.lists import Matcher, parse_list  # noqa: E402


def free_port():
    """Free for UDP and TCP: Windows reserves some ports for one of them only, and the DNS server needs both."""
    from test_hardening import free_port as both
    return both()


# A few filter rules instead of the machine's downloaded lists: every test below that needs "a filter list" uses these, so the
# suite gives the same result in a clean checkout, offline, and on a machine that has data/filters.
FIXTURE_FILTER_RULES = """! netblock test fixture
||doubleclick.net^$third-party
||connect.facebook.net/*/fbevents.js
##.ad-banner
##.adbox
nytimes.com##.nbtest-site-ad
"""


def install_fixture_filter_lists():
    """Write FIXTURE_FILTER_RULES as data/filters/easylist.txt of the (temporary) NETBLOCK_HOME so that neither FilterEngine nor
    the proxy add-on's "first run: download the lists" path goes to the network. Returns the file to remove afterwards, or None
    when a list is already there (never overwritten)."""
    from netblock import engine
    home = pathlib.Path(os.environ["NETBLOCK_HOME"]).resolve()
    fdir = pathlib.Path(engine.FILTER_DIR).resolve()
    if home not in fdir.parents:                      # belt and braces: never write into a real data/ folder
        raise unittest.SkipTest("filter dir %s is not below the temporary NETBLOCK_HOME %s" % (fdir, home))
    fdir.mkdir(parents=True, exist_ok=True)
    target = fdir / "easylist.txt"
    if target.exists():
        return None
    target.write_text(FIXTURE_FILTER_RULES, encoding="utf-8")
    return target


class ParseTests(unittest.TestCase):
    def test_formats(self):
        text = """# comment
0.0.0.0 ads.example.com
127.0.0.1 localhost
tracker.example.org
||adguard.example.net^
||withpath.example.net/banner^
@@||allowed.example.net^
! another comment
0.0.0.0 multi.example.com # trailing
"""
        self.assertEqual(sorted(parse_list(text)),
                         ["adguard.example.net", "ads.example.com", "multi.example.com", "tracker.example.org"])


class MatcherTests(unittest.TestCase):
    def test_subdomain_and_allowlist(self):
        m = Matcher(load_config())
        m.block = {"doubleclick.net": "ads", "ads.example.com": "ads"}
        m.hard_allow = {"good.doubleclick.net"}
        self.assertEqual(m.check("x.y.doubleclick.net"), "ads")
        self.assertIsNone(m.check("good.doubleclick.net"))
        self.assertIsNone(m.check("sub.good.doubleclick.net"))
        self.assertIsNone(m.check("example.com"))
        self.assertEqual(m.check("ads.example.com."), "ads")

    def test_builtin_categories_present(self):
        m = Matcher(load_config())
        for d in ("connect.facebook.net", "cdn.onesignal.com", "cdn.cookielaw.org", "dns.google"):
            self.assertIsNotNone(m.check(d), d)
        self.assertIsNone(m.check("www.wikipedia.org"))
        self.assertIsNone(m.check("www.facebook.com"))   # the site itself must keep working


class _FakeUpstream:
    """A tiny local DNS server standing in for 1.1.1.1: answers every A query with 192.0.2.7, so forwarding is tested without
    the internet."""

    def __init__(self):
        from dnslib import RR, A
        from dnslib.server import BaseResolver, DNSLogger, DNSServer

        class Quiet(DNSLogger):                     # no per-query output on stderr
            def __getattribute__(self, name):
                return (lambda *a, **k: None) if name.startswith("log_") else DNSLogger.__getattribute__(self, name)

        class Resolver(BaseResolver):
            def resolve(self, request, handler):
                reply = request.reply()
                if request.q.qtype == QTYPE.A:
                    reply.add_answer(RR(request.q.qname, QTYPE.A, rdata=A("192.0.2.7"), ttl=60))
                return reply

        self.port = free_port()
        self.server = DNSServer(Resolver(), port=self.port, address="127.0.0.1", logger=Quiet())
        self.server.start_thread()

    def stop(self):
        self.server.stop()
        self.server.server.server_close()


class DnsEndToEnd(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.port = free_port()
        cls.upstream = _FakeUpstream()
        # The server deletes the pause file at start and reads the dashboard settings: point both at a temp dir,
        # so running the suite never touches the real data/pause_until.txt or data/settings.json.
        cls.tmp = tempfile.mkdtemp()
        user_dir = os.path.join(cls.tmp, "user")        # fixture block list (the machine's downloaded lists are not used)
        os.makedirs(user_dir)
        with open(os.path.join(user_dir, "custom_blocklist.txt"), "w", encoding="utf-8") as f:
            f.write("doubleclick.net\n")
        cfg_file = os.path.join(cls.tmp, "config.json")
        with open(cfg_file, "w", encoding="utf-8") as f:
            json.dump({"dns": {"upstream": ["127.0.0.1:%d" % cls.upstream.port]}}, f)
        env = dict(os.environ, NETBLOCK_PAUSE_FILE=os.path.join(cls.tmp, "pause_until.txt"),
                   NETBLOCK_SETTINGS=os.path.join(cls.tmp, "settings.json"),
                   NETBLOCK_EVENTS_FILE=os.path.join(cls.tmp, "events.jsonl"),      # main() also writes events,
                   NETBLOCK_DEVICES_FILE=os.path.join(cls.tmp, "devices.json"),     # the device inventory
                   NETBLOCK_REPORT_DIR=os.path.join(cls.tmp, "reports"),            # and weekly reports
                   NETBLOCK_CONFIG=cfg_file, NETBLOCK_USER_DIR=user_dir, NETBLOCK_ONLINE="0")
        cls.proc = subprocess.Popen(
            [sys.executable, "-m", "netblock.dns_server", "--no-update", "--listen", "127.0.0.1",
             "--port", str(cls.port), "--no-dashboard"], cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            env=env)
        try:
            deadline = time.time() + 40                 # the server answers at once; the cached lists load behind it
            while time.time() < deadline and cls.proc.poll() is None:
                try:
                    r = DNSRecord.parse(DNSRecord.question("doubleclick.net").send("127.0.0.1", cls.port, timeout=2))
                    if [str(x.rdata) for x in r.rr] == ["0.0.0.0"]:
                        return
                except Exception:  # noqa: BLE001
                    pass
                time.sleep(0.25)
            raise AssertionError("the DNS server did not come up with the fixture block list (exit code %s)" % cls.proc.poll())
        except BaseException:
            cls.tearDownClass()                         # setUpClass failed: unittest does not call tearDownClass
            raise

    @classmethod
    def tearDownClass(cls):
        if cls.proc.poll() is None:
            cls.proc.terminate()
            try:
                cls.proc.wait(5)
            except subprocess.TimeoutExpired:
                cls.proc.kill()
                cls.proc.wait(5)
        cls.upstream.stop()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def q(self, name, qtype="A"):
        return DNSRecord.parse(DNSRecord.question(name, qtype).send("127.0.0.1", self.port, timeout=5))

    def test_blocked_a_and_aaaa(self):
        r = self.q("doubleclick.net")
        self.assertEqual([str(x.rdata) for x in r.rr], ["0.0.0.0"])
        r = self.q("doubleclick.net", "AAAA")
        self.assertEqual([str(x.rdata) for x in r.rr], ["::"])
        r = self.q("connect.facebook.net")
        self.assertEqual([str(x.rdata) for x in r.rr], ["0.0.0.0"])

    def test_doh_hardening(self):
        self.assertEqual(self.q("use-application-dns.net").header.rcode, RCODE.NXDOMAIN)
        self.assertEqual([str(x.rdata) for x in self.q("dns.google").rr], ["0.0.0.0"])

    def test_forwarding(self):
        """A name that is not blocked is forwarded to the (local fake) upstream and its answer comes back."""
        r = self.q("example.com")
        self.assertEqual(r.header.rcode, RCODE.NOERROR)
        self.assertEqual([str(x.rdata) for x in r.rr if x.rtype == QTYPE.A], ["192.0.2.7"])


class EngineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from netblock.engine import FilterEngine
        cls._fixture = install_fixture_filter_lists()
        cls.fe = FilterEngine(load_config())

    @classmethod
    def tearDownClass(cls):
        if cls._fixture:
            cls._fixture.unlink()

    def test_blocks_third_party_ad_script(self):
        r = self.fe.check("https://securepubads.g.doubleclick.net/tag/js/gpt.js",
                          "https://www.nytimes.com/", "script")
        self.assertTrue(r.matched)

    def test_blocks_tracking_pixel(self):
        self.assertTrue(self.fe.check("https://connect.facebook.net/en_US/fbevents.js",
                                      "https://example.org/", "script").matched)

    def test_allows_normal_content(self):
        for u in ("https://www.wikipedia.org/", "https://en.wikipedia.org/static/app.js"):
            self.assertFalse(self.fe.check(u, "https://www.wikipedia.org/", "script").matched, u)

    def test_cosmetic_rules(self):
        res = self.fe.cosmetic("https://www.nytimes.com/")
        self.assertIsNotNone(res)
        self.assertIsNotNone(res.hide_selectors)
        common = ["ad-banner", "ad-container", "adsbox", "advert", "ad_unit", "banner-ad", "adbox",
                  "ad-slot", "ad-wrapper", "sponsored-ad", "adsbygoogle", "ad-placeholder", "advertisement"]
        self.assertTrue(self.fe.hidden_generic(common, ["ad-banner", "adbox", "ads"], set()),
                        "no generic class/id hide rules matched common ad class names")


class YoutubeTests(unittest.TestCase):
    def test_player_json(self):
        data = {"videoDetails": {"title": "x"}, "adPlacements": [{"a": 1}], "playerAds": [1],
                "streamingData": {"formats": []}}
        text, n = youtube.prune_json_text(json.dumps(data))
        out = json.loads(text)
        self.assertEqual(n, 2)
        self.assertNotIn("adPlacements", out)
        self.assertEqual(out["videoDetails"]["title"], "x")

    def test_feed_ad_slots_removed_but_videos_kept(self):
        data = {"contents": [
            {"richItemRenderer": {"content": {"videoRenderer": {"id": "v1"}}}},
            {"richItemRenderer": {"content": {"adSlotRenderer": {"x": 1}}}},
            {"richItemRenderer": {"content": {"videoRenderer": {"id": "v2"}}}}]}
        text, n = youtube.prune_json_text(json.dumps(data))
        out = json.loads(text)
        self.assertEqual(n, 1)
        self.assertEqual([i["richItemRenderer"]["content"]["videoRenderer"]["id"] for i in out["contents"]],
                         ["v1", "v2"])

    def test_inline_html(self):
        html = ('<script>var ytInitialPlayerResponse = {"adPlacements":[{"x":"</script>"}],"ok":1};'
                'var other=1;</script>')
        out, n = youtube.prune_html(html)
        self.assertEqual(n, 1)
        self.assertNotIn("adPlacements", out)
        self.assertIn('"ok":1', out)
        self.assertIn("var other=1;", out)

    def test_untouched_when_no_ads(self):
        text = '{"a":1}'
        self.assertEqual(youtube.prune_json_text(text), (text, 0))


class CosmeticTests(unittest.TestCase):
    def test_output(self):
        cfg = load_config()
        css, js = cosmetic.build_css(cfg), cosmetic.build_js(cfg)
        self.assertIn("#onetrust-consent-sdk", css)
        self.assertIn(".smartbanner", css)
        self.assertNotIn("/*CFG*/", js)

    def test_toggles(self):
        cfg = load_config()
        for k in ("cookie_consent", "basic_distraction", "block_social_tracking", "hide_ai_summaries"):
            cfg["cosmetic"][k] = False
        self.assertEqual(cosmetic.build_css(cfg), "")

    @unittest.skipUnless(shutil.which("node"), "node not installed")
    def test_js_syntax(self):
        with tempfile.TemporaryDirectory() as d:
            out = pathlib.Path(d) / "injected.js"
            out.write_text(cosmetic.build_js(load_config()), encoding="utf-8")
            r = subprocess.run(["node", "--check", str(out)], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)


class _Page(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = (b"<!doctype html><html><head><title>t</title></head><body>"
                b"<div id='onetrust-consent-sdk'>cookies</div><div class='nbtest-adbox'>AD</div>"
                b"<p>hello</p></body></html>")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Security-Policy", "script-src 'self'")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_POST = do_GET

    def log_message(self, *a):
        pass


def _mitmdump_path():
    """mitmdump of the venv running the tests (Scripts/mitmdump.exe or bin/mitmdump), else the one on PATH."""
    here = pathlib.Path(sys.executable).parent
    for name in ("mitmdump.exe", "mitmdump"):
        if (here / name).exists():
            return str(here / name)
    return shutil.which("mitmdump")


def _wait_for_port(port, proc, timeout=90.0):
    """Poll until the proxy accepts connections; False if it exits first or the time runs out."""
    end = time.monotonic() + timeout
    while time.monotonic() < end and proc.poll() is None:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=1).close()
            return True
        except OSError:
            time.sleep(0.3)
    return False


class ProxyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        mitm = _mitmdump_path()
        if not mitm:
            raise unittest.SkipTest("mitmdump is not installed")
        cls._fixture = install_fixture_filter_lists()     # in the temporary NETBLOCK_HOME the subprocess inherits: no download
        cls.web_port, cls.proxy_port = free_port(), free_port()
        cls.srv = http.server.ThreadingHTTPServer(("127.0.0.1", cls.web_port), _Page)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        confdir = pathlib.Path(tempfile.mkdtemp(prefix="nb-mitm-"))
        confdir.mkdir(parents=True, exist_ok=True)
        cfgfile = confdir / "test-config.json"
        cfgfile.write_text(json.dumps({
            "filters": {"custom_rules": ["||blocked-ad.test^", "##.nbtest-adbox"]},
            "proxy": {"allow_local_destinations": True}}))       # the test web server lives on 127.0.0.1
        # isolate every state file from the developer's real data/ (pause switch, settings, stats)
        env = dict(os.environ, NETBLOCK_CONFIG=str(cfgfile), NETBLOCK_STATS_FILE=str(confdir / "proxy_stats.json"),
                   NETBLOCK_PAUSE_FILE=str(confdir / "pause_until.txt"),
                   NETBLOCK_SETTINGS=str(confdir / "settings.json"))
        cls.proc = subprocess.Popen(
            [mitm, "-q", "-s", str(ROOT / "netblock" / "proxy_addon.py"), "--listen-host", "127.0.0.1",
             "--listen-port", str(cls.proxy_port), "--set", "confdir=" + str(confdir),
             "--set", "connection_strategy=lazy"], env=env,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if not _wait_for_port(cls.proxy_port, cls.proc):
            cls.proc.kill()
            cls.srv.shutdown()
            raise AssertionError("mitmdump did not start listening on port %d" % cls.proxy_port)

    @classmethod
    def tearDownClass(cls):
        if getattr(cls, "_fixture", None):
            cls._fixture.unlink()
        if getattr(cls, "proc", None) is None:
            return
        cls.proc.terminate()
        cls.proc.wait(5)
        cls.srv.shutdown()
        cls.srv.server_close()

    def open(self, url, data=None, headers=None):
        # ProxyHandler honours NO_PROXY, which often lists 127.0.0.1: the request would then skip the proxy under test
        op = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        req = urllib.request.Request(url, data=data, headers=dict({"Accept": "text/html,*/*;q=0.8"}, **(headers or {})))
        req.set_proxy("127.0.0.1:%d" % self.proxy_port, "http")
        return op.open(req, timeout=10)

    def test_html_injected_and_csp_kept_with_hashes(self):
        r = self.open("http://127.0.0.1:%d/" % self.web_port)
        body = r.read().decode()
        self.assertIn("data-netblock", body)
        self.assertIn("#onetrust-consent-sdk", body)         # our cosmetic layer
        self.assertIn("<p>hello</p>", body)
        csp = r.headers.get("Content-Security-Policy")       # kept, plus hashes of our inline blocks
        self.assertIn("script-src 'self'", csp)
        self.assertIn("'sha256-", csp)

    def test_blocked_request_is_killed(self):
        with self.assertRaises((urllib.error.URLError, ConnectionError, OSError)):
            self.open("http://blocked-ad.test/banner.js")

    def test_normal_request_not_blocked(self):
        self.assertEqual(self.open("http://127.0.0.1:%d/" % self.web_port).status, 200)

    def test_doh_request_refused(self):
        with self.assertRaises((urllib.error.URLError, ConnectionError, OSError)):
            self.open("http://127.0.0.1:%d/dns-query" % self.web_port, headers={"Accept": "application/dns-message"})

    def test_internal_generic_cosmetic_endpoint(self):
        body = json.dumps({"u": "https://example.org/", "c": ["nbtest-adbox", "harmless"], "i": []}).encode()
        r = self.open("http://netblock.internal/cosmetic", data=body, headers={"Content-Type": "text/plain"})
        self.assertEqual(r.headers.get("Access-Control-Allow-Origin"), "*")
        self.assertIn(".nbtest-adbox", json.loads(r.read()))


class AddonInProcess(unittest.TestCase):
    """Drives the addon hooks directly (no sockets) so we can use realistic hostnames."""

    @classmethod
    def setUpClass(cls):
        confdir = pathlib.Path(tempfile.mkdtemp(prefix="nb-mitm-"))
        confdir.mkdir(parents=True, exist_ok=True)
        cfgfile = confdir / "inproc-config.json"
        cfgfile.write_text(json.dumps({"filters": {"custom_rules": [
            "##.nbtest-adbox", "example.org##.site-only-ad", "||blocked-ad.test^$script"]}}))
        os.environ["NETBLOCK_CONFIG"] = str(cfgfile)
        cls._fixture = install_fixture_filter_lists()     # otherwise the add-on downloads the real lists on first start
        from mitmproxy.test import taddons
        from netblock import proxy_addon
        cls.addon = proxy_addon.Netblock()
        cls.ctx = taddons.context(cls.addon)
        cls.ctx.__enter__()

    @classmethod
    def tearDownClass(cls):
        cls.ctx.__exit__(None, None, None)
        os.environ.pop("NETBLOCK_CONFIG", None)
        if cls._fixture:
            cls._fixture.unlink()

    def flow(self, url, html=None, req_headers=None, resp_headers=None):
        from mitmproxy import http
        from mitmproxy.test import tflow
        req = http.Request.make("GET", url, headers=dict({"Accept": "text/html,*/*;q=0.8"}, **(req_headers or {})))
        resp = False
        if html is not None:
            resp = http.Response.make(200, html, dict({"Content-Type": "text/html; charset=utf-8"},
                                                      **(resp_headers or {})))
        return tflow.tflow(req=req, resp=resp)

    def test_page_gets_generic_and_site_specific_rules(self):
        html = b"<html><head></head><body><div class='nbtest-adbox'>x</div><p>hi</p></body></html>"
        f = self.flow("http://example.org/page", html)
        self.addon.response(f)
        text = f.response.text
        self.assertIn(".nbtest-adbox{display:none!important}", text)   # generic rule via page's classes
        self.assertIn(".site-only-ad{display:none!important}", text)   # per-site rule
        self.assertIn("<p>hi</p>", text)

    def test_other_site_does_not_get_site_specific_rule(self):
        f = self.flow("http://example.net/", b"<html><head></head><body></body></html>")
        self.addon.response(f)
        self.assertNotIn(".site-only-ad", f.response.text)

    def test_csp_nonce_is_reused_and_internal_host_allowed(self):
        csp = "script-src 'nonce-abc123'; connect-src 'self'"
        f = self.flow("http://example.org/", b"<html><head></head><body></body></html>",
                      resp_headers={"Content-Security-Policy": csp})
        self.addon.response(f)
        self.assertIn('nonce="abc123"', f.response.text)
        self.assertIn("netblock.internal", f.response.headers["Content-Security-Policy"])

    def test_typed_blocking_with_source_page(self):
        f = self.flow("https://blocked-ad.test/x.js", req_headers={"Sec-Fetch-Dest": "script",
                                                                    "Referer": "https://example.org/"})
        self.addon.request(f)
        self.assertIsNotNone(f.error)                      # flow.kill() => "Connection killed"
        self.assertEqual(self.addon.stats["blocked:script"], 1)

    def test_images_not_blocked_by_script_only_rule(self):
        f = self.flow("https://blocked-ad.test/x.png", req_headers={"Sec-Fetch-Dest": "image",
                                                                     "Referer": "https://example.org/"})
        before = self.addon.stats["blocked"]
        self.addon.request(f)
        self.assertEqual(self.addon.stats["blocked"], before)

    def test_google_search_goes_to_web_view(self):
        f = self.flow("https://www.google.com/search?q=cats", req_headers={"Sec-Fetch-Dest": "document"})
        self.addon.request(f)
        self.assertEqual(f.response.status_code, 302)
        self.assertIn("udm=14", f.response.headers["Location"])

    def test_bypassed_host_untouched(self):
        f = self.flow("https://www.paypal.com/", b"<html><head></head><body></body></html>")
        self.addon.response(f)
        self.assertNotIn("data-netblock", f.response.text)

    def test_youtube_api_pruned(self):
        body = json.dumps({"adPlacements": [1], "videoDetails": {"title": "t"}}).encode()
        f = self.flow("https://www.youtube.com/youtubei/v1/player?key=x")
        from mitmproxy import http
        f.response = http.Response.make(200, body, {"Content-Type": "application/json"})
        self.addon.response(f)
        out = json.loads(f.response.text)
        self.assertNotIn("adPlacements", out)
        self.assertEqual(out["videoDetails"]["title"], "t")


def tearDownModule():
    _isolate.drop_mitm_log_handlers()          # taddons.context() leaves a dead log handler on the root logger


if __name__ == "__main__":
    unittest.main()
