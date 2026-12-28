"""Proxy add-on behaviour driven in-process (no sockets, no mitmdump): YouTube POST, dashboard rules,
page-injection rules, CSP rewriting, TLS pin classification, stats file."""
import base64
import hashlib
import json
import logging
import os
import pathlib
import re
import tempfile
import time
import unittest

from mitmproxy import http
from mitmproxy.test import taddons, tflow

import os as _os, sys as _sys  # noqa: E401
_sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  (temp NETBLOCK_USER_DIR: tests never touch the real data/user files)
from netblock import cosmetic, engine, proxy_addon
from netblock.config import DEFAULTS, load_config
from netblock.proxy_state import ProxyState

HTML = b"<html><head></head><body><p>hi</p></body></html>"
_BROWSER = {"Accept": "text/html,application/xhtml+xml,*/*;q=0.8"}       # what a browser navigation sends


def _cfg_file(d, **over):
    p = pathlib.Path(d) / "config.json"
    p.write_text(json.dumps(dict({"filters": {"enabled": False}}, **over)), encoding="utf-8")
    return p


class AddonCase(unittest.TestCase):
    """Base: a Netblock addon with the filter engine off and its dashboard-rule files in a temp dir."""

    @classmethod
    def setUpClass(cls):
        cls.dir = pathlib.Path(tempfile.mkdtemp(prefix="nb-proxy-"))
        cls.cfg_path = _cfg_file(cls.dir)
        os.environ["NETBLOCK_CONFIG"] = str(cls.cfg_path)
        cls._root_handlers = list(logging.getLogger().handlers)
        cls.addon = proxy_addon.Netblock()
        cls.ctx = taddons.context(cls.addon)
        cls.ctx.__enter__()

    @classmethod
    def tearDownClass(cls):
        cls.ctx.__exit__(None, None, None)
        os.environ.pop("NETBLOCK_CONFIG", None)
        # taddons leaves mitmproxy's log handler on the ROOT logger, bound to an event loop that is now closed:
        # any later warning anywhere in the process would raise from inside logging. Put the handlers back.
        root = logging.getLogger()
        for h in list(root.handlers):
            if h not in cls._root_handlers:
                root.removeHandler(h)

    def setUp(self):
        self.allow = self.dir / "allowlist.txt"
        self.pause = self.dir / "pause_until.txt"
        self.settings = self.dir / "settings.json"
        for p in (self.allow, self.pause, self.settings):
            if p.exists():
                p.unlink()
        self.addon.state = ProxyState(self.allow, self.pause, self.cfg_path, self.settings, check_every=0,
                                      devices_path=self.dir / "devices.json")      # never the real data/devices.json
        self.addon.stats.clear()

    def flow(self, url, body=HTML, method="GET", req_headers=None, resp_headers=None, ctype="text/html; charset=utf-8",
             client=None):
        req = http.Request.make(method, url, headers=_BROWSER if req_headers is None else req_headers)
        resp = False
        if body is not None:
            resp = http.Response.make(200, body, dict({"Content-Type": ctype}, **(resp_headers or {})))
        f = tflow.tflow(req=req, resp=resp)
        if client:
            f.client_conn.peername = (client, 5555)
        return f

    def injected(self, f):
        return "data-netblock" in f.response.text


# ------------------------------------------------------------------------------------- YouTube (task 1)
class YouTubeTests(AddonCase):
    BODY = json.dumps({"adPlacements": [1], "playerAds": [2], "videoDetails": {"title": "t"}}).encode()

    def run_api(self, method):
        f = self.flow("https://www.youtube.com/youtubei/v1/player?prettyPrint=false", self.BODY, method=method,
                      ctype="application/json")
        self.addon.response(f)
        return json.loads(f.response.text)

    def test_post_api_response_is_pruned(self):
        out = self.run_api("POST")
        self.assertNotIn("adPlacements", out)
        self.assertNotIn("playerAds", out)
        self.assertEqual(out["videoDetails"]["title"], "t")
        self.assertGreater(self.addon.stats["youtube_ads_removed"], 0)

    def test_get_api_response_still_pruned(self):
        self.assertNotIn("adPlacements", self.run_api("GET"))

    def test_other_youtube_api_paths_untouched(self):
        f = self.flow("https://www.youtube.com/youtubei/v1/log_event", self.BODY, method="POST",
                      ctype="application/json")
        self.addon.response(f)
        self.assertIn("adPlacements", json.loads(f.response.text))

    def test_post_html_is_never_injected(self):
        f = self.flow("https://example.org/form", HTML, method="POST")
        self.addon.response(f)
        self.assertFalse(self.injected(f))

    def test_undecodable_body_does_not_crash(self):
        f = self.flow("https://www.youtube.com/youtubei/v1/next", b"\xff\xfe\x00junk", method="POST",
                      ctype="application/json", resp_headers={"Content-Encoding": "gzip"})
        self.addon.response(f)        # must not raise


# ------------------------------------------------------------------------ dashboard rules (task 2)
class DashboardRuleTests(AddonCase):
    def test_allowlisted_site_gets_no_injection_but_others_do(self):
        self.allow.write_text("example.org\n", encoding="utf-8")
        f = self.flow("http://www.example.org/", client="192.168.1.20")
        self.addon.response(f)
        self.assertFalse(self.injected(f))
        self.assertEqual(self.addon.stats["passthrough:allowlist"], 1)
        g = self.flow("http://example.net/", client="192.168.1.20")
        self.addon.response(g)
        self.assertTrue(self.injected(g))

    def test_allowlisted_site_gets_no_url_blocking(self):
        hdr = {"Sec-Fetch-Dest": "script"}
        f = self.flow("https://ad.doubleclick.net/x.js", None, req_headers=hdr)
        self.addon.request(f)
        self.assertIsNotNone(f.error)                                    # built-in rule kills it
        self.allow.write_text("doubleclick.net\n", encoding="utf-8")
        g = self.flow("https://ad.doubleclick.net/x.js", None, req_headers=hdr)
        self.addon.request(g)
        self.assertIsNone(g.error)

    def test_pause_switch(self):
        self.pause.write_text(str(time.time() + 300), encoding="utf-8")
        f = self.flow("http://example.net/")
        self.addon.response(f)
        self.assertFalse(self.injected(f))
        g = self.flow("https://ad.doubleclick.net/x.js", None, req_headers={"Sec-Fetch-Dest": "script"})
        self.addon.request(g)
        self.assertIsNone(g.error)
        self.pause.write_text(str(time.time() - 1), encoding="utf-8")
        os.utime(self.pause, (time.time() + 10, time.time() + 10))
        h = self.flow("http://example.net/")
        self.addon.response(h)
        self.assertTrue(self.injected(h))

    def test_unfiltered_device(self):
        self.settings.write_text(json.dumps({"clients": [
            {"name": "Debug PC", "ids": ["192.168.1.9"], "filtering": False}]}), encoding="utf-8")
        f = self.flow("http://example.net/", client="192.168.1.9")
        self.addon.response(f)
        self.assertFalse(self.injected(f))
        self.assertEqual(self.addon.stats["passthrough:client"], 1)
        g = self.flow("http://example.net/", client="192.168.1.10")
        self.addon.response(g)
        self.assertTrue(self.injected(g))

    def test_internal_endpoint_still_answers_while_paused(self):
        self.pause.write_text(str(time.time() + 300), encoding="utf-8")
        f = self.flow("https://netblock.internal/cosmetic", None, method="POST")
        self.addon.request(f)
        self.assertEqual(f.response.status_code, 200)


# ---------------------------------------------------------------------------- injection rules (task 5)
class InjectionRuleTests(AddonCase):
    def test_header_element_is_not_mistaken_for_head(self):
        f = self.flow("http://example.net/", b"<html><body><header class='x'>top</header><p>x</p></body></html>")
        self.addon.response(f)
        t = f.response.text
        self.assertTrue(self.injected(f))
        self.assertIn("<header class='x'>top</header>", t)               # left intact
        self.assertLess(t.index("data-netblock"), t.index("<header"))    # snippet went after <html>, before it

    def test_head_with_attributes(self):
        f = self.flow("http://example.net/", b"<!doctype html><html><head lang='en'><title>t</title></head><body></body></html>")
        self.addon.response(f)
        t = f.response.text
        self.assertTrue(t.index("<head lang='en'>") < t.index("data-netblock") < t.index("<title>"))

    def test_navigation_detection(self):
        cases = [
            ({"Sec-Fetch-Dest": "document"}, True), ({"Sec-Fetch-Dest": "iframe"}, True),
            ({"Sec-Fetch-Dest": "empty"}, False), ({"Sec-Fetch-Dest": "script"}, False),
            ({"Accept": "text/html,application/xhtml+xml,*/*;q=0.8"}, True),
            ({"Accept": "*/*"}, False), ({"Accept": "application/json"}, False),
            ({"Accept": "text/html", "X-Requested-With": "XMLHttpRequest"}, False),
            ({}, False),                                                 # no Accept: not a browser
        ]
        for hdr, want in cases:
            f = self.flow("http://example.net/frag", req_headers=hdr)
            self.addon.response(f)
            self.assertEqual(self.injected(f), want, hdr)

    def test_xhtml_is_left_alone(self):                                  # raw && and < in <script> are an XML parsing error
        f = self.flow("http://example.net/", HTML, ctype="application/xhtml+xml; charset=utf-8")
        self.addon.response(f)
        self.assertFalse(self.injected(f))
        self.assertEqual(f.response.content, HTML)

    def test_attachment_is_not_injected(self):
        f = self.flow("http://example.net/page.html", HTML,
                      resp_headers={"Content-Disposition": 'attachment; filename="page.html"'})
        self.addon.response(f)
        self.assertFalse(self.injected(f))

    def test_non_html_untouched(self):
        f = self.flow("http://example.net/data.json", b'{"a":1}', ctype="application/json")
        self.addon.response(f)
        self.assertEqual(f.response.text, '{"a":1}')


# --------------------------------------------------------------------------------------- CSP (task 6)
class CspRewriteTests(unittest.TestCase):
    H = ["'sha256-AAAA'"]
    S = ["'sha256-BBBB'"]
    C = ("https://netblock.internal", "http://netblock.internal")

    def rw(self, value, **kw):
        kw.setdefault("script_hashes", self.H)
        kw.setdefault("style_hashes", self.S)
        kw.setdefault("connect_hosts", self.C)
        return proxy_addon.rewrite_csp(value, **kw)

    @staticmethod
    def directives(value):
        return {p.split()[0]: p.split()[1:] for p in value.split(";") if p.strip()}

    def test_csp_hash_format(self):
        self.assertEqual(proxy_addon.csp_hash(""), "'sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU='")
        digest = base64.b64encode(hashlib.sha256(b"alert(1)").digest()).decode()
        self.assertEqual(proxy_addon.csp_hash("alert(1)"), "'sha256-%s'" % digest)

    def test_empty_or_garbage_is_none(self):
        for v in ("", None, ";", " ; ;; "):
            self.assertIsNone(self.rw(v), v)

    def test_script_src_gets_script_hashes_only(self):
        out, nonce = self.rw("script-src 'self'; img-src *")
        d = self.directives(out)
        self.assertEqual(d["script-src"], ["'self'", "'sha256-AAAA'"])
        self.assertEqual(d["img-src"], ["*"])
        self.assertNotIn("style-src", d)
        self.assertNotIn("connect-src", d)                     # no connect-src / default-src: nothing to widen
        self.assertIsNone(nonce)

    def test_style_src_gets_style_hashes(self):
        d = self.directives(self.rw("style-src 'self'")[0])
        self.assertEqual(d["style-src"], ["'self'", "'sha256-BBBB'"])

    def test_default_src_governs_and_connect_src_copies_it(self):
        d = self.directives(self.rw("default-src 'self' https://cdn.example")[0])
        self.assertIn("'sha256-AAAA'", d["default-src"])
        self.assertIn("'sha256-BBBB'", d["default-src"])
        self.assertEqual(d["connect-src"], ["'self'", "https://cdn.example", *self.C])

    def test_default_src_none_becomes_hash_only_and_connect_src_is_internal_only(self):
        d = self.directives(self.rw("default-src 'none'")[0])
        self.assertNotIn("'none'", d["default-src"])
        self.assertEqual(d["connect-src"], list(self.C))

    def test_script_src_none_is_replaced(self):
        d = self.directives(self.rw("script-src 'none'")[0])
        self.assertEqual(d["script-src"], ["'sha256-AAAA'"])

    def test_unsafe_inline_policy_is_left_alone(self):
        # adding a hash would REVOKE 'unsafe-inline' and break the site's own inline scripts
        out, _ = self.rw("script-src 'self' 'unsafe-inline'; style-src 'unsafe-inline'")
        d = self.directives(out)
        self.assertEqual(d["script-src"], ["'self'", "'unsafe-inline'"])
        self.assertEqual(d["style-src"], ["'unsafe-inline'"])

    def test_unsafe_inline_next_to_a_nonce_is_ignored_by_browsers_so_hash_is_added(self):
        d = self.directives(self.rw("script-src 'unsafe-inline' 'nonce-zzz' 'strict-dynamic'", nonce="")[0])
        self.assertIn("'sha256-AAAA'", d["script-src"])

    def test_nonce_is_reused_not_hashed(self):
        out, nonce = self.rw("script-src 'nonce-abc123'; style-src 'nonce-abc123'; connect-src 'self'")
        d = self.directives(out)
        self.assertEqual(nonce, "abc123")
        self.assertEqual(d["script-src"], ["'nonce-abc123'"])
        self.assertEqual(d["style-src"], ["'nonce-abc123'"])
        self.assertEqual(d["connect-src"], ["'self'", *self.C])

    def test_nonce_on_script_only_style_still_gets_a_hash(self):
        d = self.directives(self.rw("script-src 'nonce-abc123'; style-src 'self'")[0])
        self.assertEqual(d["script-src"], ["'nonce-abc123'"])
        self.assertEqual(d["style-src"], ["'self'", "'sha256-BBBB'"])

    def test_script_src_elem_takes_precedence(self):
        d = self.directives(self.rw("script-src 'self'; script-src-elem 'self' https://x.example")[0])
        self.assertEqual(d["script-src"], ["'self'"])
        self.assertIn("'sha256-AAAA'", d["script-src-elem"])

    def test_multiple_policies_each_patched(self):
        out, _ = self.rw("script-src 'self', script-src https://a.example")
        self.assertEqual(out.count("'sha256-AAAA'"), 2)
        self.assertEqual(out.count(", "), 1)

    def test_enforced_nonce_can_be_passed_to_report_only(self):
        out, nonce = self.rw("script-src 'nonce-other'", nonce="abc")      # nonce chosen from the enforcing header
        self.assertIn("'sha256-AAAA'", out)
        self.assertEqual(nonce, "abc")
        out, nonce = self.rw("script-src 'self'", nonce="")                # "" = no nonce wanted
        self.assertIsNone(nonce)

    def test_connect_src_none_is_replaced(self):
        d = self.directives(self.rw("connect-src 'none'; script-src 'self'")[0])
        self.assertEqual(d["connect-src"], list(self.C))

    def test_no_duplicates_when_run_twice(self):
        once = self.rw("script-src 'self'; default-src 'self'")[0]
        twice = self.rw(once)[0]
        self.assertEqual(once, twice)


class CspInPageTests(AddonCase):
    def inline_texts(self, text):
        return (re.findall(r"<script[^>]*data-netblock[^>]*>(.*?)</script>", text, re.S),
                re.findall(r"<style[^>]*data-netblock[^>]*>(.*?)</style>", text, re.S))

    def test_header_kept_and_hashes_match_the_injected_blocks(self):
        f = self.flow("http://example.net/", resp_headers={"Content-Security-Policy": "script-src 'self'; style-src 'self'"})
        self.addon.response(f)
        csp = f.response.headers["Content-Security-Policy"]
        scripts, styles = self.inline_texts(f.response.text)
        self.assertTrue(scripts and styles)
        for text in scripts + styles:
            self.assertIn(proxy_addon.csp_hash(text), csp)       # exactly what the browser will compute
        self.assertIn("script-src 'self'", csp)                  # the site's own protection is still there

    def test_nonce_policy_reuses_nonce_and_allows_internal_host(self):
        f = self.flow("http://example.net/", resp_headers={
            "Content-Security-Policy": "script-src 'nonce-abc123'; connect-src 'self'"})
        self.addon.response(f)
        self.assertIn('nonce="abc123"', f.response.text)
        self.assertIn("netblock.internal", f.response.headers["Content-Security-Policy"])

    def test_report_only_header_also_adapted(self):
        f = self.flow("http://example.net/", resp_headers={
            "Content-Security-Policy-Report-Only": "script-src 'self'"})
        self.addon.response(f)
        self.assertIn("'sha256-", f.response.headers["Content-Security-Policy-Report-Only"])

    def test_unusable_policy_falls_back_to_strip_when_enabled(self):
        from unittest.mock import patch

        self.assertFalse(self.addon.cfg["proxy"]["strip_csp"])
        with patch.dict(self.addon.cfg["proxy"], strip_csp=True):
            f = self.flow("http://example.net/", resp_headers={"Content-Security-Policy": " ; "})
            self.addon.response(f)
            self.assertNotIn("Content-Security-Policy", f.response.headers)
            self.assertTrue(self.injected(f))
        g = self.flow("http://example.net/", resp_headers={"Content-Security-Policy": " ; "})
        self.addon.response(g)
        self.assertIn("Content-Security-Policy", g.response.headers)

    def test_meta_csp_is_rewritten_not_dropped(self):
        page = (b"<html><head><meta http-equiv=\"Content-Security-Policy\" "
                b"content=\"default-src 'self'; img-src *\"><title>t</title></head><body></body></html>")
        f = self.flow("http://example.net/", page)
        self.addon.response(f)
        t = f.response.text
        meta = re.search(r"<meta[^>]*Content-Security-Policy[^>]*>", t).group(0)
        self.assertIn("&#x27;self&#x27;", meta)                              # re-escaped, still valid HTML
        self.assertIn("sha256-", meta)
        self.assertIn("netblock.internal", meta)
        self.assertIn("img-src *", meta)
        self.assertTrue(self.injected(f))

    def test_meta_csp_with_single_quote_delimiters(self):
        page = (b"<html><head><meta content='script-src &#39;self&#39;' http-equiv='content-security-policy'>"
                b"</head><body></body></html>")
        f = self.flow("http://example.net/", page)
        self.addon.response(f)
        self.assertIn("sha256-", re.search(r"<meta[^>]*>", f.response.text).group(0))


# ----------------------------------------------------------------------------- TLS auto-pin (task 3)
class CertRejectionTests(unittest.TestCase):
    def test_real_mitmproxy_messages(self):
        yes = [
            "The client does not trust the proxy's certificate for example.org:443 "
            "(('SSL routines', '', 'tlsv1 alert unknown ca'))",
            "The client does not trust the proxy's certificate for api.bank.test (sslv3 alert bad certificate)",
            "The client does not trust the proxy's certificate for x (sslv3 alert certificate unknown)",
            "tlsv1 alert unknown ca", "ssl/tls alert bad certificate", "certificate unknown",
        ]
        no = [
            None, "", 42,
            "The client disconnected during the handshake. If this happens consistently for example.org:443, "
            "this may indicate that the client does not trust the proxy's certificate.",
            "connection closed", "connection closed early", "Connection reset by peer", "timed out",
            "The client may not trust the proxy's certificate for example.org:443 (sslv3 alert handshake failure)",
            "Client and mitmproxy cannot agree on a TLS version to use.",
            "Cannot parse ClientHello: bad data",
        ]
        for e in yes:
            self.assertTrue(proxy_addon._is_cert_rejection(e), e)
        for e in no:
            self.assertFalse(proxy_addon._is_cert_rejection(e), e)


class PinHandlingTests(AddonCase):
    def setUp(self):
        super().setUp()
        self._file = proxy_addon.AUTO_BYPASS_FILE
        self._interval = proxy_addon.PIN_SAVE_INTERVAL
        proxy_addon.AUTO_BYPASS_FILE = pathlib.Path(tempfile.mkdtemp()) / "auto_bypass.json"
        self.addon.pinned = {}
        self.addon.handshakes = {}
        self.addon._pin_saved = float("-inf")

    def tearDown(self):
        if self.addon._pin_timer is not None:
            self.addon._pin_timer.cancel()
            self.addon._pin_timer = None
        proxy_addon.AUTO_BYPASS_FILE = self._file
        proxy_addon.PIN_SAVE_INTERVAL = self._interval

    def tls(self, sni, error, peer="192.168.1.60"):
        import types
        client = types.SimpleNamespace(sni=sni, peername=(peer, 5555), error=error)
        return types.SimpleNamespace(context=types.SimpleNamespace(client=client), conn=client)

    def test_resets_and_aborts_never_pin(self):
        self.addon.trust_client("192.168.1.60", proxy_addon.PIN_TRUST_HANDSHAKES)
        for err in ("connection closed", "The client disconnected during the handshake.", "Connection reset by peer", None):
            for _ in range(4):
                self.addon.tls_failed_client(self.tls("flaky.example.org", err))
        self.assertNotIn("flaky.example.org", self.addon.pinned)
        self.assertFalse(self.addon._is_pinned("flaky.example.org"))
        self.assertEqual(self.addon.stats["tls_failed_ignored"], 16)

    def test_rejections_from_two_trusting_devices_pin(self):
        rej = "The client does not trust the proxy's certificate for pin.example.org:443 (tlsv1 alert unknown ca)"
        self.addon.trust_client("192.168.1.60", proxy_addon.PIN_TRUST_HANDSHAKES)
        self.addon.trust_client("192.168.1.61", proxy_addon.PIN_TRUST_HANDSHAKES)
        self.addon.tls_failed_client(self.tls("pin.example.org", rej))
        self.assertFalse(self.addon._is_pinned("pin.example.org"))
        self.addon.tls_failed_client(self.tls("pin.example.org", rej, peer="192.168.1.61"))
        self.assertTrue(self.addon._is_pinned("pin.example.org"))

    def test_disk_writes_are_coalesced(self):
        proxy_addon.PIN_SAVE_INTERVAL = 3600
        writes = []
        self.addon._save_pinned = lambda path=None: writes.append(dict(self.addon.pinned))     # instance override
        try:
            self.addon.pinned["a.example.org"] = {"count": 1, "ts": time.time()}
            self.addon._queue_pin_save()                    # leading edge: written at once
            self.assertEqual(len(writes), 1)
            for i in range(5):
                self.addon.pinned["h%d.example.org" % i] = {"count": 1, "ts": time.time()}
                self.addon._queue_pin_save()
            self.assertEqual(len(writes), 1)                # ...the rest wait for the timer
            self.assertIsNotNone(self.addon._pin_timer)
            self.addon._pin_timer.cancel()
            self.addon._flush_pins()                        # what the timer (or shutdown) does
            self.assertEqual(len(writes), 2)
            self.assertIn("h4.example.org", writes[1])
            self.addon._flush_pins()                        # nothing dirty -> no extra write
            self.assertEqual(len(writes), 2)
        finally:
            del self.addon._save_pinned

    def test_pinned_dict_is_capped_and_keeps_confirmed_entries(self):
        old, new = time.time() - 1000, time.time()
        self.addon.pinned = {"confirmed.old": {"count": 5, "ts": old}}
        for i in range(proxy_addon.MAX_PINNED + 25):
            self.addon.pinned["u%d.example" % i] = {"count": 1, "ts": new + i}
        self.addon._trim_pinned()
        self.assertEqual(len(self.addon.pinned), proxy_addon.MAX_PINNED)
        self.assertIn("confirmed.old", self.addon.pinned)          # confirmed pins outlive unconfirmed noise
        self.assertNotIn("u0.example", self.addon.pinned)          # oldest unconfirmed went first


class ScriptletGateTests(AddonCase):
    class _Res:
        hide_selectors = {".adbox"}
        style_selectors = {}
        generichide = True
        exceptions = ()
        injected_script = "window.__evil = 1; </script><b>"

    class _FE:
        def __init__(self, res):
            self.res = res

        def cosmetic(self, url):
            return self.res

    def test_scriptlets_are_not_injected_unless_enabled(self):
        self.addon.fe = self._FE(self._Res())
        try:
            f = self.flow("http://example.net/")
            self.addon.response(f)
            self.assertIn(".adbox{display:none!important}", f.response.text)       # CSS still applied
            self.assertNotIn("__evil", f.response.text)
            self.addon.cfg["filters"]["allow_scriptlets"] = True
            g = self.flow("http://example.net/")
            self.addon.response(g)
            self.assertIn("__evil", g.response.text)
            self.assertNotIn("</script><b>", g.response.text)                      # terminator is escaped
        finally:
            self.addon.cfg["filters"].pop("allow_scriptlets", None)
            self.addon.fe = None


# ----------------------------------------------------------------------------- stats file (task 8)
class StatsFileTests(AddonCase):
    def test_snapshot_and_atomic_write(self):
        self.addon.stats["blocked"] += 3
        p = self.dir / "run" / "proxy_stats.json"
        self.assertTrue(self.addon.write_stats(p))
        d = json.loads(p.read_text(encoding="utf-8"))
        self.assertEqual(set(d), {"updated", "engine", "stats", "lists", "rules_loaded", "pins",
                                  "pid", "started", "wrapper", "running"})
        self.assertEqual(d["pid"], os.getpid())
        self.assertTrue(d["running"])
        self.addon._stats_stop.set()
        self.assertFalse(self.addon.snapshot_stats()["running"])
        self.assertFalse(d["engine"])
        self.assertEqual(d["stats"]["blocked"], 3)
        self.assertLessEqual(abs(d["updated"] - time.time()), 5)
        self.assertEqual(list(p.parent.glob("*.tmp")), [])           # temp file was replaced, not left behind

    def test_write_failure_never_raises(self):
        blocker = self.dir / "afile"
        blocker.write_text("x")
        self.assertFalse(self.addon.write_stats(blocker / "sub" / "proxy_stats.json"))

    def test_stats_path_can_be_redirected(self):
        os.environ["NETBLOCK_STATS_FILE"] = str(self.dir / "x.json")
        try:
            self.assertEqual(proxy_addon._stats_path(), self.dir / "x.json")
        finally:
            os.environ.pop("NETBLOCK_STATS_FILE")

    def test_engine_reports_rules_and_list_status(self):
        cfg = load_config(_cfg_file(self.dir, filters={
            "custom_rules": ["||blocked-ad.test^", "##.x"],
            "lists": {n: {"enabled": False} for n in DEFAULTS["filters"]["lists"]}}))
        fe = engine.FilterEngine(cfg)
        self.assertEqual(fe.rules_loaded, 2)
        self.assertEqual(fe.list_status(), {})
        self.addon.fe = fe
        try:
            d = self.addon.snapshot_stats()
            self.assertTrue(d["engine"])
            self.assertEqual(d["rules_loaded"], 2)
        finally:
            self.addon.fe = None


# ----------------------------------------------------------------------------- injected JS (task 7)
class InjectedJsTests(unittest.TestCase):
    def setUp(self):
        self.js = cosmetic.build_js(load_config())

    def test_sweeps_are_throttled_and_bounded(self):
        for marker in ("THROTTLE_MS = 1500", "BUDGET = 150", "MAX_SWEEPS", "QUIET_MS", "obs.disconnect()",
                       "MAX_MEDIA"):
            self.assertIn(marker, self.js)
        self.assertNotIn("i < 400", self.js)                          # the old unbounded scan is gone

    def test_generic_rules_use_constructable_stylesheet_first(self):
        self.assertIn("adoptedStyleSheets", self.js)
        self.assertIn("genStyle.textContent = genText", self.js)      # <style> fallback kept

    def test_js_is_ascii_and_has_no_script_terminator(self):
        self.assertTrue(self.js.isascii())                            # CSP hashes are computed over UTF-8 text
        self.assertNotIn("</script", self.js.lower())

    def test_priority_elements_checked_before_rotating_window(self):
        self.assertLess(self.js.index("document.querySelectorAll(PRIORITY)"),
                        self.js.index("rest[(rotor + k) % n]"))


if __name__ == "__main__":
    unittest.main()
