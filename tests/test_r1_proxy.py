"""Review round 1 fixes in the proxy layer: cosmetic CSS, pop-up guard, page injection, bypass / parental
rule normalisation, config validation, health check and the PAC server."""
import copy
import gzip
import json
import os
import pathlib
import re
import shutil
import socket
import subprocess
import tempfile
import time
import unittest
from unittest import mock

import os as _os, sys as _sys  # noqa: E401
_sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401
from netblock import config, cosmetic, healthcheck, pac, popupguard, proxy_addon, services
from netblock.config import DEFAULTS

import test_proxy_addon as tpa  # noqa: E402

BROWSER = {"Accept": "text/html,application/xhtml+xml,*/*;q=0.8"}


def _cfg():
    return copy.deepcopy(DEFAULTS)


def tearDownModule():
    _isolate.drop_mitm_log_handlers()


# ------------------------------------------------------------------------------------------------ P1
class CosmeticCssTests(unittest.TestCase):
    CSS = cosmetic.build_css(_cfg())

    def selectors(self):
        out = []
        for chunk in re.sub(r"/\*.*?\*/", "", self.CSS, flags=re.S).split("{display")[:-1]:
            out.extend(s.strip() for s in chunk.split("}")[-1].split(",") if s.strip())
        return out

    def test_substring_selectors_never_match_html_or_body(self):
        sels = self.selectors()
        self.assertGreater(len([s for s in sels if s.startswith(":not(html):not(body)[")]), 10)
        for s in sels:
            self.assertFalse(s.startswith(("[class*=", "[id*=")), s)

    def test_generic_modal_substring_rules_are_gone(self):
        for frag in ("signup-modal", "subscribe-modal", "subscription-modal", "survey-modal"):
            self.assertNotIn(frag, self.CSS)
        self.assertIn(".mc-modal", self.CSS)                                  # exact vendor selectors stay
        self.assertIn("#onetrust-consent-sdk", self.CSS)


# ----------------------------------------------------------------------- pop-up guard in node (P2, P7)
HARNESS = r"""
const vm = require('vm'), fs = require('fs');
const guard = fs.readFileSync(process.argv[2], 'utf8'), scen = fs.readFileSync(process.argv[3], 'utf8');
const log = { opened: [], clicked: [] }, listeners = {};
class ET {
  addEventListener(t, f) { (listeners[t] = listeners[t] || []).push(f); }
  dispatchEvent() { return true; }
}
class A extends ET {
  constructor(href, target) {
    super(); this.href = href; this._t = target || null; this._attrs = {}; this.textContent = ''; this.rect = null; this.cs = null;
    this.style = { props: {}, setProperty: function (k, v) { this.props[k] = v; } };
  }
  click() { log.clicked.push(this.href); }
  hasAttribute(n) { return n in this._attrs; }
  setAttribute(n, v) { this._attrs[n] = v; }
  getAttribute(n) { return n === 'target' ? this._t : (this._attrs[n] === undefined ? null : this._attrs[n]); }
  get target() { return this._t || ''; }
  closest() { return this; }
  querySelector() { return null; }
  getBoundingClientRect() { return this.rect; }
}
class F extends ET { submit() {} }
const sb = { URL, Proxy, Symbol, Date, parseInt, parseFloat, isNaN, Object, Function, String, Promise,
  console: { info() {} }, HTMLAnchorElement: A, HTMLFormElement: F, EventTarget: ET,
  innerWidth: 1000, innerHeight: 800, name: '', __log: log, __listeners: listeners, __A: A };
sb.window = sb;
sb.location = { hostname: 'shop.example', href: 'https://shop.example/' };
sb.document = { documentElement: { setAttribute() {} }, activeElement: null, querySelector() { return null; } };
sb.open = function (u, t) { log.opened.push([u, t]); return { real: true, closed: false }; };
sb.addEventListener = ET.prototype.addEventListener;
sb.getComputedStyle = function (el) { return el.cs; };
vm.createContext(sb);
vm.runInContext(guard, sb);
console.log(JSON.stringify(vm.runInContext(scen, sb)));
"""


@unittest.skipUnless(shutil.which("node"), "node not installed")
class GuardBehaviourTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp(prefix="nb-r1-")
        cls.harness = os.path.join(cls.dir, "harness.js")
        cls.guard = os.path.join(cls.dir, "guard.js")
        pathlib.Path(cls.harness).write_text(HARNESS, encoding="utf-8")
        pathlib.Path(cls.guard).write_text(popupguard.build_js(_cfg()), encoding="utf-8")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.dir, ignore_errors=True)

    def run_js(self, scenario):
        p = os.path.join(self.dir, "scen.js")
        pathlib.Path(p).write_text(scenario, encoding="utf-8")
        r = subprocess.run(["node", self.harness, self.guard, p], capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        return json.loads(r.stdout)

    def test_self_top_parent_targets_are_navigation_not_popups(self):
        out = self.run_js("""
          ['_self', '_top', '_parent', '_SELF'].forEach(function (t) { window.open('https://pay.example/3ds', t); });
          window.name = 'pay'; window.open('https://pay.example/x', 'pay');
          __log.opened.map(function (o) { return o[1]; });""")
        self.assertEqual(out, ["_self", "_top", "_parent", "_SELF", "pay"])

    def test_scripted_new_window_is_still_blocked_and_the_stub_reads_closed(self):
        out = self.run_js("""
          var w = window.open('https://ads.example/pop'); var w2 = window.open('https://ads.example/pop', '_blank');
          var first = [w.closed, w2.closed], real = Date.now;
          Date.now = function () { return real() + 14000; };
          var slow = [w.closed, w2.closed];
          Date.now = function () { return real() + 16000; };
          [__log.opened.length, first, slow, w.closed, w2.closed];""")
        self.assertEqual(out[0], 0)
        self.assertEqual(out[1], [False, False])       # an immediate "was it blocked?" check must not trigger a fallback redirect
        self.assertEqual(out[2], [False, False])       # nor must a poller on a 3 s / 10 s timer
        self.assertEqual(out[3:], [True, True])        # a poller waiting for the window to close is released

    def test_scripted_anchor_click_without_new_window_target_goes_through(self):
        out = self.run_js("""
          new __A('https://files.example/export.csv').click();
          new __A('https://files.example/a', '_self').click();
          new __A('https://ads.example/pop', '_blank').click();
          new __A('https://ads.example/pop2', 'adwin').click();
          __log.clicked;""")
        self.assertEqual(out, ["https://files.example/export.csv", "https://files.example/a"])

    def test_auth_host_with_a_trailing_dot_is_still_an_auth_host(self):
        out = self.run_js("""window.open('https://accounts.google.com./signin'); window.open('https://ads.example./x');
                             __log.opened.map(function (o) { return o[0]; });""")
        self.assertEqual(out, ["https://accounts.google.com./signin"])

    def test_synthetic_click_with_a_modifier_key_is_a_new_window_click(self):
        out = self.run_js("""
          function fire(href, mods, target) {
            var a = new __A(href, target);
            return ET_dispatch.call(a, Object.assign({ type: 'click', isTrusted: false }, mods));
          }
          var ET_dispatch = Object.getPrototypeOf(__A.prototype).dispatchEvent;
          [fire('https://ads.example/pop', { ctrlKey: true }), fire('https://ads.example/pop', { shiftKey: true }),
           fire('https://ads.example/pop', { metaKey: true }), fire('https://ads.example/pop', {}),
           fire('https://shop.example/cart', { ctrlKey: true }), fire('https://accounts.google.com/x', { ctrlKey: true }),
           fire('https://ads.example/pop', { ctrlKey: true }, '_self')];""")
        self.assertEqual(out, [False, False, False, True, True, True, False])

    def _click_on(self, position, w, h, href="https://elsewhere.example/x", label=None):
        return self.run_js("""
          var a = new __A(%s);
          a.cs = { position: %s, pointerEvents: 'auto', display: 'block', visibility: 'visible', zIndex: '5', opacity: '1',
                   backgroundColor: 'rgba(0, 0, 0, 0)', backgroundImage: 'none' };
          a.rect = { width: %d, height: %d, bottom: %d, right: %d, left: 0, top: 0 };
          %s
          var ev = { type: 'click', isTrusted: true, target: a, prevented: false,
                     preventDefault: function () { this.prevented = true; }, stopImmediatePropagation: function () {} };
          __listeners.click.forEach(function (f) { f(ev); });
          [ev.prevented, a.style.props.display || null];""" % (
            json.dumps(href), json.dumps(position), w, h, h, w, ("a.setAttribute('aria-label', %s);" % json.dumps(label)) if label else ""))

    def test_big_absolute_card_link_is_left_alone(self):
        self.assertEqual(self._click_on("absolute", 800, 500, href="https://www.shop.example/product/1",
                                        label="Product 1"), [False, None])
        # a cross-site card link that carries an accessible name is the normal "whole card is a link" pattern
        self.assertEqual(self._click_on("absolute", 800, 500, label="Open article"), [False, None])
        self.assertEqual(self._click_on("absolute", 800, 500, href="https://www.shop.example/p/2"), [False, None])   # same-site

    def test_empty_unlabelled_cross_site_cover_over_half_the_page_is_neutralised(self):
        # the "click anywhere on the video" trick (f-moviess.org: <a target=_blank class="absolute inset-0 z-10">):
        # empty, transparent, no accessible name, cross-site, >= 15 % of the viewport -> first click is eaten
        self.assertEqual(self._click_on("absolute", 800, 500), [True, "none"])
        self.assertEqual(self._click_on("fixed", 800, 500), [True, "none"])

    def test_labelled_half_page_link_is_left_alone(self):
        self.assertEqual(self._click_on("fixed", 800, 500, label="Open article"), [False, None])

    def test_fixed_full_page_transparent_link_is_still_neutralised(self):
        self.assertEqual(self._click_on("fixed", 1000, 800), [True, "none"])


# ------------------------------------------------------------------------------- page injection (P3, P4, P8, P9, L8)
class InjectionTests(tpa.AddonCase):
    def text(self, f):
        return f.response.get_content(strict=False).decode("utf-8", "replace")

    def test_xhtml_pages_are_left_alone(self):
        body = b'<?xml version="1.0"?><html xmlns="http://www.w3.org/1999/xhtml"><head><title>a&amp;b</title></head><body/></html>'
        f = self.flow("http://example.net/x.xhtml", body, ctype="application/xhtml+xml; charset=utf-8", req_headers=BROWSER)
        self.addon.response(f)
        self.assertEqual(f.response.content, body)

    def test_snippet_goes_after_the_charset_meta(self):
        for body in (b'<!doctype html><html><head><meta charset="utf-8"><title>t</title></head><body>x</body></html>',
                     b"<!doctype html><html><head><meta http-equiv='Content-Type' content='text/html; charset=utf-8'>"
                     b"<title>t</title></head><body>x</body></html>",
                     b"<!doctype html><meta charset=utf-8><title>t</title><p>no head tag at all</p>"):
            f = self.flow("http://example.net/", body, ctype="text/html", req_headers=BROWSER)
            self.addon.response(f)
            t = self.text(f)
            self.assertTrue(self.injected(f))
            self.assertLess(t.lower().index("charset"), 300, body)
            self.assertLess(t.index("charset"), t.index("data-netblock"), body)
            self.assertIn("<title>t</title>", t)

    def test_snippet_not_moved_when_there_is_no_early_charset(self):
        body = b"<html><head>" + b" " * 3000 + b"<meta charset=utf-8></head></html>"
        out = proxy_addon.insert_snippet(body, b"<S>")
        self.assertTrue(out.startswith(b"<html><head><S>"))

    def test_snippet_stays_ahead_of_page_scripts_even_before_a_charset_meta(self):
        for first in (b"<script src=a.js></script>", b"<script>var a=1</script>",
                      b"<link href=a.css REL=preload as=script>", b'<link as="script" rel="preload" href=a.js>',
                      b"<LINK rel='modulepreload' href=a.js>"):
            body = b"<!doctype html><html><head>" + first + b"<meta charset=utf-8><title>t</title></head></html>"
            out = proxy_addon.insert_snippet(body, b"<S>")
            self.assertTrue(out.startswith(b"<!doctype html><html><head><S>" + first), first)
        for harmless in (b"<title>t</title>", b'<link rel="icon" href=i.png>', b"<!-- <script> -->", b"<style>p{}</style>",
                         b'<link rel="stylesheet" href=a.css>', b"<link rel=preload as=style href=a.css>",
                         b"<link rel=preload as=font href=a.woff2 crossorigin>", b"<link rel=preload href=a>"):
            body = b"<html><head>" + harmless + b"<meta charset=utf-8></head></html>"
            self.assertIn(b"<meta charset=utf-8><S>", proxy_addon.insert_snippet(body, b"<S>"), harmless)

    def test_hostile_unterminated_tags_do_not_stall_the_scan(self):
        for unit in (b"<link ", b"<head ", b"<script ", b"<link/", b"<html ", b"<style ", b"<title "):
            body = (unit * (65536 // len(unit)))[:65536]
            t0 = time.perf_counter()
            proxy_addon.insert_snippet(body, b"<S>")
            # a quadratic / backtracking scan of 64 KB takes many seconds; 1 s keeps that guard without failing
            # on a loaded machine (0.33 s was measured on an unmodified checkout while a game was running)
            self.assertLess(time.perf_counter() - t0, 1.0, unit)

    def test_conditional_comment_html_is_skipped(self):
        body = (b'<!DOCTYPE html>\n<!--[if IE]><html class="ie"><head><![endif]-->\n'
                b'<!--[if !IE]><!--><html class="real"><!--<![endif]-->\n<head><title>t</title></head><body>x</body></html>')
        f = self.flow("http://example.net/", body, req_headers=BROWSER)
        self.addon.response(f)
        t = self.text(f)
        self.assertGreater(t.index("data-netblock"), t.index('<html class="real">'))
        self.assertGreater(t.index("data-netblock"), t.index("<!--<![endif]-->"))

    def test_head_text_inside_a_script_string_is_not_an_insertion_point(self):
        body = b'<!doctype html><script>var s="<head>";</script><p>x</p>'
        f = self.flow("http://example.net/", body, req_headers=BROWSER)
        self.addon.response(f)
        t = self.text(f)
        self.assertIn('<script>var s="<head>";</script>', t)
        self.assertLess(t.index("data-netblock"), t.index('var s="<head>"'))

    def test_head_in_a_comment_or_title_is_ignored(self):
        out = proxy_addon.insert_snippet(b"<!doctype html><!-- <head> --><title><head></title><p>x</p>", b"<S>")
        self.assertTrue(out.startswith(b"<!doctype html><S>"))

    def _raw(self, raw, encoding):
        f = self.flow("http://example.net/", b"<html><head></head></html>", req_headers=BROWSER)
        f.response.headers["Content-Encoding"] = encoding
        f.response.raw_content = raw
        return f

    def test_undecodable_bodies_are_left_untouched(self):
        for raw, enc in ((gzip.compress(HTML_BIG)[:-20], "gzip"), (b"not gzip at all", "gzip"),
                         (b"<html><head></head></html>", "x-weird")):
            f = self._raw(raw, enc)
            self.addon.response(f)
            self.assertEqual(f.response.raw_content, raw, enc)
            self.assertEqual(f.response.headers.get("Content-Encoding"), enc)

    def test_healthy_gzip_body_is_still_injected(self):
        f = self._raw(gzip.compress(b"<html><head></head><body>ok</body></html>"), "gzip")
        self.addon.response(f)
        self.assertTrue(self.injected(f))

    def test_without_sec_fetch_or_accept_nothing_is_injected(self):
        for hdr in ({}, {"Accept": "application/json"}, {"Accept": "*/*"}):
            f = self.flow("http://example.net/x", req_headers=hdr)
            self.addon.response(f)
            self.assertFalse(self.injected(f), hdr)
        for hdr in ({"Accept": "text/html"}, {"Sec-Fetch-Dest": "document"}, {"Sec-Fetch-Dest": "iframe"}):
            f = self.flow("http://example.net/x", req_headers=hdr)
            self.addon.response(f)
            self.assertTrue(self.injected(f), hdr)

    def test_placeholder_for_a_blocked_iframe_gets_no_payload(self):
        f = self.flow("https://ad.doubleclick.net/frame.html", None,
                      req_headers={"Sec-Fetch-Dest": "iframe", "Accept": "text/html"})
        self.addon.request(f)
        self.assertEqual(f.response.status_code, 200)
        before = f.response.content
        self.addon.response(f)
        self.assertEqual(f.response.content, before)
        self.assertLess(len(f.response.content), 200)


HTML_BIG = b"<html><head></head><body>" + b"x" * 5000 + b"</body></html>"


# ------------------------------------------------------------------------------------------- P12 pin save
class PinSaveTests(tpa.AddonCase):
    def test_concurrent_mutation_during_dump_does_not_lose_the_save(self):
        p = pathlib.Path(tempfile.mkdtemp(prefix="nb-r1pin-")) / "auto_bypass.json"
        self.addon.pinned = {"a.example": {"count": 3, "ts": 1.0, "confirmed": True}}
        real, calls = json.dumps, []

        def flaky(*a, **k):
            calls.append(1)
            if len(calls) == 1:
                raise RuntimeError("dictionary changed size during iteration")
            return real(*a, **k)

        with mock.patch.object(proxy_addon.json, "dumps", side_effect=flaky):
            self.addon._save_pinned(p)
        self.assertIn("a.example", json.loads(p.read_text(encoding="utf-8")))

    def test_any_failure_to_save_is_contained(self):
        with mock.patch.object(proxy_addon, "_write_pin_file", side_effect=ValueError("boom")):
            self.addon._save_pinned(pathlib.Path(tempfile.mkdtemp()) / "x.json")

    def test_client_ok_dead_state_is_gone(self):
        self.assertFalse(hasattr(self.addon, "client_ok"))


# ------------------------------------------------------------------------------------------- P5 bypass hosts
class BypassTests(tpa.AddonCase):
    def reload_with(self, hosts):
        tpa.pathlib.Path(self.cfg_path).write_text(json.dumps({"filters": {"enabled": False},
                                                              "proxy": {"bypass_hosts": hosts}}), encoding="utf-8")
        try:
            self.addon._reload()
        finally:
            tpa._cfg_file(self.dir)

    def tearDown(self):
        self.addon._reload()

    def test_one_normaliser(self):
        n = config.normalize_host_entry
        self.assertEqual(n("*.Bank.com"), "bank.com")
        self.assertEqual(n(".bank.com"), "bank.com")
        self.assertEqual(n("  bank.com "), "bank.com")
        self.assertEqual(n("gov"), "gov")
        for bad in (5, None, "", "  ", "*.", "."):
            self.assertIsNone(n(bad), bad)

    def test_addon_matches_every_spelling_and_survives_junk_entries(self):
        self.reload_with(["*.bank.com", ".other.org", "Spaced.com ", 5, None, "", "plain.net"])
        for host in ("www.bank.com", "bank.com", "x.other.org", "spaced.com", "a.plain.net"):
            self.assertTrue(self.addon._bypassed(host), host)
        self.assertFalse(self.addon._bypassed("notbank.com"))

    def test_pac_uses_the_same_rules(self):
        text = pac.build_pac("192.168.1.10", 8080, ["*.bank.com", ".other.org", "Spaced.com ", "has space.com", 7, ""])
        bypass = json.loads(re.search(r"var bypass = (\[.*?\]);", text).group(1))
        self.assertEqual(bypass, ["bank.com", "other.org", "spaced.com"])

    def test_pac_host_with_trailing_newline_is_refused(self):
        with self.assertRaises(ValueError):
            pac.build_pac("192.168.1.10\n", 8080)

    def test_validate_reports_junk_and_the_replaced_builtin_list(self):
        c = _cfg()
        c["proxy"]["bypass_hosts"] = ["*.mybank.com", 5, "", "bad host!"]
        out = config.validate_config(c)
        errs = [m for lvl, m in out if lvl == "error" and "bypass_hosts" in m]
        self.assertEqual(len(errs), 3, errs)
        self.assertTrue(any("bad host!" in m for m in errs))
        n = len(DEFAULTS["proxy"]["bypass_hosts"])
        repl = [m for lvl, m in out if lvl == "warning" and "REPLACES" in m]
        self.assertEqual(len(repl), 1)
        self.assertIn("%d built-in" % n, repl[0])
        self.assertIn("paypal.com", repl[0])
        quiet = _cfg()
        self.assertFalse([m for lvl, m in config.validate_config(quiet) if "REPLACES" in m])
        quiet["proxy"]["bypass_hosts"] = list(DEFAULTS["proxy"]["bypass_hosts"]) + ["mybank.com"]
        self.assertFalse([m for lvl, m in config.validate_config(quiet) if "REPLACES" in m])


class HostSpellingAgreementTests(tpa.AddonCase):
    SPELLINGS = [
        ("bank.com", "bank.com"), ("*.Bank.com", "bank.com"), (".bank.com", "bank.com"), ("bank.com.", "bank.com"),
        ("bank.com:443", "bank.com"), ("*.bank.com.:8443", "bank.com"), ("  bank.com ", "bank.com"),
        ("b\u00fccher.de", "xn--bcher-kva.de"), ("*.B\u00dcCHER.de", "xn--bcher-kva.de"),
        ("xn--bcher-kva.de", "xn--bcher-kva.de"), ("gov", "gov"), ("10.0.0.5", "10.0.0.5"),
        ("[::1]", None), ("::1", None), ("my_host.com", None), ("bank.com:", None), ("bank.com:x", None),
        ("a..b.com", None), ("-x.com", None), ("has space.com", None), ("a*.com", None), ("", None), (".", None),
        (5, None), (None, None), ("a" * 64 + ".com", None), ("a\u0000b.com", None),
        ("bank.com\n:80", "bank.com"), ("bank.com\t", "bank.com"), ("ban\nk.com", None), ("bank .com", None),
        ("bank.com。", "bank.com"), ("a。b.com", "a.b.com"), ("*.bank．com", "bank.com"),
        ("faße.de", None), ("straße.de", None), ("σς.gr", None), ("a‍b.com", None),
        ("a‌b.com", None), ("10.0.0.0/8", None), ("https://bank.com", None), ("bank.com/x", None),
    ]

    def test_proxy_pac_and_validation_agree_for_every_spelling(self):
        for raw, want in self.SPELLINGS:
            with self.subTest(raw=raw):
                self.assertEqual(config.normalize_host_entry(raw), want)
                self.reload_with(["keep.example", raw])
                probes = ["www.%s" % want, want] if want else ["www.bank.com", "bank.com", "my_host.com", "b\u00fccher.de"]
                self.assertEqual([self.addon._bypassed(h) for h in probes], [bool(want)] * len(probes) if want else [False] * len(probes))
                text = pac.build_pac("192.168.1.10", 8080, ["keep.example", raw])
                bypass = json.loads(re.search(r"var bypass = (\[.*?\]);", text).group(1))
                self.assertEqual(bypass, sorted({"keep.example", want} - {None}))
                c = _cfg()
                c["proxy"]["bypass_hosts"] = ["keep.example", raw]
                errs = [m for lvl, m in config.validate_config(c) if lvl == "error" and "bypass_hosts" in m]
                self.assertEqual(len(errs), 0 if want else 1, errs)

    def reload_with(self, hosts):
        tpa.pathlib.Path(self.cfg_path).write_text(json.dumps({"filters": {"enabled": False},
                                                              "proxy": {"bypass_hosts": hosts}}), encoding="utf-8")
        try:
            self.addon._reload()
        finally:
            tpa._cfg_file(self.dir)

    def tearDown(self):
        self.addon._reload()

    def test_messages_name_the_problem_and_a_stripped_port_warns(self):
        c = _cfg()
        c["proxy"]["bypass_hosts"] = ["keep.example", "10.0.0.0/8", "https://bank.com", "bank.com/x", "faße.de",
                                      "bank.com:443", "ok.example"]
        out = config.validate_config(c)
        errs = [m for lvl, m in out if lvl == "error" and "bypass_hosts" in m]
        self.assertEqual(len(errs), 4, errs)
        for needle in ("10.0.0.0/8", "https://bank.com", "bank.com/x"):
            e = [m for m in errs if needle in m][0]
            self.assertIn("CIDR ranges, URLs and paths cannot be used", e)
            self.assertIn("bank.com, *.bank.com or .bank.com", e)
        self.assertIn("punycode (xn--", [m for m in errs if "fa\\u00dfe.de" in m or "faße.de" in m][0])
        warns = [m for lvl, m in out if lvl == "warning" and "bank.com:443" in m]
        self.assertEqual(len(warns), 1, out)
        self.assertIn("port restriction ignored; the whole host bank.com is matched", warns[0])
        c["cosmetic"]["skip_hosts"] = ["https://x.com", "y.com:80"]
        out = config.validate_config(c)
        self.assertTrue([m for lvl, m in out if lvl == "error" and "cosmetic.skip_hosts" in m and "URLs" in m])
        self.assertTrue([m for lvl, m in out if lvl == "warning" and "cosmetic.skip_hosts" in m and "port" in m])

    def test_trailing_dot_hosts_are_bypassed_like_the_plain_name(self):
        self.reload_with(["bank.com"])
        for host in ("bank.com.", "www.bank.com.", "WWW.Bank.COM.", "bank.com"):
            self.assertTrue(self.addon._bypassed(host), host)
        self.assertFalse(self.addon._bypassed("notbank.com."))
        for url in ("http://bank.com./x", "http://www.bank.com./x"):
            f = self.flow(url)
            self.addon.response(f)
            self.assertFalse(self.injected(f), url)
        f = self.flow("http://other.example./x")
        self.addon.response(f)
        self.assertTrue(self.injected(f))

    @unittest.skipUnless(shutil.which("node"), "node not installed")
    def test_cosmetic_js_host_matching_ignores_www_and_the_trailing_dot(self):
        c = _cfg()
        c["cosmetic"]["skip_hosts"] = ["www.x.com", "y.com"]
        js = cosmetic.build_js(c)
        part = js[js.index("var C = "):js.index("// ---- 1.")]
        probe = ("var location = { hostname: process.argv[1] };" + part +
                 "console.log(JSON.stringify([inList(C.skipHosts)]));")
        for host, want in (("x.com", True), ("www.x.com", True), ("WWW.X.com.", True), ("a.x.com", True),
                           ("y.com.", True), ("www.y.com", True), ("notx.com", False), ("x.com.evil.net", False)):
            r = subprocess.run(["node", "-e", probe, host], capture_output=True, text=True, timeout=30)
            self.assertEqual(json.loads(r.stdout), [want], (host, r.stderr))

    def test_cosmetic_and_popup_host_lists_take_every_spelling(self):
        c = _cfg()
        c["cosmetic"]["skip_hosts"] = [".site.com", "*.Other.org", "b\u00fccher.de:443", "bad host", 5]
        c["cosmetic"]["push_allow_hosts"] = ["*.site.com"]
        c["cosmetic"]["popup_allow_hosts"] = ["site.com.", "[::1]"]
        cfg = json.loads(re.search(r"var C = (\{.*?\});\n", cosmetic.build_js(c)).group(1))
        self.assertEqual(cfg["skipHosts"], ["site.com", "other.org", "xn--bcher-kva.de"])
        self.assertEqual(cfg["pushAllow"], ["site.com"])
        g = json.loads(re.search(r"var C = (\{.*?\});\n", popupguard.build_js(c)).group(1))
        self.assertEqual(g["skip"], ["site.com", "other.org", "xn--bcher-kva.de"])
        out = config.validate_config(c)
        for key, bad in (("skip_hosts", "bad host"), ("popup_allow_hosts", "[::1]")):
            self.assertTrue([m for lvl, m in out if lvl == "error" and "cosmetic.%s" % key in m and bad in m], key)


# ------------------------------------------------------------------------------------------ P6 parental rules
class ParentalRuleTests(unittest.TestCase):
    def policies(self, clients):
        return services.ClientPolicies({"clients": clients})

    def test_non_list_ids_and_macs_never_crash_the_policies_and_match_validation(self):
        for ids, macs in ((5, None), ({"a": 1}, None), (None, 5), (7.5, ["aa:bb:cc:dd:ee:ff"]), (True, "aa:bb:cc:dd:ee:ff")):
            rule = {"name": "Kid", "ids": ids, "macs": macs, "blocked_services": ["tiktok"]}
            rule = {k: v for k, v in rule.items() if v is not None}
            p = self.policies([rule, {"name": "Ok", "ids": ["192.168.1.9"]}])
            self.assertEqual(p.entries[-1][1]["name"], "Ok", rule)
            c = _cfg()
            c["clients"] = [rule]
            bad = "ids" if ids is not None else "macs"
            self.assertTrue([m for lvl, m in config.validate_config(c) if lvl == "error" and bad in m], rule)
            with self.assertRaises(ValueError):
                services.normalize_client(rule)

    def test_macs_as_text_is_accepted_by_validation_like_at_runtime(self):
        rule = {"name": "Kid", "macs": "aa:bb:cc:dd:ee:ff, 11-22-33-44-55-66"}
        p = self.policies([rule])
        self.assertEqual(sorted(p.entries[0][3]), ["11:22:33:44:55:66", "aa:bb:cc:dd:ee:ff"])
        c = _cfg()
        c["clients"] = [rule]
        out = config.validate_config(c)
        self.assertFalse([m for lvl, m in out if lvl == "error" and "clients[0]" in m], out)
        self.assertTrue([m for lvl, m in out if lvl == "warning" and "macs is text" in m])

    def test_24_00_is_the_end_of_the_day(self):
        s = services.normalize_schedule({"days": ["mon"], "from": "22:00", "to": "24:00"})
        self.assertEqual(s["to"], "24:00")
        c = services._compile_schedule(s)
        import datetime
        mon = datetime.datetime(2024, 1, 1, 23, 59)
        tue = datetime.datetime(2024, 1, 2, 0, 0)
        self.assertEqual(services.active_blocks([c], mon), frozenset({"*"}))
        self.assertEqual(services.active_blocks([c], tue), frozenset())
        with self.assertRaises(ValueError):
            services.normalize_schedule({"from": "24:00", "to": "07:00"})

    def test_one_bad_schedule_does_not_drop_the_others(self):
        good = {"days": ["mon"], "from": "21:00", "to": "23:00"}
        p = self.policies([{"name": "Kid", "ids": ["192.168.1.50"],
                            "schedules": [{"from": "9:30pm", "to": "7am"}, good, "junk"]}])
        self.assertEqual(len(p.for_client("192.168.1.50").schedules), 1)

    def test_ids_given_as_text_work(self):
        p = self.policies([{"name": "Kid", "ids": "192.168.1.50", "blocked_services": ["tiktok"]},
                           {"name": "Two", "ids": "192.168.2.1, 192.168.2.2"}])
        self.assertEqual(p.for_client("192.168.1.50").name, "Kid")
        self.assertEqual(p.for_client("192.168.2.2").name, "Two")

    def test_validate_names_every_dropped_rule(self):
        c = _cfg()
        c["clients"] = [
            {"name": "Kid", "ids": ["192.168.1.50"],
             "schedules": [{"from": "9:30pm", "to": "7am"}, {"from": "22:00", "to": "24:00"}, "junk"]},
            {"name": "Teen", "ids": "192.168.1.51"},
            {"name": "Ghost", "ids": ["nope"]},
        ]
        out = config.validate_config(c)
        msgs = [(lvl, m) for lvl, m in out]
        kid = [m for lvl, m in msgs if "Kid" in m]
        self.assertEqual(len(kid), 2, kid)
        self.assertTrue(all(lvl == "error" for lvl, m in msgs if "Kid" in m))
        self.assertTrue(any("9:30pm" in m or "schedules[0]" in m for m in kid))
        self.assertTrue(any("Teen" in m and "text" in m for lvl, m in msgs))
        self.assertTrue(any("Ghost" in m and "IGNORED" in m for lvl, m in msgs if lvl == "error"))


# ------------------------------------------------------------------------------------------ P14 config
class ConfigShapeTests(unittest.TestCase):
    def test_pin_min_clients_is_a_known_setting(self):
        self.assertEqual(config.unknown_keys({"proxy": {"pin_min_clients": 1}}), [])

    def test_pin_min_clients_value_is_checked(self):
        c = _cfg()
        c["proxy"]["pin_min_clients"] = 0
        self.assertTrue([m for lvl, m in config.validate_config(c) if "pin_min_clients" in m])
        c["proxy"]["pin_min_clients"] = 1
        self.assertFalse([m for lvl, m in config.validate_config(c) if "pin_min_clients" in m])

    def test_list_settings_given_as_text_or_junk_are_reported_and_coerced(self):
        c = _cfg()
        c["cosmetic"]["skip_hosts"] = "bank.example"
        c["cosmetic"]["popup_allow_hosts"] = 5
        c["cosmetic"]["push_allow_hosts"] = ["ok.example", 3]
        out = config.validate_config(c)
        for key in ("skip_hosts", "popup_allow_hosts", "push_allow_hosts"):
            self.assertTrue([m for lvl, m in out if "cosmetic.%s" % key in m], key)
        cfg = json.loads(re.search(r"var C = (\{.*?\});\n", cosmetic.build_js(c)).group(1))
        self.assertEqual(cfg["skipHosts"], ["bank.example"])
        self.assertEqual(cfg["pushAllow"], ["ok.example"])
        g = json.loads(re.search(r"var C = (\{.*?\});\n", popupguard.build_js(c)).group(1))
        self.assertIn("bank.example", g["skip"])
        self.assertNotIn("b", g["skip"])


# ------------------------------------------------------------------------------------------ P14 healthcheck
class HealthcheckTests(unittest.TestCase):
    def test_probe_host_follows_dns_listen(self):
        f = healthcheck.probe_host
        self.assertEqual(f("192.168.1.5"), "192.168.1.5")
        self.assertEqual(f(["0.0.0.0", "192.168.1.5"]), "127.0.0.1")
        self.assertEqual(f(["192.168.1.5", "10.0.0.2"]), "192.168.1.5")
        for wild in ("0.0.0.0", "::", "", None, [], ["::"]):
            self.assertEqual(f(wild), "127.0.0.1", wild)

    def test_ask_uses_ipv6_for_an_ipv6_listen_address(self):
        from dnslib import DNSRecord
        reply = DNSRecord.question("example.com").reply().pack()
        for host, want in (("::1", True), ("fe80::1", True), ("127.0.0.1", False), ("192.168.1.5", False)):
            with mock.patch.object(DNSRecord, "send", return_value=reply) as send:
                rcode, _ = healthcheck.ask(host, 53, "example.com")
            self.assertEqual(rcode, 0, host)
            self.assertIs(send.call_args.kwargs.get("ipv6", False), want, host)

    def run_main(self, ask_result, **over):
        import io
        cfg = _cfg()
        cfg["proxy"]["listen_port"] = 9099
        cfg["dns"].update(over)
        out = io.StringIO()
        with mock.patch.object(healthcheck, "load_config_or_exit", return_value=cfg), \
                mock.patch.object(healthcheck, "ask", side_effect=ask_result) as ask, \
                mock.patch.object(healthcheck, "collect_warnings", return_value=[]), \
                mock.patch("socket.create_connection", side_effect=OSError("no")), \
                mock.patch("sys.argv", ["healthcheck"]), mock.patch("sys.stdout", out):
            with self.assertRaises(SystemExit) as cm:
                healthcheck.main()
        return cm.exception.code, out.getvalue(), ask

    def test_dead_dns_server_gets_a_readable_message_and_the_real_proxy_port(self):
        dead = lambda host, port, name: (None, ["[WinError 10054] An existing connection was forcibly closed"])  # noqa: E731
        code, out, ask = self.run_main(dead, listen="192.168.1.5")
        self.assertEqual(code, 1)
        self.assertNotIn("None", out)
        self.assertNotIn("WinError", out)
        self.assertIn("no answer from the DNS server at 192.168.1.5:53", out)
        self.assertIn("proxy 9099", out)
        self.assertNotIn("8080", out)
        self.assertEqual(ask.call_args_list[0][0][0], "192.168.1.5")

    def test_a_directory_that_cannot_really_be_written_is_reported(self):
        d = pathlib.Path(tempfile.mkdtemp(prefix="nb-r1hc-"))
        try:
            self.assertEqual(healthcheck.storage_problems(log_dir=d, data_dir=d, min_free_mb=0), [])
            with mock.patch("tempfile.TemporaryFile", side_effect=PermissionError("denied")):
                msgs = healthcheck.storage_problems(log_dir=d, data_dir=d, min_free_mb=0)
                self.assertEqual(len([m for m in msgs if "not writable" in m]), 2, msgs)
                self.assertTrue(healthcheck.events_unwritable(d / "events.jsonl"))
            self.assertEqual(list(d.iterdir()), [])                           # the probe leaves nothing behind
        finally:
            shutil.rmtree(d, ignore_errors=True)


# ------------------------------------------------------------------------------------------ P13 PAC server
def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class PacServerTests(unittest.TestCase):
    def start(self, port=None):
        cfg = _cfg()
        cfg["pac"].update(host="127.0.0.1", port=port or _free_port(), advertise_host="192.168.1.10")
        srv = pac.start_pac_server(cfg)
        if srv is not None:
            self.addCleanup(lambda: (srv.shutdown(), srv.server_close()))
        return cfg, srv

    def test_idle_connection_is_closed(self):
        with mock.patch.object(pac, "PAC_REQUEST_TIMEOUT", 0.5):
            cfg, srv = self.start()
        self.assertIsNotNone(srv)
        with socket.create_connection(("127.0.0.1", cfg["pac"]["port"]), timeout=5) as c:
            c.settimeout(5)
            t0 = time.monotonic()
            self.assertEqual(c.recv(10), b"")
            self.assertLess(time.monotonic() - t0, 4)

    def test_connection_cap(self):
        with mock.patch.object(pac, "PAC_REQUEST_TIMEOUT", 2), mock.patch.object(pac, "PAC_MAX_CONNECTIONS", 2):
            cfg, srv = self.start()
        port = cfg["pac"]["port"]
        held = [socket.create_connection(("127.0.0.1", port), timeout=5) for _ in range(2)]
        try:
            time.sleep(0.3)
            with socket.create_connection(("127.0.0.1", port), timeout=5) as third:
                third.settimeout(3)
                self.assertEqual(third.recv(10), b"")                        # refused at once, not queued
            held[0].close()
            time.sleep(2.6)
            with socket.create_connection(("127.0.0.1", port), timeout=5) as again:
                again.sendall(b"GET /proxy.pac HTTP/1.0\r\n\r\n")
                again.settimeout(3)
                self.assertIn(b"200", again.recv(100))
        finally:
            for c in held:
                c.close()

    def test_a_trickling_client_is_cut_off_by_the_total_deadline(self):
        with mock.patch.object(pac, "PAC_REQUEST_TIMEOUT", 5), mock.patch.object(pac, "PAC_HEADER_DEADLINE", 1.0):
            cfg, srv = self.start()
        with socket.create_connection(("127.0.0.1", cfg["pac"]["port"]), timeout=5) as c:
            c.settimeout(0.2)
            t0, closed = time.monotonic(), False
            while time.monotonic() - t0 < 6 and not closed:
                try:
                    c.sendall(b"G")
                    time.sleep(0.4)                                      # each read stays well inside the 5 s timeout
                    closed = c.recv(10) == b""
                except socket.timeout:
                    pass
                except OSError:
                    closed = True
            self.assertTrue(closed)
            self.assertLess(time.monotonic() - t0, 4)

    def test_a_complete_request_is_served_and_the_deadline_does_not_cut_later_writes(self):
        real_get = pac.PacSource.get

        def slow_get(self, **kw):
            time.sleep(0.6)                                         # the reply is written after the deadline has passed
            return real_get(self, **kw)

        with mock.patch.object(pac, "PAC_HEADER_DEADLINE", 0.3):
            cfg, srv = self.start()
        with mock.patch.object(pac.PacSource, "get", slow_get), \
                socket.create_connection(("127.0.0.1", cfg["pac"]["port"]), timeout=5) as c:
            c.sendall(b"GET /proxy.pac HTTP/1.0\r\n\r\n")
            data = b""
            while True:
                chunk = c.recv(4096)
                if not chunk:
                    break
                data += chunk
        self.assertIn(b"FindProxyForURL", data)

    def test_one_source_address_cannot_hold_more_than_its_share(self):
        with mock.patch.object(pac, "PAC_REQUEST_TIMEOUT", 3), mock.patch.object(pac, "PAC_MAX_PER_IP", 3):
            cfg, srv = self.start()
        port = cfg["pac"]["port"]
        held = [socket.create_connection(("127.0.0.1", port), timeout=5) for _ in range(3)]
        try:
            time.sleep(0.3)
            with socket.create_connection(("127.0.0.1", port), timeout=5) as fourth:
                fourth.settimeout(2)
                self.assertEqual(fourth.recv(10), b"")                       # refused at once
            self.assertEqual(srv._per_ip, {"127.0.0.1": 3})
        finally:
            for c in held:
                c.close()
        deadline = time.monotonic() + 5
        while srv._per_ip and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertEqual(srv._per_ip, {})
        with socket.create_connection(("127.0.0.1", port), timeout=5) as again:
            again.sendall(b"GET /proxy.pac HTTP/1.0\r\n\r\n")
            again.settimeout(3)
            self.assertIn(b"200", again.recv(100))

    def test_slots_are_released_when_the_handler_fails(self):
        cfg, srv = self.start()
        port = cfg["pac"]["port"]
        with mock.patch.object(pac.PacSource, "get", side_effect=RuntimeError("boom")):
            for _ in range(pac.PAC_MAX_PER_IP * 3):
                with socket.create_connection(("127.0.0.1", port), timeout=5) as c:
                    c.sendall(b"GET /proxy.pac HTTP/1.0\r\n\r\n")
                    c.settimeout(3)
                    try:
                        c.recv(100)
                    except OSError:
                        pass
        deadline = time.monotonic() + 5
        while srv._per_ip and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertEqual(srv._per_ip, {})
        for _ in range(pac.PAC_MAX_CONNECTIONS):                             # every global slot is free again
            self.assertTrue(srv._slots.acquire(blocking=False))
        self.assertFalse(srv._slots.acquire(blocking=False))
        for _ in range(pac.PAC_MAX_CONNECTIONS):
            srv._slots.release()

    @unittest.skipUnless(os.name == "nt", "SO_REUSEADDR port sharing is a Windows behaviour")
    def test_second_instance_cannot_share_the_port(self):
        cfg, first = self.start()
        self.assertIsNotNone(first)
        self.assertIsNone(pac.start_pac_server(cfg))

    def test_server_class_reuse_flag(self):
        self.assertEqual(pac.PacHTTPServer.allow_reuse_address, os.name != "nt")


if __name__ == "__main__":
    unittest.main()
