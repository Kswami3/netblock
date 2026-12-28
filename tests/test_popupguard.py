"""Pop-up guard: the generated script, its config switches, and how the proxy injects it (first in <head>,
CSP-hashed, only into page navigations). Behaviour in a real browser is checked by tests/browser_check.py-style
manual runs; here we pin the contract that does not need one."""
import copy
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest

import os as _os, sys as _sys  # noqa: E401
_sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401
from netblock import popupguard, proxy_addon
from netblock.config import DEFAULTS

import test_proxy_addon as tpa  # noqa: E402  (reuse its in-process addon harness)


def _cfg(**cosmetic):
    c = copy.deepcopy(DEFAULTS)
    c["cosmetic"].update(cosmetic)
    return c


def _embedded_cfg(js):
    m = re.search(r"var C = (\{.*?\});\n", js)
    assert m, "config object not found"
    return json.loads(m.group(1))


class BuildTests(unittest.TestCase):
    def test_defaults(self):
        c = DEFAULTS["cosmetic"]
        self.assertIs(c["popup_guard"], True)
        self.assertIs(c["popup_strict"], False)
        self.assertEqual(c["popup_allow_hosts"], [])

    def test_script_is_built_and_config_round_trips(self):
        js = popupguard.build_js(DEFAULTS)
        self.assertIn("__nbPopupGuard", js)
        cfg = _embedded_cfg(js)
        self.assertFalse(cfg["strict"])
        self.assertIn("accounts.google.com", cfg["auth"])
        self.assertIn("youtube.com", cfg["skip"])               # streaming sites are skipped like the other heuristics

    def test_switched_off_gives_nothing(self):
        self.assertEqual(popupguard.build_js(_cfg(popup_guard=False)), "")
        self.assertEqual(popupguard.build_js({}), popupguard.build_js({"cosmetic": {}}))   # missing keys: default on

    def test_allow_hosts_and_strict_reach_the_script(self):
        cfg = _embedded_cfg(popupguard.build_js(_cfg(popup_allow_hosts=["Bank.Example"], popup_strict=True)))
        self.assertIn("bank.example", cfg["skip"])
        self.assertTrue(cfg["strict"])

    def test_no_script_end_tag_and_ascii_only(self):
        js = popupguard.build_js(DEFAULTS)
        self.assertNotRegex(js.lower(), r"</script")
        js.encode("ascii")                                        # injected into pages of any charset

    def test_strict_flag_round_trips_both_ways(self):
        self.assertTrue(_embedded_cfg(popupguard.build_js(_cfg(popup_strict=True)))["strict"])
        self.assertFalse(_embedded_cfg(popupguard.build_js(_cfg(popup_strict=False)))["strict"])
        self.assertEqual(set(_embedded_cfg(popupguard.build_js(DEFAULTS))), {"skip", "auth", "strict"})


class ContractTests(unittest.TestCase):
    """What the injected script must contain (a real browser is needed to prove it works: tests/browser_popups.py)."""

    @classmethod
    def setUpClass(cls):
        cls.js = popupguard.build_js(DEFAULTS)

    def test_navigation_api_hook_is_guarded_and_only_for_script_redirects(self):
        js = self.js
        self.assertIn("window.navigation", js)
        self.assertIn("addEventListener('navigate'", js)
        for needle in ("e.cancelable", "e.userInitiated", "e.hashChange", "sameDocument", "navigationType",
                       "e.preventDefault()", "note('script redirect'"):
            self.assertIn(needle, js)
        # feature-detected and top-level only, so Firefox / Safari / iframes are left alone
        self.assertRegex(js, r"window\.top === window && window\.navigation && typeof window\.navigation\.addEventListener === 'function'")
        # decision: strict, or a recent gesture that was not on a control
        self.assertIn("C.strict ? !(recent() && last.ok) : (recent() && !last.ok)", js)
        self.assertIn("if (redirectBlocked()) { e.preventDefault()", js)

    def test_frame_getters_are_hooked(self):
        js = self.js
        for needle in ("hookGetter(c, 'contentWindow'", "hookGetter(c, 'contentDocument'", "hookMethod(c, 'getSVGDocument')",
                       "'HTMLIFrameElement'", "'HTMLObjectElement'", "'HTMLEmbedElement'"):
            self.assertIn(needle, js)
        self.assertIn("d.configurable", js)                       # non-configurable getters are left alone

    def test_arming_uses_its_own_marker_and_stands_down_for_a_guarded_child(self):
        js = self.js
        self.assertIn("Object.defineProperty(w, '__nbArmed'", js)
        self.assertNotIn("Object.defineProperty(w, '__nbPopupGuard'", js)       # the child's own guard must still install
        self.assertIn("if (w.__nbPopupGuard || w.__nbArmed) return;", js)
        self.assertIn("function stand(w)", js)
        self.assertEqual(js.count("!stand(w)") + js.count("stand(w) ||"), 5)    # open, click, dispatchEvent, submit, requestSubmit

    def test_child_windows_get_the_same_wrappers(self):
        for needle in ("w.open = wrapped", "w.HTMLAnchorElement.prototype.click", "w.EventTarget.prototype.dispatchEvent",
                       "w.HTMLFormElement.prototype.submit", "w.HTMLFormElement.prototype.requestSubmit"):
            self.assertIn(needle, self.js)

    def test_clicks_inside_armed_children_feed_the_gesture_state(self):
        js = self.js
        self.assertIn("var relisten = listen(w);", js)
        self.assertIn("w.Document.prototype.open = docOpen;", js)    # document.open() erases window listeners
        self.assertIn("record(e, w)", js)
        self.assertIn("viewOf(", js)                              # sizes / computed style come from the element's own window
        self.assertIn("cw.document.activeElement", js)

    def test_fields_count_as_controls_and_stray_keys_do_not_cancel_a_control_click(self):
        js = self.js
        self.assertIn("textarea,input:not([type=\"hidden\"]),[contenteditable]", js)
        self.assertIn("/^(INPUT|TEXTAREA|SELECT)$/.test(a.tagName)", js)
        self.assertIn("if (!ok && recent() && last.ok) return;", js)

    def test_empty_cross_site_cover_links_are_neutralised(self):
        js = self.js
        self.assertIn("function emptyCover(el, minArea, vw, vh)", js)
        self.assertIn("function overlayLike(el, vw, vh) { return emptyCover(el, 0.4, vw, vh); }", js)   # intentional() keeps 0.4
        self.assertIn("var COVER_MIN = 0.15;", js)
        self.assertIn("crossOpen(u) && !labelled(a) && emptyCover(a, COVER_MIN, vw, vh)", js)
        self.assertIn("['aria-label', 'title']", js)
        self.assertIn("a.hasAttribute('aria-labelledby')", js)
        self.assertIn("0.9 * vw * vh", js)                        # the fixed full-page rule is unchanged

    def test_forms_use_the_new_window_target_logic(self):
        js = self.js
        self.assertIn("if (!f || !newWindowTarget(f)) return false;", js)
        self.assertNotIn("!== '_blank'", js)
        self.assertIn("function namesFrame(", js)                 # a target naming an iframe of the page is not a pop-up

    def test_gesture_uses_the_innermost_target_through_shadow_dom(self):
        self.assertIn("composedPath", self.js)
        self.assertIn("cp[0]", self.js)

    def test_idempotency_and_skip_logic_kept(self):
        self.assertIn("if (window.__nbPopupGuard) return;", self.js)
        self.assertIn("if (host && hostIn(host, C.skip)) return;", self.js)

    def test_no_wrapper_can_throw_into_page_script(self):
        # every installer sits in its own try/catch; count them as a smoke check against a refactor dropping one
        self.assertGreaterEqual(self.js.count("catch (e) {}"), 12)

    @unittest.skipUnless(shutil.which("node"), "node not installed")
    def test_navigation_hook_is_inert_without_the_api(self):
        """In a bare node (no window / navigation) the script must not run its hooks nor throw."""
        d = tempfile.mkdtemp(prefix="nb-pg-")
        try:
            p = os.path.join(d, "run.js")
            with open(p, "w", encoding="utf-8") as f:
                f.write("var window = { addEventListener: function(){}, top: null, innerWidth: 1000, innerHeight: 700 };\n"
                        "window.top = window; var location = { hostname: 'a.test', href: 'http://a.test/' };\n"
                        "var document = { documentElement: { setAttribute: function(){} } };\n"
                        "var HTMLAnchorElement = function(){}, HTMLFormElement = function(){}, EventTarget = function(){};\n"
                        "HTMLAnchorElement.prototype.click = function(){}; HTMLFormElement.prototype.submit = function(){};\n"
                        "EventTarget.prototype.dispatchEvent = function(){};\n"
                        "window.HTMLAnchorElement = HTMLAnchorElement; window.HTMLFormElement = HTMLFormElement; window.EventTarget = EventTarget;\n"
                        "window.open = function(){ return 'native'; };\n"
                        + self.js + "\nif (typeof window.open !== 'function') throw new Error('open lost');\n")
            r = subprocess.run(["node", p], capture_output=True, text=True, timeout=30)
            self.assertEqual(r.returncode, 0, r.stderr)
        finally:
            shutil.rmtree(d, ignore_errors=True)


class JsSyntaxTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("node"), "node not installed")
    def test_javascript_parses(self):
        d = tempfile.mkdtemp(prefix="nb-pg-")
        try:
            p = os.path.join(d, "guard.js")
            with open(p, "w", encoding="utf-8") as f:
                f.write(popupguard.build_js(DEFAULTS))
            r = subprocess.run(["node", "--check", p], capture_output=True, text=True, timeout=30)
            self.assertEqual(r.returncode, 0, r.stderr)
        finally:
            shutil.rmtree(d, ignore_errors=True)


class InjectionTests(tpa.AddonCase):
    def scripts(self, f):
        return re.findall(r"<script[^>]*data-netblock[^>]*>(.*?)</script>", f.response.text, re.S)

    def test_guard_is_injected_first_inside_head(self):
        f = self.flow("http://example.net/")
        self.addon.response(f)
        t = f.response.text
        self.assertTrue(t.startswith("<html><head><script"), t[:60])
        first = self.scripts(f)[0]
        self.assertIn("__nbPopupGuard", first)
        self.assertEqual(sum("__nbPopupGuard" in s for s in self.scripts(f)), 1)

    def test_csp_hash_covers_the_guard(self):
        f = self.flow("http://example.net/", resp_headers={"Content-Security-Policy": "script-src 'self'"})
        self.addon.response(f)
        csp = f.response.headers["Content-Security-Policy"]
        guard = [s for s in self.scripts(f) if "__nbPopupGuard" in s][0]
        self.assertIn(proxy_addon.csp_hash(guard), csp)

    def test_nonce_policy_nonces_the_guard_too(self):
        f = self.flow("http://example.net/", resp_headers={"Content-Security-Policy": "script-src 'nonce-abc123'"})
        self.addon.response(f)
        self.assertRegex(f.response.text, r'<script nonce="abc123" data-netblock>[^<]*__nbPopupGuard')

    def test_iframe_documents_get_it_too(self):
        f = self.flow("http://player.example.net/embed/1", req_headers={"Sec-Fetch-Dest": "iframe"})
        self.addon.response(f)
        self.assertIn("__nbPopupGuard", f.response.text)

    def test_not_injected_into_non_html_or_fetches(self):
        for f in (self.flow("http://example.net/a.js", b"var x=1", ctype="application/javascript"),
                  self.flow("http://example.net/", method="POST"),
                  self.flow("http://example.net/api", req_headers={"Sec-Fetch-Dest": "empty"})):
            self.addon.response(f)
            self.assertNotIn("__nbPopupGuard", f.response.text if f.response else "")

    def test_switch_off_removes_only_the_guard(self):
        saved = self.addon.popjs
        self.addon.popjs = ""
        try:
            f = self.flow("http://example.net/")
            self.addon.response(f)
            self.assertNotIn("__nbPopupGuard", f.response.text)
            self.assertTrue(self.injected(f))                    # the normal cosmetic injection is unaffected
        finally:
            self.addon.popjs = saved

    def test_non_utf8_page_gets_ascii_safe_guard(self):
        body = "<html><head><meta charset=iso-8859-1></head><body>caf\xe9</body></html>".encode("latin-1")
        f = self.flow("http://example.net/", body, ctype="text/html; charset=iso-8859-1")
        self.addon.response(f)
        self.assertIn(b"__nbPopupGuard", f.response.content)


if __name__ == "__main__":
    unittest.main()
