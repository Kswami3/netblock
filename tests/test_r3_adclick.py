"""Pop-under / direct-link ad landing pages: URL-signature detector and the proxy hook that refuses the page load."""
import os as _os, sys as _sys  # noqa: E401
import time
import unittest

_sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401
from netblock.adclick import ad_click_reason  # noqa: E402

import test_proxy_addon as tpa  # noqa: E402  (reuse its in-process addon harness)

STAKE = ("https://stake.mba/?offer=adstin1&utm_source=Adsterra&utm_medium=cpc&utm_campaign=sc_Adsterra_India_display"
         "&utm_term=displayPopunderDesktop&utm_content=cpc")
XM_GW = "https://www.xm.com/gw.php?gid=259206&adsterra_clid=0a1b2c3d4e5f&adsterra_placement_id=29930130"
XM_LANDING = ("https://www.xm.com/landing/gold-low-spreads?utm_source=adsterra&utm_medium=ppc&utm_content=259206"
              "&utm_campaign=in_display_en_lowgold_desktop&adsterra_clid=0a1b2c3d4e5f")


class DetectorTests(unittest.TestCase):
    def test_real_urls_are_recognised(self):
        for url in (STAKE, XM_GW, XM_LANDING):
            self.assertIsNotNone(ad_click_reason(url), url)

    def test_reason_is_short_and_names_the_marker(self):
        self.assertIn("utm_source=adsterra", ad_click_reason("https://a.example/?utm_source=ADSTERRA"))
        self.assertIn("adsterra_clid", ad_click_reason("https://a.example/?ADSTERRA_CLID=1"))
        self.assertIn("utm_term", ad_click_reason("https://a.example/?utm_term=x_Pop-Under_y"))

    def test_each_marker_kind_alone(self):
        for q in ("adsterra_placement_id=1", "popads_clid=", "clickadu_clid=x",
                  "utm_source=propellerads", "utm_source=HilltopAds", "utm_source=exoclick",
                  "utm_content=my_pop_under", "utm_campaign=popunder-q3", "utm_medium=popunder"):
            self.assertIsNotNone(ad_click_reason("https://example.net/p?" + q), q)

    def test_negatives(self):
        for url in (
            "https://www.google.com/search?q=adsterra",
            "https://adsterra.com/?utm_source=google",
            "https://shop.example/?utm_source=newsletter&utm_medium=cpc",
            "https://example.com/popunder.html",
            "https://example.com/adsterra/pop-under/?x=1",
            "https://adsterra.com/",
            "https://example.com/?x=1",
            "https://example.com/?utm_source=adsterra_fan_club",     # exact match only, no substring
            "https://example.com/?source=adsterra",                  # only utm_source counts
            "https://example.com/?utm_medium=cpc&utm_campaign=spring_sale",
            "https://example.com/?q=popunder",                       # not one of the utm names
            "https://example.com/?utm_source=",
        ):
            self.assertIsNone(ad_click_reason(url), url)

    def test_garbage_never_raises(self):
        for bad in (None, "", 0, b"x", [], "not a url", "http://[::1", "https://x/?%zz&&==&utm_source",
                    "https://x/?" + "a=b&" * 50000, "\x00\xff?utm_source=adsterra\ud800"):
            try:
                ad_click_reason(bad)
            except Exception as e:  # noqa: BLE001
                self.fail("raised %r for %r" % (e, str(bad)[:40]))

    def test_only_first_4096_chars_of_query_are_read(self):
        pad = "x=" + "y" * 5000
        self.assertIsNone(ad_click_reason("https://a.example/?" + pad + "&utm_source=adsterra"))
        self.assertIsNotNone(ad_click_reason("https://a.example/?utm_source=adsterra&" + pad))


class ProxyHookTests(tpa.AddonCase):
    NAV = {"Accept": "text/html,*/*", "Sec-Fetch-Dest": "document", "Sec-Fetch-Site": "cross-site"}
    URL = "https://stake.mba/?offer=adstin1&utm_source=Adsterra&utm_term=displayPopunderDesktop"

    def go(self, url=None, **headers):
        h = dict(self.NAV, **headers)
        h = {k: v for k, v in h.items() if v is not None}
        f = self.flow(url or self.URL, body=None, req_headers=h)
        self.addon.request(f)
        return f

    def assertNotBlocked(self, f):
        self.assertIsNone(f.response)
        self.assertEqual(self.addon.stats["blocked:ad_click"], 0)
        self.assertEqual(self.addon.stats["blocked"], 0)

    def test_cross_site_document_is_blocked_with_block_page(self):
        f = self.go()
        self.assertIsNotNone(f.response)
        self.assertEqual(f.response.status_code, 403)
        self.assertIn("Blocked by netblock", f.response.text)
        self.assertIn("rule: ad-network click URL", f.response.text)
        self.assertEqual(self.addon.stats["blocked:ad_click"], 1)
        self.assertEqual(self.addon.stats["blocked"], 1)
        self.assertEqual(self.addon.stats["blocked:document"], 1)
        self.assertTrue(f.metadata.get("netblock_block"))

    def test_real_redirect_hops_are_blocked(self):
        for url in (STAKE, XM_GW, XM_LANDING):
            self.assertEqual(self.go(url).response.status_code, 403, url)

    def test_same_site_and_same_origin_navigation_also_blocked(self):
        self.assertEqual(self.go(**{"Sec-Fetch-Site": "same-site"}).response.status_code, 403)
        self.assertEqual(self.go(**{"Sec-Fetch-Site": "same-origin"}).response.status_code, 403)

    def test_address_bar_navigation_is_not_blocked(self):
        self.assertNotBlocked(self.go(**{"Sec-Fetch-Site": "none"}))

    def test_missing_sec_fetch_site_is_not_blocked(self):
        self.assertNotBlocked(self.go(**{"Sec-Fetch-Site": None}))

    def test_other_destinations_are_not_blocked_by_this_rule(self):
        for dest in ("iframe", "image", "empty", "script"):
            self.assertNotBlocked(self.go(**{"Sec-Fetch-Dest": dest}))

    def test_fetch_without_sec_fetch_headers_is_not_blocked(self):
        f = self.go(**{"Sec-Fetch-Dest": None, "Accept": "application/json", "X-Requested-With": "XMLHttpRequest"})
        self.assertNotBlocked(f)

    def test_allowlisted_host_wins(self):
        self.allow.write_text("stake.mba\n", encoding="utf-8")
        self.assertNotBlocked(self.go())
        self.assertEqual(self.addon.stats["passthrough:allowlist"], 1)

    def test_paused_wins(self):
        self.pause.write_text(str(time.time() + 600), encoding="utf-8")
        self.assertNotBlocked(self.go())

    def test_normal_urls_untouched(self):
        for url in ("https://example.com/", "https://shop.example/?utm_source=newsletter&utm_medium=cpc",
                    "https://www.bing.com/search?q=adsterra", "https://example.com/popunder.html"):
            self.assertNotBlocked(self.go(url))


if __name__ == "__main__":
    unittest.main()
