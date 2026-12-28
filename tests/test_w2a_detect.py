"""Tests for netblock.detect (look-alike domains, DGA names, DNS tunnelling)."""
import random
import sys
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from netblock import detect  # noqa: E402


PAYPAL_CYR = "раураӏ"      # р а у р а ӏ - every letter is Cyrillic


def idn(label_unicode, tld="com"):
    """Build ``xn--<punycode>.<tld>`` from a Unicode label."""
    return "xn--%s.%s" % (label_unicode.encode("punycode").decode("ascii"), tld)


class SplitDomainTests(unittest.TestCase):
    def test_plain_and_nested(self):
        self.assertEqual(detect.split_domain("example.com"), ("example", "example.com", "com"))
        self.assertEqual(detect.split_domain("a.b.example.com"), ("example", "example.com", "com"))

    def test_second_level_suffixes(self):
        self.assertEqual(detect.split_domain("www.bbc.co.uk"), ("bbc", "bbc.co.uk", "co.uk"))
        self.assertEqual(detect.split_domain("shop.example.com.au"), ("example", "example.com.au", "com.au"))

    def test_edge_inputs(self):
        self.assertEqual(detect.split_domain("localhost"), ("", "localhost", ""))
        self.assertEqual(detect.split_domain(""), ("", "", ""))
        self.assertEqual(detect.split_domain("EXAMPLE.COM."), ("example", "example.com", "com"))
        self.assertEqual(detect.split_domain("co.uk")[0], "co")      # the suffix itself is not special-cased

    def test_entropy(self):
        self.assertEqual(detect.shannon_entropy(""), 0.0)
        self.assertEqual(detect.shannon_entropy("aaaa"), 0.0)
        self.assertAlmostEqual(detect.shannon_entropy("ab"), 1.0)


class HomographTests(unittest.TestCase):
    def test_cyrillic_paypal_is_flagged(self):
        name = idn(PAYPAL_CYR)                                              # whole-script "paypal"
        r = detect.homograph_reason(name)
        self.assertIsNotNone(r)
        self.assertIn("paypal", r)

    def test_accented_brand_is_flagged(self):
        r = detect.homograph_reason(idn("pàypal"))
        self.assertIsNotNone(r)
        self.assertIn("paypal", r)

    def test_mixed_script_label_is_flagged(self):
        r = detect.homograph_reason(idn("shоp") )               # Latin s,h,p + Cyrillic o
        self.assertIsNotNone(r)
        self.assertIn("mixed scripts", r)

    def test_greek_lookalike_flagged(self):
        r = detect.homograph_reason(idn("gοogle"))              # Greek omicron in google
        self.assertIsNotNone(r)

    def test_plain_ascii_names_are_never_examined(self):
        for n in ("paypal.com", "paypa1.com", "google.com", "example.org", "a.b.c.d"):
            self.assertIsNone(detect.homograph_reason(n), n)

    def test_legitimate_idns_are_not_flagged(self):
        for n in (idn("пример", "xn--p1ai"),          # пример.рф
                  idn("日本語ドメイン", "jp"),             # Han+Katakana
                  idn("한글도메인", "kr"),                          # Hangul
                  idn("münchen", "de"), idn("café", "fr"), idn("مثال", "sa")):
            self.assertIsNone(detect.homograph_reason(n), n)

    def test_invalid_punycode_does_not_raise(self):
        for n in ("xn--.com", "xn--!!!.com", "xn--a.xn--b.com", "xn--é.com"):
            try:
                detect.homograph_reason(n)
            except Exception as e:  # pragma: no cover
                self.fail("%s raised %r" % (n, e))

    def test_brand_owner_domain_not_flagged(self):
        label = "pàypal"
        name = idn(label)
        reg = detect.split_domain(name)[1]
        owned = {"paypal": frozenset({"paypal.com", reg})}                             # brand also owns this IDN
        self.assertIsNone(detect.homograph_reason(name, brands=owned))
        self.assertIsNotNone(detect.homograph_reason(name, brands=["paypal.com"]))

    def test_custom_brands_accepts_mapping_and_iterable(self):
        name = idn(PAYPAL_CYR)
        self.assertIsNone(detect.homograph_reason(name, brands=["example.com"]))
        self.assertIsNotNone(detect.homograph_reason(name, brands={"paypal": frozenset({"paypal.com"})}))

    def test_subdomain_position_is_checked_too(self):
        name = "login." + idn(PAYPAL_CYR, "evil.example")
        self.assertIsNotNone(detect.homograph_reason(name))

    def test_skeleton(self):
        self.assertEqual(detect.skeleton(PAYPAL_CYR), "paypal")
        self.assertEqual(detect.skeleton("PAYPA1"), "paypal")
        self.assertEqual(detect.skeleton("café"), "cafe")


class TyposquatTests(unittest.TestCase):
    def test_flags_single_edits(self):
        for n in ("paypall.com", "gooogle.com", "amazom.com", "paypa1.com", "paypla.com", "gogle.com",
                  "faceboook.com", "netfliix.com"):
            self.assertIsNotNone(detect.typosquat_reason(n), n)

    def test_real_domains_and_other_brand_domains_pass(self):
        for n in ("paypal.com", "google.com", "google.de", "amazon.co.uk", "www.paypal.me", "bbc.co.uk"):
            self.assertIsNone(detect.typosquat_reason(n), n)

    def test_unrelated_names_pass(self):
        for n in ("example.com", "stackoverflow.com", "wikipedia.org", "mydomain.net", "localhost", ""):
            self.assertIsNone(detect.typosquat_reason(n), n)

    def test_short_brands_are_ignored(self):
        self.assertIsNone(detect.typosquat_reason("appl.com"))       # 'apple' has 5 letters
        self.assertIsNone(detect.typosquat_reason("ebya.com"))

    def test_idn_left_to_homograph_check(self):
        self.assertIsNone(detect.typosquat_reason(idn("pàypal")))

    def test_edit_kinds(self):
        self.assertEqual(detect._edit_kind("paypall", "paypal"), "repeated letter")
        self.assertEqual(detect._edit_kind("paypla", "paypal"), "transposition")
        self.assertEqual(detect._edit_kind("paypa1", "paypal"), "substitution")
        self.assertEqual(detect._edit_kind("paypl", "paypal"), "extra/missing letter")
        self.assertIsNone(detect._edit_kind("pxxpal", "paypal"))
        self.assertIsNone(detect._edit_kind("paypal", "paypalxx"))


# Measured with the thresholds in detect.py (DGA_THRESHOLD = 4):
#   benign list: 64 names  -> 0 flagged  (false-positive rate 0 / 64)
#   DGA-style list: 16 names -> 16 flagged (true-positive rate 16 / 16)
# The DGA list mixes classic random-letter families, digit-heavy and hex-hash names. Dictionary-word
# DGAs are NOT covered by this heuristic by design (they are indistinguishable from real names).
BENIGN = """google.com github.com stackoverflow.com wikipedia.org microsoftonline.com cloudflare.com
facebook.com doubleclick.net googlesyndication.com googleadservices.com google-analytics.com
cloudflarestream.com stackexchange.com salesforce.com washingtonpost.com theguardian.com ycombinator.com
sourceforge.net tripadvisor.com dailymotion.com doubleverify.com adsafeprotected.com scorecardresearch.com
independent.co.uk bbc.co.uk mailchimp.com jsdelivr.net d111111abcdef8.cloudfront.net s3.amazonaws.com
ec2-52-1-2-3.compute-1.amazonaws.com a1234.dscg.akamaiedge.net x.azureedge.net lh3.googleusercontent.com
mcdonalds.com kaspersky.com bloomberg.com microsoft.com amazon.com thepiratebay.org stackpath.com
mozilla.org openstreetmap.org nationalgeographic.com cnn.com hdfcbank.com americanexpress.com
protonmail.com duckduckgo.com wetransfer.com cdn.shopify.com sciencedirect.com spiegel.de lemonde.fr
rakuten.co.jp mercadolibre.com.ar flipkart.com hotstar.com hindustantimes.com
timesofindia.indiatimes.com paytm.com swiggy.com zomato.com whatsapp.net fbsbx.com""".split()
DGA = """cbrpfoqnvlj.info vkjcbwxyziy.net ptjlgkdwhqjwx.ru gdgsjhsdgfhjgsdf.com xn1kdj3nf93kd0s.biz
ahsdjh3kjh2kj3h4kj.org qwpzxkvbnmlfgh.net a1b2c3d4e5f6g7h8i9.com kjhsdfkjhsdf8723kjhsd.info
vzxqwrtplkjhgfdsa.ru ekdlsiwoqpmzxnvb.org 9f86d081884c7d659a2f.com jfkdlsqmwpzoxn.cc tqzvxkrhbwnlpg.top
mdkfjsnxbvhgtre.xyz 7a3f9c2e1b8d4f6a0c5e.net""".split()


class DgaTests(unittest.TestCase):
    def test_benign_names_are_not_flagged(self):
        flagged = [n for n in BENIGN if detect.dga_reason(n)]
        self.assertEqual(flagged, [], "false positives: %s" % flagged)
        self.assertGreaterEqual(len(BENIGN), 60)

    def test_dga_names_are_flagged(self):
        missed = [n for n in DGA if not detect.dga_reason(n)]
        self.assertEqual(missed, [], "missed: %s" % missed)

    def test_reason_mentions_name_and_cause(self):
        r = detect.dga_reason("qwpzxkvbnmlfgh.net")
        self.assertIn("qwpzxkvbnmlfgh.net", r)

    def test_only_the_registrable_label_is_scored(self):
        self.assertIsNone(detect.dga_reason("qkzjxmvbtlpdhwrn.google.com"))     # random host, real domain
        self.assertIsNotNone(detect.dga_reason("www.qkzjxmvbtlpdhwrn.com"))

    def test_ignored_infrastructure_suffixes(self):
        for n in ("qkzjxmvbtlpdhwrn.cloudfront.net", "d3k1j2h4g5f6.akamaiedge.net",
                  "9f86d081884c7d659a2f0000.azureedge.net", "1.0.0.127.in-addr.arpa"):
            self.assertIsNone(detect.dga_reason(n), n)
        # the ignore list also protects registrable names that are random-looking themselves
        self.assertIsNotNone(detect.dga_reason("www.qkzjxmvbtlpdhwrn.com", ignore_suffixes=()))
        self.assertIsNone(detect.dga_reason("www.qkzjxmvbtlpdhwrn.com", ignore_suffixes={"qkzjxmvbtlpdhwrn.com"}))

    def test_short_and_idn_names_never_flagged(self):
        for n in ("xkcd.com", "qzxjk.net", "wsj.com", "xn--80ak6aa92e.com", "localhost", "", "a.b"):
            self.assertIsNone(detect.dga_reason(n), n)

    def test_threshold_is_adjustable(self):
        n = "qwpzxkvbnmlfgh.net"
        self.assertIsNone(detect.dga_reason(n, threshold=99))
        self.assertIsNotNone(detect.dga_reason(n, threshold=1))

    def test_features_are_sane(self):
        f = detect.dga_features("google")
        self.assertEqual(f["digits"], 0)
        self.assertGreater(f["bigram_ratio"], 0.3)
        self.assertTrue(detect.dga_features("9f86d081884c7d659a2f")["hex_like"])
        self.assertFalse(detect.dga_features("deadbeef")["hex_like"])    # letters only is not hex-like


def _rand_label(rng, n=12):
    return "".join(rng.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(n))


class TunnelDetectorTests(unittest.TestCase):
    def test_many_unique_high_entropy_subdomains_flag_once_per_window(self):
        d = detect.TunnelDetector(window=60, max_unique=40)
        rng = random.Random(1)
        hits = [d.observe("10.0.0.5", "%s.t.evil.com" % _rand_label(rng), "A", now=100 + i * 0.1) for i in range(60)]
        flagged = [h for h in hits if h]
        self.assertEqual(len(flagged), 1)
        self.assertIn("evil.com", flagged[0])
        self.assertIsNone(d.observe("10.0.0.5", "%s.t.evil.com" % _rand_label(rng), "A", now=130))   # cooldown
        again = [d.observe("10.0.0.5", "%s.t.evil.com" % _rand_label(rng), "A", now=200 + i * 0.1) for i in range(60)]
        self.assertEqual(sum(1 for h in again if h), 1)                      # window over: it can fire again

    def test_low_entropy_subdomains_are_not_flagged(self):
        d = detect.TunnelDetector(max_unique=10)
        hits = [d.observe("c", "aaaaaa%02d.cdn.example.com" % i, "A", now=1 + i * 0.1) for i in range(30)]
        self.assertFalse(any(hits))

    def test_very_long_high_entropy_label(self):
        d = detect.TunnelDetector()
        rng = random.Random(2)
        r = d.observe("c", "%s.evil.net" % _rand_label(rng, 60), "A", now=5)
        self.assertIn("long", r)

    def test_long_but_low_entropy_label_passes(self):
        d = detect.TunnelDetector()
        self.assertIsNone(d.observe("c", "%s.example.net" % ("a" * 55), "A", now=5))

    def test_txt_burst(self):
        d = detect.TunnelDetector(max_txt=20)
        hits = [d.observe("c", "evil.org", "TXT", now=10 + i) for i in range(25)]
        self.assertEqual(sum(1 for h in hits if h), 1)
        self.assertIn("TXT", [h for h in hits if h][0])

    def test_numeric_qtypes_are_understood(self):
        d = detect.TunnelDetector(max_txt=5)
        hits = [d.observe("c", "evil.org", 16, now=1 + i) for i in range(6)]
        self.assertTrue(any(hits))

    def test_normal_a_queries_never_flag(self):
        d = detect.TunnelDetector()
        for i in range(500):
            self.assertIsNone(d.observe("c", "www.example.com", "A", now=i * 0.01))

    def test_old_observations_expire(self):
        d = detect.TunnelDetector(window=10, max_txt=5)
        for i in range(4):
            d.observe("c", "evil.org", "TXT", now=i)
        self.assertIsNone(d.observe("c", "evil.org", "TXT", now=100))     # earlier ones are outside the window

    def test_clients_are_independent(self):
        d = detect.TunnelDetector(max_txt=5)
        for i in range(4):
            d.observe("a", "evil.org", "TXT", now=i)
            d.observe("b", "evil.org", "TXT", now=i)
        self.assertIsNotNone(d.observe("a", "evil.org", "TXT", now=5))
        self.assertIsNotNone(d.observe("b", "evil.org", "TXT", now=5))

    def test_ignored_zones(self):
        d = detect.TunnelDetector(max_txt=2)
        for z in ("4.3.2.1.in-addr.arpa", "x.zen.spamhaus.org", "q.sophosxl.net", "foo.cloudfront.net"):
            for i in range(10):
                self.assertIsNone(d.observe("c", z, "TXT", now=i), z)

    def test_memory_is_bounded(self):
        d = detect.TunnelDetector(max_entries=10)
        for i in range(200):
            d.observe("c%d" % i, "evil%d.com" % i, "A", now=i)
        self.assertLessEqual(d.tracked(), 10)
        names_cap = detect.TunnelDetector(max_unique=5, window=1e9)
        rng = random.Random(3)
        for i in range(500):
            names_cap.observe("c", "%s.flood.com" % _rand_label(rng), "A", now=1)
        st = names_cap._state[("c", "flood.com")]
        self.assertLessEqual(len(st["names"]), 5 * 4 + 1)

    def test_reset_and_garbage_input(self):
        d = detect.TunnelDetector()
        self.assertIsNone(d.observe("c", "", "A"))
        self.assertIsNone(d.observe("c", "localhost", "A"))
        self.assertIsNone(d.observe("c", ".", None))
        d.observe("c", "a.example.com")
        d.reset()
        self.assertEqual(d.tracked(), 0)

    def test_thread_safety_smoke(self):
        d = detect.TunnelDetector(max_entries=50)
        errs = []

        def work(k):
            rng = random.Random(k)
            try:
                for i in range(400):
                    d.observe("c%d" % (k % 3), "%s.t%d.example.org" % (_rand_label(rng), k % 5), "A", now=i * 0.05)
            except Exception as e:  # pragma: no cover
                errs.append(e)
        ts = [threading.Thread(target=work, args=(k,)) for k in range(8)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        self.assertEqual(errs, [])
        self.assertLessEqual(d.tracked(), 50)


if __name__ == "__main__":
    unittest.main()
