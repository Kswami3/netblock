"""Wave 2b (DNS side) tests: detection wired into the resolver, CNAME uncloaking, security events, NRD category,
popularity guard (parser, downloader, consensus), Matcher.explain, temporary allows, MAC-based device rules,
per-client query statistics, device scan, weekly reports. No network, no real ports, nothing outside temp dirs."""
import contextlib
import datetime
import hashlib
import io
import itertools
import os
import pathlib
import shutil
import sys
import tempfile
import time
import types
import unittest
import zipfile
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))
os.environ.setdefault("NETBLOCK_ONLINE", "0")

from dnslib import A, CNAME, DNSRecord, QTYPE, RCODE, RR  # noqa: E402

import _isolate  # noqa: E402,F401  (temp NETBLOCK_USER_DIR: tests never touch the real data/user files)
from netblock import config, detect, dns_server, fetch, lists, safety, services, tempallow  # noqa: E402
from netblock.config import DEFAULTS, load_config, unknown_keys, validate_config  # noqa: E402
from netblock.devices import DeviceTracker  # noqa: E402
from netblock.dns_server import FilterResolver  # noqa: E402
from netblock.events import EventHooks, EventStore  # noqa: E402
from netblock.querylog import MAX_CLIENTS, QueryLog  # noqa: E402
from test_hardening import _Handler  # noqa: E402


class PeriodicLogPrivacyTests(unittest.TestCase):
    def test_stats_are_aggregate_only(self):
        qlog = mock.Mock()
        qlog.snapshot.return_value = {
            "total": 10, "blocked": 2, "blocked_pct": 20.0, "cached": 4,
            "top_blocked": [("personal.example", 2)], "clients": {"192.0.2.1": {}},
        }
        with self.assertLogs(dns_server.log, level="INFO") as captured:
            dns_server._log_counts(qlog)
        qlog.snapshot.assert_called_once_with(0)
        self.assertEqual([r.getMessage() for r in captured.records],
                         ["stats: 10 queries, 2 blocked (20.0%), 4 cached"])


def tmpdir(case):
    d = pathlib.Path(tempfile.mkdtemp(prefix="nb-w2b-"))
    case.addCleanup(shutil.rmtree, d, True)
    return d


def reply_with(req, ip="9.9.9.9", cname=None, ttl=300):
    rep = req.reply()
    q = req.q.qname
    if cname:
        rep.add_answer(RR(q, QTYPE.CNAME, rdata=CNAME(cname), ttl=ttl))
        q = cname
    rep.add_answer(RR(q, QTYPE.A, rdata=A(ip), ttl=ttl))
    return rep


class Stub:
    """Matcher stand-in with the surface the resolver uses for detection."""

    def __init__(self, blocked=None, cloak=None, allowed=()):
        self.blocked, self.cloak, self.allowed = dict(blocked or {}), dict(cloak or {}), set(allowed)
        self.generation = 0
        self.cname_calls = []

    def check(self, name, policy=None):
        return self.blocked.get(name)

    def check_cname(self, target, policy=None):
        self.cname_calls.append(target)
        return self.cloak.get(target)

    def is_allowed(self, name):
        return name in self.allowed


def make(det=None, matcher=None, **dns_over):
    cfg = load_config()
    cfg["dns"].update(dns_over)
    cfg["detection"].update(det or {})
    r = FilterResolver(cfg, matcher or Stub(), QueryLog())
    store = EventStore()
    r.attach_events(store)
    r._forward = lambda req: reply_with(req)
    return r, store


def ask(r, name, qtype="A", client="192.168.1.20"):
    req = DNSRecord.question(name, qtype)
    return r.resolve(req, _Handler(client))


def ips(resp):
    """Addresses in the answer (CNAME records are not addresses)."""
    return [str(x.rdata) for x in resp.rr if x.rtype in (QTYPE.A, QTYPE.AAAA)]


def last_verdict(r):
    e = r.qlog.recent(1)[0]
    return e["verdict"], e["category"]


# ------------------------------------------------------------------------------------------- config
class ConfigTests(unittest.TestCase):
    def test_new_sections_have_the_documented_defaults(self):
        self.assertEqual(DEFAULTS["detection"], {"enabled": True, "lookalike": "block", "mixed_script": "log",
                                                 "dga": "log", "tunnel": "log", "typosquat": "off",
                                                 "cname_cloak": "log"})      # "block" would break e-mail click-tracking links
        self.assertEqual(DEFAULTS["events"], {"enabled": True, "keep_days": 30, "max_events": 5000,
                                              "store_domains": True})
        self.assertEqual(DEFAULTS["report"], {"weekly": False, "keep": 12, "keep_days": 90})
        self.assertEqual(DEFAULTS["safety"]["popular_url"], "")
        self.assertEqual(DEFAULTS["safety"]["popular_top"], 10000)

    def test_nrd_category_is_off_by_default_and_client_only(self):
        nrd = DEFAULTS["categories"]["nrd"]
        self.assertFalse(nrd["enabled"])
        self.assertTrue(nrd["client_only"])
        self.assertTrue(nrd["sources"][0].endswith("nrd7-onlydomains.txt"))

    def test_defaults_validate_clean(self):
        self.assertEqual(validate_config(load_config(pathlib.Path("/nonexistent/c.json"))), [])

    def test_bad_values_are_reported(self):
        cfg = load_config(pathlib.Path("/nonexistent/c.json"))
        cfg["detection"].update(dga="maybe", bogus="log")
        cfg["detection"]["enabled"] = "yes"
        cfg["events"].update(keep_days=0, max_events=5)
        cfg["report"]["keep"] = 0
        cfg["safety"].update(popular_url="http://insecure.example/top.csv", popular_top=5)
        msgs = [m for _lvl, m in validate_config(cfg)]
        for needle in ("detection.dga", "detection.enabled", "detection.bogus", "events.keep_days",
                       "events.max_events", "report.keep", "safety.popular_url", "safety.popular_top"):
            self.assertTrue(any(needle in m for m in msgs), needle)

    def test_new_keys_are_not_reported_as_unknown(self):
        self.assertEqual(unknown_keys({"detection": {"dga": "block"}, "events": {"keep_days": 3},
                                       "report": {"keep": 2}, "safety": {"popular_url": ""}}), [])
        self.assertEqual(unknown_keys({"detection": {"nope": 1}}), ["detection.nope"])

    def test_non_object_detection_section_is_a_config_error(self):
        with self.assertRaises(config.ConfigError):
            config._hard_shape_check(dict(load_config(pathlib.Path("/nonexistent/c.json")), detection=[]))


# ------------------------------------------------------------------------------------- detection
LOOKALIKE = "payрal.com".encode("idna").decode()       # Cyrillic 'er' for the p of paypal


class LookalikeTests(unittest.TestCase):
    def test_fixture_really_is_a_lookalike(self):
        self.assertIsNotNone(detect.homograph_reason(LOOKALIKE))

    def test_lookalike_is_blocked_before_any_upstream_query(self):
        r, store = make()
        r._forward = mock.Mock(side_effect=AssertionError("must not be forwarded"))
        out = ask(r, LOOKALIKE)
        self.assertEqual(ips(out), ["0.0.0.0"])
        self.assertEqual(last_verdict(r), ("blocked", "lookalike"))
        self.assertTrue(r.flush_events())
        ev = store.recent(kind="lookalike")
        self.assertEqual((len(ev), ev[0]["client"], ev[0]["domain"]), (1, "192.168.1.20", LOOKALIKE))
        self.assertEqual(r.detect_stats["lookalike_blocked"], 1)

    def test_log_mode_only_records_an_event(self):
        r, store = make({"lookalike": "log"})
        out = ask(r, LOOKALIKE)
        self.assertEqual(ips(out), ["9.9.9.9"])
        self.assertTrue(r.flush_events())
        self.assertEqual(len(store.recent(kind="lookalike")), 1)
        self.assertEqual(r.detect_stats["lookalike_logged"], 1)

    def test_off_mode_and_master_switch(self):
        for det in ({"lookalike": "off", "mixed_script": "off"}, {"enabled": False}):
            r, store = make(det)
            self.assertEqual(ips(ask(r, LOOKALIKE)), ["9.9.9.9"])
            r.flush_events()
            self.assertEqual(store.recent(), [])

    def test_allowlist_beats_detection(self):
        r, store = make(matcher=Stub(allowed={LOOKALIKE}))
        self.assertEqual(ips(ask(r, LOOKALIKE)), ["9.9.9.9"])
        r.flush_events()
        self.assertEqual(store.recent(), [])

    def test_pause_and_unfiltered_devices_skip_detection(self):
        r, _ = make()
        r.paused_until = time.time() + 60
        self.assertEqual(ips(ask(r, LOOKALIKE)), ["9.9.9.9"])

    def test_plain_names_never_reach_the_homograph_code(self):
        r, _ = make()
        with mock.patch.object(detect, "homograph_reason", side_effect=AssertionError("hot path")):
            self.assertEqual(ips(ask(r, "www.example.org")), ["9.9.9.9"])

    def test_typosquat_is_opt_in(self):
        r, store = make()
        self.assertEqual(ips(ask(r, "paypall.com")), ["9.9.9.9"])
        r2, store2 = make({"typosquat": "block"})
        self.assertEqual(ips(ask(r2, "paypall.com")), ["0.0.0.0"])
        self.assertEqual(last_verdict(r2), ("blocked", "typosquat"))
        r2.flush_events()
        self.assertEqual(len(store2.recent(kind="typosquat")), 1)


class DgaAndTunnelTests(unittest.TestCase):
    DGA = "qkzjxmvbtlpdrw.com"

    def test_dga_is_logged_by_default_and_blocked_on_request(self):
        r, store = make()
        self.assertEqual(ips(ask(r, self.DGA)), ["9.9.9.9"])
        ask(r, self.DGA)
        r.flush_events()
        self.assertEqual(len(store.recent(kind="dga")), 1)                  # reported once per device + domain
        r2, store2 = make({"dga": "block"})
        self.assertEqual(ips(ask(r2, self.DGA)), ["0.0.0.0"])
        self.assertEqual(last_verdict(r2), ("blocked", "dga"))
        self.assertEqual(ips(ask(r2, self.DGA)), ["0.0.0.0"])               # and it stays blocked
        self.assertEqual(ips(ask(r2, "www.google.com")), ["9.9.9.9"])

    def test_dga_is_only_judged_for_names_that_resolve(self):
        r, store = make({"dga": "block"})
        r._forward = lambda req: req.reply()                                # NOERROR but no answer
        self.assertEqual(len(ask(r, self.DGA).rr), 0)
        nx = DNSRecord.question(self.DGA).reply()
        nx.header.rcode = RCODE.NXDOMAIN
        r._forward = lambda req: nx
        r.flush_events()
        self.assertEqual(store.recent(), [])

    def test_dga_verdict_is_cached_per_registrable_domain(self):
        r, _ = make({"dga": "log"})
        with mock.patch.object(detect, "dga_reason", wraps=detect.dga_reason) as spy:
            for i in range(5):
                ask(r, "h%d.%s" % (i, self.DGA))
        self.assertEqual(spy.call_count, 1)

    def test_allowlist_beats_dga(self):
        r, store = make({"dga": "block"}, matcher=Stub(allowed={self.DGA}))
        self.assertEqual(ips(ask(r, self.DGA)), ["9.9.9.9"])

    def test_detector_exceptions_fail_open(self):
        r, _ = make({"dga": "block"})
        with mock.patch.object(detect, "dga_reason", side_effect=RuntimeError("boom")):
            self.assertEqual(ips(ask(r, self.DGA)), ["9.9.9.9"])
        self.assertGreaterEqual(r.detect_stats["detect_errors"], 1)
        with mock.patch.object(detect, "homograph_reason", side_effect=RuntimeError("boom")):
            self.assertEqual(ips(ask(r, LOOKALIKE)), ["9.9.9.9"])

    def _flood(self, r, n=60):
        import random
        import string
        rnd = random.Random(7)
        outs = []
        for _ in range(n):
            lab = "".join(rnd.choice(string.ascii_lowercase + string.digits) for _ in range(40))
            outs.append(ips(ask(r, lab + ".t.evil.com")))
        return outs

    def test_tunnel_is_logged(self):
        r, store = make()
        outs = self._flood(r)
        self.assertTrue(all(o == ["9.9.9.9"] for o in outs))
        r.flush_events()
        ev = store.recent(kind="tunnel")
        self.assertEqual(len(ev), 1)
        self.assertEqual(ev[0]["client"], "192.168.1.20")

    def test_tunnel_block_mode_stops_the_pair_not_other_devices(self):
        r, _ = make({"tunnel": "block"})
        self._flood(r)
        r._forward = mock.Mock(side_effect=AssertionError("must not be forwarded"))
        self.assertEqual(ips(ask(r, "zzzz.t.evil.com")), ["0.0.0.0"])
        self.assertEqual(last_verdict(r), ("blocked", "tunnel"))
        r._forward = lambda req: reply_with(req)
        self.assertEqual(ips(ask(r, "zzzz.t.evil.com", client="192.168.1.99")), ["9.9.9.9"])
        self.assertEqual(ips(ask(r, "www.example.org")), ["9.9.9.9"])


# --------------------------------------------------------------------------------- CNAME cloaking
class CnameCloakTests(unittest.TestCase):
    def setUp(self):
        self.m = Stub(cloak={"tracker.adnet.example": "trackers"})

    def _r(self, det=None):
        det = dict({"cname_cloak": "block"}, **(det or {}))          # the default is "log"; these tests exercise blocking
        r, store = make(det, matcher=self.m)
        r._forward = lambda req: reply_with(req, cname="tracker.adnet.example")
        return r, store

    def test_cloaked_first_party_name_is_blocked(self):
        r, store = self._r()
        out = ask(r, "metrics.news.example.org")
        self.assertEqual(ips(out), ["0.0.0.0"])
        self.assertEqual(last_verdict(r), ("blocked", "cname_cloak"))
        r.flush_events()
        ev = store.recent(kind="cname_cloak")
        self.assertEqual(len(ev), 1)
        self.assertIn("tracker.adnet.example", ev[0]["detail"])
        self.assertEqual(r.detect_stats["cname_cloak_blocked"], 1)

    def test_cached_answers_are_judged_without_rescanning(self):
        r, _ = self._r()
        ask(r, "metrics.news.example.org")
        n = len(self.m.cname_calls)
        for _ in range(3):
            self.assertEqual(ips(ask(r, "metrics.news.example.org")), ["0.0.0.0"])
        self.assertEqual(len(self.m.cname_calls), n)              # memoised on the cached response
        self.m.generation += 1                                     # rules changed: the memo is stale
        ask(r, "metrics.news.example.org")
        self.assertGreater(len(self.m.cname_calls), n)

    def test_rule_change_unblocks_a_cached_cloak(self):
        r, _ = self._r()
        ask(r, "metrics.news.example.org")
        self.m.cloak.clear()
        self.m.generation += 1
        self.assertEqual(ips(ask(r, "metrics.news.example.org")), ["9.9.9.9"])

    def test_log_mode_and_off_mode(self):
        r, store = self._r({"cname_cloak": "log"})
        self.assertEqual(ips(ask(r, "metrics.news.example.org")), ["9.9.9.9"])
        r.flush_events()
        self.assertEqual(len(store.recent(kind="cname_cloak")), 1)
        r2, store2 = self._r({"cname_cloak": "off"})
        self.assertEqual(ips(ask(r2, "metrics.news.example.org")), ["9.9.9.9"])
        r2.flush_events()
        self.assertEqual(store2.recent(), [])

    def test_allowlisted_query_name_is_never_cloak_blocked(self):
        self.m.allowed.add("metrics.news.example.org")
        r, _ = self._r()
        self.assertEqual(ips(ask(r, "metrics.news.example.org")), ["9.9.9.9"])

    def test_device_policy_can_skip_the_category(self):
        cfg = load_config()
        cfg["clients"] = [{"name": "Dev", "ids": ["192.168.1.77"], "disabled_categories": ["trackers"]}]
        cfg["detection"]["cname_cloak"] = "block"
        r = FilterResolver(cfg, self.m, QueryLog())
        r._forward = lambda req: reply_with(req, cname="tracker.adnet.example")
        self.assertEqual(ips(ask(r, "metrics.news.example.org", client="192.168.1.77")), ["9.9.9.9"])
        self.assertEqual(ips(ask(r, "metrics.news.example.org", client="192.168.1.78")), ["0.0.0.0"])

    def test_self_pointing_and_unlisted_cnames_pass(self):
        r, _ = make(matcher=self.m)
        r._forward = lambda req: reply_with(req, cname="cdn.example.net")
        self.assertEqual(ips(ask(r, "www.example.org")), ["9.9.9.9"])

    def test_unknown_matcher_without_check_cname_is_tolerated(self):
        class Old:
            def check(self, name, policy=None):
                return None
        r, _ = make(matcher=Old())
        r._forward = lambda req: reply_with(req, cname="tracker.adnet.example")
        self.assertEqual(ips(ask(r, "metrics.news.example.org")), ["9.9.9.9"])


class EventHookTests(unittest.TestCase):
    def test_ordinary_blocks_do_not_flood_the_store_but_threats_do_count(self):
        m = Stub(blocked={"ads.example.com": "ads", "evil.example.net": "threats", "doh.example.org": "doh_bypass",
                          "new.example.org": "nrd", "t.example.com": "trackers"})
        r, store = make(matcher=m)
        for n in m.blocked:
            for _ in range(3):
                ask(r, n)
        r.flush_events()
        kinds = sorted(e["kind"] for e in store.recent())
        self.assertEqual(kinds, ["doh_bypass", "nrd", "threat"])                 # not ads / trackers
        self.assertEqual(store.summary()["by_kind"]["threat"], 3)               # coalesced, counted

    def test_ad_blocks_are_not_even_queued(self):
        r, _ = make(matcher=Stub(blocked={"ads.example.com": "ads", "evil.example.net": "threats"}))
        queued = []
        r._emit = lambda fn, *a: queued.append(a)
        for _ in range(50):
            ask(r, "ads.example.com")
        self.assertEqual(queued, [])
        ask(r, "evil.example.net")
        self.assertEqual(len(queued), 1)

    def test_event_queue_never_blocks_dns(self):
        r, store = make()
        gate = []
        slow = mock.Mock(side_effect=lambda *a: time.sleep(0.2) or gate.append(1))
        r.hooks = types.SimpleNamespace(on_blocked=slow, on_detect=slow)
        t0 = time.monotonic()
        for _ in range(5):
            r._emit(slow)
        self.assertLess(time.monotonic() - t0, 0.15)                              # queued, not executed inline

    def test_full_queue_drops_events_instead_of_blocking(self):
        r, _ = make()
        r._eq = __import__("queue").Queue(maxsize=1)
        r._eq.put_nowait((lambda: None, ()))
        r._emit(lambda: None)
        self.assertEqual(r.detect_stats["events_dropped"], 1)

    def test_no_events_when_not_attached(self):
        cfg = load_config()
        r = FilterResolver(cfg, Stub(blocked={"evil.example.net": "threats"}), QueryLog())
        r._forward = lambda req: reply_with(req)
        ask(r, "evil.example.net")
        self.assertIsNone(r.events)


# ------------------------------------------------------------------- Matcher on real (temp) lists
class RealMatcherCase(unittest.TestCase):
    def setUp(self):
        self.d = tmpdir(self)
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        st = self.stack.enter_context
        st(mock.patch.object(lists, "cache_path", lambda c, u: self.d / ("%s_%s.txt" % (c, hashlib.md5(u.encode()).hexdigest()[:8]))))
        st(mock.patch.object(lists, "ALLOWLIST_FILE", self.d / "allow.txt"))
        st(mock.patch.object(lists, "CUSTOM_BLOCK_FILE", self.d / "custom.txt"))
        st(mock.patch.object(tempallow, "temp_allow_file", lambda: self.d / "temp_allow.json"))
        st(mock.patch.object(fetch, "MANIFEST", self.d / "manifest.json"))
        st(mock.patch.dict(os.environ, {"NETBLOCK_SETTINGS": str(self.d / "s.json")}))
        tempallow.invalidate()
        self.addCleanup(tempallow.invalidate)
        self.addCleanup(safety.set_popular_domains, None)

    def write(self, cat, url, text):
        lists.cache_path(cat, url).write_text(text, encoding="utf-8")

    def matcher(self, cats, **flags):
        """cats: {category: [(url, text), ...]}"""
        cfg = load_config(self.d / "absent.json")
        cfg["categories"] = {}
        for cat, srcs in cats.items():
            cfg["categories"][cat] = {"enabled": flags.get("enabled", {}).get(cat, True),
                                      "client_only": cat in flags.get("client_only", ()),
                                      "sources": [u for u, _ in srcs]}
            for u, text in srcs:
                self.write(cat, u, text)
        return lists.Matcher(cfg)


class TempAllowMatcherTests(RealMatcherCase):
    def test_temp_allow_beats_blocks_services_and_threats(self):
        m = self.matcher({"ads": [("https://a.test/1", "tracker.example.net\n")],
                          "threats": [("https://a.test/2", "evil.example.org\n")]})
        pol = services.DEFAULT_POLICY._replace(services=frozenset({"youtube"}))
        self.assertEqual(m.check("x.tracker.example.net"), "ads")
        self.assertEqual(m.check("www.youtube.com", pol), "service:youtube")
        tempallow.add("tracker.example.net", 5)
        tempallow.add("youtube.com", 5)
        tempallow.add("evil.example.org", 5)
        for n, p in (("x.tracker.example.net", None), ("www.youtube.com", pol), ("evil.example.org", None)):
            self.assertIsNone(m.check(n, p), n)
        self.assertEqual(m.check("other.example.net"), None)
        self.assertTrue(m.is_allowed("deep.sub.tracker.example.net"))

    def test_expiry_restores_blocking(self):
        m = self.matcher({"ads": [("https://a.test/1", "tracker.example.net\n")]})
        tempallow.add("tracker.example.net", 5, now=time.time() - 3600)          # already expired
        self.assertEqual(m.check("tracker.example.net"), "ads")
        self.assertFalse(m.is_allowed("tracker.example.net"))

    def test_resolver_honours_temp_allow_for_detection(self):
        m = self.matcher({"ads": [("https://a.test/1", "tracker.example.net\n")]})
        r, _ = make(matcher=m)
        self.assertEqual(ips(ask(r, LOOKALIKE)), ["0.0.0.0"])
        tempallow.add(LOOKALIKE, 5)
        self.assertEqual(ips(ask(r, LOOKALIKE)), ["9.9.9.9"])


class CheckCnameTests(RealMatcherCase):
    def test_only_tracker_like_categories_cloak(self):
        m = self.matcher({"ads": [("https://a.test/1", "ad.example.net\n")],
                          "adult": [("https://a.test/2", "porn.example.net\n")],
                          "threats": [("https://a.test/3", "evil.example.org\n")]}, client_only=("adult",))
        self.assertEqual(m.check_cname("ad.example.net"), "ads")
        self.assertEqual(m.check_cname("x.evil.example.org"), "threats")
        self.assertIsNone(m.check_cname("porn.example.net"))
        pol = services.DEFAULT_POLICY._replace(extra=frozenset({"adult"}))
        self.assertIsNone(m.check_cname("porn.example.net", pol))                # client-only never cloaks
        pol2 = services.DEFAULT_POLICY._replace(services=frozenset({"youtube"}))
        self.assertIsNone(m.check_cname("www.youtube.com", pol2))                # nor a whole service
        m.allow_domain("ad.example.net")
        self.assertIsNone(m.check_cname("ad.example.net"))

    def test_generation_bumps_on_every_rule_change(self):
        m = self.matcher({"ads": [("https://a.test/1", "ad.example.net\n")]})
        g = m.generation
        for op in (lambda: m.allow_domain("a.example.org"), lambda: m.unallow_domain("a.example.org"),
                   lambda: m.block_domain("b.example.org"), lambda: m.unblock_domain("b.example.org"), m.reload):
            before = m.generation
            op()
            self.assertGreater(m.generation, before)
        self.assertGreater(m.generation, g)


class NrdCategoryTests(RealMatcherCase):
    def test_nrd_applies_only_to_devices_that_opt_in(self):
        m = self.matcher({"nrd": [("https://a.test/n", "fresh-scam.example.org\n")]}, client_only=("nrd",))
        self.assertIsNone(m.check("fresh-scam.example.org"))
        opted = services.DEFAULT_POLICY._replace(extra=frozenset({"nrd"}))
        self.assertEqual(m.check("fresh-scam.example.org", opted), "nrd")

    def test_nrd_blocks_become_events(self):
        r, store = make(matcher=Stub(blocked={"fresh-scam.example.org": "nrd"}))
        ask(r, "fresh-scam.example.org")
        r.flush_events()
        self.assertEqual(store.recent()[0]["kind"], "nrd")


# ----------------------------------------------------------------------------- popularity guard
def zip_of(lines, name="top-1m.csv"):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr(name, "\n".join(lines) + "\n")
    return b.getvalue()


class PopularParseTests(unittest.TestCase):
    def test_zip_csv_and_plain_text(self):
        data = zip_of(["1,google.com", "2,Facebook.com.", "3,not a domain", "4,a.b.co.uk", "5,google.com"])
        self.assertEqual(safety.parse_popular(data), ["google.com", "facebook.com", "a.b.co.uk"])
        self.assertEqual(safety.parse_popular(b"1,x.com\n2,y.org\n3,z.net\n", top=2), ["x.com", "y.org"])
        self.assertEqual(safety.parse_popular("x.com\n# c\n\ny.org\n"), ["x.com", "y.org"])

    def test_broken_and_oversized_archives(self):
        with self.assertRaises(ValueError):
            safety.parse_popular(b"PK\x03\x04garbage")
        big = zip_of(["%d,site%d.example.com" % (i, i) for i in range(500)])
        with mock.patch.object(safety, "POPULAR_MAX_BYTES", 100):
            with self.assertRaises(ValueError):
                safety.parse_popular(big)

    def test_empty_archive(self):
        b = io.BytesIO()
        zipfile.ZipFile(b, "w").close()
        with self.assertRaises(ValueError):
            safety.parse_popular(b.getvalue())


class PopularGuardTests(RealMatcherCase):
    URL = "https://ranking.test/top-1m.csv.zip"

    def cfg(self, **sf):
        cfg = load_config(self.d / "absent.json")
        cfg["safety"].update(popular_url=self.URL, popular_top=1000, **sf)
        return cfg

    def ranking(self, n=300):
        return zip_of(["%d,site%d.example.com" % (i + 1, i) for i in range(n)])

    def test_update_writes_the_file_and_arms_the_guard(self):
        path = self.d / "popular.txt"
        n = lists.update_popular(self.cfg(), download=lambda url, mb: self.ranking(), path=path)
        self.assertEqual(n, 300)
        self.assertEqual(len(path.read_text().split()), 300)
        self.assertIn("site5.example.com", safety.popular_domains())

    def test_failures_keep_the_previous_copy_and_guard(self):
        path = self.d / "popular.txt"
        lists.update_popular(self.cfg(), download=lambda url, mb: self.ranking(), path=path)
        before = path.read_text()

        def boom(url, mb):
            raise OSError("offline")
        with self.assertLogs("netblock.lists", "WARNING") as logs:
            self.assertIsNone(lists.update_popular(self.cfg(), download=boom, path=path))
            self.assertIsNone(lists.update_popular(self.cfg(), download=lambda u, m: zip_of(["1,a.com"]), path=path))
            self.assertIsNone(lists.update_popular(self.cfg(), download=lambda u, m: b"PKbroken", path=path))
        self.assertEqual(len(logs.records), 3)
        self.assertEqual(path.read_text(), before)
        self.assertEqual(len(safety.popular_domains()), 300)

    def test_disabled_by_default(self):
        cfg = load_config(self.d / "absent.json")
        called = []
        self.assertIsNone(lists.update_popular(cfg, download=lambda u, m: called.append(1)))
        self.assertEqual(called, [])

    def test_download_sources_refreshes_the_ranking_when_configured(self):
        cfg = self.cfg()
        cfg["categories"] = {}
        with mock.patch.object(lists, "update_popular", return_value=5) as up:
            lists.download_sources(cfg)
        up.assert_called_once()

    def test_load_popular_reads_the_file_and_clears_when_unconfigured(self):
        with mock.patch.object(lists, "popular_file", lambda: self.d / "popular.txt"):
            (self.d / "popular.txt").write_text("a.example.com\nb.example.com\n")
            self.assertEqual(lists.load_popular(self.cfg()), 2)
            self.assertEqual(safety.popular_domains(), frozenset({"a.example.com", "b.example.com"}))
            lists.load_popular(load_config(self.d / "absent.json"))              # url removed -> guard removed
            self.assertEqual(safety.popular_domains(), frozenset())

    def test_consensus_keeps_domains_that_several_lists_agree_on(self):
        with mock.patch.object(lists, "popular_file", lambda: self.d / "popular.txt"):
            (self.d / "popular.txt").write_text("doubleclick-like.example\nbank.example.com\n".replace(
                "doubleclick-like.example", "doubleclick-like.com"))
            cfg = self.cfg()
            cfg["categories"] = {"ads": {"enabled": True, "sources": ["https://a.test/1", "https://a.test/2"]},
                                 "trackers": {"enabled": True, "sources": ["https://a.test/3"]}}
            lists.cache_path("ads", "https://a.test/1").write_text("doubleclick-like.com\nbank.example.com\nx.example.net\n")
            lists.cache_path("ads", "https://a.test/2").write_text("doubleclick-like.com\n")
            lists.cache_path("trackers", "https://a.test/3").write_text("other.example.net\n")
            m = lists.Matcher(cfg)
        self.assertEqual(m.check("doubleclick-like.com"), "ads")                 # two lists agree: believed
        self.assertIsNone(m.check("bank.example.com"))                           # one list only: dropped
        self.assertEqual(m.check("x.example.net"), "ads")
        self.assertEqual(m.dropped.get("popular"), 1)

    def test_votes_can_come_from_different_categories(self):
        with mock.patch.object(lists, "popular_file", lambda: self.d / "popular.txt"):
            (self.d / "popular.txt").write_text("both.example.com\n")
            cfg = self.cfg()
            cfg["categories"] = {"ads": {"enabled": True, "sources": ["https://a.test/1"]},
                                 "trackers": {"enabled": True, "sources": ["https://a.test/3"]}}
            lists.cache_path("ads", "https://a.test/1").write_text("both.example.com\n")
            lists.cache_path("trackers", "https://a.test/3").write_text("both.example.com\n")
            self.assertEqual(lists.Matcher(cfg).check("both.example.com"), "ads")


# -------------------------------------------------------------------------------------- explain
class ExplainTests(RealMatcherCase):
    U1, U2 = "https://a.test/ads", "https://a.test/trk"

    def m(self, **kw):
        return self.matcher({"ads": [(self.U1, "! comment\n0.0.0.0 other.example.org\nads.tracker.example.net\n"
                                               "@@||ok.tracker.example.net^\n")],
                             "trackers": [(self.U2, "||tracker.example.net^\n")]}, **kw)

    def test_blocked_names_the_list_and_line(self):
        res = self.m().explain("x.ads.tracker.example.net")
        self.assertEqual((res["verdict"], res["category"], res["matched"]), ("blocked", "ads",
                                                                           "ads.tracker.example.net"))
        hit = next(s for s in res["sources"] if s["url"] == self.U1)
        self.assertEqual((hit["type"], hit["line"], hit["matched"]), ("list", 3, "ads.tracker.example.net"))
        self.assertTrue(any(s["url"] == self.U2 and s["matched"] == "tracker.example.net" for s in res["sources"]))

    def test_allowlist_explains_why_not_blocked(self):
        m = self.m()
        m.allow_domain("ads.tracker.example.net")
        res = m.explain("ads.tracker.example.net")
        self.assertEqual(res["verdict"], "allowed-by-rule")
        self.assertEqual(res["allowed_by"][0], {"type": "allowlist", "domain": "ads.tracker.example.net"})
        self.assertEqual(res["matched"], "ads.tracker.example.net")

    def test_temp_allow_is_reported_with_its_expiry(self):
        m = self.m()
        exp = tempallow.add("tracker.example.net", 10)
        res = m.explain("ads.tracker.example.net")
        self.assertEqual(res["verdict"], "allowed-by-rule")
        ta = [a for a in res["allowed_by"] if a["type"] == "temp_allow"]
        self.assertEqual((ta[0]["domain"], ta[0]["expires"]), ("tracker.example.net", int(exp)))

    def test_list_exception_wins_over_ordinary_blocks(self):
        res = self.m().explain("ok.tracker.example.net")
        self.assertEqual(res["verdict"], "allowed-by-rule")
        self.assertTrue(any(a["type"] == "list_exception" and a["domain"] == "ok.tracker.example.net"
                            for a in res["allowed_by"]))

    def test_unlisted_names_are_simply_allowed(self):
        res = self.m().explain("www.example.com")
        self.assertEqual((res["verdict"], res["sources"], res["allowed_by"]), ("allowed", [], []))

    def test_custom_block_and_builtin(self):
        (self.d / "custom.txt").write_text("mine.example.org\n")
        m = self.m()
        res = m.explain("a.mine.example.org")
        self.assertEqual((res["verdict"], res["category"]), ("blocked", "custom"))
        self.assertEqual([s["type"] for s in res["sources"]], ["custom"])
        res = m.explain("connect.facebook.net")
        self.assertEqual(res["verdict"], "allowed")        # builtin social_tracking is not in this test's categories
        m2 = self.matcher({"social_tracking": []})
        res = m2.explain("connect.facebook.net")
        self.assertEqual((res["verdict"], res["sources"][0]["type"]), ("blocked", "builtin"))

    def test_safety_dropped_entries_are_protected(self):
        m = self.matcher({"ads": [(self.U1, "download.windowsupdate.com\n")]})
        res = m.explain("download.windowsupdate.com")
        self.assertEqual(res["verdict"], "protected")
        self.assertEqual(res["sources"][0]["dropped"], "protected")
        self.assertTrue(any("safety" in n for n in res["notes"]))

    def test_services_and_device_policy(self):
        m = self.m()
        res = m.explain("www.youtube.com")
        self.assertEqual(res["verdict"], "allowed")
        self.assertEqual(res["sources"][-1]["type"], "service")
        self.assertTrue(any("not blocked" in n for n in res["notes"]))
        pol = services.DEFAULT_POLICY._replace(services=frozenset({"youtube"}))
        res = m.explain("www.youtube.com", pol)
        self.assertEqual((res["verdict"], res["category"], res["matched"]), ("blocked", "service:youtube",
                                                                           "youtube.com"))
        skip = services.DEFAULT_POLICY._replace(skip=frozenset({"ads"}))
        res = m.explain("other.example.org", skip)
        self.assertEqual(res["verdict"], "allowed-by-rule")
        self.assertEqual(res["allowed_by"][-1]["type"], "device_policy")

    def test_client_only_and_disabled_categories_are_explained(self):
        m = self.matcher({"adult": [(self.U1, "porn.example.net\n")], "ads": [(self.U2, "x.example.org\n")]},
                         client_only=("adult",), enabled={"ads": False})
        res = m.explain("porn.example.net", services.DEFAULT_POLICY)
        self.assertEqual(res["verdict"], "allowed-by-rule")
        self.assertTrue(any("only applies to devices" in n for n in res["notes"]))
        res = m.explain("x.example.org")
        self.assertEqual(res["verdict"], "allowed")
        self.assertTrue(any("switched-off category: ads" in n for n in res["notes"]))

    def test_detection_lookalike_is_a_real_verdict(self):
        res = self.m().explain(LOOKALIKE)
        self.assertEqual((res["verdict"], res["category"]), ("blocked", "lookalike"))
        self.assertEqual(res["sources"][-1]["type"], "detect")
        tempallow.add(LOOKALIKE, 5)
        self.assertNotEqual(self.m().explain(LOOKALIKE)["verdict"], "blocked")

    def test_bad_input_and_time_cap(self):
        m = self.m()
        for bad in ("", "localhost", "a..b", None):
            res = m.explain(bad)
            self.assertEqual(res["verdict"], "allowed")
            self.assertTrue(res["notes"])
        self.write("ads", self.U1, "".join("filler%d.example.org\n" % i for i in range(45000)) + "late.example.net\n")
        clock = itertools.count(0, 10)
        fake = types.SimpleNamespace(monotonic=lambda: next(clock), time=time.time)
        with mock.patch.object(lists, "time", fake):
            res = m.explain("late.example.net", max_seconds=1)
        self.assertTrue(any("scan stopped" in n for n in res["notes"]))

    def test_explain_never_mutates_the_matcher(self):
        m = self.m()
        before = (dict(m.block), set(m.hard_allow), m.generation)
        m.explain("ads.tracker.example.net")
        self.assertEqual((dict(m.block), set(m.hard_allow), m.generation), before)


# -------------------------------------------------------------------------------- MAC-based rules
MAC1, MAC2 = "aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02"


class MacRuleTests(unittest.TestCase):
    def test_normalize_client_accepts_macs(self):
        c = services.normalize_client({"name": "Phone", "macs": "AA-BB-CC-DD-EE-01, aabb.ccdd.ee02, aa:bb:cc:dd:ee:01"})
        self.assertEqual((c["ids"], c["macs"]), ([], [MAC1, MAC2]))
        c = services.normalize_client({"name": "Phone", "ids": ["192.168.1.5"]})
        self.assertNotIn("macs", c)                                              # old shape unchanged
        for bad in ({"name": "x"}, {"name": "x", "macs": ["nope"]}, {"name": "x", "macs": []}):
            with self.assertRaises(ValueError):
                services.normalize_client(bad)

    def test_rule_follows_the_device_across_a_dhcp_change(self):
        tracker = DeviceTracker()
        tracker.update([{"ip": "192.168.1.20", "mac": MAC1, "state": "reachable"}])
        cfg = {"clients": [{"name": "Kid", "macs": [MAC1], "blocked_services": ["tiktok"]}]}
        p = services.ClientPolicies(cfg, ip_for_mac=tracker.ip_for_mac, mac_for_ip=tracker.mac_for_ip, mac_ttl=0)
        self.assertEqual(p.for_client("192.168.1.20").name, "Kid")
        self.assertEqual(p.for_client("192.168.1.99").name, "")
        tracker.update([{"ip": "192.168.1.99", "mac": MAC1, "state": "reachable"}])         # new lease
        self.assertEqual(p.for_client("192.168.1.99").name, "Kid")
        self.assertIn("tiktok", p.for_client("192.168.1.99").services)

    def test_ip_rules_still_work_and_win_by_order(self):
        cfg = {"clients": [{"name": "ByIp", "ids": ["192.168.1.20"]}, {"name": "ByMac", "macs": [MAC1]}]}
        p = services.ClientPolicies(cfg, ip_for_mac=lambda m: "192.168.1.20")
        self.assertEqual(p.for_client("192.168.1.20").name, "ByIp")

    def test_lookups_are_cached_and_failures_are_survivable(self):
        calls = []
        p = services.ClientPolicies({"clients": [{"name": "K", "macs": [MAC1]}]},
                                    ip_for_mac=lambda m: calls.append(m) or "192.168.1.5", mac_ttl=60)
        for _ in range(20):
            p.for_client("192.168.1.5")
        self.assertEqual(len(calls), 1)

        def boom(m):
            raise RuntimeError("tracker down")
        p2 = services.ClientPolicies({"clients": [{"name": "K", "macs": [MAC1]}]}, ip_for_mac=boom)
        self.assertEqual(p2.for_client("192.168.1.5").name, "")
        p3 = services.ClientPolicies({"clients": [{"name": "K", "macs": [MAC1]}]})     # no tracker at all
        self.assertEqual(p3.for_client("192.168.1.5").name, "")

    def test_resolver_applies_a_mac_rule_once_devices_are_attached(self):
        cfg = load_config()
        cfg["clients"] = [{"name": "Kid", "macs": [MAC1], "blocked_services": ["tiktok"]}]
        r = FilterResolver(cfg, Stub(), QueryLog())
        r._forward = lambda req: reply_with(req)
        self.assertEqual(r.policies.for_client("192.168.1.20").name, "")               # no tracker yet
        r.devices = DeviceTracker()
        r.devices.update([{"ip": "192.168.1.20", "mac": MAC1, "state": "reachable"}])
        r.policies.mac_ttl = 0
        r.policies._mac_ip.clear()
        r.policies._ip_mac.clear()
        self.assertEqual(r.policies.for_client("192.168.1.20").name, "Kid")


# -------------------------------------------------------------------------------------- query log
class QueryLogClientTests(unittest.TestCase):
    def test_per_client_totals_blocked_and_top_category(self):
        q = QueryLog()
        for _ in range(3):
            q.add("10.0.0.1", "a.example.com", "A", "blocked", "ads")
        q.add("10.0.0.1", "b.example.com", "A", "blocked", "trackers")
        q.add("10.0.0.1", "c.example.com", "A", "allowed")
        q.add("10.0.0.2", "c.example.com", "A", "cached")
        snap = q.snapshot()
        self.assertEqual(snap["clients"]["10.0.0.1"], {"total": 5, "blocked": 4, "top_category": "ads"})
        self.assertEqual(snap["clients"]["10.0.0.2"], {"total": 1, "blocked": 0, "top_category": ""})
        self.assertEqual(q.client_stats(), snap["clients"])
        self.assertEqual(sorted(q.client_ips()), ["10.0.0.1", "10.0.0.2"])
        for key in ("uptime_s", "total", "blocked", "top_blocked", "top_clients", "by_category", "upstream"):
            self.assertIn(key, snap)                                              # old keys kept

    def test_memory_is_bounded(self):
        q = QueryLog()
        for i in range(MAX_CLIENTS * 2 + 10):
            q.add("10.%d.%d.%d" % (i // 65536, (i // 256) % 256, i % 256), "x.example.com", "A", "blocked", "ads")
        self.assertLessEqual(len(q.snapshot()["clients"]), MAX_CLIENTS)
        q2 = QueryLog()
        for i in range(500):
            q2.add("10.0.0.1", "x.example.com", "A", "blocked", "cat%d" % i)
        self.assertLessEqual(len(q2.clients["10.0.0.1"]["cats"]), 40)


# ----------------------------------------------------------------------------- devices + reports
def neigh(ip, mac):
    return {"ip": ip, "mac": mac, "state": "reachable"}


class DeviceScanTests(unittest.TestCase):
    def test_first_scan_is_a_silent_baseline_then_new_devices_raise_events(self):
        tracker, store = DeviceTracker(), EventStore()
        hooks = EventHooks(store)
        q = QueryLog()
        q.add("192.168.1.30", "x.example.com", "A", "allowed")
        new = dns_server.device_scan_once(tracker, hooks, q, read=lambda: [neigh("192.168.1.20", MAC1)])
        self.assertEqual(len(new), 2)                                             # the neighbour + the DNS client
        self.assertEqual(store.recent(), [])                                      # baseline: no alarms
        new = dns_server.device_scan_once(tracker, hooks, q, read=lambda: [neigh("192.168.1.20", MAC1),
                                                                           neigh("192.168.1.21", MAC2)])
        self.assertEqual([d["mac"] for d in new], [MAC2])
        ev = store.recent(kind="newdevice")
        self.assertEqual((len(ev), ev[0]["client"], ev[0]["domain"]), (1, "192.168.1.21", MAC2))
        dns_server.device_scan_once(tracker, hooks, q, read=lambda: [neigh("192.168.1.21", MAC2)])
        self.assertEqual(len(store.recent(kind="newdevice")), 1)                  # known devices are quiet

    def test_virtual_adapters_raise_no_event_and_do_not_use_up_the_limit(self):
        tracker, store = DeviceTracker(), EventStore()
        hooks = EventHooks(store)
        dns_server.device_scan_once(tracker, hooks, None, read=lambda: [neigh("192.168.1.20", MAC1)])
        virtual = [neigh("172.20.0.%d" % i, "00:15:5d:00:00:%02x" % i) for i in range(1, 31)]
        new = dns_server.device_scan_once(tracker, hooks, None, read=lambda: virtual + [neigh("192.168.1.21", MAC2)])
        self.assertEqual(len(new), 31)                                            # still in the inventory
        self.assertEqual([e["domain"] for e in store.recent(100, kind="newdevice")], [MAC2])

    def test_scan_never_raises(self):
        def boom():
            raise OSError("no powershell")
        self.assertEqual(dns_server.device_scan_once(DeviceTracker(), None, QueryLog(), read=boom), [])

    def test_start_device_tracker_attaches_and_scans(self):
        r, store = make()
        tracker = DeviceTracker()
        t = dns_server.start_device_tracker(r, r.qlog, tracker, interval=3600, read=lambda: [neigh("192.168.1.5", MAC1)])
        deadline = time.time() + 3
        while not tracker.devices() and time.time() < deadline:
            time.sleep(0.02)
        self.assertIs(r.devices, tracker)
        self.assertEqual(tracker.devices()[0]["mac"], MAC1)
        self.assertTrue(t.daemon)


class ReportTests(unittest.TestCase):
    def setUp(self):
        self.d = tmpdir(self)
        p = mock.patch.object(fetch, "MANIFEST", self.d / "manifest.json")
        p.start()
        self.addCleanup(p.stop)

    class Hist:
        def last(self, n):
            return [{"day": (datetime.date.today() - datetime.timedelta(days=i)).isoformat(), "total": 1000,
                     "blocked": 250} for i in range(min(n, 6), 0, -1)]

    def pieces(self):
        r, store = make(matcher=Stub(blocked={"evil.example.net": "threats"}))
        for _ in range(4):
            ask(r, "evil.example.net")
        ask(r, "www.example.org")
        r.flush_events()
        r.devices = DeviceTracker()
        r.devices.update([neigh("192.168.1.20", MAC1)])
        r.devices.set_label(MAC1, "Living room TV")
        return r

    def test_generate_report_uses_events_devices_and_per_client_counts(self):
        r = self.pieces()
        text = dns_server.generate_report(r, r.matcher, r.qlog, self.Hist(), days=7)
        self.assertTrue(text.startswith("# "))
        self.assertIn("evil.example.net", text)
        self.assertIn("Living room TV", text)
        self.assertIn("Security events", text)

    def test_generate_report_tolerates_missing_parts(self):
        text = dns_server.generate_report(None, None, None, None, days=7)
        self.assertIsInstance(text, str)
        self.assertTrue(text.strip())

    def test_weekly_report_is_written_when_due_and_pruned(self):
        r = self.pieces()
        out = self.d / "reports"
        now = time.time()
        p = dns_server.write_weekly_report(r, r.matcher, r.qlog, self.Hist(), keep=2, now=now, directory=out)
        self.assertEqual(p.name, "netblock-%s.md" % datetime.date.fromtimestamp(now).isoformat())
        self.assertTrue(p.read_text(encoding="utf-8").startswith("# "))
        self.assertIsNone(dns_server.write_weekly_report(r, r.matcher, r.qlog, self.Hist(), now=now + 3 * 86400,
                                                         directory=out))              # not due yet
        for i, day in enumerate(("2026-01-01", "2026-01-08", "2026-01-15")):
            (out / ("netblock-%s.md" % day)).write_text("old")
        p2 = dns_server.write_weekly_report(r, r.matcher, r.qlog, self.Hist(), keep=2, now=now + 30 * 86400,
                                            directory=out, force=True)
        self.assertTrue(p2.exists())
        self.assertEqual(len(list(out.glob("netblock-*.md"))), 2)                       # newest two only

    def test_report_failure_is_logged_not_raised(self):
        with mock.patch.object(dns_server, "generate_report", side_effect=RuntimeError("boom")), \
                self.assertLogs("netblock.dns", "ERROR"):
            self.assertIsNone(dns_server.write_weekly_report(None, None, None, None, directory=self.d / "r",
                                                             force=True))

    def test_report_thread_respects_the_weekly_switch(self):
        cfg = {"report": {"weekly": False, "keep": 3}}
        self.assertIsNone(dns_server.start_report_thread(None, None, None, None, cfg))
        t = dns_server.start_report_thread(None, None, None, None, {"report": {"weekly": True}}, first_delay=3600)
        self.assertTrue(t.daemon)


class StatePathTests(unittest.TestCase):
    def test_state_files_can_be_redirected(self):
        d = tmpdir(self)
        env = {"NETBLOCK_EVENTS_FILE": str(d / "e.jsonl"), "NETBLOCK_DEVICES_FILE": str(d / "d.json"),
               "NETBLOCK_REPORT_DIR": str(d / "rep")}
        with mock.patch.dict(os.environ, env):
            self.assertEqual((dns_server.events_file(), dns_server.devices_file(), dns_server.report_dir()),
                             (d / "e.jsonl", d / "d.json", d / "rep"))
            s = dns_server.build_event_store({"events": {"enabled": True}})
        self.assertEqual(s.path, d / "e.jsonl")
        self.assertEqual(dns_server.events_file(), dns_server.DATA_DIR / "events.jsonl")


class EventStoreBuildTests(unittest.TestCase):
    def test_build_event_store_honours_config(self):
        d = tmpdir(self)
        with mock.patch.object(dns_server, "DATA_DIR", d):
            self.assertIsNone(dns_server.build_event_store({"events": {"enabled": False}}))
            s = dns_server.build_event_store({"events": {"enabled": True, "max_events": 777, "keep_days": 3,
                                                          "store_domains": False}})
        self.assertEqual((s.max_events, s.keep_days, s.store_domains), (777, 3.0, False))
        self.assertEqual(s.path, d / "events.jsonl")


if __name__ == "__main__":
    unittest.main()
