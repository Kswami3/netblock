"""Tests for the features that go beyond AdAway / AdGuard Home / Shadowrocket rules:
blocked-services catalogue, per-client policies, client-only categories, safe search,
dashboard runtime settings and the fail-open PAC server.
"""
import http.client
import json
import os
import pathlib
import re
import sys
import tempfile
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from dnslib import A, DNSRecord, QTYPE, RCODE, RR  # noqa: E402

import os as _os, sys as _sys  # noqa: E401
_sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  (temp NETBLOCK_USER_DIR: tests never touch the real data/user files)
from netblock import config, dashboard, pac, safety, services  # noqa: E402
from netblock.config import load_config  # noqa: E402
from netblock.dns_server import FilterResolver  # noqa: E402
from netblock.lists import Matcher  # noqa: E402
from netblock.querylog import QueryLog  # noqa: E402
sys.path.insert(0, str(ROOT / "tests"))
from test_hardening import _Handler, free_port  # noqa: E402


def make_matcher(block=None, **cfg_over):
    m = Matcher.__new__(Matcher)
    m.cfg = load_config()
    m.cfg.update(cfg_over)
    m.block = block or {}
    m.hard_allow, m.soft_allow = set(), set()
    m.client_only = frozenset({"adult"})
    m.settings = {"categories": {}, "services": {}}
    return m


class CatalogueTests(unittest.TestCase):
    def test_domains_are_wellformed_and_not_os_critical(self):
        dom = re.compile(r"^[a-z0-9-]+(\.[a-z0-9-]+)+$")
        for sid, doms in services.SERVICE_DOMAINS.items():
            self.assertTrue(doms, sid)
            for d in doms:
                self.assertRegex(d, dom)
                self.assertIsNone(safety.unsafe_reason_os(d), "%s must never block OS essentials" % d)

    def test_no_domain_belongs_to_two_services(self):
        seen = {}
        for sid, doms in services.SERVICE_DOMAINS.items():
            for d in doms:
                self.assertNotIn(d, seen, "%s in %s and %s" % (d, sid, seen.get(d)))
                seen[d] = sid


class PolicyTests(unittest.TestCase):
    CFG = {"blocked_services": [], "safe_search": False, "clients": [
        {"name": "Kids", "ids": ["192.168.1.50", "192.168.2.0/28"], "blocked_services": ["tiktok", "nonsense"],
         "categories_on": ["adult"], "safe_search": True},
        {"name": "Debug", "ids": ["192.168.1.9"], "filtering": False},
        {"name": "broken", "ids": ["not-an-ip"]}]}

    def test_first_match_wins_and_unknown_services_are_ignored(self):
        p = services.ClientPolicies(self.CFG)
        k = p.for_client("192.168.1.50")
        self.assertEqual((k.name, k.services, k.extra, k.safe_search), ("Kids", {"tiktok"}, {"adult"}, True))
        self.assertEqual(p.for_client("192.168.2.5").name, "Kids")          # CIDR
        self.assertFalse(p.for_client("192.168.1.9").filtering)
        other = p.for_client("192.168.1.77")
        self.assertEqual((other.name, other.services, other.safe_search, other.filtering), ("", frozenset(), False, True))

    def test_global_services_apply_to_everyone_and_clients_add(self):
        p = services.ClientPolicies(self.CFG, lambda: {"roblox"})
        self.assertEqual(p.for_client("192.168.1.77").services, {"roblox"})
        self.assertEqual(p.for_client("192.168.1.50").services, {"roblox", "tiktok"})

    def test_ipv4_mapped_ipv6_client(self):
        self.assertEqual(services.ClientPolicies(self.CFG).for_client("::ffff:192.168.1.50").name, "Kids")

    def test_garbage_client_address(self):
        self.assertTrue(services.ClientPolicies(self.CFG).for_client("garbage").filtering)


class MatcherPolicyTests(unittest.TestCase):
    def setUp(self):
        self.m = make_matcher({"ads.example.com": "ads", "porn.example.net": "adult", "both.example.org": "ads"})
        self.pol = services.ClientPolicies(PolicyTests.CFG)

    def test_service_blocked_only_for_clients_that_have_it(self):
        kid, anyone = self.pol.for_client("192.168.1.50"), self.pol.for_client("192.168.1.77")
        self.assertEqual(self.m.check("v16.tiktok.com", kid), "service:tiktok")
        self.assertIsNone(self.m.check("v16.tiktok.com", anyone))
        self.assertIsNone(self.m.check("v16.tiktok.com"))

    def test_client_only_category(self):
        kid, anyone = self.pol.for_client("192.168.1.50"), self.pol.for_client("192.168.1.77")
        self.assertEqual(self.m.check("porn.example.net", kid), "adult")
        self.assertIsNone(self.m.check("porn.example.net", anyone))
        self.assertEqual(self.m.check("ads.example.com", anyone), "ads")

    def test_disabled_category_per_client(self):
        pol = services.ClientPolicies({"clients": [{"ids": ["10.0.0.1"], "disabled_categories": ["ads"]}]})
        self.assertIsNone(self.m.check("ads.example.com", pol.for_client("10.0.0.1")))
        self.assertEqual(self.m.check("ads.example.com", pol.for_client("10.0.0.2")), "ads")

    def test_allowlist_beats_service_block(self):
        self.m.hard_allow = {"api.tiktok.com"}
        kid = self.pol.for_client("192.168.1.50")
        self.assertIsNone(self.m.check("api.tiktok.com", kid))
        self.assertEqual(self.m.check("www.tiktok.com", kid), "service:tiktok")

    def test_runtime_settings_toggle_services_and_categories(self):
        self.m.cfg["blocked_services"] = ["roblox"]
        self.assertEqual(self.m.active_services(), {"roblox"})
        self.m.settings = {"categories": {"ads": False}, "services": {"roblox": False, "steam": True, "bogus": True}}
        self.assertEqual(self.m.active_services(), {"steam"})
        self.assertFalse(self.m.category_enabled("ads"))
        self.assertTrue(self.m.category_enabled("trackers"))


class _StubMatcher:
    def __init__(self):
        self.svc = frozenset()

    def active_services(self):
        return self.svc

    def check(self, name, policy=None):
        return self.m.check(name, policy)


def resolver_with(clients, matcher=None, **cfg_over):
    cfg = load_config()
    cfg["clients"] = clients
    cfg.update(cfg_over)
    stub = _StubMatcher()
    stub.m = matcher or make_matcher({"ads.example.com": "ads"})
    return FilterResolver(cfg, stub, QueryLog()), stub


class ResolverIntegration(unittest.TestCase):
    def ask(self, r, name, qtype="A", client="192.168.1.50"):
        return r.resolve(DNSRecord.question(name, qtype), _Handler(client))

    def test_service_block_answers_null_ip_for_that_client_only(self):
        r, _ = resolver_with(PolicyTests.CFG["clients"])
        self.assertEqual([str(x.rdata) for x in self.ask(r, "www.tiktok.com").rr], ["0.0.0.0"])
        r.forward_called = []
        r._forward = lambda req: (r.forward_called.append(1), None)[1]
        self.ask(r, "www.tiktok.com", client="192.168.1.77")
        self.assertTrue(r.forward_called, "other clients must still be resolved normally")

    def test_filtering_off_client_is_never_blocked(self):
        r, _ = resolver_with(PolicyTests.CFG["clients"])
        r._forward = lambda req: None
        rep = self.ask(r, "ads.example.com", client="192.168.1.9")
        self.assertEqual(rep.header.rcode, RCODE.SERVFAIL)          # went upstream (stubbed to fail), not blocked

    def test_safe_search_returns_target_addresses_under_original_name(self):
        r, _ = resolver_with(PolicyTests.CFG["clients"])
        asked = []

        def fake(req):
            asked.append(str(req.q.qname))
            rep = req.reply()
            rep.add_answer(RR(req.q.qname, QTYPE.A, rdata=A("216.239.38.120"), ttl=9999))
            return rep
        r._forward = fake
        rep = self.ask(r, "www.google.com")
        self.assertEqual(asked, ["forcesafesearch.google.com."])
        self.assertEqual([(str(x.rname), str(x.rdata), x.ttl) for x in rep.rr],
                         [("www.google.com.", "216.239.38.120", 300)])
        self.assertEqual(self.ask(r, "www.google.com", "HTTPS").rr, [])      # NODATA, no leak
        asked.clear()
        self.ask(r, "www.google.com", client="192.168.1.77")                  # no safe search for other clients
        self.assertEqual(asked, ["www.google.com."])

    def test_safe_search_targets(self):
        t = services.safe_search_target
        self.assertEqual(t("www.google.co.uk"), "forcesafesearch.google.com")
        self.assertEqual(t("www.bing.com"), "strict.bing.com")
        self.assertEqual(t("duckduckgo.com"), "safe.duckduckgo.com")
        self.assertEqual(t("www.youtube.com"), "restrictmoderate.youtube.com")
        self.assertIsNone(t("mail.google.com"))
        self.assertIsNone(t("www.google.evil.example.com"))


EMPTY = {"categories": {}, "services": {}, "clients": [], "upstream": None, "safe_search": None}


class SettingsPersistence(unittest.TestCase):
    def test_roundtrip_and_corruption(self):
        d = pathlib.Path(tempfile.mkdtemp())
        p = d / "settings.json"
        self.assertEqual(config.load_settings(p), EMPTY)
        config.save_settings({"categories": {"ads": False}, "services": {"tiktok": True}}, p)
        self.assertEqual(config.load_settings(p)["services"], {"tiktok": True})
        p.write_text("{not json", encoding="utf-8")
        self.assertEqual(config.load_settings(p), EMPTY)
        p.write_text("[1,2,3]", encoding="utf-8")
        self.assertEqual(config.load_settings(p), EMPTY)


class DashboardSettingsApi(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = pathlib.Path(tempfile.mkdtemp())
        os.environ["NETBLOCK_SETTINGS"] = str(cls.tmp / "settings.json")
        cls.port = free_port()
        cfg = load_config()
        cfg["dashboard"].update(port=cls.port, host="127.0.0.1", token="")
        cls.reloads = []
        m = make_matcher({})
        m.counts = {}
        m.reload = lambda: cls.reloads.append(1)
        cls.matcher = m
        cls.srv = dashboard.start_dashboard(cfg, m, types.SimpleNamespace(paused_until=0.0), QueryLog())

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()
        os.environ.pop("NETBLOCK_SETTINGS", None)

    def call(self, method, path, body=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        h = {"X-Netblock": "1", "Host": "localhost:%d" % self.port}
        data = None
        if body is not None:
            data, h["Content-Type"] = json.dumps(body), "application/json"
        c.request(method, path, data, h)
        r = c.getresponse()
        return r.status, json.loads(r.read())

    def test_get_lists_services_and_categories(self):
        st, d = self.call("GET", "/api/settings")
        self.assertEqual(st, 200)
        self.assertIn("tiktok", [s["id"] for s in d["services"]])
        self.assertIn("adult", [c["id"] for c in d["categories"]])

    def test_toggle_persists_and_triggers_reload(self):
        n = len(self.reloads)
        st, _ = self.call("POST", "/api/settings", {"service": "roblox", "on": True})
        self.assertEqual(st, 200)
        self.assertEqual(config.load_settings()["services"], {"roblox": True})
        self.call("POST", "/api/settings", {"category": "trackers", "on": False})
        self.assertEqual(config.load_settings()["categories"], {"trackers": False})
        self.assertGreater(len(self.reloads), n)

    def test_rejects_bad_input(self):
        self.assertEqual(self.call("POST", "/api/settings", {"service": "../../etc", "on": True})[0], 400)
        self.assertEqual(self.call("POST", "/api/settings", {"service": "tiktok", "on": "yes"})[0], 400)
        self.assertEqual(self.call("POST", "/api/settings", {"category": "nope", "on": True})[0], 400)


class PacTests(unittest.TestCase):
    def test_pac_text(self):
        t = pac.build_pac("192.168.1.10", 8080, ["paypal.com", "bank"])
        self.assertIn('"PROXY 192.168.1.10:8080; DIRECT"', t)
        self.assertIn('["bank", "paypal.com"]', t)
        self.assertNotIn("DIRECT\"; DIRECT", t)
        self.assertIn('"PROXY 192.168.1.10:8080"', pac.build_pac("192.168.1.10", 8080, fail_open=False))

    def test_rejects_hostile_host_and_filters_bypass_entries(self):
        with self.assertRaises(ValueError):
            pac.build_pac('x"; alert(1); "', 8080)
        t = pac.build_pac("10.0.0.2", 8080, ['evil"];alert(1);//', "ok.com"])
        self.assertNotIn("alert", t)
        self.assertIn("ok.com", t)

    def test_server_serves_only_the_pac(self):
        port = free_port()
        cfg = load_config()
        cfg["pac"].update(port=port, host="127.0.0.1", advertise_host="192.168.1.10")
        srv = pac.start_pac_server(cfg)
        try:
            def get(path, method="GET"):
                c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                c.request(method, path)
                r = c.getresponse()
                return r.status, r.getheader("Content-Type"), r.read()
            st, ct, body = get("/proxy.pac")
            self.assertEqual((st, ct), (200, "application/x-ns-proxy-autoconfig"))
            self.assertIn(b"PROXY 192.168.1.10:8080; DIRECT", body)
            self.assertEqual(get("/wpad.dat")[0], 200)
            self.assertEqual(get("/proxy.pac", "HEAD")[2], b"")
            self.assertEqual(get("/etc/passwd")[0], 404)
            self.assertEqual(get("/")[0], 404)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_disabled_pac_starts_nothing(self):
        cfg = load_config()
        cfg["pac"]["enabled"] = False
        self.assertIsNone(pac.start_pac_server(cfg))


if __name__ == "__main__":
    unittest.main()
