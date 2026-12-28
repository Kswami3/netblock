"""Fixes for the independent Wave-2 DNS / detection review. Every test here fails on the code that was reviewed
(HEAD 15f7dbd) and passes now: dual-stack device identity, MAC-rule leakage after DHCP reuse, Japanese / Chinese
names mistaken for phishing, popularity guard exemptions, privacy mode (salted hashes, scrubbed details, reports),
runtime retention, tunnel-detector precision, device-scan hygiene and the smaller lows. No network, no real
ports, nothing outside temp dirs."""
import datetime
import io
import itertools
import json
import os
import pathlib
import random
import sys
import threading
import time
import types
import unittest
import zipfile
import zlib
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))
os.environ.setdefault("NETBLOCK_ONLINE", "0")

import _isolate  # noqa: E402,F401
from netblock import detect, devices, dns_server, events, fetch, lists, report, safety, services  # noqa: E402
from netblock import tempallow  # noqa: E402
from netblock.config import DEFAULTS, load_config, validate_config  # noqa: E402
from netblock.devices import DeviceTracker  # noqa: E402
from netblock.events import EventHooks, EventStore  # noqa: E402
from netblock.history import History  # noqa: E402
from netblock.querylog import QueryLog  # noqa: E402
from test_w2b_dns import (LOOKALIKE, MAC1, MAC2, RealMatcherCase, Stub, ask, ips, last_verdict, make,  # noqa: E402
                          neigh, reply_with, tmpdir)

IP4 = "192.168.1.10"
IP6 = "fe80::1c2d:3e4f:5a6b:7c8d"


def nb(ip, mac):
    return {"ip": ip, "mac": mac, "state": "reachable"}


# ---------------------------------------------------------------------------------------------- H1 / H2
class DualStackAndReuseTests(unittest.TestCase):
    def test_ipv4_client_is_not_split_off_when_the_v6_row_comes_last(self):
        t = DeviceTracker()
        t.update([nb(IP4, MAC1), nb(IP6, MAC1)], seen_clients=[IP4])
        again = t.update([nb(IP4, MAC1), nb(IP6, MAC1)], seen_clients=[IP4, IP6])
        self.assertEqual(again, [])                                   # no 'new device' every scan
        self.assertEqual([d["id"] for d in t.devices()], [MAC1])      # no spurious 'ip:192.168.1.10' device
        self.assertEqual(t.mac_for_ip(IP4), MAC1)                     # so a MAC rule still matches the v4 client

    def test_dns_only_client_with_a_known_address_refreshes_instead_of_forking(self):
        t = DeviceTracker()
        t.update([nb(IP4, MAC1), nb(IP6, MAC1)])
        t.update([], seen_clients=[IP4])
        self.assertEqual(len(t.devices()), 1)
        self.assertEqual(t.device_for_client(IP4)["id"], MAC1)

    def test_last_ip_is_kept_per_address_family(self):
        t = DeviceTracker()
        t.update([nb(IP4, MAC1), nb(IP6, MAC1)])
        d = t.devices()[0]
        self.assertEqual((d["last_ip4"], d["last_ip6"]), (IP4, IP6))

    def test_new_owner_takes_the_address_and_the_old_owner_loses_it(self):
        t = DeviceTracker()
        t.update([nb("192.168.1.50", MAC1)])
        t.update([nb("192.168.1.50", MAC2)])
        by = {d["id"]: d for d in t.devices()}
        self.assertNotIn("192.168.1.50", by[MAC1]["ips"])
        self.assertEqual(by[MAC1]["last_ip"], "")
        self.assertIsNone(t.ip_for_mac(MAC1))
        self.assertEqual(t.mac_for_ip("192.168.1.50"), MAC2)

    def test_mac_rule_does_not_leak_to_the_next_holder_of_the_address(self):
        t = DeviceTracker()
        cfg = {"clients": [{"name": "Kid", "macs": [MAC1], "blocked_services": ["tiktok"]}]}
        pol = services.ClientPolicies(cfg, ip_for_mac=t.ip_for_mac, mac_for_ip=t.mac_for_ip, mac_ttl=0)
        t.update([nb("192.168.1.50", MAC1)])
        self.assertIn("tiktok", pol.for_client("192.168.1.50").services)            # the kid's own device
        t.update([nb("192.168.1.50", MAC2)])                                          # DHCP gave the address away
        self.assertNotIn("tiktok", pol.for_client("192.168.1.50").services)

    def test_policy_trusts_only_the_inventory_answer_for_an_address(self):
        cfg = {"clients": [{"name": "Kid", "macs": [MAC1], "blocked_services": ["tiktok"]}]}
        # the inventory says MAC2 uses .50, while a stale 'where is MAC1' answer still says .50
        pol = services.ClientPolicies(cfg, ip_for_mac=lambda m: "192.168.1.50", mac_for_ip=lambda ip: MAC2, mac_ttl=0)
        self.assertNotIn("tiktok", pol.for_client("192.168.1.50").services)
        # when the inventory does not know the address at all, the fallback still works
        pol = services.ClientPolicies(cfg, ip_for_mac=lambda m: "192.168.1.50", mac_for_ip=lambda ip: None, mac_ttl=0)
        self.assertIn("tiktok", pol.for_client("192.168.1.50").services)


# ---------------------------------------------------------------------------------------------- M4 / M5
class TrackerLockAndHygieneTests(unittest.TestCase):
    def test_slow_reverse_lookup_does_not_block_the_resolver_thread_accessors(self):
        started, release = threading.Event(), threading.Event()

        def slow(ip):
            started.set()
            release.wait(1.5)
            return "host.lan"
        t = DeviceTracker(resolver=slow, resolve_budget=3.0)
        worker = threading.Thread(target=t.update, args=([nb(IP4, MAC1)],), daemon=True)
        worker.start()
        self.assertTrue(started.wait(3))
        got = []
        probe = threading.Thread(target=lambda: got.append((t.mac_for_ip(IP4), t.ip_for_mac(MAC1),
                                                           t.device_for_client(IP4))), daemon=True)
        probe.start()
        probe.join(0.4)
        blocked = probe.is_alive()
        release.set()
        worker.join(5)
        probe.join(5)
        self.assertFalse(blocked, "accessors waited for the reverse lookup")
        self.assertEqual(got[0][:2], (MAC1, IP4))
        self.assertEqual(t.devices()[0]["hostname"], "host.lan")                      # the name still lands afterwards

    def test_loopback_zoned_and_mapped_addresses_are_normalised(self):
        t = DeviceTracker()
        t.update([], seen_clients=["127.0.0.1", "::1", "fe80::1%12", "::ffff:192.168.1.9", "192.168.1.9", "junk"])
        ids = sorted(d["id"] for d in t.devices())
        self.assertEqual(ids, ["ip:192.168.1.9", "ip:fe80::1"])

    def test_a_dot_255_host_is_not_dropped_but_a_broadcast_row_is(self):
        self.assertIsNotNone(devices._usable("10.0.1.255", "aa:bb:cc:00:00:07", "reachable"))      # valid on a /23
        self.assertIsNone(devices._usable("10.0.0.255", "ff:ff:ff:ff:ff:ff", "permanent"))
        self.assertEqual(devices.parse_arp_a("  10.0.1.255  aa-bb-cc-00-00-07  dynamic\n")[0]["ip"], "10.0.1.255")

    def test_devices_unseen_for_the_retention_period_are_forgotten(self):
        clock = [1000.0]
        t = DeviceTracker(now=lambda: clock[0], retention_days=30)
        t.update([nb(IP4, MAC1)])
        clock[0] += 40 * 86400
        t.update([nb("192.168.1.11", MAC2)])
        self.assertEqual([d["id"] for d in t.devices()], [MAC2])
        self.assertIsNone(t.mac_for_ip(IP4))

    def test_refused_sources_never_become_clients_or_devices(self):
        q = QueryLog()
        q.add("203.0.113.5", "x.example", "A", "refused")
        self.assertEqual((q.client_ips(), q.refused, q.total), ([], 1, 1))
        self.assertNotIn("203.0.113.5", q.snapshot()["clients"])
        q.add("192.168.1.2", "x.example", "A", "allowed")
        self.assertEqual(q.client_ips(), ["192.168.1.2"])
        t, hooks = DeviceTracker(), EventHooks(EventStore())
        dns_server.device_scan_once(t, hooks, q, read=lambda: [])
        self.assertEqual([d["id"] for d in t.devices()], ["ip:192.168.1.2"])

    def test_a_burst_of_new_devices_raises_a_bounded_number_of_events(self):
        store = EventStore()
        hooks, t = EventHooks(store), DeviceTracker()
        dns_server.device_scan_once(t, hooks, None, read=lambda: [neigh("192.168.1.2", MAC1)])     # baseline scan
        burst = [neigh("10.9.%d.%d" % (i // 200, i % 200 + 1), "aa:bb:cc:00:%02x:%02x" % (i // 256, i % 256))
                 for i in range(60)]
        new = dns_server.device_scan_once(t, hooks, None, read=lambda: burst)
        self.assertEqual(len(new), 60)
        evs = store.recent(1000, kind="newdevice")
        self.assertLessEqual(len(evs), dns_server.MAX_NEWDEVICE_EVENTS + 1)
        self.assertTrue(any("more new devices" in e["detail"] for e in evs))

    def test_the_neighbour_table_is_not_re_read_within_30_seconds(self):
        calls = []

        def fake_run(argv, timeout=8):
            calls.append(argv)
            return "192.168.1.1 dev eth0 lladdr aa:bb:cc:dd:ee:01 REACHABLE\n"
        devices._NEIGH_CACHE.update(at=0.0, value=[])
        self.addCleanup(devices._NEIGH_CACHE.update, at=0.0, value=[])
        with mock.patch.object(devices, "_run", fake_run):
            first = devices.read_neighbors(platform="linux")
            second = devices.read_neighbors(platform="linux")
            injected = devices.read_neighbors(runner=lambda argv: "", platform="linux")
        self.assertEqual((len(calls), first, second), (1, second, first))
        self.assertEqual(injected, [])                                   # an injected runner is never cached

    def test_persistence_roundtrip_keeps_per_family_fields(self):
        d = tmpdir(self)
        path = str(d / "devices.json")
        DeviceTracker(path).update([nb(IP4, MAC1), nb(IP6, MAC1)])
        t2 = DeviceTracker(path)
        dev = t2.devices()[0]
        self.assertEqual((dev["last_ip4"], dev["last_ip6"]), (IP4, IP6))
        self.assertEqual(t2.mac_for_ip(IP4), MAC1)


# ---------------------------------------------------------------------------------------------- H3
JAPANESE_CHINESE = ["ラーメン.jp", "コーヒー.jp", "スーパー.jp", "ゲーム.jp", "tmall天猫.cn", "qq空间.cn", "iphone手机.cn"]


class ScriptHandlingTests(unittest.TestCase):
    def test_real_japanese_and_chinese_names_are_not_flagged(self):
        for host in JAPANESE_CHINESE:
            ace = host.encode("idna").decode()
            self.assertIsNone(detect.homograph_reason(ace), host)

    def test_real_attacks_are_still_flagged(self):
        mixed = "exаmple.com".encode("idna").decode()                  # Latin + one Cyrillic 'a'
        self.assertTrue(detect.is_mixed_script_reason(detect.homograph_reason(mixed)))
        greek = "ρaypal.com".encode("idna").decode()                   # Greek rho for the p of paypal
        self.assertIn("paypal", detect.homograph_reason(greek))
        self.assertFalse(detect.is_mixed_script_reason(detect.homograph_reason(greek)))
        self.assertIsNotNone(detect.homograph_reason(LOOKALIKE))
        self.assertIsNotNone(detect.homograph_reason("браtе.com".encode("idna").decode()))

    def test_classification_and_modes_are_shared(self):
        mixed = "exаmple.com".encode("idna").decode()
        kind, mode, _why = detect.classify_homograph(mixed, {})
        self.assertEqual((kind, mode), ("mixed_script", "log"))
        kind, mode, _why = detect.classify_homograph(LOOKALIKE, {})
        self.assertEqual((kind, mode), ("lookalike", "block"))
        self.assertEqual(detect.classify_homograph(LOOKALIKE, {"enabled": False})[1], "off")
        self.assertIsNone(detect.classify_homograph("www.example.com", {}))


class ResolverDetectionTests(unittest.TestCase):
    MIXED = "exаmple.com".encode("idna").decode()

    def test_mixed_script_is_medium_when_logged_and_high_when_blocking(self):
        r, store = make()
        self.assertEqual(ips(ask(r, self.MIXED)), ["9.9.9.9"])
        self.assertTrue(r.flush_events())
        ev = store.recent(kind="mixed_script")
        self.assertEqual((len(ev), ev[0]["severity"]), (1, "medium"))
        self.assertEqual(store.recent(kind="lookalike"), [])
        r2, store2 = make({"mixed_script": "block"})
        self.assertEqual(ips(ask(r2, self.MIXED)), ["0.0.0.0"])
        self.assertEqual(last_verdict(r2), ("blocked", "mixed_script"))
        r2.flush_events()
        self.assertEqual(store2.recent(kind="mixed_script")[0]["severity"], "high")

    def test_brand_lookalike_stays_high(self):
        r, store = make()
        ask(r, LOOKALIKE)
        r.flush_events()
        self.assertEqual(store.recent(kind="lookalike")[0]["severity"], "high")

    def test_weak_signal_events_are_throttled_per_device_and_name(self):
        r, store = make({"lookalike": "log"})
        for _ in range(6):
            ask(r, LOOKALIKE)
        r.flush_events()
        ev = store.recent(kind="lookalike")
        self.assertEqual((len(ev), ev[0]["count"]), (1, 1))                  # not 6 coalesced hits
        ask(r, LOOKALIKE, client="192.168.1.99")                              # another device still reports it
        r.flush_events()
        self.assertEqual(len(store.recent(kind="lookalike")), 2)

    def test_mode_values_are_case_insensitive(self):
        r, _ = make({"lookalike": "BLOCK "})
        self.assertEqual(ips(ask(r, LOOKALIKE)), ["0.0.0.0"])

    def test_an_unknown_mode_falls_back_to_the_default_not_to_off(self):
        value = "blok-%d" % random.randrange(10 ** 9)
        with self.assertLogs("netblock.detect", "WARNING"):
            r, _ = make({"lookalike": value})
            self.assertEqual(ips(ask(r, LOOKALIKE)), ["0.0.0.0"])           # the default for lookalike is block
        self.assertEqual(detect.detection_mode({"dga": 5}, "dga"), "log")

    def test_tunnel_events_are_medium_when_logged_high_when_blocking(self):
        def flood(r):
            rnd = random.Random(7)
            for _ in range(60):
                lab = "".join(rnd.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(40))
                ask(r, lab + ".t.evil.com")
        r, store = make()
        flood(r)
        r.flush_events()
        self.assertEqual(store.recent(kind="tunnel")[0]["severity"], "medium")
        r2, store2 = make({"tunnel": "block"})
        flood(r2)
        r2.flush_events()
        self.assertEqual(store2.recent(kind="tunnel")[0]["severity"], "high")


class ExplainMirrorsResolverTests(RealMatcherCase):
    def test_script_mix_is_not_reported_as_a_lookalike_block(self):
        m = self.matcher({"ads": [("https://a.test/1", "x.example.org\n")]})
        mixed = "exаmple.com".encode("idna").decode()
        res = m.explain(mixed)
        self.assertNotEqual(res["verdict"], "blocked")                        # mixed_script is 'log' by default
        hit = [s for s in res["sources"] if s["type"] == "detect"]
        self.assertEqual([(s["name"], s["mode"]) for s in hit], [("mixed_script", "log")])
        r, _ = make(matcher=m)
        self.assertEqual(ips(ask(r, mixed)), ["9.9.9.9"])                     # the resolver agrees

    def test_brand_lookalike_is_blocked_by_both(self):
        m = self.matcher({"ads": [("https://a.test/1", "x.example.org\n")]})
        res = m.explain(LOOKALIKE)
        self.assertEqual((res["verdict"], res["category"]), ("blocked", "lookalike"))
        self.assertEqual(res["sources"][-1]["name"], "lookalike")

    def test_mode_normalisation_applies_to_explain_too(self):
        m = self.matcher({"ads": [("https://a.test/1", "x.example.org\n")]})
        m.cfg["detection"]["lookalike"] = "Block"
        self.assertEqual(m.explain(LOOKALIKE)["verdict"], "blocked")
        m.cfg["detection"]["lookalike"] = "LOG"
        self.assertNotEqual(m.explain(LOOKALIKE)["verdict"], "blocked")


# ---------------------------------------------------------------------------------------------- M7
class TunnelPrecisionTests(unittest.TestCase):
    WORDS = ("river stone lantern copper maple harbor quartz meadow falcon timber velvet orchid summit canyon "
             "ember glacier willow saffron breeze thunder walnut compass lagoon prairie anchor beacon cobalt "
             "dolphin eclipse fjord granite horizon island jasmine kettle lotus marble nectar oasis pebble").split()

    def names(self, suffix, n=60, seed=5):
        rng = random.Random(seed)
        return ["%s.%s" % ("-".join(rng.sample(self.WORDS, 3)), suffix) for _ in range(n)]

    def test_readable_tenants_of_a_hosting_platform_are_not_one_domain(self):
        d = detect.TunnelDetector()
        names = self.names("github.io")
        self.assertGreater(min(detect.shannon_entropy(n.split(".")[0]) for n in names), 3.0)    # old bar: 3.0
        hits = [d.observe("10.0.0.5", n, "A", now=100 + i * 0.1) for i, n in enumerate(names)]
        self.assertFalse(any(hits))
        self.assertEqual(detect.split_domain("a.alice.github.io", multi_tenant=True)[1], "alice.github.io")
        self.assertEqual(detect.split_domain("a.alice.github.io")[1], "github.io")

    def test_readable_names_under_one_ordinary_domain_do_not_trigger(self):
        d = detect.TunnelDetector()
        hits = [d.observe("c", n, "A", now=1 + i * 0.1) for i, n in enumerate(self.names("example.com"))]
        self.assertFalse(any(hits))

    def test_a_long_readable_slug_is_not_a_tunnel(self):
        d = detect.TunnelDetector()
        slug = "best-cheap-family-hotels-in-new-york-city-with-pool-and-spa-near-times-square"
        self.assertIsNone(d.observe("c", slug + ".example.com", "A", now=1))
        self.assertFalse(detect.label_suspicion(slug))

    def test_encoded_labels_are_recognised(self):
        rng = random.Random(3)
        base32 = "".join(rng.choice("abcdefghijklmnopqrstuvwxyz234567") for _ in range(50))
        hexl = "".join(rng.choice("0123456789abcdef") for _ in range(40))
        self.assertTrue(detect.label_suspicion(base32))
        self.assertTrue(detect.label_suspicion(hexl))
        d = detect.TunnelDetector()
        self.assertIn("encoded", d.observe("c", base32 + ".evil.net", "A", now=1))

    def test_google_video_infrastructure_names_are_ignored(self):
        d = detect.TunnelDetector()
        names = ["r%d---sn-%s.gvt1.com" % (i, "".join(random.Random(i).choice("abcdefghijklmnopqrstuvwxyz0123456789")
                                                      for _ in range(8))) for i in range(80)]
        self.assertFalse(any(d.observe("c", n, "A", now=1 + i * 0.1) for i, n in enumerate(names)))

    def test_hot_path_cost_is_small(self):
        d = detect.TunnelDetector()
        rng = random.Random(1)
        names = ["%s.example.com" % "".join(rng.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(20))
                 for _ in range(4000)]
        t0 = time.perf_counter()
        for i, n in enumerate(names):
            d.observe("c%d" % (i % 50), n, "A", now=1000 + i * 0.01)
        per_query_us = (time.perf_counter() - t0) / len(names) * 1e6
        self.assertLess(per_query_us, 400, "first-seen names should cost well under 0.4 ms (measured %.0f us)" % per_query_us)


# ---------------------------------------------------------------------------------------------- M1
class PopularGuardExemptionTests(RealMatcherCase):
    def test_adult_and_doh_entries_survive_the_popularity_guard(self):
        safety.set_popular_domains(["pornhub.com", "dns.google", "doubleclick.net"])
        with mock.patch.object(lists, "load_popular", lambda cfg=None: None):
            m = self.matcher({"adult": [("https://a.test/adult", "pornhub.com\n")],
                              "doh_bypass": [],
                              "ads": [("https://a.test/ads", "doubleclick.net\n")]}, client_only=("adult",))
        self.assertEqual(m.block.get("pornhub.com"), "adult")                # client-only category: exempt
        self.assertEqual(m.block.get("dns.google"), "doh_bypass")            # built-in entry: exempt
        self.assertNotIn("doubleclick.net", m.block)                         # one ad list alone is still not believed

    def test_two_independent_lists_still_unlock_a_popular_ad_domain(self):
        safety.set_popular_domains(["doubleclick.net"])
        with mock.patch.object(lists, "load_popular", lambda cfg=None: None):
            m = self.matcher({"ads": [("https://a.test/1", "doubleclick.net\n"), ("https://a.test/2",
                                                                                  "doubleclick.net\n")]})
        self.assertEqual(m.block.get("doubleclick.net"), "ads")


# ---------------------------------------------------------------------------------------------- M2 / M3
class EventPrivacyAndRetentionTests(unittest.TestCase):
    def setUp(self):
        self.d = tmpdir(self)

    def test_no_domain_is_written_when_store_domains_is_off(self):
        path = self.d / "events.jsonl"
        s = EventStore(str(path), store_domains=False)
        s.add("dga", "10.0.0.5", "qkzjxmvbtlp.evil.com", "dga", "DGA-like name 'evil.com' (few common letter pairs)")
        s.add("cname_cloak", "10.0.0.5", "metrics.news.example.org", "cname_cloak",
              "CNAME target tracker.adnet.example is a blocked trackers domain")
        s.add("lookalike", "10.0.0.5", LOOKALIKE, "lookalike", "look-alike of brand 'paypal' (%s)" % LOOKALIKE.split(".")[0])
        text = path.read_text(encoding="utf-8")
        for secret in ("evil.com", "qkzjx", "adnet", "example.org", "xn--", "tracker.", "news."):
            self.assertNotIn(secret, text, secret)
        self.assertIn("<domain>", text)
        self.assertTrue(all(e["domain"].startswith("h:") for e in s.recent()))

    def test_hashes_are_salted_and_stable_per_install(self):
        path = self.d / "events.jsonl"
        a = EventStore(str(path), store_domains=False)
        h1 = a.add("dga", "c", "evil.com", "dga", "x").domain
        h2 = EventStore(str(path), store_domains=False).add("dga", "c", "evil.com", "dga", "x").domain
        self.assertEqual(h1, h2)                                              # same install: groups identical names
        other = EventStore(str(self.d / "other" / "events.jsonl"), store_domains=False)
        self.assertNotEqual(other.add("dga", "c", "evil.com", "dga", "x").domain, h1)    # another install: different
        import hashlib
        self.assertNotEqual(h1, "h:" + hashlib.sha256(b"evil.com").hexdigest()[:12])      # not the old unsalted hash
        self.assertTrue((self.d / "events.jsonl.salt").exists())

    def test_retention_is_enforced_while_running(self):
        clock = [1_000_000.0]
        s = EventStore(None, keep_days=1, now=lambda: clock[0])
        s.add("dga", "c", "old.example.com", "dga", "x")
        clock[0] += 3 * 86400
        s.add("dga", "c", "new.example.com", "dga", "x")
        self.assertEqual([e["domain"] for e in s.recent()], ["new.example.com"])
        clock[0] += 3 * 86400
        self.assertEqual(s.recent(), [])                                      # recent() / summary() expire too
        self.assertEqual(s.summary()["events"], 0)

    def test_expired_events_leave_the_file(self):
        path = self.d / "events.jsonl"
        clock = [1_000_000.0]
        s = EventStore(str(path), keep_days=1, now=lambda: clock[0])
        s.add("dga", "c", "old.example.com", "dga", "x")
        clock[0] += 3 * 86400
        s.add("dga", "c", "new.example.com", "dga", "x")
        self.assertNotIn("old.example.com", path.read_text(encoding="utf-8"))

    def test_a_beacon_is_not_an_fsync_and_an_append_per_query(self):
        path = self.d / "events.jsonl"
        s = EventStore(str(path))
        syncs = []
        real = os.fsync
        with mock.patch.object(os, "fsync", lambda fd: (syncs.append(1), real(fd))[1]):
            for _ in range(300):
                s.add("threat", "10.0.0.5", "beacon.evil.example", "threats", "blocked")
        lines = path.read_text(encoding="utf-8").splitlines()
        self.assertLess(len(syncs), 10)
        self.assertLess(len(lines), 30)
        self.assertEqual(s.recent()[0]["count"], 300)                         # memory is exact
        s.flush()
        self.assertEqual(json.loads(path.read_text(encoding="utf-8").splitlines()[-1])["count"], 300)

    def test_an_unterminated_last_line_never_swallows_the_next_event(self):
        path = self.d / "events.jsonl"
        ev = {"id": 1, "ts": time.time(), "kind": "threat", "severity": "high", "client": "c", "domain": "a.example",
              "category": "threats", "detail": "d", "count": 1, "last": time.time()}
        path.write_text(json.dumps(ev), encoding="utf-8")                      # valid JSON, no trailing newline
        s = EventStore(str(path))
        s.add("doh_bypass", "c", "b.example", "doh_bypass", "d")
        again = EventStore(str(path))
        self.assertEqual(sorted(e["domain"] for e in again.recent()), ["a.example", "b.example"])

    def test_hooks_accept_a_severity_override_and_know_mixed_script(self):
        store = EventStore()
        hooks = EventHooks(store)
        self.assertEqual(hooks.on_detect("tunnel", "c", "x.evil.com", "r").severity, "high")
        self.assertEqual(hooks.on_detect("tunnel", "c", "y.evil.com", "r", severity="medium").severity, "medium")
        self.assertEqual(hooks.on_detect("mixed_script", "c", "z.example", "r").severity, "medium")
        self.assertEqual(events.severity_for("mixed_script"), "medium")


# ---------------------------------------------------------------------------------------------- M2 / M8 reports
NOW = datetime.datetime(2026, 11, 29, 12, 0).timestamp()


class ReportFixTests(unittest.TestCase):
    def snap(self):
        return {"uptime_s": 7500, "total": 10, "blocked": 5, "top_blocked": [("doubleclick.net", 5)],
                "by_category": {"ads": 5}, "top_clients": [("192.168.1.20", 10)]}

    def test_privacy_mode_report_has_no_domains_and_no_addresses(self):
        store = EventStore(None, store_domains=False)
        store.add("threat", "192.168.1.20", "evil.example.net", "threats", "blocked: threats list")
        for _ in range(6):
            store.add("threat", "192.168.1.20", "more%d.example.net" % _, "threats", "blocked: threats list")
        text = report.build_report(7, qlog=self.snap(), events=store, now=NOW,
                                   clients={"192.168.1.20": {"queries": 10, "blocked": 5, "top_category": "ads"}},
                                   devices=[{"label": "", "ips": ["192.168.1.20"], "last_ip": "192.168.1.20",
                                             "first_seen": NOW - 100}])
        for secret in ("doubleclick.net", "192.168.1.20", "evil.example.net"):
            self.assertNotIn(secret, text, secret)
        self.assertIn(r"Device\-1", text)                     # markdown-escaped stable pseudonym
        self.assertIn("privacy mode", text)

    def test_normal_reports_still_show_names(self):
        text = report.build_report(7, qlog=self.snap(), now=NOW, events=EventStore(None))
        self.assertIn("doubleclick.net", text)

    def test_session_only_sections_say_so_with_the_uptime(self):
        text = report.build_report(7, qlog=self.snap(), now=NOW)
        self.assertIn("this session only", text)
        self.assertIn("2h 5m", text)

    def test_history_keeps_per_day_category_counters_and_the_report_uses_them(self):
        d = tmpdir(self)
        q = QueryLog()
        h = History(q, path=d / "history.json")
        q.add("10.0.0.2", "a.example", "A", "blocked", "ads")
        h.tick("2026-11-28")
        q.add("10.0.0.2", "b.example", "A", "blocked", "trackers")
        q.add("10.0.0.2", "c.example", "A", "blocked", "ads")
        h.tick("2026-11-28")
        self.assertEqual(h.last_detailed()[0]["cats"], {"ads": 2, "trackers": 1})
        self.assertNotIn("cats", h.last()[0])                                  # the dashboard chart shape is unchanged
        self.assertEqual(History(QueryLog(), path=d / "history.json").last_detailed()[0]["cats"],
                         {"ads": 2, "trackers": 1})                            # survives a restart
        text = report.build_report(7, history=h.last_detailed(), qlog=q.snapshot(), now=NOW)
        self.assertIn("whole period", text)
        self.assertNotIn("a.example", (d / "history.json").read_text(encoding="utf-8"))     # counters only, no domains

    def test_no_weekly_report_with_a_tiny_data_window(self):
        d = tmpdir(self)
        out = d / "reports"
        q = QueryLog()

        class Hist:
            def __init__(self, n):
                self.n = n

            def last(self, k=14):
                return [{"day": "2026-11-%02d" % (i + 1), "total": 5, "blocked": 1} for i in range(self.n)]
        with mock.patch.object(fetch, "MANIFEST", d / "m.json"):
            self.assertIsNone(dns_server.write_weekly_report(None, None, q, Hist(0), directory=out))      # 0 s uptime
            self.assertFalse(out.exists())
            self.assertIsNotNone(dns_server.write_weekly_report(None, None, q, Hist(2), directory=out))   # 2 days stored
            for f in out.glob("*.md"):
                f.unlink()
            q.started -= 7200                                                                              # 2 h uptime
            self.assertIsNotNone(dns_server.write_weekly_report(None, None, q, Hist(0), directory=out))

    def test_reports_older_than_keep_days_are_deleted(self):
        d = tmpdir(self)
        out = d / "reports"
        out.mkdir()
        old = out / "netblock-2026-01-01.md"
        old.write_text("old", encoding="utf-8")
        t = time.time() - 200 * 86400
        os.utime(old, (t, t))
        recent = out / "netblock-2026-11-01.md"
        recent.write_text("recent", encoding="utf-8")
        with mock.patch.object(fetch, "MANIFEST", d / "m.json"):
            p = dns_server.write_weekly_report(None, None, None, None, directory=out, force=True, keep=12, keep_days=90)
        self.assertIsNotNone(p)
        self.assertFalse(old.exists())
        self.assertTrue(recent.exists())

    def test_generate_report_honours_privacy_mode_automatically(self):
        d = tmpdir(self)
        r, _ = make()
        r.events = EventStore(None, store_domains=False)
        r.qlog.add("192.168.1.20", "tracker.example.net", "A", "blocked", "ads")
        with mock.patch.object(fetch, "MANIFEST", d / "m.json"):
            text = dns_server.generate_report(r, r.matcher, r.qlog, None, days=7)
        self.assertNotIn("tracker.example.net", text)
        self.assertNotIn("192.168.1.20", text)


# ---------------------------------------------------------------------------------------------- M6
class ConfigFixTests(unittest.TestCase):
    def cfg(self, **over):
        c = load_config()
        for k, v in over.items():
            c[k] = v
        return c

    def test_a_mac_only_client_rule_is_valid(self):
        errs = [m for lvl, m in validate_config(self.cfg(clients=[{"name": "Kid", "macs": [MAC1]}])) if lvl == "error"]
        self.assertEqual(errs, [])

    def test_a_bad_mac_and_a_rule_without_ids_or_macs_are_reported(self):
        msgs = [m for lvl, m in validate_config(self.cfg(clients=[{"name": "A", "macs": ["not-a-mac"]},
                                                                  {"name": "B"}])) if lvl == "error"]
        self.assertTrue(any("not a MAC address" in m for m in msgs), msgs)
        self.assertTrue(any("needs ids" in m and "B" in m for m in msgs), msgs)

    def test_detection_modes_are_case_insensitive_in_validation(self):
        c = self.cfg()
        c["detection"].update(lookalike="Block", dga=" LOG ")
        self.assertEqual([m for lvl, m in validate_config(c) if lvl == "error"], [])
        c["detection"]["dga"] = "sometimes"
        self.assertTrue(any("detection.dga" in m for lvl, m in validate_config(c) if lvl == "error"))

    def test_the_ai_section_is_in_the_defaults_without_a_key(self):
        self.assertEqual(DEFAULTS["ai"], {"enabled": False, "provider": "ollama", "base_url": "", "model": "",
                                          "timeout": 30, "max_input_chars": 4000, "allow_remote": False})
        self.assertNotIn("api_key", DEFAULTS["ai"])
        self.assertEqual([m for lvl, m in validate_config(self.cfg()) if lvl == "error"], [])

    def test_validate_config_reports_an_unusable_ai_section(self):
        c = self.cfg()
        c["ai"].update(enabled=True, base_url="http://203.0.113.5:11434")
        self.assertTrue(any(m.startswith("ai:") for lvl, m in validate_config(c) if lvl == "error"))

    def test_report_keep_days_is_validated_and_defaults_are_the_documented_ones(self):
        self.assertEqual(DEFAULTS["report"], {"weekly": False, "keep": 12, "keep_days": 90})
        self.assertEqual(DEFAULTS["detection"]["cname_cloak"], "log")
        c = self.cfg()
        c["report"]["keep_days"] = 0
        self.assertTrue(any("keep_days" in m for lvl, m in validate_config(c) if lvl == "error"))


# ---------------------------------------------------------------------------------------------- lows
class CloakFixTests(unittest.TestCase):
    def setUp(self):
        self.m = Stub(cloak={"tracker.adnet.example": "trackers"})

    def _r(self, matcher=None, det=None):
        r, store = make(dict({"cname_cloak": "block"}, **(det or {})), matcher=matcher or self.m)
        r._forward = lambda req: reply_with(req, cname="tracker.adnet.example")
        return r, store

    def test_a_chain_inside_the_queried_names_own_domain_is_not_cloaking(self):
        m = Stub(cloak={"cdn.news.example.org": "trackers"})
        r, _ = make({"cname_cloak": "block"}, matcher=m)
        r._forward = lambda req: reply_with(req, cname="cdn.news.example.org")
        self.assertEqual(ips(ask(r, "www.news.example.org")), ["9.9.9.9"])

    def test_only_ad_tracker_and_threat_targets_count(self):
        for cat in ("adult", "doh_bypass", "nrd"):                     # client-only / non-ad categories never count
            m = Stub(cloak={"tracker.adnet.example": cat})
            r, _ = self._r(m)
            self.assertEqual(ips(ask(r, "metrics.news.example.org")), ["9.9.9.9"], cat)
        # the resolver uses the matcher's own set (lists.CLOAK_CATEGORIES): regional_ads / social_tracking / custom
        # used to be unreachable here (resolver filter was ads, trackers, threats only)
        for cat in ("ads", "trackers", "threats", "regional_ads", "social_tracking", "custom"):
            m = Stub(cloak={"tracker.adnet.example": cat})
            r, _ = self._r(m)
            self.assertEqual(ips(ask(r, "metrics.news.example.org")), ["0.0.0.0"], cat)

    def test_every_device_gets_its_own_cloak_event(self):
        r, store = self._r(det={"cname_cloak": "log"})
        ask(r, "metrics.news.example.org", client="192.168.1.20")
        ask(r, "metrics.news.example.org", client="192.168.1.21")
        ask(r, "metrics.news.example.org", client="192.168.1.20")
        r.flush_events()
        self.assertEqual(sorted(e["client"] for e in store.recent(kind="cname_cloak")),
                         ["192.168.1.20", "192.168.1.21"])


class CloakTempAllowTests(RealMatcherCase):
    def test_a_temp_allow_of_the_target_changes_a_cached_verdict_at_once(self):
        m = self.matcher({"trackers": [("https://a.test/t", "tracker.adnet.example\n")]})
        r, _ = make({"cname_cloak": "block"}, matcher=m)
        r._forward = lambda req: reply_with(req, cname="tracker.adnet.example")
        self.assertEqual(ips(ask(r, "metrics.news.example.org")), ["0.0.0.0"])
        tempallow.add("tracker.adnet.example", 5)                  # the rule SET did not change: only a temp allow
        self.assertEqual(ips(ask(r, "metrics.news.example.org")), ["9.9.9.9"])
        tempallow.remove("tracker.adnet.example")
        self.assertEqual(ips(ask(r, "metrics.news.example.org")), ["0.0.0.0"])


class DownloadAndParseTests(unittest.TestCase):
    def test_a_server_that_drips_bytes_hits_the_total_deadline(self):
        class Resp:
            headers = {"Content-Type": "application/octet-stream"}

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self, n=-1):
                return b"a" * 10
        clock = itertools.count(0, 0.6)
        fake_time = types.SimpleNamespace(monotonic=lambda: next(clock), time=time.time)
        with mock.patch.object(fetch._opener, "open", return_value=Resp()), mock.patch.object(fetch, "time", fake_time):
            with self.assertRaises(TimeoutError):
                fetch.download_bytes("https://rank.example/top.csv", total_timeout=1)

    def test_a_normal_download_still_works(self):
        class Resp:
            headers = {"Content-Type": "text/csv"}

            def __init__(self):
                self.parts = [b"1,google.com\n", b"2,example.org\n", b""]

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self, n=-1):
                return self.parts.pop(0)
        with mock.patch.object(fetch._opener, "open", return_value=Resp()):
            self.assertEqual(fetch.download_bytes("https://rank.example/top.csv"), b"1,google.com\n2,example.org\n")

    def test_broken_archives_of_every_kind_are_a_valueerror(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("top.csv", "1,google.com\n")
        data = buf.getvalue()
        for exc in (NotImplementedError("compression type 99"), zlib.error("bad data"), RuntimeError("encrypted"),
                    EOFError("truncated")):
            with mock.patch.object(zipfile.ZipFile, "open", side_effect=exc):
                with self.assertRaises(ValueError):
                    safety.parse_popular(data)
        self.assertEqual(safety.parse_popular(data), ["google.com"])


if __name__ == "__main__":
    unittest.main()
