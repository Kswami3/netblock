"""Tests for netblock.devices (passive device inventory)."""
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from netblock import devices  # noqa: E402

WIN_JSON = json.dumps([
    {"IPAddress": "192.168.1.1", "LinkLayerAddress": "AA-BB-CC-DD-EE-01", "State": "Reachable"},
    {"IPAddress": "192.168.1.50", "LinkLayerAddress": "3C-5A-B4-11-22-33", "State": "Stale"},
    {"IPAddress": "192.168.1.255", "LinkLayerAddress": "FF-FF-FF-FF-FF-FF", "State": "Permanent"},
    {"IPAddress": "224.0.0.22", "LinkLayerAddress": "01-00-5E-00-00-16", "State": "Permanent"},
    {"IPAddress": "ff02::1", "LinkLayerAddress": "33-33-00-00-00-01", "State": "Permanent"},
    {"IPAddress": "192.168.1.77", "LinkLayerAddress": "", "State": "Incomplete"},
    {"IPAddress": "192.168.1.78", "LinkLayerAddress": "AA-BB-CC-DD-EE-78", "State": "Unreachable"},
    {"IPAddress": "fe80::1%12", "LinkLayerAddress": "AA-BB-CC-DD-EE-01", "State": 5},
])
ARP_A = """
Interface: 192.168.1.10 --- 0x7
  Internet Address      Physical Address      Type
  192.168.1.1           aa-bb-cc-dd-ee-01     dynamic
  192.168.1.50          3c-5a-b4-11-22-33     dynamic
  192.168.1.255         ff-ff-ff-ff-ff-ff     static
  224.0.0.22            01-00-5e-00-00-16     static
"""
IP_NEIGH = """192.168.1.1 dev eth0 lladdr aa:bb:cc:dd:ee:01 router REACHABLE
192.168.1.50 dev eth0 lladdr 3c:5a:b4:11:22:33 STALE
192.168.1.60 dev eth0  FAILED
192.168.1.61 dev eth0 lladdr 00:00:00:00:00:00 STALE
fe80::1 dev eth0 lladdr aa:bb:cc:dd:ee:01 router STALE
"""
PROC_ARP = """IP address       HW type     Flags       HW address            Mask     Device
192.168.1.1      0x1         0x2         aa:bb:cc:dd:ee:01     *        eth0
192.168.1.50     0x1         0x2         3c:5a:b4:11:22:33     *        eth0
192.168.1.99     0x1         0x0         00:00:00:00:00:00     *        eth0
"""


def pairs(entries):
    return sorted((e["ip"], e["mac"]) for e in entries)


class ParserTests(unittest.TestCase):
    def test_normalize_mac(self):
        for raw in ("AA-BB-CC-DD-EE-FF", "aa:bb:cc:dd:ee:ff", "aabb.ccdd.eeff", "aabbccddeeff", " AA:BB:CC:DD:EE:FF "):
            self.assertEqual(devices.normalize_mac(raw), "aa:bb:cc:dd:ee:ff", raw)
        for bad in ("", None, "aa:bb", "zz:zz:zz:zz:zz:zz", "aa:bb:cc:dd:ee:ff:00"):
            self.assertIsNone(devices.normalize_mac(bad), bad)

    def test_get_netneighbor(self):
        got = pairs(devices.parse_get_netneighbor(WIN_JSON))
        self.assertEqual(got, [("192.168.1.1", "aa:bb:cc:dd:ee:01"), ("192.168.1.50", "3c:5a:b4:11:22:33"),
                               ("fe80::1", "aa:bb:cc:dd:ee:01")])

    def test_get_netneighbor_single_object_and_garbage(self):
        one = json.dumps({"IPAddress": "10.0.0.2", "LinkLayerAddress": "AA-BB-CC-00-00-02", "State": "Reachable"})
        self.assertEqual(len(devices.parse_get_netneighbor(one)), 1)
        for junk in ("", "not json", "null", "42", "[1, 2, {\"x\": 1}]", None):
            self.assertEqual(devices.parse_get_netneighbor(junk), [], repr(junk))

    def test_arp_a(self):
        self.assertEqual(pairs(devices.parse_arp_a(ARP_A)),
                         [("192.168.1.1", "aa:bb:cc:dd:ee:01"), ("192.168.1.50", "3c:5a:b4:11:22:33")])

    def test_ip_neigh(self):
        self.assertEqual(pairs(devices.parse_ip_neigh(IP_NEIGH)),
                         [("192.168.1.1", "aa:bb:cc:dd:ee:01"), ("192.168.1.50", "3c:5a:b4:11:22:33"),
                          ("fe80::1", "aa:bb:cc:dd:ee:01")][:2] + [("fe80::1", "aa:bb:cc:dd:ee:01")])

    def test_proc_net_arp(self):
        self.assertEqual(pairs(devices.parse_proc_net_arp(PROC_ARP)),
                         [("192.168.1.1", "aa:bb:cc:dd:ee:01"), ("192.168.1.50", "3c:5a:b4:11:22:33")])

    def test_duplicates_are_removed(self):
        self.assertEqual(len(devices.parse_arp_a(ARP_A + ARP_A)), 2)


class ReadNeighborsTests(unittest.TestCase):
    def test_windows_uses_powershell_first(self):
        calls = []

        def runner(argv):
            calls.append(argv[0])
            return WIN_JSON
        got = devices.read_neighbors(runner, platform="win32")
        self.assertEqual(calls, ["powershell"])
        self.assertEqual(len(got), 3)

    def test_windows_falls_back_to_arp(self):
        def runner(argv):
            return ARP_A if argv[0] == "arp" else ""
        self.assertEqual(len(devices.read_neighbors(runner, platform="win32")), 2)

    def test_linux_chain(self):
        seen = []

        def runner(argv):
            seen.append(argv[0])
            return PROC_ARP if argv[0] == "cat" else ""
        self.assertEqual(len(devices.read_neighbors(runner, platform="linux")), 2)
        self.assertEqual(seen, ["ip", "cat"])

    def test_nothing_available(self):
        self.assertEqual(devices.read_neighbors(lambda argv: "", platform="linux"), [])
        self.assertEqual(devices.read_neighbors(lambda argv: "", platform="win32"), [])

    def test_default_runner_never_raises(self):
        self.assertEqual(devices._run(["definitely-not-a-command-xyz"]), "")


class VendorTests(unittest.TestCase):
    def test_vendor_lookup(self):
        self.assertEqual(devices.vendor_for("B8:27:EB:00:00:01"), "Raspberry Pi")
        self.assertEqual(devices.vendor_for("b8-27-eb-aa-bb-cc"), "Raspberry Pi")
        self.assertEqual(devices.vendor_for("00:0c:29:11:22:33"), "VMware")
        self.assertEqual(devices.vendor_for("02:aa:bb:cc:dd:ee"), "")
        self.assertEqual(devices.vendor_for("garbage"), "")
        self.assertGreaterEqual(len(devices._OUI), 55)

    def test_virtual_adapters_of_windows_are_recognised(self):
        for mac in ("00-15-5D-00-00-01", "00:15:5d:00:00:01", "0015.5d00.0001"):       # Hyper-V / WSL
            self.assertIs(devices.is_virtual_mac(mac), True, mac)
        for mac in ("00:00:5e:00:53:01", "00:15:6d:00:00:01", "", None, "nope"):
            self.assertIs(devices.is_virtual_mac(mac), False, mac)

    def test_random_mac_flag(self):
        self.assertTrue(devices.is_random_mac("da:a1:19:00:00:01"))      # locally administered bit set
        self.assertFalse(devices.is_random_mac("b8:27:eb:00:00:01"))
        self.assertFalse(devices.is_random_mac("nope"))


class Clock:
    def __init__(self, t=1000.0):
        self.t = t

    def __call__(self):
        return self.t


def nb(ip, mac):
    return {"ip": ip, "mac": mac, "state": "reachable"}


class TrackerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "d", "devices.json")
        self.clock = Clock()

    def tearDown(self):
        self.tmp.cleanup()

    def tracker(self, **kw):
        return devices.DeviceTracker(self.path, now=self.clock, **kw)

    def test_new_device_detection(self):
        t = self.tracker()
        new = t.update([nb("192.168.1.5", "aa:bb:cc:00:00:05")])
        self.assertEqual(len(new), 1)
        self.assertEqual(new[0]["mac"], "aa:bb:cc:00:00:05")
        self.clock.t += 10
        self.assertEqual(t.update([nb("192.168.1.5", "aa:bb:cc:00:00:05")]), [])      # already known
        self.assertEqual(len(t.devices()), 1)

    def test_identity_survives_dhcp_change(self):
        t = self.tracker()
        t.update([nb("192.168.1.5", "aa:bb:cc:00:00:05")])
        t.set_label("aa:bb:cc:00:00:05", "Kids tablet")
        self.clock.t += 3600
        t.update([nb("192.168.1.99", "aa:bb:cc:00:00:05")])                           # new lease
        d = t.device_for_client("192.168.1.99")
        self.assertEqual((d["id"], d["label"]), ("aa:bb:cc:00:00:05", "Kids tablet"))
        self.assertEqual(t.ip_for_mac("AA-BB-CC-00-00-05"), "192.168.1.99")
        self.assertEqual(t.mac_for_ip("192.168.1.99"), "aa:bb:cc:00:00:05")
        self.assertEqual(t.mac_for_ip("192.168.1.5"), "aa:bb:cc:00:00:05")           # old address still maps
        self.assertEqual(t.devices()[0]["ips"], ["192.168.1.5", "192.168.1.99"])
        self.assertEqual(len(t.devices()), 1)

    def test_address_reused_by_another_device(self):
        t = self.tracker()
        t.update([nb("192.168.1.5", "aa:bb:cc:00:00:05")])
        self.clock.t += 100
        t.update([nb("192.168.1.5", "aa:bb:cc:00:00:06")])                            # lease handed to someone else
        self.assertEqual(t.mac_for_ip("192.168.1.5"), "aa:bb:cc:00:00:06")
        self.assertEqual(len(t.devices()), 2)

    def test_dns_only_client_then_promoted_to_mac(self):
        t = self.tracker()
        new = t.update([], seen_clients=["10.8.0.2"])
        self.assertEqual(new[0]["id"], "ip:10.8.0.2")
        self.assertIsNone(t.mac_for_ip("10.8.0.2"))
        t.set_label("10.8.0.2", "VPN laptop")
        self.clock.t += 5
        again = t.update([nb("10.8.0.2", "aa:bb:cc:00:00:09")], seen_clients=["10.8.0.2"])
        self.assertEqual(again, [])                                                    # not "new": we knew it
        d = t.device_for_client("10.8.0.2")
        self.assertEqual((d["id"], d["label"], d["first_seen"]), ("aa:bb:cc:00:00:09", "VPN laptop", 1000.0))
        self.assertEqual(len(t.devices()), 1)

    def test_seen_clients_refresh_last_seen(self):
        t = self.tracker()
        t.update([nb("192.168.1.5", "aa:bb:cc:00:00:05")])
        self.clock.t += 500
        t.update([], seen_clients=["192.168.1.5"])
        self.assertEqual(t.devices()[0]["last_seen"], 1500.0)

    def test_new_devices_since_and_sorting(self):
        t = self.tracker()
        t.update([nb("192.168.1.5", "aa:bb:cc:00:00:05")])
        self.clock.t += 100
        t.update([nb("192.168.1.6", "aa:bb:cc:00:00:06")])
        self.assertEqual([d["last_ip"] for d in t.new_devices(1050)], ["192.168.1.6"])
        self.assertEqual(len(t.new_devices(0)), 2)
        self.assertEqual([d["last_ip"] for d in t.devices()][0], "192.168.1.6")        # most recent first

    def test_labels_are_sanitised_and_unknown_devices_rejected(self):
        t = self.tracker()
        t.update([nb("192.168.1.5", "aa:bb:cc:00:00:05")])
        self.assertTrue(t.set_label("192.168.1.5", "  My\nPhone\x00" + "x" * 100))
        label = t.devices()[0]["label"]
        self.assertNotIn("\n", label)
        self.assertLessEqual(len(label), 40)
        self.assertFalse(t.set_label("aa:bb:cc:ff:ff:ff", "ghost"))
        self.assertFalse(t.set_label("203.0.113.9", "ghost"))

    def test_vendor_and_random_mac_fields(self):
        t = self.tracker()
        t.update([nb("192.168.1.5", "b8:27:eb:00:00:05"), nb("192.168.1.6", "da:a1:19:00:00:06")])
        by = {d["mac"]: d for d in t.devices()}
        self.assertEqual(by["b8:27:eb:00:00:05"]["vendor"], "Raspberry Pi")
        self.assertFalse(by["b8:27:eb:00:00:05"]["random_mac"])
        self.assertTrue(by["da:a1:19:00:00:06"]["random_mac"])

    def test_persistence_roundtrip(self):
        t = self.tracker()
        t.update([nb("192.168.1.5", "aa:bb:cc:00:00:05")])
        t.set_label("aa:bb:cc:00:00:05", "Printer")
        t2 = self.tracker()
        d = t2.devices()[0]
        self.assertEqual((d["label"], d["last_ip"]), ("Printer", "192.168.1.5"))
        self.assertEqual(t2.mac_for_ip("192.168.1.5"), "aa:bb:cc:00:00:05")
        self.assertEqual(t2.update([nb("192.168.1.5", "aa:bb:cc:00:00:05")]), [])

    def test_corrupt_file_starts_fresh(self):
        os.makedirs(os.path.dirname(self.path))
        for junk in ("{not json", "[]", "null", '{"devices": {"x": 5}}', '{"devices": {"x": {"first_seen": "a"}}}'):
            with open(self.path, "w", encoding="utf-8") as f:
                f.write(junk)
            self.assertEqual(self.tracker().devices(), [], junk)

    def test_max_devices_bound(self):
        t = self.tracker(max_devices=5)
        for i in range(20):
            self.clock.t += 1
            t.update([nb("10.0.0.%d" % i, "aa:bb:cc:00:00:%02x" % i)])
        self.assertEqual(len(t.devices()), 5)
        self.assertEqual(t.devices()[0]["last_ip"], "10.0.0.19")

    def test_ip_list_is_capped(self):
        t = self.tracker()
        for i in range(30):
            t.update([nb("10.0.0.%d" % i, "aa:bb:cc:00:00:01")])
        self.assertEqual(len(t.devices()[0]["ips"]), devices.DeviceTracker.MAX_IPS)

    def test_junk_neighbors_are_ignored(self):
        t = self.tracker()
        self.assertEqual(t.update([{}, {"ip": "1.2.3.4"}, {"mac": "aa:bb:cc:00:00:01"}, nb("1.2.3.4", "bad")]), [])
        self.assertEqual(t.devices(), [])
        self.assertEqual(t.update(None), [])

    def test_hostname_resolution_with_plain_callable(self):
        t = self.tracker(resolver=lambda ip: "laptop.lan." if ip == "192.168.1.5" else None)
        t.update([nb("192.168.1.5", "aa:bb:cc:00:00:05"), nb("192.168.1.6", "aa:bb:cc:00:00:06")])
        by = {d["last_ip"]: d for d in t.devices()}
        self.assertEqual(by["192.168.1.5"]["hostname"], "laptop.lan")
        self.assertEqual(by["192.168.1.6"]["hostname"], "")

    def test_resolver_exceptions_are_swallowed(self):
        def boom(ip):
            raise RuntimeError("dns down")
        t = self.tracker(resolver=boom)
        self.assertEqual(len(t.update([nb("192.168.1.5", "aa:bb:cc:00:00:05")])), 1)

    def test_total_resolution_budget_is_respected(self):
        def slow(ip):
            time.sleep(0.4)
            return "h"
        t = self.tracker(resolver=slow, resolve_budget=0.3)
        t0 = time.monotonic()
        t.update([nb("10.0.0.%d" % i, "aa:bb:cc:00:00:%02x" % i) for i in range(10)])
        # the plain-callable path has no timeout of its own, but the budget stops *further* lookups
        self.assertLess(time.monotonic() - t0, 1.5)

    def test_thread_safety_smoke(self):
        t = self.tracker()
        errs = []

        def work(k):
            try:
                for i in range(30):
                    t.update([nb("10.%d.0.%d" % (k, i), "aa:bb:cc:%02x:00:%02x" % (k, i))], seen_clients=["10.9.9.9"])
                    t.devices()
                    t.device_for_client("10.9.9.9")
            except Exception as e:  # pragma: no cover
                errs.append(e)
        ts = [threading.Thread(target=work, args=(k,)) for k in range(6)]
        for x in ts:
            x.start()
        for x in ts:
            x.join()
        self.assertEqual(errs, [])
        self.assertEqual(len(t.devices()), 6 * 30 + 1)


class HostnameResolverTests(unittest.TestCase):
    def test_caches_positive_and_negative_answers(self):
        calls = []

        def res(ip):
            calls.append(ip)
            return "host.lan" if ip == "1.1.1.1" else None
        clock = Clock(0)
        r = devices.HostnameResolver(res, ttl=100, negative_ttl=10, now=clock)
        try:
            self.assertEqual(r.lookup("1.1.1.1"), "host.lan")
            self.assertEqual(r.lookup("1.1.1.1"), "host.lan")
            self.assertIsNone(r.lookup("2.2.2.2"))
            self.assertIsNone(r.lookup("2.2.2.2"))
            self.assertEqual(calls, ["1.1.1.1", "2.2.2.2"])            # second calls served from cache
            clock.t = 20                                                # negative entry expired, positive still valid
            self.assertIsNone(r.lookup("2.2.2.2"))
            self.assertEqual(calls.count("2.2.2.2"), 2)
            self.assertEqual(calls.count("1.1.1.1"), 1)
        finally:
            r.shutdown()

    def test_slow_lookup_does_not_block_and_fills_cache_later(self):
        gate = threading.Event()

        def res(ip):
            gate.wait(5)
            return "slow.lan"
        r = devices.HostnameResolver(res)
        try:
            t0 = time.monotonic()
            self.assertIsNone(r.lookup("3.3.3.3", budget=0.1))
            self.assertLess(time.monotonic() - t0, 1.0)
            gate.set()
            deadline = time.monotonic() + 3
            got = None
            while got is None and time.monotonic() < deadline:
                got = r.lookup("3.3.3.3", budget=0.2)
            self.assertEqual(got, "slow.lan")
        finally:
            gate.set()
            r.shutdown()

    def test_resolver_exception_is_a_negative_answer(self):
        def boom(ip):
            raise OSError("nope")
        r = devices.HostnameResolver(boom)
        try:
            self.assertIsNone(r.lookup("4.4.4.4"))
        finally:
            r.shutdown()

    def test_works_inside_tracker(self):
        r = devices.HostnameResolver(lambda ip: "pc.lan")
        try:
            t = devices.DeviceTracker(None, resolver=r)
            t.update([nb("192.168.1.5", "aa:bb:cc:00:00:05")])
            self.assertEqual(t.devices()[0]["hostname"], "pc.lan")
        finally:
            r.shutdown()


if __name__ == "__main__":
    unittest.main()
