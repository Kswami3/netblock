"""netblock.netdns: which DNS servers the current network offers, and when to use them."""
import pathlib
import sys
import threading
import time
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import _isolate  # noqa: E402,F401  (temp NETBLOCK_HOME: tests never touch the real data)
from netblock import netdns  # noqa: E402

WIFI = {"DhcpIPAddress": "192.168.1.19", "DhcpNameServer": "192.168.1.1"}
UNPLUGGED = {"DhcpIPAddress": "192.0.2.22", "DhcpNameServer": "192.0.2.1"}


class NetworkServers(unittest.TestCase):
    def servers(self, *rows, local=("192.168.1.19",)):
        return netdns.network_dns_servers(rows=list(rows), local=set(local))

    def test_only_adapters_whose_address_is_present_count(self):
        self.assertEqual(self.servers(UNPLUGGED, WIFI), ["192.168.1.1"])

    def test_static_nameserver_wins_over_dhcp(self):
        for text in ("10.0.0.2,10.0.0.3", "10.0.0.2 10.0.0.3"):
            self.assertEqual(self.servers(dict(WIFI, NameServer=text)), ["10.0.0.2", "10.0.0.3"])
        self.assertEqual(self.servers(dict(WIFI, NameServer="")), ["192.168.1.1"])

    def test_an_adapter_with_a_static_address_counts(self):
        row = {"IPAddress": ["192.168.1.19"], "DhcpIPAddress": "0.0.0.0", "NameServer": "192.168.1.1"}
        self.assertEqual(self.servers(row), ["192.168.1.1"])

    def test_loopback_and_own_addresses_are_dropped(self):
        row = dict(WIFI, NameServer="127.0.0.1 192.168.1.19 0.0.0.0 junk 192.168.1.1 192.168.1.1")
        self.assertEqual(self.servers(row), ["192.168.1.1"])

    def test_tailscales_own_resolver_is_not_the_networks_dns(self):
        vpn = {"IPAddress": ["100.90.1.2"], "NameServer": "100.100.100.100"}
        self.assertEqual(self.servers(vpn, WIFI, local=("192.168.1.19", "100.90.1.2")), ["192.168.1.1"])

    def test_no_rows_or_not_windows_gives_empty_list(self):
        self.assertEqual(self.servers(), [])
        with mock.patch.object(netdns, "winreg", None):
            self.assertEqual(netdns.read_adapters(), [])

    def test_domains_of_the_connected_networks(self):
        def domains(*rows):
            return netdns.network_domains(rows=list(rows), local={"192.168.1.19"})
        self.assertEqual(domains(dict(UNPLUGGED, DhcpDomain="old.example"), dict(WIFI, DhcpDomain="Corp.Example.com.")),
                         ["corp.example.com"])
        self.assertEqual(domains(dict(WIFI, Domain="a.example", DhcpDomain="b.example")), ["a.example", "b.example"])
        self.assertEqual(domains(dict(WIFI, DhcpDomain="localdomain")), ["localdomain"])
        for bad in ("com", "co.in", "", "  ", ".", None):               # a network must not claim half the internet
            self.assertEqual(domains(dict(WIFI, DhcpDomain=bad)), [], bad)

    def test_a_background_lookup_never_makes_the_caller_wait(self):
        gate, now = threading.Event(), [0.0]
        self.addCleanup(gate.set)
        src = netdns.NetworkDns(find=lambda: gate.wait(20) and ["corp.example"], clock=lambda: now[0], background=True)
        t0 = time.monotonic()
        self.assertEqual((src(), src()), ([], []))
        self.assertLess(time.monotonic() - t0, 2)
        gate.set()
        for _ in range(100):
            if src():
                break
            time.sleep(0.02)
        self.assertEqual(src(), ["corp.example"])

    def test_the_lookup_is_cached_for_ten_seconds(self):
        now, calls = [100.0], []
        src = netdns.NetworkDns(find=lambda: calls.append(1) or ["192.168.1.%d" % len(calls)], clock=lambda: now[0])
        self.assertEqual((src(), src()), (["192.168.1.1"], ["192.168.1.1"]))
        now[0] += 11
        self.assertEqual(src(), ["192.168.1.2"])

    def test_a_failing_lookup_keeps_the_last_answer(self):
        now, answers = [0.0], [["192.168.1.1"]]

        def find():
            if not answers:
                raise OSError("registry")
            return answers.pop()
        src = netdns.NetworkDns(find=find, clock=lambda: now[0])
        src()
        now[0] += 11
        self.assertEqual(src(), ["192.168.1.1"])


class Health(unittest.TestCase):
    def setUp(self):
        self.h = netdns.UpstreamHealth()

    def fail(self, which, times):                # noqa: A003
        for _ in range(times):
            getattr(self.h, which + "_fail")()

    def test_three_failures_in_a_row_switch_to_network(self):
        self.fail("primary", 2)
        self.assertEqual((self.h.use_network, self.h.suspect), (False, True))
        self.fail("primary", 1)
        self.assertTrue(self.h.use_network)

    def test_one_success_in_between_resets_the_count(self):
        self.fail("primary", 2)
        self.h.primary_ok()
        self.assertFalse(self.h.suspect)
        self.fail("primary", 2)
        self.assertFalse(self.h.use_network)

    def test_primary_ok_switches_back(self):
        self.fail("primary", 3)
        self.h.primary_ok()
        self.assertFalse(self.h.use_network)

    def test_cannot_resolve_only_when_both_fail_three_times(self):
        self.fail("primary", 3)
        self.assertTrue(self.h.can_resolve)
        self.fail("network", 2)
        self.assertTrue(self.h.can_resolve)
        self.fail("network", 1)
        self.assertFalse(self.h.can_resolve)
        self.h.network_ok()
        self.assertTrue(self.h.can_resolve)

    def test_errors_for_three_different_names_are_suspicious_but_do_not_switch(self):
        for name in ("a", "a", "a", "b"):
            self.h.primary_error(name)
        self.assertFalse(self.h.suspect)
        self.h.primary_error("c")
        self.assertEqual((self.h.suspect, self.h.doubtful, self.h.use_network), (True, True, False))
        self.h.primary_ok()
        self.assertEqual((self.h.suspect, self.h.doubtful), (False, False))

    def test_reset_forgets_everything(self):
        for name in "abc":
            self.h.primary_error(name)
        self.fail("primary", 3)
        self.fail("network", 3)
        self.h.reset()
        self.assertEqual((self.h.use_network, self.h.can_resolve, self.h.suspect), (False, True, False))


if __name__ == "__main__":
    unittest.main()
