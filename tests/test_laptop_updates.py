"""The browser route on this machine (PAC) and list updates that survive a sleeping laptop."""
import http.client
import pathlib
import sys
import tempfile
import types
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import _isolate  # noqa: E402,F401  (temp NETBLOCK_HOME: tests never touch the real data)
from netblock import engine, lists, pac, schedule  # noqa: E402
from netblock.config import load_config  # noqa: E402
from test_hardening import free_port  # noqa: E402

HOUR = 3600


class BrowserRoute(unittest.TestCase):
    """This machine's Wi-Fi address changes; 127.0.0.1 does not."""

    def cfg(self, listen_host="0.0.0.0", advertise=""):
        c = load_config(pathlib.Path(tempfile.gettempdir()) / "netblock-absent.json")
        c["pac"].update(host="127.0.0.1", port=free_port(), advertise_host=advertise)
        c["proxy"]["listen_host"] = listen_host
        return c

    def test_this_machine_gets_loopback(self):
        for lan in ("192.168.1.19", "127.0.0.1"):               # with and without a network
            status, text = pac.PacSource(self.cfg(), lan=lambda a=lan: a).get(local=True)
            self.assertEqual(status, 200)
            self.assertIn("PROXY 127.0.0.1:8080; DIRECT", text)

    def test_other_machines_still_get_the_lan_address(self):
        src = pac.PacSource(self.cfg(), lan=lambda: "192.168.1.19")
        for _ in range(2):                                      # the second round comes from the cache
            self.assertIn("PROXY 127.0.0.1:8080; DIRECT", src.get(local=True)[1])
            self.assertIn("PROXY 192.168.1.19:8080; DIRECT", src.get()[1])

    def test_a_proxy_bound_to_one_lan_address_keeps_that_address_for_local_requests(self):
        src = pac.PacSource(self.cfg(listen_host="192.168.1.19"), lan=lambda: "192.168.1.19")
        self.assertIn("PROXY 192.168.1.19:8080; DIRECT", src.get(local=True)[1])

    def test_an_advertised_proxy_host_wins_for_local_requests_too(self):
        """advertise_host may name another machine that runs the proxy."""
        src = pac.PacSource(self.cfg(advertise="proxy.home"), lan=lambda: "192.168.1.19")
        self.assertIn("PROXY proxy.home:8080; DIRECT", src.get(local=True)[1])

    def test_a_request_from_loopback_is_local(self):
        c = self.cfg()
        srv = pac.start_pac_server(c, lan=lambda: "192.168.1.19")
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        conn = http.client.HTTPConnection("127.0.0.1", c["pac"]["port"], timeout=5)
        self.addCleanup(conn.close)
        conn.request("GET", "/proxy.pac")
        self.assertIn(b"PROXY 127.0.0.1:8080; DIRECT", conn.getresponse().read())


class Schedule(unittest.TestCase):
    def setUp(self):
        self.now = 1_000_000.0

    def make(self, hours=24, last_ok=None):
        return schedule.UpdateSchedule(hours, last_ok=self.now if last_ok is None else last_ok, clock=lambda: self.now)

    def wait_until_due(self, s, step=60):
        t0 = self.now
        while not s.due():
            self.now += step
        return self.now - t0

    def test_due_after_the_interval_even_if_the_clock_jumped(self):
        s = self.make()
        self.assertFalse(s.due())
        self.now += 30 * HOUR                                   # the laptop slept
        self.assertTrue(s.due())
        s.done(True)
        self.assertFalse(s.due())

    def test_failure_retries_after_10_minutes_then_20_then_40_capped_at_the_interval(self):
        s, waits = self.make(hours=1, last_ok=0), []
        for _ in range(5):
            s.done(False)
            waits.append(self.wait_until_due(s) / 60)
        self.assertEqual(waits, [10, 20, 40, 60, 60])

    def test_success_clears_the_backoff(self):
        s = self.make(last_ok=0)
        s.done(False)
        s.done(False)
        s.done(True)
        self.assertEqual(self.wait_until_due(s), 24 * HOUR)
        s.done(False)
        self.assertEqual(self.wait_until_due(s), 600)

    def test_hours_0_is_never_due(self):
        self.assertFalse(self.make(hours=0, last_ok=0).due())

    def test_clock_set_back_does_not_block_updates(self):
        s = self.make(last_ok=self.now + 90 * 24 * HOUR)
        self.assertTrue(s.due())
        s.done(False)
        self.now -= 90 * 24 * HOUR
        self.assertTrue(s.due())

    def test_a_small_clock_correction_is_not_an_update(self):
        s = self.make()
        self.now -= 5
        self.assertFalse(s.due())

    def test_last_checked_is_the_oldest_url_and_0_when_one_is_missing(self):
        m = {"a": {"checked": 50}, "b": {"checked": 20}, "c": {}}
        self.assertEqual(schedule.last_checked(["a", "b"], m), 20)
        self.assertEqual(schedule.last_checked(["a", "x"], m), 0)
        self.assertEqual(schedule.last_checked(["a", "c"], m), 0)
        self.assertEqual(schedule.last_checked([], m), 0)


class Ticks:
    """A stop event / sleep that lets a loop run `n` rounds, moving the clock on each time."""

    def __init__(self, n, test=None, step=0):
        self.n, self.test, self.step, self.waits = n, test, step, []

    def wait(self, seconds):
        self.waits.append(seconds)
        if self.test is not None:
            self.test.now += self.step
        self.n -= 1
        return self.n < 0


class Loops(unittest.TestCase):
    def setUp(self):
        self.now = 1_000_000.0

    def schedule(self, last_ok=0):
        return schedule.UpdateSchedule(24, last_ok=last_ok, clock=lambda: self.now)

    def dns_rounds(self, results, rounds, sched, step=60):
        """Run the DNS list updater for `rounds`; returns (downloads, reloads, waits)."""
        m = types.SimpleNamespace(cfg={}, reload=mock.Mock())
        stop = Ticks(rounds, self, step)
        with mock.patch.object(lists, "download_sources", side_effect=results) as dl:
            lists._update_loop(m, sched, stop)
        return dl.call_count, m.reload.call_count, stop.waits

    def test_dns_lists_update_soon_after_waking(self):
        s = self.schedule(last_ok=self.now)
        self.assertEqual(self.dns_rounds([], 3, s)[0], 0)
        self.now += 30 * HOUR
        downloads, reloads, waits = self.dns_rounds([lists.DownloadResult(5, 0)], 3, s)
        self.assertEqual((downloads, reloads), (1, 1))
        self.assertLessEqual(max(waits), 60)

    def test_a_failed_dns_list_update_is_retried_in_minutes(self):
        results = [lists.DownloadResult(4, 1), OSError("offline"), lists.DownloadResult(5, 0)]
        with self.assertLogs("netblock.lists", "ERROR"):
            self.assertEqual(self.dns_rounds(results, 1 + 10 + 20 + 30, self.schedule())[:2], (3, 2))

    def test_a_busy_download_changes_nothing(self):
        s = self.schedule()
        self.assertEqual(self.dns_rounds([lists.DownloadResult(0, 0, busy=True)], 1, s)[:2], (1, 0))
        self.assertTrue(s.due())

    def proxy_rounds(self, results, rounds, sched, step=5, settle=0):
        fe = types.SimpleNamespace(cfg={}, reload=mock.Mock(return_value=True), reload_token=None)
        stop = Ticks(rounds, self, step)
        with mock.patch.object(engine, "download_filters", side_effect=results) as dl, \
                mock.patch.object(engine, "_reload_token", return_value=None):
            engine._update_loop(fe, 24, stop, schedule=sched, settle=settle)
        return dl.call_count, fe.reload.call_count

    def test_proxy_lists_update_soon_after_waking_and_retry_in_minutes(self):
        self.assertEqual(self.proxy_rounds([], 5, self.schedule(last_ok=self.now)), (0, 0))
        self.assertEqual(self.proxy_rounds([(3, 0)], 5, self.schedule()), (1, 1))
        self.assertEqual(self.proxy_rounds([(2, 1), (3, 0)], 125, self.schedule()), (2, 2))

    def test_the_proxy_waits_a_moment_after_its_start(self):
        """At boot the network is not up yet, and a proxy started for a minute must not download anything."""
        self.assertEqual(self.proxy_rounds([], 5, self.schedule(), settle=60), (0, 0))

    def test_the_proxy_schedule_starts_from_the_last_download(self):
        cfg = load_config(pathlib.Path(tempfile.gettempdir()) / "netblock-absent.json")
        urls = [c["url"] for c in cfg["filters"]["lists"].values() if c.get("enabled")] + [cfg["filters"]["resources_url"]]
        manifest = {u: {"checked": 1000 + i} for i, u in enumerate(urls)}
        with mock.patch.object(engine.fetch, "load_manifest", return_value=manifest):
            self.assertEqual(engine.last_update(cfg), 1000)


if __name__ == "__main__":
    unittest.main()
