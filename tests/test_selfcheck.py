"""netblock.selfcheck: does the status tell the truth about this laptop?"""
import io
import json
import os
import pathlib
import socket
import sys
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stdout
from types import SimpleNamespace
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import _isolate  # noqa: E402,F401  (temp NETBLOCK_HOME: tests never touch the real data)
from netblock import healthcheck, runstate, selfcheck  # noqa: E402
from netblock.config import load_config  # noqa: E402

DNS_RUN = 'Only your browser is filtered. Run "netblock protect" as administrator to cover every app.'
DNS_NOTHING = 'Windows is not using netblock. Run "netblock protect" as administrator.'
DNS_GUARDED = "Windows is not using netblock right now. A VPN may be controlling DNS, or netblock has just started."
PROXY = "The page filter is not running, so pop-ups and cookie banners are not removed."
PAC = "Windows is not set to use netblock's page filter."
LOADING = "Block lists are still loading."
OFFLINE = "No internet, or this network blocks DNS."
FINE = dict(dns_routed=True, upstream_ok=True, proxy_running=True, paused=False, loading=False, guard_installed=True)


def answers(*ips):
    return lambda name, *a: [(socket.AF_INET, None, 0, "", (ip, 0)) for ip in ips]


class Verdict(unittest.TestCase):
    def check(self, state, title, problems, **changes):
        self.assertEqual(selfcheck.laptop_status(**dict(FINE, **changes)),
                         {"state": state, "title": "This laptop: " + title, "problems": problems})

    def test_everything_fine(self):
        self.check("protected", "protected", [])
        self.check("protected", "protected", [], pac_ok=True)

    def test_only_the_browser_is_filtered(self):
        self.check("partial", "partly protected", [DNS_RUN], dns_routed=False, guard_installed=False)
        self.check("partial", "partly protected", [DNS_GUARDED], dns_routed=False)

    def test_the_page_filter_is_missing(self):
        self.check("partial", "partly protected", [PROXY], proxy_running=False)
        self.check("partial", "partly protected", [PAC], pac_ok=False)

    def test_nothing_is_filtered(self):
        self.check("off", "not protected", [DNS_NOTHING, PROXY], dns_routed=False, guard_installed=False, proxy_running=False)
        self.check("off", "not protected", [DNS_GUARDED, PROXY], dns_routed=False, proxy_running=False)
        self.check("off", "not protected", [DNS_NOTHING, PAC], dns_routed=False, guard_installed=False, pac_ok=False)

    def test_offline_wins_over_everything(self):
        self.check("offline", "no internet", [OFFLINE], upstream_ok=False)
        self.check("offline", "no internet", [OFFLINE], upstream_ok=False, dns_routed=False, proxy_running=False,
                   paused=True, loading=True)

    def test_paused(self):
        self.check("paused", "filtering paused", [], paused=True)

    def test_lists_still_loading(self):
        self.check("partial", "partly protected", [LOADING], loading=True)


class Routing(unittest.TestCase):
    def test_only_netblocks_own_answers_count(self):
        for ip, routed in (("127.0.0.1", True), ("127.0.0.2", True), ("10.0.0.1", False), ("0.0.0.0", False)):
            self.assertIs(selfcheck.system_uses_netblock(answers(ip)), routed, ip)
        self.assertIs(selfcheck.system_uses_netblock(answers()), False)

    def test_an_error_means_no(self):
        self.assertIs(selfcheck.system_uses_netblock(mock.Mock(side_effect=socket.gaierror(11001, "not found"))), False)

    def test_a_hung_lookup_means_no_within_the_timeout(self):
        gate = threading.Event()
        self.addCleanup(gate.set)
        t0 = time.monotonic()
        self.assertIs(selfcheck.system_uses_netblock(lambda *a: gate.wait(20), timeout=0.2), False)
        self.assertLess(time.monotonic() - t0, 2)

    def test_the_browser_setting(self):
        cfg = load_config(pathlib.Path(tempfile.gettempdir()) / "netblock-absent.json")
        for url, ok in (("http://127.0.0.1:8081/proxy.pac", True), ("http://192.168.1.19:8081/proxy.pac", True),
                        ("http://vpn.example/proxy.pac", False), (None, False)):
            with mock.patch.object(selfcheck, "windows_pac_url", return_value=url), \
                    mock.patch.object(selfcheck, "windows_proxy", return_value=None):
                self.assertIs(selfcheck.page_filter_set(cfg), ok, url)
        with mock.patch.object(selfcheck, "windows_pac_url", return_value=None), \
                mock.patch.object(selfcheck, "windows_proxy", return_value="127.0.0.1:8080"):
            self.assertIs(selfcheck.page_filter_set(cfg), True)


class LiveCheck(unittest.TestCase):
    def make(self, routed=True):
        self.resolver = SimpleNamespace(can_resolve=lambda: True, paused_until=0.0)
        self.matcher = SimpleNamespace(loading=False)
        return selfcheck.LaptopCheck(self.resolver, self.matcher, routed=lambda: routed, proxy=lambda: True,
                                     guard=lambda: True, pac_port=8081)

    def test_nothing_is_claimed_before_the_first_check(self):
        self.assertIsNone(self.make().status())

    def test_a_pause_shows_at_once(self):
        c = self.make()
        c.step()
        self.assertEqual(c.status()["state"], "protected")
        self.resolver.paused_until = time.time() + 60
        self.assertEqual(c.status()["state"], "paused")

    def test_the_status_file_section(self):
        with tempfile.TemporaryDirectory() as d, mock.patch.dict(os.environ, NETBLOCK_STATUS_FILE=d + "/status.json"):
            self.make().step()
            sec = runstate.read()["laptop"]
        self.assertEqual((sec["state"], sec["title"], sec["pac_port"]), ("protected", "This laptop: protected", 8081))
        self.assertEqual((sec["without_pac"]["state"], sec["without_pac"]["problems"]), ("partial", [PAC]))
        self.assertEqual(sec["inputs"], FINE)
        self.assertLess(time.time() - sec["updated"], 5)


@unittest.skipUnless(sys.platform == "win32", "the laptop status is for Windows")
class StatusCommand(unittest.TestCase):
    def run_status(self, section, routed=True, pac=True, problems=0):
        """Output and exit code of `netblock status` with every network check replaced."""
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.dict(os.environ, NETBLOCK_STATUS_FILE=d + "/status.json"), \
                mock.patch.object(sys, "argv", ["healthcheck"]), \
                mock.patch.object(healthcheck, "ask", side_effect=lambda h, p, n: (0, ["0.0.0.0" if "click" in n else "1.2.3.4"])), \
                mock.patch.object(healthcheck, "collect_warnings", return_value=[]), \
                mock.patch.object(selfcheck, "system_uses_netblock", return_value=routed), \
                mock.patch.object(selfcheck, "page_filter_set", return_value=pac):
            if section is not None:
                pathlib.Path(d, "status.json").write_text(json.dumps({"laptop": section}), encoding="utf-8")
            out = io.StringIO()
            with redirect_stdout(out), self.assertRaises(SystemExit) as e:
                healthcheck.main()
        return [ln for ln in out.getvalue().splitlines() if ln.startswith(("This laptop", "                 : "))], e.exception.code

    def section(self, age=5, **inputs):
        return {"updated": time.time() - age, "inputs": dict(FINE, **inputs)}

    def test_it_prints_the_verdict_and_keeps_the_exit_code(self):
        good, code = self.run_status(self.section())
        self.assertEqual(good, ["This laptop      : protected"])
        bad, code2 = self.run_status(self.section(guard_installed=False), routed=False)
        self.assertEqual(bad, ["This laptop      : partly protected", "                 : " + DNS_RUN])
        self.assertEqual(code, code2)

    def test_it_looks_again_instead_of_trusting_the_file(self):
        self.assertEqual(self.run_status(self.section(dns_routed=False))[0], ["This laptop      : protected"])
        self.assertEqual(self.run_status(self.section(), pac=False)[0][1], "                 : " + PAC)

    def test_unknown_when_the_service_has_not_reported(self):
        for section in (None, self.section(age=120), {"updated": time.time()}, "junk"):
            self.assertEqual(self.run_status(section)[0], ["This laptop      : unknown"])


if __name__ == "__main__":
    unittest.main()
