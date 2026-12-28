"""Tests for the non-fatal warnings added to netblock.healthcheck (Public network, stale lists, stale proxy stats)."""
import os
import pathlib
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

import os as _os, sys as _sys  # noqa: E401
_sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  (temp NETBLOCK_USER_DIR: tests never touch the real data/user files)
from netblock import healthcheck as hc  # noqa: E402


def _runner(stdout="", raises=None):
    def run(cmd, **kw):
        if raises:
            raise raises
        return mock.Mock(stdout=stdout)
    return run


class PublicNetwork(unittest.TestCase):
    def test_non_windows_never_runs_anything(self):
        with mock.patch.object(hc.sys, "platform", "linux"):
            self.assertEqual(hc.public_network_names(runner=_runner(raises=AssertionError("must not run"))), [])

    def test_parses_single_list_empty_and_garbage(self):
        with mock.patch.object(hc.sys, "platform", "win32"):
            self.assertEqual(hc.public_network_names(_runner('"Jio"')), ["Jio"])
            self.assertEqual(hc.public_network_names(_runner('["Cafe","Hotel"]')), ["Cafe", "Hotel"])
            self.assertEqual(hc.public_network_names(_runner("")), [])
            self.assertEqual(hc.public_network_names(_runner("not json")), [])
            self.assertEqual(hc.public_network_names(_runner(raises=OSError("no powershell"))), [])


class Ages(unittest.TestCase):
    def test_filter_list_age(self):
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d)
            self.assertIsNone(hc.filter_list_age_hours(p))
            a, b = p / "easylist.txt", p / "easyprivacy.txt"
            a.write_text("x")
            b.write_text("x")
            now = time.time()
            os.utime(a, (now - 200 * 3600, now - 200 * 3600))
            os.utime(b, (now - 10 * 3600, now - 10 * 3600))
            self.assertAlmostEqual(hc.filter_list_age_hours(p, now), 10, delta=0.1)   # newest file counts

    def test_proxy_stats_age(self):
        with tempfile.TemporaryDirectory() as d:
            f = pathlib.Path(d, "proxy_stats.json")
            self.assertIsNone(hc.proxy_stats_age_s(f))
            f.write_text("{}")
            old = time.time() - 3600
            os.utime(f, (old, old))
            self.assertAlmostEqual(hc.proxy_stats_age_s(f), 3600, delta=5)


class Warnings(unittest.TestCase):
    def test_collects_all_three_and_nothing_when_healthy(self):
        with mock.patch.object(hc, "public_network_names", return_value=["Jio"]), \
                mock.patch.object(hc, "filter_list_age_hours", return_value=100.0), \
                mock.patch.object(hc, "proxy_stats_age_s", return_value=5000.0):
            w = hc.collect_warnings()
        self.assertEqual(len(w), 3)
        self.assertIn("Public", w[0])
        self.assertIn("STALE", w[1])
        self.assertIn("proxy stats", w[2])
        with mock.patch.object(hc, "public_network_names", return_value=[]), \
                mock.patch.object(hc, "filter_list_age_hours", return_value=5.0), \
                mock.patch.object(hc, "proxy_stats_age_s", return_value=None):
            self.assertEqual(hc.collect_warnings(), [])
        with mock.patch.object(hc, "public_network_names", return_value=[]), \
                mock.patch.object(hc, "filter_list_age_hours", return_value=None), \
                mock.patch.object(hc, "proxy_stats_age_s", return_value=30.0):
            self.assertEqual(hc.collect_warnings(), [])            # no filter lists / fresh stats: silent

    def test_warnings_do_not_change_exit_code(self):
        """main() must stay exit 0 when only warnings exist: stub the DNS probes to look healthy."""
        def fake_ask(host, port, name):
            return (0, ["0.0.0.0"]) if name == "doubleclick.net" else (0, ["93.184.216.34"])
        with mock.patch.object(hc, "ask", fake_ask), \
                mock.patch.object(hc, "collect_warnings", return_value=["something is stale"]), \
                mock.patch.object(hc.sys, "argv", ["healthcheck"]), \
                mock.patch("socket.create_connection", side_effect=OSError), \
                mock.patch("builtins.print") as pr:
            files = [mock.Mock(**{"stat.return_value.st_mtime": time.time()})]
            with mock.patch("pathlib.Path.glob", return_value=files):
                with self.assertRaises(SystemExit) as cm:
                    hc.main()
        self.assertEqual(cm.exception.code, 0)
        printed = " ".join(str(c) for call in pr.call_args_list for c in call.args)
        self.assertIn("something is stale", printed)


if __name__ == "__main__":
    unittest.main()
