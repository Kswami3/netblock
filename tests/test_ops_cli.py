"""Tests for netblock.cli (the cross-platform command line). No servers are started, no network is used."""
import contextlib
import copy
import os
import pathlib
import socket
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

import os as _os, sys as _sys  # noqa: E401
_sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  (temp NETBLOCK_USER_DIR: tests never touch the real data/user files)
from netblock import cli  # noqa: E402
from netblock.config import DEFAULTS  # noqa: E402


@contextlib.contextmanager
def quiet_machine():
    """doctor's machine checks (port owner, network profile, power plan) call read-only system tools: stub them so the
    tests do not depend on the machine they run on."""
    ok = lambda name: cli.Result("ok", name, "")  # noqa: E731
    with mock.patch.object(cli, "check_dns_port_owner", return_value=ok("port owner")), \
            mock.patch.object(cli, "check_network_profile", return_value=ok("network profile")), \
            mock.patch.object(cli, "check_power_plan", return_value=ok("power plan")):
        yield


class Checks(unittest.TestCase):
    def test_python_version(self):
        self.assertEqual(cli.check_python((3, 12, 1)).level, "ok")
        self.assertEqual(cli.check_python((3, 9, 7)).level, "fail")
        self.assertEqual(cli.check_python().level, "ok")          # the interpreter running the tests

    def test_modules(self):
        res = cli.check_modules(find=lambda m: object())
        self.assertTrue(all(r.level == "ok" for r in res))
        res = cli.check_modules(find=lambda m: None if m == "adblock" else object())
        bad = [r for r in res if r.level == "fail"]
        self.assertEqual([r.name for r in bad], ["module adblock"])
        self.assertIn("pip install", bad[0].detail)

        def boom(m):
            raise ValueError("bad spec")
        self.assertTrue(all(r.level == "fail" for r in cli.check_modules(find=boom)))

    def test_config_valid_and_broken(self):
        with tempfile.TemporaryDirectory() as d:
            good = pathlib.Path(d, "good.json")
            good.write_text("{}", encoding="utf-8")
            self.assertEqual(cli.check_config(str(good)).level, "ok")
            bad = pathlib.Path(d, "bad.json")
            bad.write_text("{not json", encoding="utf-8")
            r = cli.check_config(str(bad))
            self.assertEqual(r.level, "fail")
            self.assertTrue(r.detail)

    def test_config_validator_is_used_when_present(self):
        from netblock import config as cfgmod
        with tempfile.TemporaryDirectory() as d:
            f = pathlib.Path(d, "c.json")
            f.write_text("{}", encoding="utf-8")
            with mock.patch.object(cfgmod, "validate_config", lambda cfg: ["dns.port must be 1-65535"], create=True):
                r = cli.check_config(str(f))
                self.assertEqual(r.level, "warn")
                self.assertIn("dns.port", r.detail)
            with mock.patch.object(cfgmod, "validate_config", lambda cfg: 1 / 0, create=True):
                self.assertEqual(cli.check_config(str(f)).level, "warn")   # a crashing validator never crashes doctor

    def test_ports_report_without_binding(self):
        cfg = copy.deepcopy(DEFAULTS)
        res = cli.check_ports(cfg, listening=lambda h, p: p == 3000, udp_free=lambda p: False)
        text = {r.name: r.detail for r in res}
        self.assertIn("in use", text["port dashboard"])
        self.assertIn("free", text["port proxy"])
        self.assertIn("in use", text["port dns udp/53"])
        self.assertTrue(all(r.level == "ok" for r in res))        # informational only

    def test_real_port_helpers_on_ephemeral_ports(self):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        s.listen(1)
        port = s.getsockname()[1]
        try:
            self.assertTrue(cli.tcp_listening("127.0.0.1", port))
        finally:
            s.close()
        self.assertFalse(cli.tcp_listening("127.0.0.1", port, timeout=0.2))
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.bind(("127.0.0.1", 0))
        try:
            self.assertFalse(cli.udp_bindable(u.getsockname()[1]))
        finally:
            u.close()

    def test_mitm_acl_parser(self):
        safe = ("C:\\x\\mitm NT AUTHORITY\\SYSTEM:(OI)(CI)(F)\n           BUILTIN\\Administrators:(OI)(CI)(F)\n"
                "           PC\\me:(OI)(CI)(F)\n")
        self.assertIsNone(cli.mitm_acl_problem(safe))
        for broad in ("BUILTIN\\Users:(OI)(CI)(RX)", "Everyone:(F)", "NT AUTHORITY\\Authenticated Users:(M)"):
            self.assertIsNotNone(cli.mitm_acl_problem(safe + broad + "\n"), broad)

    def test_mitm_permissions_uses_icacls_on_windows_only(self):
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d)
            fake = mock.Mock(return_value=mock.Mock(stdout="Everyone:(F)"))
            with mock.patch.object(cli.sys, "platform", "win32"):
                self.assertEqual(cli.check_mitm_permissions(run=fake, path=p).level, "fail")
                fake.side_effect = OSError("no icacls")
                self.assertEqual(cli.check_mitm_permissions(run=fake, path=p).level, "warn")
            with mock.patch.object(cli.sys, "platform", "linux"):
                self.assertEqual(cli.check_mitm_permissions(run=fake, path=p).level, "ok")
            self.assertEqual(cli.check_mitm_permissions(run=fake, path=p / "missing").level, "ok")

    def test_list_ages(self):
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d)
            self.assertIsNone(cli.list_age_hours(p, "*.txt"))
            self.assertIsNone(cli.list_age_hours(p / "nope", "*.txt"))
            f = p / "ads_x.txt"
            f.write_text("x")
            old = time.time() - 5 * 3600
            os.utime(f, (old, old))
            self.assertAlmostEqual(cli.list_age_hours(p, "*_*.txt"), 5, delta=0.1)


class Commands(unittest.TestCase):
    def setUp(self):                      # keep the CLI output out of the test log
        import contextlib
        import io
        self._cm = contextlib.redirect_stdout(io.StringIO())
        self._cm.__enter__()
        self.addCleanup(self._cm.__exit__, None, None, None)

    def test_info_lines(self):
        cfg = copy.deepcopy(DEFAULTS)
        lines = "\n".join(cli.info_lines(cfg, "192.168.1.10"))
        self.assertIn("192.168.1.10", lines)
        self.assertIn("http://127.0.0.1:8081/proxy.pac (this PC only)", lines)
        self.assertIn("127.0.0.1:8080 (this PC only)", lines)
        self.assertIn("localhost:3000", lines)
        cfg["pac"]["host"] = cfg["proxy"]["listen_host"] = "0.0.0.0"
        lines = "\n".join(cli.info_lines(cfg, "192.168.1.10"))
        self.assertIn("http://192.168.1.10:8081/proxy.pac", lines)
        self.assertIn("192.168.1.10:8080", lines)
        self.assertNotIn("this PC only", lines)
        cfg["pac"]["enabled"] = False
        self.assertNotIn("proxy.pac", "\n".join(cli.info_lines(cfg, "192.168.1.10")))

    def test_proxy_command_matches_run_proxy_script(self):
        cfg = copy.deepcopy(DEFAULTS)
        cmd = cli.proxy_command(cfg, mitmdump="mitmdump", confdir="C:/conf")
        self.assertEqual(cmd[0], "mitmdump")
        self.assertIn("-s", cmd)
        self.assertTrue(cmd[cmd.index("-s") + 1].endswith("proxy_addon.py"))
        self.assertIn("confdir=C:/conf", cmd)
        self.assertIn("connection_strategy=lazy", cmd)
        self.assertEqual(cmd[cmd.index("--listen-host") + 1], "127.0.0.1")
        self.assertEqual(cmd[cmd.index("--listen-port") + 1], "8080")
        wg = cli.proxy_command(cfg, wireguard=True, wg_port=51999, extra=["--flow-detail", "0"], mitmdump="m")
        self.assertIn("wireguard@51999", wg)
        self.assertNotIn("--listen-port", wg)
        self.assertEqual(wg[-2:], ["--flow-detail", "0"])

    def test_run_dispatch(self):
        with mock.patch.object(cli.subprocess, "call", return_value=7) as call:
            self.assertEqual(cli.main(["run", "dns", "--port", "5353"]), 7)
            args = call.call_args[0][0]
            self.assertEqual(args[1:3], ["-m", "netblock.dns_server"])
            self.assertEqual(args[-2:], ["--port", "5353"])
        self.assertEqual(cli.main(["run"]), 2)
        self.assertEqual(cli.main(["run", "bogus"]), 2)

    def test_run_proxy_dispatch_creates_no_server(self):
        with mock.patch.object(cli.subprocess, "call", return_value=0) as call, \
                mock.patch.object(pathlib.Path, "mkdir"):
            self.assertEqual(cli.main(["run", "proxy", "--wireguard", "--wg-port", "51888"]), 0)
            self.assertIn("wireguard@51888", call.call_args[0][0])

    def test_status_returns_healthcheck_exit_code_and_restores_argv(self):
        from netblock import healthcheck
        before = list(sys.argv)
        with mock.patch.object(healthcheck, "main", side_effect=SystemExit(1)):
            self.assertEqual(cli.main(["status"]), 1)
        with mock.patch.object(healthcheck, "main", side_effect=SystemExit(0)):
            self.assertEqual(cli.main(["status"]), 0)
        self.assertEqual(sys.argv, before)

    def test_config_check_command(self):
        with mock.patch.object(cli, "load_config_problems", return_value=({}, [])):
            self.assertEqual(cli.main(["config", "check"]), 0)
        with mock.patch.object(cli, "load_config_problems", return_value=({}, ["x is wrong"])):
            self.assertEqual(cli.main(["config", "check"]), 1)
        with mock.patch.object(cli, "load_config_problems", return_value=(None, ["JSONDecodeError: boom"])):
            self.assertEqual(cli.main(["config", "check"]), 1)
        self.assertEqual(cli.main(["config"]), 2)

    def test_update_reports_failures_in_exit_code(self):
        import netblock
        from netblock import lists
        fake_engine = mock.Mock()
        for filters, expected in (((3, 0), 0), ((2, 1), 1)):
            fake_engine.download_filters.return_value = filters
            with mock.patch.object(cli, "notify_server", return_value=True) as notify, \
                    mock.patch.object(lists, "download_sources", return_value=(5, 0)), \
                    mock.patch.dict(sys.modules, {"netblock.engine": fake_engine}), \
                    mock.patch.object(netblock, "engine", fake_engine, create=True):
                self.assertEqual(cli.cmd_update([]), expected)
                notify.assert_called_once_with()
                fake_engine.request_reload.assert_called_once_with()
                fake_engine.reset_mock()

    def test_doctor_runs_and_fails_only_on_hard_problems(self):
        lines = []
        with mock.patch.object(cli, "check_modules", return_value=[cli.Result("ok", "module x", "installed")]), \
                mock.patch.object(cli, "check_mitm_permissions", return_value=cli.Result("ok", "CA key folder", "")), \
                mock.patch.object(cli, "check_user_files", return_value=cli.Result("ok", "user files", "")), \
                mock.patch.object(cli, "check_lists", return_value=[cli.Result("warn", "DNS lists", "stale")]), \
                mock.patch.object(cli, "check_ports", return_value=[]), quiet_machine():
            self.assertEqual(cli.run_doctor(out=lines.append), 0)       # warnings do not fail
        self.assertTrue(any("WARN" in ln for ln in lines))
        self.assertIn("0 problem(s), 1 warning(s)", lines[-1])
        with mock.patch.object(cli, "check_modules", return_value=[cli.Result("fail", "module x", "missing")]), \
                mock.patch.object(cli, "check_mitm_permissions", return_value=cli.Result("ok", "c", "")), \
                mock.patch.object(cli, "check_lists", return_value=[]), mock.patch.object(cli, "check_ports", return_value=[]), \
                quiet_machine():
            self.assertEqual(cli.run_doctor(out=lambda s: None), 1)

    def test_main_module_exists(self):
        self.assertTrue((pathlib.Path(cli.__file__).parent / "__main__.py").exists())


if __name__ == "__main__":
    unittest.main()
