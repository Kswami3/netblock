"""Control-panel behaviour without a desktop, UAC, or any installed services."""
import json
import os
import pathlib
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
import _isolate  # noqa: E402,F401

try:
    import netblock_gui as gui
except ImportError as exc:
    if exc.name not in ("tkinter", "_tkinter"):
        raise
    raise unittest.SkipTest("Tk is not installed") from exc


class PanelTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = pathlib.Path(temp.name)
        self.dns = self.home / "dns.json"
        self.proxy = self.home / "proxy.json"
        env = mock.patch.dict(os.environ, NETBLOCK_HOME=temp.name, NETBLOCK_CONFIG="",
                              NETBLOCK_STATUS_FILE=str(self.dns), NETBLOCK_STATS_FILE=str(self.proxy))
        env.start()
        self.addCleanup(env.stop)

    def test_dns_status_is_checked_against_the_process(self):
        self.dns.write_text(json.dumps({"dns": {"ok": True}, "pid": 100, "started": 1}))
        for alive in (True, False, None):
            with mock.patch.object(gui, "_process_alive", return_value=alive):
                self.assertIs(gui.read_dns_ok(self.home), alive)
        self.dns.write_text('{"dns": null, "dashboard": []}')
        self.assertIsNone(gui.read_dns_ok(self.home))
        self.assertEqual(gui.get_dashboard_port(self.home), 3000)

    @unittest.skipUnless(os.name == "nt", "Windows process timestamps")
    def test_pid_reuse(self):
        self.assertTrue(gui._process_alive({"pid": os.getpid(), "started": int(time.time())}))
        self.assertFalse(gui._process_alive({"pid": os.getpid(), "started": 1}))

    @unittest.skipUnless(os.name == "nt", "Windows listener ownership")
    def test_protected_dns_process_matches_both_pid_and_udp_port(self):
        self.dns.write_text(json.dumps({"dns": {"ok": True, "port": 53}, "pid": 1024, "started": 1}))
        with mock.patch.object(gui, "_process_alive", return_value=None), mock.patch.object(gui.subprocess, "run") as run:
            run.return_value.returncode = 0
            run.return_value.stdout = "  UDP    0.0.0.0:53   *:*   1024"
            self.assertIs(gui.read_dns_ok(self.home), True)
            run.return_value.stdout = "  UDP    0.0.0.0:53   *:*   3000\n  UDP 127.0.0.1:5353  *:*  1024"
            self.assertIs(gui.read_dns_ok(self.home), False)
            run.side_effect = gui.subprocess.TimeoutExpired("netstat", 2)
            self.assertIsNone(gui.read_dns_ok(self.home))

    def laptop(self, pac, **section):
        full = {"title": "This laptop: protected", "problems": [], "state": "protected", "updated": time.time(), "pac_port": 8081,
                "without_pac": {"title": "This laptop: partly protected", "problems": ["No page filter."], "state": "partial"}}
        self.dns.write_text(json.dumps({"laptop": dict(full, **section)}))
        with mock.patch.object(gui, "windows_pac_url", return_value=pac):
            return gui.laptop_line(self.home)

    def test_laptop_line(self):
        pac = "http://127.0.0.1:8081/proxy.pac"
        self.assertEqual(self.laptop(pac), ("This laptop: protected", "protected"))
        self.assertEqual(self.laptop(pac, state="partial", title="This laptop: partly protected", problems=["A.", "B."]),
                         ("This laptop: partly protected\nA.\nB.", "partial"))
        for other in (None, "http://vpn.example/x.pac"):                 # the service cannot see the browser setting
            self.assertEqual(self.laptop(other), ("This laptop: partly protected\nNo page filter.", "partial"))

    def test_laptop_line_is_unknown_when_the_service_is_silent(self):
        self.assertEqual(self.laptop(None, updated=time.time() - 91), ("This laptop: unknown", "unknown"))
        self.dns.write_text("{}")
        self.assertEqual(gui.laptop_line(self.home), ("This laptop: unknown", "unknown"))

    def test_the_panel_shows_the_laptop_line(self):
        app = mock.MagicMock(_busy=False, _last_action=None, root_dir=self.home)
        gui.NetblockApp._show_state(app, ((True, "Proxy filtering", "green"), 0.0, None, ("This laptop: protected", "protected")))
        app.laptop_lbl.configure.assert_called_with(text="This laptop: protected", fg=gui.TEAL)

    def test_proxy_heartbeat_and_engine_are_separate(self):
        for data, expected in [({"updated": 990, "engine": True}, "green"),
                               ({"updated": 880, "engine": True}, "gray"),
                               ({"updated": 990, "engine": False}, "amber"),
                               ({"updated": 990, "engine": True, "running": False}, "red"),
                               ([], "gray")]:
            self.proxy.write_text(json.dumps(data))
            with mock.patch.object(gui.time, "time", return_value=1000):
                self.assertEqual(gui.proxy_label(self.home)[1], expected)

    def test_custom_config_and_bad_port(self):
        self.dns.write_text('{"dashboard":{"port":3050}}')
        cfg = self.home / "custom.json"
        with mock.patch.dict(os.environ, NETBLOCK_CONFIG=str(cfg)):
            cfg.write_text('{"dashboard":{"port":70000}}')
            self.assertEqual(gui.get_dashboard_port(self.home), 3050)
            cfg.write_text('{"dashboard":{"port":3210}}')
            self.assertEqual(gui.get_dashboard_port(self.home), 3210)

    def test_close_without_tray_exits_and_with_tray_hides(self):
        app = gui.NetblockApp.__new__(gui.NetblockApp)
        app.root = mock.Mock()
        app._tray_icon = None
        app._on_close()
        app.root.destroy.assert_called_once_with()
        app.root.withdraw.assert_not_called()
        app._tray_icon = mock.Mock(visible=True)
        app._on_close()
        app.root.withdraw.assert_called_once_with()

    def test_run_reports_exit_code_and_rejects_an_overlapping_command(self):
        with mock.patch.object(gui.subprocess, "run", return_value=mock.Mock(stdout="", stderr="error", returncode=3)):
            self.assertIn("exit 3", gui.run_nb(self.home, "update"))
        app = gui.NetblockApp.__new__(gui.NetblockApp)
        app._busy = True
        with mock.patch.object(gui.threading, "Thread") as thread:
            app.do_restart()
            thread.assert_not_called()

    def test_stop_checks_children_after_the_launcher_exits(self):
        running = (True, "Proxy filtering", "green")
        with mock.patch.object(gui, "service_state", return_value=running):
            self.assertIn("DNS and proxy", gui.verify_stop(self.home, running, wait=0))
        with mock.patch.object(gui, "service_state", return_value=(False, "Proxy stopped", "red")):
            self.assertEqual(gui.verify_stop(self.home, running, wait=0), "")

    def test_update_streams_output_and_reports_partial_failure(self):
        py = self.home / ".venv" / "Scripts" / "python.exe"
        py.parent.mkdir(parents=True)
        py.touch()
        output = []
        with mock.patch.object(gui.subprocess, "Popen") as popen:
            proc = popen.return_value.__enter__.return_value
            proc.stdout = ["Checking DNS lists...", "1 failed/rejected"]
            proc.wait.return_value = 1
            self.assertEqual(gui.update_lists(self.home, output.append), 1)
            self.assertEqual(popen.call_args.args[0], [str(py), "-u", "-m", "netblock", "update"])
            self.assertEqual(output, proc.stdout)
            self.assertFalse(proc.wait.call_args.kwargs)

    def test_update_before_setup_has_guidance(self):
        output = []
        self.assertEqual(gui.update_lists(self.home, output.append), 1)
        self.assertIn("setup", output[0])

    def test_dashboard_url_honors_host_port_and_fragment(self):
        cfg = self.home / "custom.json"
        with mock.patch.dict(os.environ, NETBLOCK_CONFIG=str(cfg)):
            cfg.write_text('{"dashboard":{"host":"0.0.0.0","port":3055}}')
            self.assertEqual(gui.get_dashboard_url(self.home), "http://localhost:3055")
            self.assertEqual(gui.get_dashboard_url(self.home, "Setup"), "http://localhost:3055#Setup")
            cfg.write_text('{"dashboard":{"host":"127.0.0.2","port":3055}}')
            self.assertEqual(gui.get_dashboard_url(self.home), "http://127.0.0.2:3055")
            cfg.write_text('{"dashboard":{"host":"::1","port":3055}}')
            self.assertEqual(gui.get_dashboard_url(self.home), "http://[::1]:3055")

    def test_parse_info_and_pause_until_and_setup_detection(self):
        sample = (
            "This PC's address     : 192.168.1.12   (reserve it)\n"
            "1) Router DNS server  : 192.168.1.12   <- blocks ads\n"
            "2) Auto proxy (PAC)   : http://192.168.1.12:8081/proxy.pac <- optional\n"
            "Dashboard (this PC)   : http://localhost:3000\n"
        )
        parsed = gui.parse_info_text(sample)
        self.assertEqual(parsed["ip"], "192.168.1.12")
        self.assertEqual(parsed["pac"], "http://192.168.1.12:8081/proxy.pac")
        self.assertEqual(parsed["dash"], "http://localhost:3000")

        self.assertFalse(gui.is_setup_complete(self.home))
        py = self.home / ".venv" / "Scripts" / "python.exe"
        py.parent.mkdir(parents=True)
        py.touch()
        self.assertTrue(gui.is_setup_complete(self.home))

        pause = self.home / "pause.txt"
        with mock.patch.dict(os.environ, NETBLOCK_PAUSE_FILE=str(pause)):
            self.assertEqual(gui.read_pause_until(self.home), 0.0)
            future = time.time() + 600
            pause.write_text(str(future))
            self.assertGreater(gui.read_pause_until(self.home), time.time())
            pause.write_text("100")
            self.assertEqual(gui.read_pause_until(self.home), 0.0)

    @unittest.skipUnless(os.name == "nt", "Windows listener ownership")
    def test_protected_dns_process_matches_udpv6(self):
        self.dns.write_text(json.dumps({"dns": {"ok": True, "port": 53}, "pid": 2048, "started": 1}))
        with mock.patch.object(gui, "_process_alive", return_value=None), mock.patch.object(gui.subprocess, "run") as run:
            run.side_effect = [
                mock.Mock(returncode=0, stdout="  UDP    0.0.0.0:53   *:*   9999"),
                mock.Mock(returncode=0, stdout="  UDPv6  [::]:53      *:*   2048"),
            ]
            self.assertIs(gui.read_dns_ok(self.home), True)
