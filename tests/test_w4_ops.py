"""Wave 4 (ops / proxy / docs hardening): scheduled-task-aware netblock.ps1, opt-in installer switches, NETBLOCK_HOME in the
scripts, the doctor's machine checks (port 53 owner, network profile, power plan), MAC-only device rules in the proxy,
packaging / housekeeping files and README / SECURITY accuracy.

PowerShell is only ever PARSED or asked to run pure helper functions on temp folders - nothing here touches the machine's
ACLs, scheduled tasks, firewall, network profile or power settings."""
import contextlib
import importlib.metadata
import io
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import time
import types
import unittest
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ROOT))

import _isolate  # noqa: E402,F401  (temp NETBLOCK_USER_DIR: tests never touch the real data/user files)
from test_proxy_addon import AddonCase  # noqa: E402
import netblock  # noqa: E402
from netblock import cli, proxy_addon  # noqa: E402
from netblock.config import DEFAULTS  # noqa: E402
from netblock.devices import DeviceTracker  # noqa: E402
from netblock.proxy_state import ProxyState  # noqa: E402
from netblock.services import SERVICE_NAMES  # noqa: E402

POWERSHELL = shutil.which("powershell") or shutil.which("pwsh")
PS = {name: (ROOT / name).read_text(encoding="utf-8-sig") for name in
      ("netblock.ps1", "install_tasks.ps1", "setup_firewall.ps1", "setup.ps1", "run_proxy.ps1", "run_dns.ps1")}
README = (ROOT / "README.md").read_text(encoding="utf-8")
SECURITY = (ROOT / "SECURITY.md").read_text(encoding="utf-8")


def run_ps(script, timeout=60):
    """Run a PowerShell snippet that only does pure work (parsing, temp-folder file moves)."""
    return subprocess.run([POWERSHELL, "-NoProfile", "-NonInteractive", "-Command", script],
                          capture_output=True, text=True, timeout=timeout)


def ps_function(source, name):
    m = re.search(r"^function %s\b.*?^}\s*$" % re.escape(name), source, re.S | re.M)
    assert m, "function %s not found" % name
    return m.group(0)


# =========================================================================================== PowerShell scripts
@unittest.skipUnless(POWERSHELL, "PowerShell not available")
class ScriptsParse(unittest.TestCase):
    def test_every_script_parses(self):
        names = sorted(p.name for p in ROOT.glob("*.ps1")) + ["scripts/check.ps1"]
        script = ("$bad = 0; foreach ($f in @(%s)) { $t=$null; $e=$null; "
                  "[void][System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path $f), [ref]$t, [ref]$e); "
                  "if ($e) { $bad++; \"$f : $($e[0].Message) (line $($e[0].Extent.StartLineNumber))\" } }; exit $bad"
                  % ",".join("'%s'" % n for n in names))
        out = subprocess.run([POWERSHELL, "-NoProfile", "-NonInteractive", "-Command", script], cwd=str(ROOT),
                             capture_output=True, text=True, timeout=60)
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)


@unittest.skipUnless(POWERSHELL, "PowerShell not available")
class AstGuards(unittest.TestCase):
    """Commands that change the machine must sit under an opt-in switch AND a ShouldProcess guard."""

    def guarded(self, script_name, command_regex, must_contain_switch, must_have_should_process=True):
        script = r'''
$t=$null; $e=$null
$ast = [System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path '%s'), [ref]$t, [ref]$e)
$hits = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.Extent.Text -match '%s' }, $true)
"found=$($hits.Count)"
foreach ($h in $hits) {
  $p = $h.Parent; $sw = $false; $sp = $false
  while ($p) {
    if ($p -is [System.Management.Automation.Language.IfStatementAst]) {
      foreach ($c in $p.Clauses) { $txt = $c.Item1.Extent.Text; if ($txt -match '%s') { $sw = $true }; if ($txt -match 'ShouldProcess|ShouldContinue') { $sp = $true } }
    }
    $p = $p.Parent
  }
  "cmd=[$($h.Extent.Text.Substring(0, [Math]::Min(60, $h.Extent.Text.Length)))] switch=$sw shouldprocess=$sp"
}
''' % (script_name, command_regex, must_contain_switch)
        out = subprocess.run([POWERSHELL, "-NoProfile", "-NonInteractive", "-Command", script], cwd=str(ROOT),
                             capture_output=True, text=True, timeout=60)
        lines = out.stdout.strip().splitlines()
        self.assertTrue(lines and lines[0].startswith("found="), out.stdout + out.stderr)
        found = int(lines[0].split("=")[1])
        self.assertGreater(found, 0, "no %s call found in %s" % (command_regex, script_name))
        for ln in lines[1:]:
            self.assertIn("switch=True", ln, ln)
            if must_have_should_process:
                self.assertIn("shouldprocess=True", ln, ln)

    def test_network_profile_change_only_with_the_switch_and_confirmation(self):
        self.guarded("setup_firewall.ps1", r"^Set-NetConnectionProfile", r"\$SetNetworkPrivate")
        self.assertIn("[switch]$SetNetworkPrivate", PS["setup_firewall.ps1"])
        self.assertIn("ShouldContinue", PS["setup_firewall.ps1"])               # asks first unless -Force
        self.assertIn("$Force -or", PS["setup_firewall.ps1"])

    def test_power_changes_only_with_the_switch_and_should_process(self):
        # the "restore" path runs only for -RestoreSleep / -Remove (function body), the "prevent" path only for -PreventSleep
        self.guarded("install_tasks.ps1", r"^&\s*powercfg /change (standby|hibernate)-timeout-ac 0", r"\$PreventSleep")
        text = PS["install_tasks.ps1"]
        self.assertIn("[switch]$PreventSleep", text)
        self.assertIn("[switch]$RestoreSleep", text)
        fn = ps_function(text, "Restore-SleepSettings")
        self.assertIn("ShouldProcess", fn)
        self.assertEqual(len(re.findall(r"&\s*powercfg /change", text)), 3)   # 1 restore call + the 2 prevent calls
        self.assertIn("Restore-SleepSettings", text.split("if ($Remove) {", 1)[1].split("return", 1)[0])   # -Remove reverts it

    def test_no_python_runs_elevated_from_the_installer(self):
        code = "\n".join(ln for ln in PS["install_tasks.ps1"].splitlines() if not ln.lstrip().startswith("#"))
        self.assertNotRegex(code, r"python(\.exe)?\b.*-c\b", "the installer must not run the venv interpreter")
        self.assertNotIn("$venvPy", code)
        self.assertNotIn("migrate_user_files", code)
        self.assertIn("Move-LegacyUserFiles", code)

    def test_data_and_config_are_private_and_config_is_read_only_for_the_service(self):
        text = PS["install_tasks.ps1"]
        self.assertIn('$cfgRight = if ($ConfigWritable) { "M" } else { "R" }', text)
        self.assertIn("[switch]$ConfigWritable", text)
        # data\ and logs\ lose inherited access (no 'Users' read) in both modes
        self.assertGreaterEqual(len(re.findall(r'"/inheritance:r", "/grant:r"\) \+ \$private', text)), 3)
        self.assertNotIn("S-1-3-3", text)              # no CREATOR OWNER grant (the name only appears in an exclusion regex)
        self.assertNotIn("CREATOR OWNER:", text)
        # the legacy root grant for Users (RX) is only on the code folder, never granted to data/logs
        self.assertEqual(len(re.findall(r"S-1-5-32-545", text)), 1)
        # -Remove turns inheritance back on for what the installer made private
        removal = text.split("if ($Remove) {", 1)[1].split("$me = ", 1)[0]
        for what in ('"data"', '"logs"', '"config.json"', '".env"'):
            self.assertIn(what, removal)
        self.assertIn('"/reset"', removal)

    def test_tasks_carry_netblock_home(self):
        text = PS["install_tasks.ps1"]
        self.assertIn("function New-TaskArgument", text)
        self.assertIn("NETBLOCK_HOME", ps_function(text, "New-TaskArgument") + text)
        self.assertIn("-Argument (New-TaskArgument", text)


@unittest.skipUnless(POWERSHELL, "PowerShell not available")
class InstallerHelpers(unittest.TestCase):
    """Pure helpers of install_tasks.ps1, run in a throw-away PowerShell on temp folders."""

    def test_powercfg_numbers_are_read_without_caring_about_the_language(self):
        src = ps_function(PS["install_tasks.ps1"], "ConvertFrom-PowerCfg")
        sample = "Min: 0x00000000`nMax: 0xffffffff`nInc: 0x00000001`nAC: 0x00000708`nDC: 0x000002d0"
        out = run_ps('%s; $r = ConvertFrom-PowerCfg "%s"; $r -join ","; ($null -eq (ConvertFrom-PowerCfg "garbage"))' % (src, sample))
        self.assertEqual(out.stdout.split(), ["1800,720", "True"], out.stdout + out.stderr)

    def test_legacy_files_move_without_overwriting(self):
        tmp = pathlib.Path(tempfile.mkdtemp(prefix="nb-mig-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        code, dest = tmp / "code", tmp / "data-user"
        code.mkdir(); dest.mkdir()
        (code / "allowlist.txt").write_text("a.example.com\n")            # only legacy -> moved
        (code / "rewrites.txt").write_text("legacy rewrite\n")            # target has content -> left, warning
        (dest / "rewrites.txt").write_text("keep this\n")
        (code / "custom_blocklist.txt").write_text("x.example.net\n")     # target exists but EMPTY -> legacy wins
        (dest / "custom_blocklist.txt").write_text("")
        src = ps_function(PS["install_tasks.ps1"], "Move-LegacyUserFiles")
        out = run_ps("$userFiles = @('allowlist.txt','custom_blocklist.txt','rewrites.txt','custom_filters.txt'); %s; "
                     "$m = Move-LegacyUserFiles '%s' '%s'; $m -join ','" % (src, code, dest))
        self.assertIn("allowlist.txt", out.stdout, out.stdout + out.stderr)
        self.assertEqual((dest / "allowlist.txt").read_text().strip(), "a.example.com")
        self.assertEqual((dest / "rewrites.txt").read_text().strip(), "keep this")          # never overwritten
        self.assertTrue((code / "rewrites.txt").exists())                                   # nor deleted
        self.assertEqual((dest / "custom_blocklist.txt").read_text().strip(), "x.example.net")
        self.assertTrue((dest / "custom_filters.txt").exists())                              # missing ones are created
        self.assertFalse((code / "allowlist.txt").exists())


class ScriptContent(unittest.TestCase):
    def test_netblock_ps1_drives_the_boot_tasks(self):
        t = PS["netblock.ps1"]
        for needle in ("Get-ScheduledTask", "Start-ScheduledTask", "Stop-ScheduledTask", "Get-ScheduledTaskInfo"):
            self.assertIn(needle, t)
        start = ps_function(t, "Start-Netblock")
        self.assertLess(start.index("Get-NbTask"), start.index("Start-Process"))     # tasks first, processes only without them
        stop = ps_function(t, "Stop-Netblock")
        self.assertIn("Stop-ScheduledTask", stop)
        # taskkill is only ever reached through a PID that Get-Pid verified (Test-OurProcess), never a raw PID
        code = [l for l in t.splitlines() if not l.lstrip().startswith("#")]
        self.assertEqual(sum(l.count("taskkill") for l in code), 1)
        self.assertIn("$id = Get-Pid $n", stop)
        self.assertIn("Test-OurProcess", ps_function(t, "Get-Pid"))
        status = ps_function(t, "Show-Status")
        self.assertIn("Get-ScheduledTaskInfo", status)

    def test_netblock_ps1_forwards_cli_commands(self):
        t = PS["netblock.ps1"]
        for cmd in ("doctor", "unpin", "events", "devices", "report", "explain", "allow", "block", "allow-temp", "ai", "config"):
            self.assertIn('"%s"' % cmd, t)
        self.assertIn("& $py -m netblock", t)

    def test_every_script_honours_netblock_home(self):
        for name in ("netblock.ps1", "run_proxy.ps1", "install_tasks.ps1", "setup.ps1"):
            self.assertIn("NETBLOCK_HOME", PS[name], name)
        self.assertIn('Join-Path $dataRoot "data\\mitm"', PS["run_proxy.ps1"])
        self.assertIn('Join-Path $dataRoot "logs\\dns.log"', PS["netblock.ps1"])
        self.assertIn('Join-Path $dataRoot "data\\run"', PS["netblock.ps1"])
        self.assertNotIn('Join-Path $PSScriptRoot "logs', PS["netblock.ps1"])

    def test_run_proxy_options_still_match_the_cli(self):
        for opt in cli.PROXY_SETS:
            self.assertIn(opt.split("=")[0], PS["run_proxy.ps1"])

    def test_setup_points_at_the_new_commands(self):
        self.assertNotIn("start_all.ps1", PS["setup.ps1"])
        self.assertIn("netblock.ps1 start", PS["setup.ps1"])

    def test_scripts_are_crlf_and_gitattributes_say_so(self):
        for name in ("netblock.ps1", "install_tasks.ps1", "setup_firewall.ps1", "setup.ps1", "run_proxy.ps1"):
            raw = (ROOT / name).read_bytes()
            self.assertEqual(raw.count(b"\n"), raw.count(b"\r\n"), "%s mixes line endings" % name)
        ga = (ROOT / ".gitattributes").read_text()
        for line in ("* text=auto", "*.ps1  text eol=crlf", "*.cmd  text eol=crlf", "*.sh   text eol=lf", "*.py   text eol=lf"):
            self.assertIn(line, ga)


# ======================================================================================== doctor machine checks
class DoctorMachineChecks(unittest.TestCase):
    def test_parsers(self):
        ss = 'UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:* users:(("systemd-resolve",pid=612,fd=13))\nUNCONN 0 0 0.0.0.0:5353 0.0.0.0:*'
        self.assertEqual(cli.parse_ss_udp(ss, 53), [{"address": "127.0.0.53%lo:53", "pid": 612, "name": "systemd-resolve"}])
        self.assertEqual(cli.parse_ss_udp("garbage", 53), [])
        ns = "  UDP    0.0.0.0:53    *:*    4120\n  UDP    0.0.0.0:5353  *:*    99\n  TCP    0.0.0.0:53 0.0.0.0:0 LISTENING 7"
        self.assertEqual(cli.parse_netstat_udp(ns, 53), [{"address": "0.0.0.0:53", "pid": 4120, "name": ""}])
        self.assertEqual(cli.parse_tasklist_csv('"svchost.exe","4120","Services","0","9,000 K"'), "svchost.exe")
        self.assertEqual(cli.parse_tasklist_csv("INFO: No tasks are running which match the specified criteria."), "INFO: No tasks are running which match the specified criteria.".strip('"'))
        self.assertEqual(cli.parse_ps_endpoints('{"Addr":"0.0.0.0","Pid":4,"Name":"svchost"}'),
                         [{"address": "0.0.0.0", "pid": 4, "name": "svchost"}])
        self.assertEqual(len(cli.parse_ps_endpoints('[{"Addr":"::","Pid":4,"Name":"a"},{"Addr":"0.0.0.0","Pid":5,"Name":"b"}]')), 2)
        self.assertEqual(cli.parse_ps_endpoints("not json"), [])
        self.assertEqual(cli.parse_ps_endpoints(""), [])

    def test_owner_lookup_uses_the_right_tool_per_platform(self):
        calls = []

        def run(argv, **kw):
            calls.append(argv[0])
            out = {"powershell": '{"Addr":"0.0.0.0","Pid":4120,"Name":"svchost"}',
                   "ss": 'UNCONN 0 0 0.0.0.0:53 0.0.0.0:* users:(("dnsmasq",pid=9,fd=4))'}[argv[0]]
            return types.SimpleNamespace(stdout=out)
        self.assertEqual(cli.udp_port_owners(53, platform="win32", run=run)[0]["name"], "svchost")
        self.assertEqual(cli.udp_port_owners(53, platform="linux", run=run)[0]["name"], "dnsmasq")
        self.assertEqual(calls, ["powershell", "ss"])

    def test_windows_falls_back_to_netstat_and_tasklist(self):
        def run(argv, **kw):
            if argv[0] == "powershell":
                raise OSError("no powershell")
            if argv[0] == "netstat":
                return types.SimpleNamespace(stdout="  UDP    0.0.0.0:53    *:*    4120")
            return types.SimpleNamespace(stdout='"vmcompute.exe","4120","Services","0","1 K"')
        found = cli.udp_port_owners(53, platform="win32", run=run)
        self.assertEqual((found[0]["pid"], found[0]["name"]), (4120, "vmcompute.exe"))

    def test_hints_name_the_usual_suspects(self):
        self.assertIn("Internet Connection Sharing", cli.port_owner_hint("svchost.exe"))
        self.assertIn("Hyper-V", cli.port_owner_hint("vmcompute"))
        self.assertIn("Docker", cli.port_owner_hint("com.docker.backend"))
        self.assertIn("DNSStubListener", cli.port_owner_hint("systemd-resolve"))
        self.assertIn("another DNS server", cli.port_owner_hint("dnsmasq"))
        self.assertIn("netblock itself", cli.port_owner_hint("python.exe"))
        self.assertTrue(cli.port_owner_hint(""))

    def test_port_owner_check(self):
        cfg = {"dns": {"port": 53}, "dashboard": {"port": 3000}}
        owner = lambda p: [{"address": "0.0.0.0:53", "pid": 4, "name": "svchost"}]  # noqa: E731
        r = cli.check_dns_port_owner(cfg, listening=lambda h, p: False, owners=owner)
        self.assertEqual(r.level, "warn")
        self.assertIn("svchost", r.detail)
        self.assertIn("Internet Connection Sharing", r.detail)
        r = cli.check_dns_port_owner(cfg, listening=lambda h, p: True, owners=owner)       # netblock's dashboard is up: just info
        self.assertEqual(r.level, "ok")
        r = cli.check_dns_port_owner(cfg, listening=lambda h, p: False, owners=lambda p: [])
        self.assertEqual(r.level, "ok")

    def test_network_profile_check(self):
        pub = [{"Name": "Jio", "InterfaceIndex": 7, "Category": "Public", "V4": "Internet", "V6": "NoTraffic"}]
        r = cli.check_network_profile(pub)
        self.assertEqual(r.level, "warn")
        self.assertIn("-SetNetworkPrivate", r.detail)
        self.assertIn("-InterfaceIndex 7", r.detail)
        priv = [{"Name": "Home", "InterfaceIndex": 3, "Category": "Private", "V4": "Internet", "V6": "Disconnected"}]
        self.assertEqual(cli.check_network_profile(priv).level, "ok")
        gone = [{"Name": "Cafe", "InterfaceIndex": 9, "Category": "Public", "V4": "Disconnected", "V6": "Disconnected"}]
        self.assertEqual(cli.check_network_profile(gone).level, "ok")                       # not connected: irrelevant
        self.assertEqual(cli.check_network_profile([]).level, "ok")
        self.assertEqual(cli.check_network_profile(platform="linux").level, "ok")           # Windows-only check
        self.assertEqual(cli.parse_network_profiles('{"Name":"x","Category":"Public"}')[0]["Name"], "x")
        self.assertEqual(cli.parse_network_profiles("oops"), [])

    def test_power_plan_check(self):
        self.assertEqual(cli.parse_powercfg_seconds("a 0x00000000 b 0x00000708 c 0x000002d0"), (1800, 720))
        self.assertIsNone(cli.parse_powercfg_seconds("nothing"))
        r = cli.check_power_plan({"sleep": (1800, 900), "hibernate": (0, 0)})
        self.assertEqual(r.level, "warn")
        self.assertIn("sleep after 30 min", r.detail)
        self.assertIn("-PreventSleep", r.detail)
        self.assertEqual(cli.check_power_plan({"sleep": (0, 600), "hibernate": (0, 0)}).level, "ok")     # battery timeouts are fine
        self.assertEqual(cli.check_power_plan(platform="linux").level, "ok")

    def test_doctor_prints_the_new_checks(self):
        lines = []
        ok = lambda n: cli.Result("ok", n, "")  # noqa: E731
        with mock.patch.object(cli, "check_modules", return_value=[]), \
                mock.patch.object(cli, "check_mitm_permissions", return_value=ok("CA")), \
                mock.patch.object(cli, "check_lists", return_value=[]), \
                mock.patch.object(cli, "check_dns_port_owner", return_value=cli.Result("warn", "port 53 owner", "held by x")), \
                mock.patch.object(cli, "check_network_profile", return_value=cli.Result("warn", "network profile", "Public")), \
                mock.patch.object(cli, "check_power_plan", return_value=cli.Result("warn", "power plan", "sleeps")):
            self.assertEqual(cli.run_doctor(out=lines.append), 0)
        text = "\n".join(lines)
        for name in ("port 53 owner", "network profile", "power plan"):
            self.assertIn(name, text)
        self.assertRegex(lines[-1], r"\d+ warning\(s\)")

    def test_version_flag_and_single_source_of_truth(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit) as ex:
            cli.main(["--version"])
        self.assertEqual(ex.exception.code, 0)
        self.assertEqual(out.getvalue().strip(), "netblock %s" % netblock.__version__)
        proj = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn('dynamic = ["version"]', proj)
        self.assertIn('version = { attr = "netblock.__version__" }', proj)
        self.assertNotRegex(proj, r'(?m)^version\s*=\s*"')
        self.assertRegex(netblock.__version__, r"^\d+\.\d+\.\d+$")


# ============================================================================== MAC-only rules in the proxy
class MacRuleCase(AddonCase):
    MAC = "aa:bb:cc:dd:ee:01"

    def setUp(self):
        super().setUp()
        self.devices = self.dir / "devices.json"
        if self.devices.exists():
            self.devices.unlink()
        self.settings.write_text(json.dumps({"clients": [
            {"name": "Kid laptop", "macs": [self.MAC], "filtering": False}]}), encoding="utf-8")
        self.addon.state = ProxyState(self.allow, self.pause, self.cfg_path, self.settings, check_every=0,
                                      devices_path=self.devices)

    def inventory(self, ip, mac=MAC, ip6=None):
        t = DeviceTracker(path=self.devices)
        neigh = [{"ip": ip, "mac": mac, "state": "Reachable"}]
        if ip6:
            neigh.append({"ip": ip6, "mac": mac, "state": "Reachable"})
        t.update(neigh)

    def hello(self, sni, peer):
        return types.SimpleNamespace(client_hello=types.SimpleNamespace(sni=sni),
                                     context=types.SimpleNamespace(client=types.SimpleNamespace(peername=(peer, 5555))),
                                     ignore_connection=False)


class MacRuleTests(MacRuleCase):
    def test_a_mac_only_rule_passes_the_device_through(self):
        self.inventory("192.168.1.77")
        self.assertTrue(self.addon.state.client_unfiltered("192.168.1.77"))
        self.assertEqual(self.addon.state.passthrough_reason("news.example.net", "192.168.1.77"), "client")
        self.assertFalse(self.addon.state.client_unfiltered("192.168.1.78"))          # somebody else

    def test_without_an_inventory_nothing_matches_and_nothing_breaks(self):
        self.assertFalse(self.addon.state.client_unfiltered("192.168.1.77"))
        self.devices.write_text("{ not json", encoding="utf-8")                          # corrupt file: starts empty
        self.assertFalse(self.addon.state.client_unfiltered("192.168.1.77"))
        self.assertIsNone(self.addon.state.passthrough_reason("news.example.net", "192.168.1.77"))

    def test_the_rule_follows_the_device_when_dhcp_hands_out_a_new_address(self):
        self.inventory("192.168.1.77")
        self.assertTrue(self.addon.state.client_unfiltered("192.168.1.77"))
        time.sleep(0.02)
        self.inventory("192.168.1.90")                      # same MAC, new IP; the DNS process rewrites devices.json
        pol = self.addon.state._policies
        pol._ip_mac.clear(); pol._mac_ip.clear()           # the per-address answers are cached for 30 s: expire them
        self.addon.state.refresh(force=True)
        self.assertTrue(self.addon.state.client_unfiltered("192.168.1.90"))              # follows the device to its new address

    def test_dual_stack_device_matches_on_either_family(self):
        self.inventory("192.168.1.77", ip6="2001:db8::77")
        self.assertTrue(self.addon.state.client_unfiltered("192.168.1.77"))
        self.assertTrue(self.addon.state.client_unfiltered("2001:db8::77"))

    def test_the_proxy_never_writes_the_inventory(self):
        self.inventory("192.168.1.77")
        before = (self.devices.read_bytes(), self.devices.stat().st_mtime_ns)
        for _ in range(3):
            self.addon.state.client_unfiltered("192.168.1.77")
            self.addon.state.refresh(force=True)
        self.assertEqual((self.devices.read_bytes(), self.devices.stat().st_mtime_ns), before)

    def test_tls_is_not_decrypted_for_the_mac_device(self):
        self.inventory("192.168.1.77")
        d = self.hello("news.example.net", "192.168.1.77")
        self.addon.tls_clienthello(d)
        self.assertTrue(d.ignore_connection)
        self.assertEqual(self.addon.stats["tls_passthrough:client"], 1)
        d = self.hello("news.example.net", "192.168.1.5")
        self.addon.tls_clienthello(d)
        self.assertFalse(d.ignore_connection)

    def test_requests_from_the_mac_device_are_not_filtered(self):
        self.inventory("192.168.1.77")
        f = self.flow("https://example.org/", client="192.168.1.77")
        self.addon.response(f)
        self.assertFalse(self.injected(f))
        f = self.flow("https://example.org/", client="192.168.1.5")
        self.addon.response(f)
        self.assertTrue(self.injected(f))

    def test_devices_file_location_honours_the_env_override(self):
        from netblock import proxy_state
        with mock.patch.dict(os.environ, {"NETBLOCK_DEVICES_FILE": str(self.devices)}):
            self.assertEqual(proxy_state.devices_file(), self.devices)
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("NETBLOCK_DEVICES_FILE", None)
            self.assertEqual(proxy_state.devices_file().name, "devices.json")


# ================================================================ packaging, notices and documentation accuracy
class Housekeeping(unittest.TestCase):
    def test_notices_cover_direct_dependencies_with_the_licences_in_the_installed_metadata(self):
        text = (ROOT / "THIRD-PARTY-NOTICES.md").read_text(encoding="utf-8")
        for name in ("mitmproxy", "dnslib", "adblock"):
            md = importlib.metadata.metadata(name)
            row = next((l for l in text.splitlines() if l.startswith("| %s |" % name)), None)
            self.assertIsNotNone(row, name)
            self.assertIn(importlib.metadata.version(name), row)
            lic = (md.get("License-Expression") or md.get("License") or "").strip()
            if lic and len(lic) < 60:
                self.assertIn(lic, row, name)
        self.assertIn("MIT OR Apache-2.0", text)

    def test_notices_list_every_configured_download_source(self):
        text = (ROOT / "THIRD-PARTY-NOTICES.md").read_text(encoding="utf-8")
        urls = [u for c in DEFAULTS["categories"].values() for u in c.get("sources", [])]
        urls += [c["url"] for c in DEFAULTS["filters"]["lists"].values()] + [DEFAULTS["filters"]["resources_url"]]
        missing = [u for u in urls if u not in text]
        self.assertEqual(missing, [], "regenerate THIRD-PARTY-NOTICES.md: sources missing")
        self.assertIn("licence", text.lower())

    def test_license_file_matches_pyproject(self):
        self.assertTrue((ROOT / "LICENSE").is_file())
        self.assertIn("MIT", (ROOT / "LICENSE").read_text(encoding="utf-8")[:200])

    def test_gitignore_still_protects_state(self):
        ignore = (ROOT / ".gitignore").read_text()
        for entry in ("data/", "logs/", ".env", "config.json"):
            self.assertIn(entry, ignore)


class DocsMatchTheCode(unittest.TestCase):
    def test_service_count(self):
        n = len(SERVICE_NAMES)
        self.assertIn("**%d services**" % n, README)
        self.assertIn("we ship %d curated" % n, README)
        self.assertNotIn("23 services", README)

    def test_dashboard_tabs_table_lists_every_tab(self):
        ui = (ROOT / "netblock" / "ui.py").read_text(encoding="utf-8")
        tabs = re.findall(r'<section data-tab="(\w+)"', ui)
        self.assertGreaterEqual(len(tabs), 8)
        table = README.split("| Tab | What you can do |", 1)[1].split("\n\n", 1)[0]
        for tab in tabs:
            self.assertRegex(table, r"(?m)^\| %s \|" % tab, tab)

    def test_pin_statements_match_the_code(self):
        self.assertEqual(proxy_addon.AUTO_BYPASS_DAYS, 14)
        self.assertEqual(proxy_addon.PIN_DISTINCT_CLIENTS, 2)
        self.assertEqual(proxy_addon.PIN_TRUST_HANDSHAKES, 3)
        for doc in (README, SECURITY):
            self.assertIn("14 days", doc)
            self.assertIn("pin_min_clients", doc)
        self.assertNotIn("untouched for 30 days", README)
        self.assertNotIn("one device three times over at least ten minutes - rejected", SECURITY)

    def test_readme_documents_the_new_switches_and_commands(self):
        for needle in ("-SetNetworkPrivate", "-PreventSleep", "-RestoreSleep", "-ConfigWritable", "-IncludeDomain",
                       "netblock doctor", "netblock --version", "NETBLOCK_HOME", "Day-2 operations", "THIRD-PARTY-NOTICES.md"):
            self.assertIn(needle, README, needle)
        for needle in ("-SetNetworkPrivate", "-PreventSleep", "-ConfigWritable", "*not* write"):
            self.assertIn(needle, SECURITY, needle)
        self.assertNotIn("@@TESTS@@", README)

    def test_day2_table_covers_the_operational_failures(self):
        section = README.split("## Day-2 operations", 1)[1].split("## Tests and the dev gate", 1)[0]
        for row in ("reboots", "sleeps", "Public", "Port 53 is busy", "upstream resolvers are down", "poisoned", "disk is full",
                    "dashboard port is in use", "typo"):
            self.assertIn(row, section, row)

    def test_security_doc_and_installer_agree_on_config_json(self):
        text = PS["install_tasks.ps1"]
        self.assertIn('if ($ConfigWritable) { "M" } else { "R" }', text)           # read-only for the service by default
        self.assertIn("READ only", text)
        self.assertRegex(SECURITY, r"read[^.]*`config.json`[^.]*but \*not\* write|`config.json` and `.env` but \*not\* write")

    def test_layout_lists_the_modules_that_exist(self):
        for mod in ("detect", "events", "devices", "report", "tempallow", "proxy_state", "fsutil", "ai", "cli"):
            self.assertTrue((ROOT / "netblock" / ("%s.py" % mod)).is_file(), mod)
            self.assertIn("netblock/%s.py" % mod, README, mod)


if __name__ == "__main__":
    unittest.main()
