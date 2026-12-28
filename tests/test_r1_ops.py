"""Review round 1 (ops): REAL behavioural tests for the launcher scripts' exit codes, the gate scripts' audit step and the
hermetic test home.

The PowerShell tests copy the real script into a temp folder next to a stub `.venv\\Scripts\\python.exe` / `mitmdump.exe`
(a tiny C# program that records its arguments and exits with $STUB_EXIT), so they run the script exactly as Task Scheduler /
`powershell -File` would, without Python, mitmproxy, ports, scheduled tasks or the real data folder being involved.
They skip when this is not Windows, powershell.exe is missing or no C# compiler (csc.exe of the .NET Framework) is found.

Run:  python -m unittest tests.test_r1_ops -v   (from the project root)"""
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  (temp NETBLOCK_HOME / NETBLOCK_USER_DIR)

POWERSHELL = shutil.which("powershell")
IS_WINDOWS = sys.platform == "win32"


def _find_csc():
    windir = os.environ.get("WINDIR", r"C:\Windows")
    for sub in ("Framework64", "Framework"):
        p = pathlib.Path(windir) / "Microsoft.NET" / sub / "v4.0.30319" / "csc.exe"
        if p.exists():
            return str(p)
    return None


STUB_CS = r"""
using System;
using System.IO;
class Stub {
    static int Main(string[] a) {
        string log = Environment.GetEnvironmentVariable("STUB_LOG");
        string name = System.Diagnostics.Process.GetCurrentProcess().ProcessName;
        if (log != null) File.AppendAllText(log, name + " " + string.Join(" ", a) + "\n");
        string failOn = Environment.GetEnvironmentVariable("STUB_FAIL_ON");   // exit 1 for the call whose arguments contain this
        if (failOn != null && string.Join(" ", a).Contains(failOn)) return 1;
        if (a.Length > 0 && a[0] == "-c") {                       // the "read proxy.listen_host / listen_port" call of run_proxy.ps1
            string cfgExit = Environment.GetEnvironmentVariable("STUB_CFG_EXIT");
            if (cfgExit != null) return int.Parse(cfgExit);
            string cfgJson = Environment.GetEnvironmentVariable("STUB_CFG_JSON");   // netblock.ps1's Get-Cfg wants JSON
            if (cfgJson != null) { Console.WriteLine(cfgJson); return 0; }
            Console.WriteLine("127.0.0.1 18080");
            return 0;
        }
        string e = Environment.GetEnvironmentVariable("STUB_EXIT");
        return e == null ? 0 : int.Parse(e);
    }
}
"""


@unittest.skipUnless(IS_WINDOWS and POWERSHELL and _find_csc(), "needs Windows PowerShell and the .NET Framework C# compiler")
class ScriptExitCodes(unittest.TestCase):
    """The wrapper scripts must hand the exit code of the program they run to Task Scheduler / the caller."""

    @classmethod
    def setUpClass(cls):
        cls.tools = pathlib.Path(tempfile.mkdtemp(prefix="nb-r1-stub-"))
        (cls.tools / "stub.cs").write_text(STUB_CS, encoding="utf-8")
        r = subprocess.run([_find_csc(), "/nologo", "/out:" + str(cls.tools / "stub.exe"), str(cls.tools / "stub.cs")],
                           capture_output=True, text=True, timeout=120)
        if r.returncode != 0:
            raise unittest.SkipTest("could not compile the stub program: " + r.stdout + r.stderr)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tools, ignore_errors=True)

    def setUp(self):
        # resolve(): PowerShell reports the long form of a shortened temp folder (C:\Users\RUNNER~1 on GitHub's runners)
        self.dir = pathlib.Path(tempfile.mkdtemp(prefix="nb-r1-")).resolve()
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.home = self.dir / "home"
        self.home.mkdir()
        self.log = self.dir / "calls.log"

    # ---- helpers
    def install(self, *scripts, venv=True):
        """Copy the named real scripts into the temp folder; with venv=True also a .venv holding the stub programs."""
        for s in scripts:
            if s != "netblock.ps1":
                shutil.copy(ROOT / s, self.dir / s)
                continue
            # Mock the process table in the script's own scope, even when the test is run as
            # Administrator. A fake Ready task must never make the launcher stop a real service.
            source = (ROOT / s).read_text(encoding="utf-8-sig")
            marker = 'Set-Location $PSScriptRoot'
            self.assertEqual(source.count(marker), 1)
            guards = r"""
function Get-ScheduledTask {
    Add-Content $env:STUB_LOG 'FAKE Get-ScheduledTask'
    if ($env:STUB_TASK_STATE) { [pscustomobject]@{ State = $env:STUB_TASK_STATE } }
}
function Start-ScheduledTask {
    Add-Content $env:STUB_LOG 'FAKE Start-ScheduledTask'
    if ($env:STUB_TASK_START_FAIL) { throw 'access denied' }
}
function Get-ScheduledTaskInfo { return $null }
function Get-CimInstance {
    param($ClassName, $Filter)
    Add-Content $env:STUB_LOG "FAKE CIM $Filter"
    if ($Filter -ne 'ProcessId = 123' -or -not $env:STUB_LINE) { return $null }
    [pscustomobject]@{ Name = 'python.exe'; ProcessId = 123; CommandLine = $env:STUB_LINE;
        CreationDate = [datetime]'2025-01-01T00:00:00Z' }
}
function Get-Process {
    param($Id)
    if ($Id -eq 123 -or ($Id -eq 456 -and $env:STUB_WRAPPER)) { [pscustomobject]@{ Id = $Id } }
}
function Get-NetUDPEndpoint { return $null }
function taskkill {
    Add-Content $env:STUB_LOG "FAKE taskkill $args"
    $script:LASTEXITCODE = if ($env:STUB_KILL_FAIL) { 1 } else { 0 }
}
function Start-Process { throw 'Unexpected process launch in launcher test' }
function Stop-ScheduledTask { throw 'Unexpected task stop in launcher test' }
"""
            (self.dir / s).write_text(source.replace(marker, guards + marker), encoding="utf-8-sig")
        if venv:
            d = self.dir / ".venv" / "Scripts"
            d.mkdir(parents=True)
            for exe in ("python.exe", "mitmdump.exe"):
                shutil.copy(self.tools / "stub.exe", d / exe)

    def run_ps(self, args, exit_code=None, cfg_exit=None, extra_env=None, timeout=90):
        env = dict(os.environ, STUB_LOG=str(self.log), NETBLOCK_HOME=str(self.home))
        for key in ("STUB_LINE", "STUB_WRAPPER", "STUB_KILL_FAIL", "NETBLOCK_STATUS_FILE", "NETBLOCK_STATS_FILE"):
            env.pop(key, None)
        env.pop("STUB_EXIT", None)
        env.pop("STUB_CFG_EXIT", None)
        env.pop("STUB_FAIL_ON", None)
        env.pop("STUB_CFG_JSON", None)
        env.pop("STUB_TASK_STATE", None)
        env.pop("STUB_TASK_START_FAIL", None)
        if exit_code is not None:
            env["STUB_EXIT"] = str(exit_code)
        if cfg_exit is not None:
            env["STUB_CFG_EXIT"] = str(cfg_exit)
        env.update(extra_env or {})
        return subprocess.run([POWERSHELL, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass"] + args,
                              cwd=str(self.dir), env=env, capture_output=True, text=True, timeout=timeout)

    def calls(self):
        return self.log.read_text(encoding="utf-8").splitlines() if self.log.exists() else []

    def assertExit(self, r, code):
        self.assertEqual(r.returncode, code, "stdout=%r stderr=%r calls=%r" % (r.stdout, r.stderr, self.calls()))

    # ---- run_dns.ps1
    def test_run_dns_returns_the_servers_exit_code(self):
        self.install("run_dns.ps1")
        r = self.run_ps(["-File", "run_dns.ps1", "--port", "5353"], exit_code=7)
        self.assertExit(r, 7)                                  # was 0 before the fix: Task Scheduler never restarted it
        self.assertEqual(self.calls(), ["python -m netblock.dns_server --port 5353"])

    def test_run_dns_success_stays_zero(self):
        self.install("run_dns.ps1")
        self.assertExit(self.run_ps(["-File", "run_dns.ps1"], exit_code=0), 0)

    def test_run_dns_without_a_venv_fails(self):
        self.install("run_dns.ps1", venv=False)
        r = self.run_ps(["-File", "run_dns.ps1"])
        self.assertExit(r, 1)
        self.assertIn("setup", r.stderr)

    # ---- run_proxy.ps1
    def test_run_proxy_returns_mitmdumps_exit_code_in_both_modes(self):
        self.install("run_proxy.ps1")
        self.assertExit(self.run_ps(["-File", "run_proxy.ps1"], exit_code=7), 7)
        self.log.unlink()
        self.assertExit(self.run_ps(["-File", "run_proxy.ps1", "-Wireguard", "-WgPort", "51999"], exit_code=9), 9)
        self.assertTrue(any("--mode wireguard@51999" in c for c in self.calls()), self.calls())

    def test_run_proxy_success_stays_zero_and_does_not_log_every_flow(self):
        self.install("run_proxy.ps1")
        self.assertExit(self.run_ps(["-File", "run_proxy.ps1", "--some-extra"], exit_code=0), 0)
        mitm = [c for c in self.calls() if c.startswith("mitmdump ")]
        self.assertEqual(len(mitm), 1, self.calls())
        self.assertIn("--set flow_detail=0", mitm[0])            # no per-request log line (URLs) in proxy.out.log
        self.assertIn("--listen-host 127.0.0.1 --listen-port 18080", mitm[0])
        self.assertTrue(mitm[0].endswith("--some-extra"), mitm[0])
        self.assertIn(str(self.home / "data" / "mitm"), mitm[0].replace("/", "\\") if os.sep == "\\" else mitm[0])

    def test_run_proxy_stops_when_the_settings_cannot_be_read(self):
        self.install("run_proxy.ps1")
        self.assertExit(self.run_ps(["-File", "run_proxy.ps1"], cfg_exit=5), 5)
        self.assertFalse([c for c in self.calls() if c.startswith("mitmdump")], "mitmdump must not start with a bad port")

    def test_run_proxy_without_a_venv_fails(self):
        self.install("run_proxy.ps1", venv=False)
        self.assertExit(self.run_ps(["-File", "run_proxy.ps1"]), 1)

    # ---- the task action built by install_tasks.ps1
    def _task_argument(self, nb_home, root=None, script="fails.ps1", body="exit 9\r\n"):
        """The arguments install_tasks.ps1 would give powershell.exe for `script` in folder `root` (default: the temp dir)."""
        root = pathlib.Path(root or self.dir)
        src = (ROOT / "install_tasks.ps1").read_text(encoding="utf-8-sig")
        m = re.search(r"^function New-TaskArgument\b.*?^}\s*$", src, re.S | re.M)
        self.assertTrue(m, "New-TaskArgument not found")
        root.mkdir(parents=True, exist_ok=True)
        if body is not None:
            (root / script).write_text(body, encoding="utf-8")
        code = ("$root = '%s'; $nbHome = '%s'; %s; (New-TaskArgument '%s')" % (str(root).replace("'", "''"), str(nb_home).replace("'", "''"), m.group(0), script))
        r = subprocess.run([POWERSHELL, "-NoProfile", "-NonInteractive", "-Command", code], capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout.strip()

    def _run_task_action(self, arg):
        # exactly what Task Scheduler does: powershell.exe <arguments>
        return subprocess.run("powershell.exe " + arg.replace("-WindowStyle Hidden", ""), cwd=str(self.dir), capture_output=True,
                              text=True, timeout=60)

    def test_task_action_with_netblock_home_propagates_the_exit_code(self):
        arg = self._task_argument(self.home)
        self.assertIn("-Command", arg)
        r = self._run_task_action(arg)
        self.assertEqual(r.returncode, 9, r.stdout + r.stderr)    # was 0: `& script` alone lost the script's exit code

    def test_task_action_without_netblock_home_propagates_the_exit_code(self):
        arg = self._task_argument("")
        self.assertIn("-File", arg)
        r = self._run_task_action(arg)
        self.assertEqual(r.returncode, 9, r.stdout + r.stderr)

    def test_task_action_with_a_path_with_spaces_and_a_quote(self):
        for nb_home in (self.home, ""):
            with self.subTest(netblock_home=bool(nb_home)):
                arg = self._task_argument(nb_home, root=self.dir / "my dir (x86)" / "o'brien")
                r = self._run_task_action(arg)
                self.assertEqual(r.returncode, 9, arg + "\n" + r.stdout + r.stderr)

    def test_task_action_fails_when_the_script_never_ran(self):
        """A missing wrapper (or one that throws before any `exit`) leaves $LASTEXITCODE empty: the task must still FAIL,
        otherwise Task Scheduler's restart policy never fires."""
        arg = self._task_argument(self.home, script="missing.ps1", body=None)
        r = self._run_task_action(arg)
        self.assertNotEqual(r.returncode, 0, "missing script: " + r.stdout + r.stderr)
        arg = self._task_argument(self.home, script="throws.ps1", body="throw 'boom'\r\n")
        r = self._run_task_action(arg)
        self.assertNotEqual(r.returncode, 0, "throwing script: " + r.stdout + r.stderr)
        arg = self._task_argument(self.home, script="native-then-throw.ps1", body="cmd /c exit 0\r\nthrow 'boom'\r\n")
        self.assertNotEqual(self._run_task_action(arg).returncode, 0, "a throw after a successful native command must still fail")
        arg = self._task_argument(self.home, script="ok.ps1", body="Write-Output ok\r\n")
        self.assertEqual(self._run_task_action(arg).returncode, 0, "a script that simply finishes is a success")

    # ---- netblock.ps1
    def test_status_exits_with_the_health_checks_code(self):
        self.install("netblock.ps1")
        r = self.run_ps(["-File", "netblock.ps1", "status"], exit_code=3)
        self.assertExit(r, 3)                                     # unhealthy: used to be 0 (`-File` ignores a native exit code)
        self.assertIn("python -m netblock.healthcheck", self.calls())
        self.assertIn("FAKE Get-ScheduledTask", self.calls())     # the real Task Scheduler was not queried
        self.assertExit(self.run_ps(["-File", "netblock.ps1", "status"], exit_code=0), 0)

    def test_status_without_setup_is_not_healthy(self):
        self.install("netblock.ps1", venv=False)
        self.assertExit(self.run_ps(["-File", "netblock.ps1", "status"]), 1)

    # ---- setup.ps1 (a .venv with the stub python already exists, so no Python launcher / pip / network is involved)
    def test_setup_treats_a_failed_list_download_as_a_warning(self):
        self.install("setup.ps1")
        r = self.run_ps(["-File", "setup.ps1"], extra_env={"STUB_FAIL_ON": "-m netblock.lists"})
        self.assertExit(r, 0)
        self.assertIn("WARNING: the block lists could not be downloaded", r.stdout)
        self.assertIn("Setup done", r.stdout)
        self.assertNotIn("Setup FAILED", r.stdout + r.stderr)
        self.assertTrue((self.home / "config.json").exists())

    def test_setup_without_a_download_problem_has_no_warning(self):
        self.install("setup.ps1")
        r = self.run_ps(["-File", "setup.ps1"])
        self.assertExit(r, 0)
        self.assertNotIn("WARNING", r.stdout)
        self.assertIn("python -m netblock.lists", self.calls())

    def test_setup_still_fails_hard_when_the_packages_cannot_be_installed(self):
        self.install("setup.ps1")
        r = self.run_ps(["-File", "setup.ps1"], extra_env={"STUB_FAIL_ON": "pip install"})
        self.assertExit(r, 1)
        self.assertIn("Setup FAILED", r.stdout + r.stderr)
        self.assertNotIn("python -m netblock.lists", self.calls())

    # ---- `start`: the exit code says whether the services were started (start_all.ps1 hands it on)
    START_ENV = {"STUB_CFG_JSON": '{"dns":5353,"dash":8081,"proxy":8080,"pac":8082,"host":"127.0.0.1"}'}

    def fake_server(self, proxy=False):
        run = self.home / "data" / "run"
        run.mkdir(parents=True, exist_ok=True)
        status = run / ("proxy_stats.json" if proxy else "status.json")
        status.write_text(json.dumps({"pid": 123, "started": 1735689700,
                                      "wrapper": {"root": str(self.dir), "pid": 456}}))
        if proxy:
            return (f'"{self.dir}\\.venv\\Scripts\\mitmdump.exe" -s "{self.dir}\\netblock\\proxy_addon.py" '
                    f'--set "confdir={self.home}\\data\\mitm" --set flow_detail=0 --listen-port 8080')
        return f'"{self.dir}\\.venv\\Scripts\\python.exe" -m netblock.dns_server'

    def test_orphan_cleanup_requires_matching_checkout_and_absent_wrapper(self):
        self.install("netblock.ps1")
        line = self.fake_server()
        for cmd, wrapper in [(line + " --port 5353", ""), (line.replace(str(self.dir), "C:\\other"), ""),
                             ('python.exe -c "import netblock.dns_server"', ""), (line, "alive")]:
            env = dict(self.START_ENV, STUB_LINE=cmd, STUB_WRAPPER=wrapper)
            self.assertExit(self.run_ps(["-File", "netblock.ps1", "stop", "-NoProxy"], extra_env=env), 0)
        self.assertFalse(any("taskkill" in c for c in self.calls()), self.calls())
        env = dict(self.START_ENV, STUB_LINE=line)
        self.assertExit(self.run_ps(["-File", "netblock.ps1", "stop", "-NoProxy"], extra_env=env), 0)
        self.assertEqual(self.calls().count("FAKE taskkill /PID 123 /T /F"), 1, self.calls())

    def test_proxy_orphan_is_skipped_in_dns_only_mode_and_stop_failure_is_reported(self):
        self.install("netblock.ps1")
        env = dict(self.START_ENV, STUB_LINE=self.fake_server(proxy=True), STUB_KILL_FAIL="1")
        self.assertExit(self.run_ps(["-File", "netblock.ps1", "stop", "-NoProxy"], extra_env=env), 0)
        self.assertFalse(any("taskkill" in c for c in self.calls()))
        r = self.run_ps(["-File", "netblock.ps1", "stop"], extra_env=env)
        self.assertNotEqual(r.returncode, 0, r.stdout)
        self.assertIn("Could not stop process 123", r.stderr)
        self.assertNotIn("stopped an orphaned", r.stdout)

    def test_dry_run_never_starts_a_task_or_removes_a_stale_pid(self):
        self.install("netblock.ps1")
        env = dict(self.START_ENV, STUB_TASK_STATE="Ready", STUB_LINE=self.fake_server())
        pid = self.home / "data" / "run" / "dns.pid"
        pid.write_text("broken")
        for command in ("start", "restart"):
            r = self.run_ps(["-File", "netblock.ps1", command, "-WhatIf"], extra_env=env)
            self.assertExit(r, 0)
            self.assertIn("would stop the orphaned dns", r.stdout)
        self.assertTrue(pid.exists())
        self.assertFalse(any("taskkill" in c or "Start-ScheduledTask" in c for c in self.calls()))

    def test_update_returns_the_download_status(self):
        self.install("netblock.ps1")
        self.assertExit(self.run_ps(["-File", "netblock.ps1", "update"], exit_code=7), 7)
        self.assertEqual(self.calls(), ["python -m netblock update"])

    def test_start_without_setup_fails(self):
        self.install("netblock.ps1", venv=False)
        r = self.run_ps(["-File", "netblock.ps1", "start"])
        self.assertExit(r, 1)                                     # was 0: it only printed "Not set up yet"
        self.assertIn("setup", r.stdout)

    def test_start_through_boot_tasks_succeeds(self):
        self.install("netblock.ps1")
        env = dict(STUB_TASK_STATE="Ready", **self.START_ENV)
        r = self.run_ps(["-File", "netblock.ps1", "start"], extra_env=env)
        self.assertExit(r, 0)
        self.assertEqual(self.calls().count("FAKE Start-ScheduledTask"), 2, self.calls())    # dns + proxy, never a real task

    def test_start_fails_when_a_boot_task_is_disabled_or_cannot_be_started(self):
        self.install("netblock.ps1")
        r = self.run_ps(["-File", "netblock.ps1", "start"], extra_env=dict(STUB_TASK_STATE="Disabled", **self.START_ENV))
        self.assertExit(r, 1)
        self.assertIn("DISABLED", r.stdout)
        self.assertNotIn("FAKE Start-ScheduledTask", self.calls())
        r = self.run_ps(["-File", "netblock.ps1", "start"],
                        extra_env=dict(STUB_TASK_STATE="Ready", STUB_TASK_START_FAIL="1", **self.START_ENV))
        self.assertExit(r, 1)
        self.assertIn("could not start", r.stdout)

    def test_start_all_passes_the_failure_of_netblock_start_on(self):
        self.install("netblock.ps1", "start_all.ps1", venv=False)
        r = self.run_ps(["-File", "start_all.ps1"])
        self.assertExit(r, 1)

    def test_run_and_version_are_forwarded_to_the_python_cli(self):
        self.install("netblock.ps1")
        r = self.run_ps(["-File", "netblock.ps1", "run", "proxy", "--wireguard"], exit_code=6)
        self.assertExit(r, 6)
        self.assertEqual(self.calls(), ["python -m netblock run proxy --wireguard"])
        self.log.unlink()
        r = self.run_ps(["-File", "netblock.ps1", "--version"], exit_code=0)
        self.assertExit(r, 0)
        self.assertEqual(self.calls(), ["python -m netblock --version"])

    # ---- start_all.ps1
    def test_start_all_is_a_thin_wrapper_around_netblock_start(self):
        self.install("start_all.ps1", venv=False)
        (self.dir / "netblock.ps1").write_text(
            "param([string]$Command, [switch]$NoProxy)\r\n"
            "Add-Content $env:STUB_LOG ('netblock.ps1 ' + $Command + ($(if ($NoProxy) { ' -NoProxy' } else { '' })))\r\nexit 5\r\n",
            encoding="utf-8")
        r = self.run_ps(["-File", "start_all.ps1"])
        self.assertExit(r, 5)
        self.assertEqual(self.calls(), ["netblock.ps1 start"])
        self.assertIn("deprecated", r.stdout)
        self.log.unlink()
        self.assertExit(self.run_ps(["-File", "start_all.ps1", "-NoProxy"]), 5)
        self.assertEqual(self.calls(), ["netblock.ps1 start -NoProxy"])


# Stub "python" for the gate scripts: answers the probes, and the audit according to $STUB_AUDIT.
STUB_SH = """#!/usr/bin/env bash
echo "$*" >> "${STUB_LOG:-/dev/null}"
case "$2" in
  ruff) exit "${STUB_NO_RUFF:-0}" ;;
  compileall|unittest) exit 0 ;;
  pip_audit)
    [ "$3" = "--version" ] && exit "${STUB_NO_AUDIT:-0}"
    case "${STUB_AUDIT:-ok}" in
      ok) exit 0 ;;
      net) echo "requests.exceptions.ConnectionError: HTTPSConnectionPool(host='pypi.org'): Max retries exceeded" >&2; exit 1 ;;
      vuln) echo "Found 1 known vulnerability in 1 package"; echo "Name Version ID Fix Versions"; exit 1 ;;
      *) echo "something else broke" >&2; exit 2 ;;
    esac ;;
esac
exit 0
"""

STUB_CMD = """@echo off
echo %* >> "%STUB_LOG%"
if "%1"=="-c" goto probe
if "%2"=="ruff" exit /b 0
if "%2"=="pip_audit" goto audit
exit /b 0
:probe
echo "%~2" | findstr /c:"ruff" >nul
if not errorlevel 1 exit /b %STUB_NO_RUFF%
echo "%~2" | findstr /c:"pip_audit" >nul
if errorlevel 1 exit /b 1
if "%STUB_NO_AUDIT%"=="1" exit /b 1
exit /b 0
:audit
if "%3"=="--version" exit /b 0
if "%STUB_AUDIT%"=="net" goto net
if "%STUB_AUDIT%"=="vuln" goto vuln
if "%STUB_AUDIT%"=="other" goto other
exit /b 0
:net
echo requests.exceptions.ConnectionError: HTTPSConnectionPool(host='pypi.org'): Max retries exceeded 1>&2
exit /b 1
:vuln
echo Found 1 known vulnerability in 1 package
exit /b 1
:other
echo something else broke 1>&2
exit /b 2
"""


def _git_bash():
    """A bash that understands Windows paths (Git for Windows), not the WSL launcher in System32."""
    cands = []
    if IS_WINDOWS:   # Git for Windows first: the first "bash" on PATH is often the WSL launcher (System32 or WindowsApps)
        cands += [os.path.join(os.environ.get(v, ""), "Git", "bin", "bash.exe") for v in ("ProgramFiles", "ProgramW6432")]
    cands.append(shutil.which("bash"))
    for c in cands:
        low = (c or "").lower()
        if c and os.path.exists(c) and "system32" not in low and "windowsapps" not in low:
            return c
    return None


class AuditStep(unittest.TestCase):
    """Local gates permit offline work. CI requires full lint, tests and dependency resolution."""

    def setUp(self):
        self.dir = pathlib.Path(tempfile.mkdtemp(prefix="nb-r1-gate-"))
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.log = self.dir / "calls.log"

    def test_gate_scripts_audit_the_lock_file_not_the_unpinned_list(self):
        for name in ("check.sh", "check.ps1"):
            t = (ROOT / "scripts" / name).read_text(encoding="utf-8")
            self.assertIn("pip_audit -r requirements.lock", t.replace('"-m", "pip_audit", "-r", "requirements.lock"',
                                                                       "pip_audit -r requirements.lock"), name)
            self.assertNotIn("-r requirements.txt", t, name)
            self.assertIn("NETBLOCK_SKIP_AUDIT", t, name)
            self.assertIn("--strict", t, name)
            self.assertNotIn("--ignore-vuln", t, name)
            self.assertNotIn("--no-deps", t, name)
            self.assertIn("NETBLOCK_CI", t, name)
        workflow = (ROOT / ".github/workflows/checks.yml").read_text(encoding="utf-8")
        self.assertIn('NETBLOCK_CI: "1"', workflow)
        self.assertNotIn("NETBLOCK_SKIP_AUDIT", workflow)

    def gate_env(self, *, ci=False, skip=False, no_audit_module=False, no_ruff=False):
        # Exercise the local path even when unittest is launched by the hosted gate.
        env = os.environ.copy()
        env.pop("NETBLOCK_CI", None)
        env.pop("NETBLOCK_SKIP_AUDIT", None)
        if ci:
            env["NETBLOCK_CI"] = "1"
        if skip:
            env["NETBLOCK_SKIP_AUDIT"] = "1"
        env["STUB_NO_AUDIT"] = str(int(no_audit_module))
        env["STUB_NO_RUFF"] = str(int(no_ruff))
        return env

    # ---- check.sh (bash)
    def run_sh(self, audit, **options):
        bash = _git_bash()
        if not bash:
            self.skipTest("no usable bash")
        stub = self.dir / "python-stub.sh"
        stub.write_text(STUB_SH, encoding="utf-8", newline="\n")
        os.chmod(stub, 0o755)       # check.sh executes "$PY" directly: without the executable bit ubuntu answers rc 126
        env = self.gate_env(**options)
        env.update(PYTHON=stub.as_posix(), STUB_AUDIT=audit, STUB_LOG=self.log.as_posix())
        return subprocess.run([bash, str(ROOT / "scripts" / "check.sh").replace("\\", "/")], cwd=str(ROOT), env=env,
                              capture_output=True, text=True, timeout=120)

    def audit_calls(self):
        return [ln for ln in self.log.read_text(encoding="utf-8").splitlines() if "-m pip_audit -r " in ln] \
            if self.log.exists() else []

    def test_sh_clean_audit_passes_and_audits_the_lock(self):
        r = self.run_sh("ok")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        calls = self.audit_calls()
        self.assertEqual(len(calls), 1, calls)
        self.assertEqual(calls[0].split(), ["-m", "pip_audit", "-r", "requirements.lock", "--strict"])

    def check_ci_mode(self, run_gate):
        r = run_gate("ok", ci=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        calls = self.log.read_text(encoding="utf-8")
        self.assertIn("-m ruff check .", calls)
        self.assertIn("-m unittest discover -s tests", calls)
        self.assertEqual([ln.strip() for ln in self.audit_calls()], ["-m pip_audit -r requirements.lock --strict"])
        for audit, options, message in (
            ("net", {}, "pip-audit exited with code 1"),
            ("vuln", {}, "vulnerable dependencies"),
            ("other", {}, "pip-audit exited with code 2"),
            ("ok", {"skip": True}, "NETBLOCK_SKIP_AUDIT is unavailable in CI"),
            ("ok", {"no_audit_module": True}, "CI requires pip-audit"),
            ("ok", {"no_ruff": True}, "CI requires ruff"),
        ):
            with self.subTest(audit=audit, options=options):
                r = run_gate(audit, ci=True, **options)
                self.assertNotEqual(r.returncode, 0, r.stdout + r.stderr)
                self.assertIn(message, r.stdout + r.stderr)
                self.assertNotIn("OK - all checks passed", r.stdout)

    def test_sh_ci_requires_full_checks(self):
        self.check_ci_mode(self.run_sh)

    def test_sh_missing_local_tools_still_runs_tests(self):
        r = self.run_sh("ok", no_audit_module=True, no_ruff=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("pip-audit not installed - skipped", r.stdout)
        calls = self.log.read_text(encoding="utf-8")
        self.assertIn("-m compileall", calls)
        self.assertIn("-m unittest discover -s tests", calls)
        self.assertEqual(self.audit_calls(), [])

    def test_sh_network_failure_is_a_warning_not_a_failure(self):
        r = self.run_sh("net")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("WARNING", r.stdout)
        self.assertIn("OK - all checks passed", r.stdout)

    def test_sh_a_finding_fails_the_gate(self):
        r = self.run_sh("vuln")
        self.assertNotEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertNotIn("OK - all checks passed", r.stdout)
        self.assertIn("vulnerable dependencies", r.stdout)       # failed for the right reason, not a stub problem

    def test_sh_an_unknown_audit_error_fails_the_gate(self):
        r = self.run_sh("other")
        self.assertNotEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("pip-audit exited with code 2", r.stdout)

    def test_sh_skip_env_does_not_run_the_audit(self):
        r = self.run_sh("vuln", skip=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("NETBLOCK_SKIP_AUDIT", r.stdout)
        self.assertEqual(self.audit_calls(), [])

    # ---- check.ps1 (Windows PowerShell)
    def run_ps1(self, audit, **options):
        if not (IS_WINDOWS and POWERSHELL):
            self.skipTest("needs Windows PowerShell")
        stub = self.dir / "python-stub.cmd"
        stub.write_text(STUB_CMD, encoding="utf-8", newline="\r\n")
        env = self.gate_env(**options)
        env.update(PYTHON=str(stub), STUB_AUDIT=audit, STUB_LOG=str(self.log))
        return subprocess.run([POWERSHELL, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File",
                               str(ROOT / "scripts" / "check.ps1")], cwd=str(ROOT), env=env, capture_output=True, text=True,
                              timeout=180)

    def test_ps1_clean_audit_passes_and_audits_the_lock(self):
        r = self.run_ps1("ok")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        calls = self.audit_calls()
        self.assertEqual(len(calls), 1, calls)
        self.assertEqual(calls[0].split(), ["-m", "pip_audit", "-r", "requirements.lock", "--strict"])

    def test_ps1_ci_requires_full_checks(self):
        self.check_ci_mode(self.run_ps1)

    def test_ps1_network_failure_is_a_warning_not_a_failure(self):
        r = self.run_ps1("net")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("WARNING", r.stdout)

    def test_ps1_a_finding_fails_the_gate(self):
        r = self.run_ps1("vuln")
        self.assertNotEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_ps1_an_unknown_audit_error_fails_the_gate(self):
        self.assertNotEqual(self.run_ps1("other").returncode, 0)

    def test_ps1_missing_pip_audit_is_skipped_not_failed(self):
        """The module probe exits 1 for a missing pip_audit; that must not leak into the audit step's result."""
        r = self.run_ps1("vuln", no_audit_module=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("pip-audit not installed - skipped", r.stdout)
        self.assertNotIn("FAILED", r.stdout)
        self.assertIn("OK - all checks passed", r.stdout)
        self.assertEqual(self.audit_calls(), [])

    def test_ps1_skip_env_does_not_run_the_audit(self):
        r = self.run_ps1("vuln", skip=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.audit_calls(), [])


class HermeticHome(unittest.TestCase):
    def test_isolate_gives_every_run_a_private_netblock_home(self):
        """With NETBLOCK_HOME unset, tests/_isolate.py must point it at a fresh temp folder (removed at exit)."""
        code = ("import sys, os, pathlib; sys.path.insert(0, %r); import _isolate; "
                "from netblock import config; print(os.environ['NETBLOCK_HOME']); print(config.ROOT); print(config.DATA_DIR)"
                % os.path.dirname(os.path.abspath(__file__)))
        env = {k: v for k, v in os.environ.items() if k != "NETBLOCK_HOME"}
        r = subprocess.run([sys.executable, "-c", code], cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        home, root, data = [pathlib.Path(x) for x in r.stdout.split("\n")[:3]]
        self.assertEqual(home.resolve(), root.resolve())
        self.assertNotEqual(root.resolve(), ROOT.resolve())
        self.assertEqual(data.resolve(), (root / "data").resolve())
        self.assertIn("nb-home-", home.name)
        self.assertFalse(home.exists(), "the temp NETBLOCK_HOME must be removed when the test process exits")

    def test_this_run_does_not_use_the_checkout_data_folder(self):
        from netblock import config
        self.assertNotEqual(config.DATA_DIR.resolve(), (ROOT / "data").resolve())


if __name__ == "__main__":
    unittest.main()
