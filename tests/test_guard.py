"""The elevated laptop guard and its installer. Nothing here touches the real system: the scripts run from a temp folder
in their own PowerShell, and every cmdlet that changes Windows (DNS rules, scheduled tasks) is replaced by a recorder."""
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import _isolate  # noqa: E402,F401  (temp NETBLOCK_HOME: tests never touch the real data)
from dnslib import DNSRecord  # noqa: E402

from netblock.dns_server import HEALTH_NAME  # noqa: E402
from test_r1_dns import FakeDns, answer_for  # noqa: E402

POWERSHELL = shutil.which("powershell")
GUARD = ROOT / "guard" / "netblock-guard.ps1"
INSTALLER = ROOT / "install_guard.ps1"

# $rules is the fake Windows rule table; $calls records every change in order.
STUBS = r"""
$ErrorActionPreference = 'Stop'
$global:rules = New-Object System.Collections.ArrayList
$global:calls = New-Object System.Collections.ArrayList
$global:task = $null
function global:New-Rule($name, $namespace, $comment) {
    [void]$global:rules.Add([pscustomobject]@{ Name = $name; Namespace = @($namespace); Comment = $comment })
}
function global:Get-DnsClientNrptRule { [CmdletBinding()] param() $global:rules.ToArray() }
function global:Add-DnsClientNrptRule { [CmdletBinding()] param($Namespace, $NameServers, $Comment)
    [void]$global:calls.Add("add $Namespace $NameServers"); New-Rule 'ours' $Namespace $Comment }
function global:Remove-DnsClientNrptRule { [CmdletBinding()] param($Name, [switch]$Force)
    [void]$global:calls.Add("remove $Name")
    if ($global:refuse) { throw 'access denied' }
    foreach ($r in @($global:rules | Where-Object { $_.Name -eq $Name })) { $global:rules.Remove($r) } }
function global:Clear-DnsClientCache { [CmdletBinding()] param() [void]$global:calls.Add('flush')
    if ($global:noflush) { throw 'flush failed' } }
function global:Get-ScheduledTask { [CmdletBinding()] param($TaskName) $global:task }
function global:Stop-ScheduledTask { [CmdletBinding()] param($TaskName) [void]$global:calls.Add("stop $TaskName") }
function global:Disable-ScheduledTask { [CmdletBinding()] param($TaskName) [void]$global:calls.Add("disable $TaskName") }
function global:Start-ScheduledTask { [CmdletBinding()] param($TaskName) [void]$global:calls.Add("start $TaskName") }
function global:Unregister-ScheduledTask { [CmdletBinding()] param($TaskName, [switch]$Confirm)
    [void]$global:calls.Add("unregister $TaskName") }
function global:New-ScheduledTaskAction { [CmdletBinding()] param($Execute, $Argument) "$Execute $Argument" }
function global:New-ScheduledTaskTrigger { [CmdletBinding()] param([switch]$AtStartup, [switch]$Once, $At, $RepetitionInterval)
    if ($AtStartup) { 'startup' } else { "every $($RepetitionInterval.TotalMinutes) min" } }
function global:New-ScheduledTaskPrincipal { [CmdletBinding()] param($UserId, $LogonType, $RunLevel) "$UserId $LogonType" }
function global:New-ScheduledTaskSettingsSet { [CmdletBinding()] param([switch]$AllowStartIfOnBatteries,
    [switch]$DontStopIfGoingOnBatteries, $MultipleInstances, $ExecutionTimeLimit)
    "battery=$AllowStartIfOnBatteries/$DontStopIfGoingOnBatteries $MultipleInstances limit=$($ExecutionTimeLimit.TotalSeconds)" }
function global:Register-ScheduledTask { [CmdletBinding()] param($TaskName, $Action, $Trigger, $Principal, $Settings, $Description,
    [switch]$Force)
    [void]$global:calls.Add("register $TaskName | $Action | $($Trigger -join ', ') | $Principal | $Settings") }
function global:Start-Sleep { [CmdletBinding()] param([Parameter(Position = 0)]$Seconds, $Milliseconds) }
"""


@unittest.skipUnless(sys.platform == "win32" and POWERSHELL, "needs Windows PowerShell")
class PowerShellCase(unittest.TestCase):
    def setUp(self):
        self.dir = pathlib.Path(tempfile.mkdtemp(prefix="nb-guard-"))
        self.addCleanup(shutil.rmtree, self.dir, True)

    def run_ps(self, body):
        """Run `body` after the stubs; returns (exit code, output lines)."""
        f = self.dir / "driver.ps1"
        f.write_text(STUBS + body, encoding="utf-8-sig")
        r = subprocess.run([POWERSHELL, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(f)],
                           cwd=str(self.dir), capture_output=True, text=True, timeout=60)
        self.assertEqual(r.stderr.strip(), "", r.stdout)
        return r.returncode, r.stdout.split("\n")[:-1]


class GuardTests(PowerShellCase):
    def setUp(self):
        super().setUp()
        shutil.copy(GUARD, self.dir / "netblock-guard.ps1")     # its log file lands beside the copy

    def guard(self, body):
        code, out = self.run_ps(". (Join-Path $PSScriptRoot 'netblock-guard.ps1') -Library\n" + body)
        self.assertEqual(code, 0, out)
        return out

    def loop(self, health, before=""):
        """Run the guard for the given health answers ('1' / '0'); returns the changes it made and the rules left."""
        out = self.guard(before + r"""
$global:health = '%s'.ToCharArray(); $global:i = -1
Start-Guard -Rounds $global:health.Count -Probe { $global:i++; $global:health[$global:i] -eq '1' }
$global:calls -join ';'
($global:rules | ForEach-Object { $_.Name }) -join ';'
""" % health)
        return out[-2].split(";") if out[-2] else [], out[-1]

    def changes(self, health, before=""):
        """The changes without the clean-up at the end of the loop."""
        return [c for c in self.loop(health, before)[0] if c != "flush"]

    def test_rule_is_added_after_3_healthy_checks(self):
        self.assertEqual(self.changes("11"), [])
        self.assertEqual(self.changes("111"), ["add . 127.0.0.1", "remove ours"])       # (removed as the loop ends)

    def test_rule_is_removed_after_2_failed_checks(self):
        out = self.guard(r"""
$s = @{ Good = 0; Bad = 0; Active = $true }
Step-Guard $s $false
Step-Guard $s $false
Step-Guard $s $false
""")
        self.assertEqual(out, ["none", "remove", "remove"])       # asked again until the rule is really gone
        self.assertEqual(self.changes("11100111"), ["add . 127.0.0.1", "remove ours"] * 2)

    def test_flapping_does_not_toggle_the_rule_every_check(self):
        self.assertEqual(self.changes("0101010101"), [])
        self.assertEqual(self.changes("111" + "01" * 6), ["add . 127.0.0.1", "remove ours"])

    def test_every_change_flushes_the_dns_cache(self):
        self.assertEqual(self.loop("11100")[0], ["add . 127.0.0.1", "flush", "remove ours", "flush"])

    def test_startup_removes_a_leftover_rule_first(self):
        """The guard was killed while the rule was on, then netblock stopped: nobody else would bring the internet back."""
        calls, left = self.loop("0", "New-Rule 'old' '.' 'netblock-guard'\n")
        self.assertEqual((calls[0], left), ("remove old", ""))

    def test_a_foreign_dot_rule_is_left_alone_and_nothing_is_added(self):
        calls, left = self.loop("1" * 8, "New-Rule 'vpn' '.' 'some vpn'\n")
        self.assertEqual((calls, left), ([], "vpn"))

    def test_a_foreign_dot_rule_that_appears_later_wins(self):
        out = self.guard(r"""
$global:i = 0
Start-Guard -Rounds 60 -Probe { $global:i++; if ($global:i -eq 5) { New-Rule 'vpn' '.' 'some vpn' }; $true }
$global:calls -join ';'
($global:rules | ForEach-Object { $_.Name }) -join ';'
""")
        self.assertEqual((out[-2], out[-1]), ("add . 127.0.0.1;flush;remove ours;flush", "vpn"))

    def test_a_rule_somebody_deleted_is_put_back(self):
        out = self.guard(r"""
$global:i = 0
Start-Guard -Rounds 40 -Probe { $global:i++; if ($global:i -eq 5) { $global:rules.Clear() }; $true }
@($global:calls | Where-Object { $_ -like 'add*' }).Count
""")
        self.assertEqual(out[-1], "2")

    def test_only_rules_with_our_comment_are_removed(self):
        before = "New-Rule 'ts' '.ts.net' 'tailscale'\nNew-Rule 'work' '.corp.example' ''\n"
        calls, left = self.loop("11100", before)
        self.assertEqual(left, "ts;work")
        self.assertNotIn("remove ts", calls)

    def test_a_rule_for_some_names_only_is_not_a_conflict(self):
        self.assertIn("add . 127.0.0.1", self.changes("111", "New-Rule 'ts' '.ts.net' 'tailscale'\n"))

    def test_the_rule_is_removed_when_the_loop_ends(self):
        self.assertEqual(self.loop("1111")[1], "")
        out = self.guard(r"""
$global:i = 0
function Step-Guard { $global:i++; if ($global:i -gt 1) { throw 'bug' }; 'add' }
try { Start-Guard -Rounds 9 -Probe { $true } } catch { 'stopped: ' + $_.Exception.Message }
$global:rules.Count
""")
        self.assertEqual(out[-2:], ["stopped: bug", "0"])

    def test_a_removal_that_fails_is_tried_again(self):
        out = self.guard(r"""
$global:i = 0
Start-Guard -Rounds 8 -Probe { $global:i++; $global:refuse = $global:i -in 5, 6; $global:i -le 3 }
$global:rules.Count
@($global:calls | Where-Object { $_ -eq 'remove ours' }).Count
""")
        self.assertEqual(out[-2:], ["0", "3"])

    def rules_while_dead(self, before, probe):
        """Number of rules left at the 40th check (the clean-up at the end of the loop would hide a rule that stayed)."""
        out = self.guard(before + r"""
$global:i = 0
Start-Guard -Rounds 40 -Probe { $global:i++; if ($global:i -eq 40) { $global:left = $global:rules.Count }; %s }
$global:left
@($global:calls | Where-Object { $_ -like 'add*' }).Count
""" % probe)
        return out[-2:]

    def test_a_failed_cache_flush_never_leaves_the_rule_on(self):
        self.assertEqual(self.rules_while_dead("$global:noflush = $true", "$global:i -le 3"), ["0", "1"])
        self.assertEqual(self.rules_while_dead("$global:noflush = $true", "$true"), ["1", "1"])      # one rule, not many

    def test_a_rule_of_ours_the_guard_does_not_know_about_is_removed_too(self):
        dead = "if ($global:i -eq 10) { New-Rule 'ours' '.' 'netblock-guard' }; $false"
        self.assertEqual(self.rules_while_dead("", dead), ["0", "0"])

    def probe(self, reply):
        srv = FakeDns(udp=reply)
        self.addCleanup(srv.close)
        return self.guard("Test-Netblock %d" % srv.port)[-1]

    def test_probe_accepts_only_127_0_0_1_from_the_health_name(self):
        asked = []

        def ok(data):
            asked.append(DNSRecord.parse(data).q)
            return [answer_for(data, ip="127.0.0.1")]
        self.assertEqual(self.probe(ok), "True")
        self.assertEqual((str(asked[0].qname), asked[0].qtype), (HEALTH_NAME + ".", 1))
        self.assertEqual(self.probe(lambda d: [answer_for(d, ip="127.0.0.2")]), "False")
        self.assertEqual(self.probe(lambda d: [bytes([d[0] ^ 1]) + answer_for(d, ip="127.0.0.1")[1:]]), "False")
        self.assertEqual(self.probe(lambda d: []), "False")
        self.assertEqual(self.probe(lambda d: [b"\0" * 5]), "False")

    def test_probe_accepts_the_real_server(self):
        """The guard's own packet parser against netblock's own reply bytes."""
        from test_hardening import _Handler, make_resolver
        r = make_resolver()
        self.assertEqual(self.probe(lambda d: [r.resolve(DNSRecord.parse(d), _Handler("127.0.0.1")).pack()]), "True")

    def test_probe_of_a_closed_port_is_unhealthy(self):
        self.assertEqual(self.guard("Test-Netblock 9")[-1], "False")

    def test_the_log_records_changes_only_and_stays_small(self):
        self.guard("Set-Content $LogFile ('x' * 1100000)\nStart-Guard -Rounds 50 -Probe { $true }\n")
        text = (self.dir / "guard.log").read_text(encoding="utf-8-sig")
        self.assertLess(len(text), 2000)
        self.assertLessEqual(len(text.splitlines()), 4)

    def test_the_guard_reads_no_file(self):
        """It runs as SYSTEM: anything it read from a user-writable place could steer it."""
        code = "\n".join(ln for ln in GUARD.read_text(encoding="utf-8").splitlines() if not ln.lstrip().startswith("#"))
        for word in ("Get-Content", "ReadAll", "Import-", "$env:", "Get-ItemProperty", "Invoke-Expression", "http"):
            self.assertNotIn(word, code)


class InstallerTests(PowerShellCase):
    ADMIN = "function Test-Admin {"
    WRITERS = "function Get-Writers([string]$path) {"
    FOLDER = "$dir = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'netblock-guard'"

    def install(self, args="", admin=True, before="", after="", locked=False):
        """Run a copy of the installer that installs into a temp folder; returns (exit code, output lines). `locked`:
        pretend that folder is as protected as Program Files (it belongs to the user who runs the tests)."""
        project = self.dir / "project"
        (project / "guard").mkdir(parents=True, exist_ok=True)
        shutil.copy(GUARD, project / "guard" / GUARD.name)
        src = INSTALLER.read_text(encoding="utf-8")
        for marker in (self.ADMIN, self.FOLDER, self.WRITERS):
            self.assertEqual(src.count(marker), 1, marker)
        src = src.replace(self.ADMIN, "function Test-Admin { return $%s; " % str(admin).lower())
        src = src.replace(self.FOLDER, "$dir = '%s'" % self.target)
        if locked:
            src = src.replace(self.WRITERS, "function Get-Writers([string]$path) { return @()")
        (project / "install_guard.ps1").write_text(src, encoding="utf-8-sig")
        return self.run_ps(before + "\n& '%s' %s\n$code = $LASTEXITCODE\n%s\n$global:calls -join ';'\nexit $code\n"
                           % (project / "install_guard.ps1", args, after))

    @property
    def target(self):
        return self.dir / "programs" / "netblock-guard"

    def test_refuses_without_administrator(self):
        for args in ("", "-Remove"):
            code, out = self.install(args, admin=False)
            self.assertEqual((code, out), (1, ["Run this from an Administrator PowerShell.", ""]))
        self.assertFalse(self.target.exists())

    def test_whatif_changes_nothing(self):
        for args in ("-WhatIf", "-Remove -WhatIf"):
            code, out = self.install(args, admin=False)
            self.assertEqual((code, out[-1]), (0, ""))
            self.assertIn("WhatIf", "\n".join(out))
        self.assertFalse(self.target.exists())

    def test_aborts_when_the_target_is_writable_by_ordinary_users(self):
        code, out = self.install()                                 # the temp folder is writable by this user
        self.assertEqual((code, out[-1]), (1, ""))                 # no task was registered
        self.assertIn("can be changed by", "\n".join(out))

    def test_an_aborted_update_leaves_no_old_task_behind(self):
        """Its script is in the folder that was just found to be writable by others, and the task runs as SYSTEM."""
        code, out = self.install(before="$global:task = 'there'\nNew-Rule 'ours' '.' 'netblock-guard'")
        self.assertEqual(code, 1)
        self.assertEqual(out[-1], "disable netblock-guard;stop netblock-guard;unregister netblock-guard;remove ours;flush")

    def test_a_rule_added_while_the_guard_was_being_stopped_is_removed(self):
        late = ("$global:task = 'there'\nfunction global:Start-Sleep { param($Seconds, $Milliseconds)\n"
                "if (-not $global:late) { $global:late = 1; New-Rule 'late' '.' 'netblock-guard' } }")
        code, out = self.install("-Remove", before=late, after="$global:rules.Count")
        self.assertEqual((code, out[-2]), (0, "0"), out)
        self.assertIn("remove late", out[-1])

    def test_task_runs_the_installed_copy_not_the_project_copy(self):
        code, out = self.install(locked=True)
        reg = [c for c in out[-1].split(";") if c.startswith("register")]
        self.assertEqual((code, len(reg)), (0, 1), out)
        self.assertIn(str(self.target / "netblock-guard.ps1"), reg[0])
        self.assertNotIn("project", reg[0])
        self.assertIn(r"\System32\WindowsPowerShell\v1.0\powershell.exe".lower(), reg[0].lower())
        self.assertIn("| startup, every 1 min | S-1-5-18 ServiceAccount | battery=True/True IgnoreNew limit=0", reg[0])
        self.assertEqual((self.target / "netblock-guard.ps1").read_bytes(), GUARD.read_bytes())
        self.assertTrue(out[-1].endswith("start netblock-guard"))

    def test_remove_stops_the_task_removes_the_rule_and_deletes_the_folder(self):
        self.target.mkdir(parents=True)
        (self.target / "netblock-guard.ps1").write_text("x")
        code, out = self.install("-Remove", before="$global:task = 'there'\nNew-Rule 'ours' '.' 'netblock-guard'\n"
                                                   "New-Rule 'vpn' '.' 'some vpn'", after="$global:rules.Count")
        self.assertEqual(code, 0, out)
        self.assertEqual(out[-1], "disable netblock-guard;stop netblock-guard;unregister netblock-guard;remove ours;flush")
        self.assertEqual(out[-2], "1")
        self.assertFalse(self.target.exists())

    def test_remove_succeeds_when_nothing_is_installed(self):
        code, out = self.install("-Remove")
        self.assertEqual(code, 0, out)

    def test_remove_says_so_when_the_rule_stays(self):
        code, out = self.install("-Remove", before="$global:refuse = $true\nNew-Rule 'ours' '.' 'netblock-guard'")
        self.assertEqual(code, 1)
        self.assertIn("could not", "\n".join(out).lower())


class CommandTests(unittest.TestCase):
    def test_the_launcher_offers_both_commands(self):
        t = (ROOT / "netblock.ps1").read_text(encoding="utf-8")
        self.assertRegex(t, r'"protect"\s+\{ & "\$PSScriptRoot\\install_guard\.ps1" -WhatIf:\$WhatIf; exit \$LASTEXITCODE \}')
        self.assertRegex(t, r'"unprotect"\s+\{ & "\$PSScriptRoot\\install_guard\.ps1" -Remove -WhatIf:\$WhatIf; '
                            r'exit \$LASTEXITCODE \}')
        head = t[:t.index("param(")]
        self.assertIn(r".\netblock.ps1 protect", head)
        self.assertIn(r".\netblock.ps1 unprotect", head)

    def test_uninstall_also_removes_the_guard(self):
        t = (ROOT / "install_tasks.ps1").read_text(encoding="utf-8")
        remove = t[t.index("if ($Remove) {"):t.index('Write-Host "removed scheduled tasks"')]
        self.assertIn('install_guard.ps1" -Remove', remove)


if __name__ == "__main__":
    unittest.main()
