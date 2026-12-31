"""Structure checks for the packaging / ops files (pyproject, lock file, Docker, CI, PowerShell scripts)."""
import pathlib
import re
import shutil
import subprocess
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import os as _os, sys as _sys  # noqa: E401
_sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  (temp NETBLOCK_USER_DIR: tests never touch the real data/user files)


def _names(text):
    out = set()
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            out.add(re.split(r"[<>=!~\[; ]", line, maxsplit=1)[0].lower().replace("_", "-"))
    return out


class Packaging(unittest.TestCase):
    def test_pyproject(self):
        try:
            import tomllib
        except ImportError:
            self.skipTest("tomllib needs Python 3.11+")
        data = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        proj = data["project"]
        self.assertEqual(proj["name"], "netblock")
        self.assertEqual(proj["scripts"]["netblock"], "netblock.cli:main")
        # mitmproxy 12.3.2 (the lock file) needs Python >= 3.12: a lower floor makes `pip install -r requirements.lock` fail
        self.assertEqual(proj["requires-python"], ">=3.12")
        self.assertIn("Programming Language :: Python :: 3.12", proj["classifiers"])
        self.assertNotIn("Programming Language :: Python :: 3.10", proj["classifiers"])
        self.assertEqual(data["tool"]["ruff"]["target-version"], "py312")
        self.assertEqual(_names("\n".join(proj["dependencies"])), _names((ROOT / "requirements.txt").read_text()))
        self.assertIn("pytest", " ".join(proj["optional-dependencies"]["dev"]))

    def test_lock_file_pins_every_requirement_exactly(self):
        lock = (ROOT / "requirements.lock").read_text(encoding="utf-8")
        self.assertEqual(_names(lock), _names((ROOT / "requirements.txt").read_text()))
        pins = [ln for ln in lock.splitlines() if ln.strip() and not ln.startswith("#")]
        self.assertTrue(pins and all(re.match(r"^[A-Za-z0-9_.-]+==\d", ln) for ln in pins), pins)

    def test_lock_file_is_not_gitignored(self):
        self.assertNotIn("requirements.lock", (ROOT / ".gitignore").read_text())
        self.assertNotIn("*.lock", (ROOT / ".gitignore").read_text())

    def test_secrets_and_state_stay_ignored(self):
        ignore = (ROOT / ".gitignore").read_text()
        for entry in ("data/", "logs/", ".venv/", ".env"):
            self.assertIn(entry, ignore)
        dockerignore = (ROOT / ".dockerignore").read_text()
        for entry in (".venv", "data", "logs", ".git"):
            self.assertIn(entry, dockerignore.split())


class CliMirrorsScript(unittest.TestCase):
    def test_proxy_options_match_run_proxy_ps1(self):
        """`netblock run proxy` must start mitmdump with the same --set options as run_proxy.ps1."""
        from netblock import cli
        script = (ROOT / "run_proxy.ps1").read_text(encoding="utf-8")
        script_sets = set(re.findall(r'"--set",\s*"([a-z_]+)=', script))
        cli_sets = {s.split("=")[0] for s in cli.PROXY_SETS}
        self.assertEqual(cli_sets, script_sets)
        self.assertIn('"--set", "flow_detail=0"', script)

    def test_proxy_script_and_cli_both_silence_the_per_flow_log(self):
        from netblock import cli
        self.assertIn("flow_detail=0", cli.PROXY_SETS)
        self.assertIn("flow_detail=0", (ROOT / "run_proxy.ps1").read_text(encoding="utf-8"))


DOCKER_INSTRUCTIONS = {"FROM", "RUN", "CMD", "LABEL", "MAINTAINER", "EXPOSE", "ENV", "ADD", "COPY", "ENTRYPOINT",
                       "VOLUME", "USER", "WORKDIR", "ARG", "ONBUILD", "STOPSIGNAL", "HEALTHCHECK", "SHELL"}


def dockerfile_instructions(text):
    """[(INSTRUCTION, arguments)] the way Docker reads a Dockerfile: a line ending in a backslash continues on the
    next one, whole-line `#` comments (also inside a continuation) are dropped, and a `# ...` AFTER content on a
    line is NOT a comment - it stays part of the instruction (the bug that broke the first Dockerfile: a comment
    after the last command of a RUN and no trailing backslash, so the next `&& ...` line became an instruction)."""
    out, cur = [], None
    for raw in text.splitlines():
        line = raw.rstrip()
        if line.lstrip().startswith("#"):
            continue
        if cur is None:
            if not line.strip():
                continue
            cur = ""
        if line.endswith("\\"):
            cur += line[:-1] + " "
            continue
        cur += line
        parts = cur.strip().split(None, 1)
        out.append((parts[0].upper(), parts[1] if len(parts) > 1 else ""))
        cur = None
    if cur is not None and cur.strip():                       # file ends inside a continuation
        parts = cur.strip().split(None, 1)
        out.append((parts[0].upper(), parts[1] if len(parts) > 1 else ""))
    return out


class DockerfileParserSelfTest(unittest.TestCase):
    def test_parser_flags_the_original_bug(self):
        broken = "FROM x\nRUN a \\\n    && b     # a comment, no backslash\n    && c\nUSER u\n"
        names = [n for n, _ in dockerfile_instructions(broken)]
        self.assertEqual(names, ["FROM", "RUN", "&&", "USER"])    # the stray '&&' is what Docker would reject

    def test_comment_lines_inside_a_continuation_are_dropped(self):
        ins = dockerfile_instructions("RUN a \\\n# note\n    && b\nCMD [\"x\"]\n")
        self.assertEqual(ins, [("RUN", "a      && b"), ("CMD", '["x"]')])


class Docker(unittest.TestCase):
    def setUp(self):
        self.df = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        self.ins = dockerfile_instructions(self.df)

    def test_every_line_is_a_real_instruction(self):
        bad = [n for n, _ in self.ins if n not in DOCKER_INSTRUCTIONS]
        self.assertEqual(bad, [], "not Docker instructions (broken RUN continuation?): %s" % bad)
        self.assertFalse([a for n, a in self.ins if n == "RUN" and a.rstrip().endswith("&&")])

    def test_runs_as_non_root_before_the_default_command(self):
        names = [n for n, _ in self.ins]
        self.assertIn("USER", names)
        user_idx = max(i for i, n in enumerate(names) if n == "USER")
        self.assertEqual(dict(self.ins)["USER"], "netblock")
        # the LAST top-level CMD/ENTRYPOINT (HEALTHCHECK's own `CMD` is inside its instruction, not counted)
        last_cmd = max(i for i, n in enumerate(names) if n in ("CMD", "ENTRYPOINT"))
        self.assertLess(user_idx, last_cmd)
        self.assertNotIn("root", [a for n, a in self.ins if n == "USER"])

    def test_chown_and_setcap_are_inside_one_well_formed_run(self):
        runs = [a for n, a in self.ins if n == "RUN" and "setcap" in a]
        self.assertEqual(len(runs), 1)
        for needle in ("setcap cap_net_bind_service", "mkdir -p /app/data /app/logs",
                       "chown -R netblock:netblock /app/data /app/logs"):
            self.assertIn(needle, runs[0])
        # /app itself (the code) stays root-owned: only the two volumes belong to the runtime user
        self.assertNotRegex(runs[0], r"chown\s+netblock:netblock\s+/app(\s|$)")

    def test_dockerfile(self):
        self.assertTrue(self.df.startswith("# syntax=docker/dockerfile:1"))
        self.assertEqual(self.ins[0][0], "FROM")
        self.assertEqual(self.ins[0], ("FROM", "python:3.15-slim"))
        self.assertIn("pip install --no-cache-dir -r requirements.lock", self.df)
        hc = [a for n, a in self.ins if n == "HEALTHCHECK"]
        self.assertEqual(len(hc), 1)
        self.assertIn("netblock.healthcheck", hc[0])
        for port in ("53/udp", "53/tcp", "3000", "8080", "8081"):
            self.assertIn(port, " ".join(a for n, a in self.ins if n == "EXPOSE"))

    def test_compose(self):
        c = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
        self.assertIn("network_mode: host", c)
        self.assertIn("NET_BIND_SERVICE", c)
        self.assertIn("cap_drop: [ALL]", c)
        self.assertIn("netblock-data:/app/data", c)
        self.assertIn("profiles", c)
        # container logs rotate (json-file: 3 x 10 MB); both services merge the shared x-netblock block
        self.assertIn("driver: json-file", c)
        self.assertIn('max-size: "10m"', c)
        self.assertIn('max-file: "3"', c)
        try:
            import yaml
        except ImportError:
            self.skipTest("PyYAML not installed (CI installs it, so the compose structure check runs there)")
        doc = yaml.safe_load(c)
        self.assertEqual(set(doc["services"]), {"dns", "proxy"})
        for name, svc in doc["services"].items():
            self.assertEqual(svc["logging"], {"driver": "json-file", "options": {"max-size": "10m", "max-file": "3"}}, name)


class CI(unittest.TestCase):
    def test_workflow_and_dependabot(self):
        wf = (ROOT / ".github" / "workflows" / "checks.yml").read_text(encoding="utf-8")
        for needle in ("ubuntu-latest", "windows-latest", '"3.12"', '"3.13"', "scripts/check.sh", "permissions:"):
            self.assertIn(needle, wf)
        self.assertNotIn('"3.11"', wf)                       # mitmproxy 12 (requirements.lock) does not install below 3.12
        self.assertIn("pyyaml", wf)                          # without it the compose structure test silently skips
        db = (ROOT / ".github" / "dependabot.yml").read_text(encoding="utf-8")
        for eco in ("pip", "github-actions", "docker"):
            self.assertIn("package-ecosystem: " + eco, db)

    def test_gate_scripts_cover_lint_tests_audit(self):
        for name in ("check.sh", "check.ps1"):
            t = (ROOT / "scripts" / name).read_text(encoding="utf-8")
            for needle in ("ruff check .", "unittest discover", "pip_audit", "NETBLOCK_ONLINE", "requirements.lock",
                           "NETBLOCK_SKIP_AUDIT"):
                self.assertIn(needle, t, name)
        self.assertIn("scripts/check.sh", (ROOT / ".githooks" / "pre-push").read_text(encoding="utf-8"))


class PowerShell(unittest.TestCase):
    SCRIPTS = ["netblock.ps1", "install_tasks.ps1", "setup_firewall.ps1", "setup.ps1", "start_all.ps1", "scripts/check.ps1",
               "run_dns.ps1", "run_proxy.ps1", "install_guard.ps1", "guard/netblock-guard.ps1"]

    def test_scripts_parse(self):
        ps = shutil.which("powershell") or shutil.which("pwsh")
        if not ps:
            self.skipTest("PowerShell not available")
        files = ",".join("'%s'" % f for f in self.SCRIPTS)
        code = ("foreach ($f in @(" + files + ")) { $e=$null;$t=$null; "
                "[void][System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path $f).Path,[ref]$t,[ref]$e); "
                "if ($e) { Write-Output ($f + ': ' + $e[0].Message); exit 1 } }")
        r = subprocess.run([ps, "-NoProfile", "-NonInteractive", "-Command", code],
                           cwd=str(ROOT), capture_output=True, text=True, timeout=120)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_setup_checks_every_native_step_and_installs_the_lock(self):
        t = (ROOT / "setup.ps1").read_text(encoding="utf-8")
        self.assertIn("pip install --quiet -r requirements.lock", t)
        self.assertNotIn("-r requirements.txt", t)
        self.assertIn("3, 12", t)                                           # the Python floor is checked, with a clear message
        self.assertGreaterEqual(t.count("$LASTEXITCODE -ne 0"), 4)          # venv, pip, defaults file, lists
        self.assertIn("exit 1", t)
        # the tracked config.defaults.json is only written when missing or on request, never on every run
        self.assertIn("-RefreshDefaults", t)
        self.assertRegex(t, r"if \(\$RefreshDefaults -or -not \(Test-Path \$refDefaults\)\)")
        self.assertLess(t.index("Setup done"), len(t))
        self.assertGreater(t.index("Setup done"), t.rindex("$LASTEXITCODE -ne 0"))   # "done" only after the last check

    def test_stop_never_kills_an_unverified_pid(self):
        t = (ROOT / "netblock.ps1").read_text(encoding="utf-8")
        self.assertIn("Win32_Process", t)
        self.assertIn("Test-OurProcess", t)
        # the only taskkill is in Stop-Tree, whose callers pass a PID verified by command line (Get-Pid or Get-Strays)
        self.assertEqual(len(re.findall(r"&\s*taskkill", t)), 1)
        self.assertRegex(t, r"function Stop-Tree\(\[int\]\$id\) \{\s*& taskkill")
        self.assertEqual(len(re.findall(r"Stop-Tree\s+\$", t)), 2)
        self.assertIn("$WhatIf", t)

    def test_orphaned_servers_are_found_by_command_line_and_cleared_on_stop_and_start(self):
        t = (ROOT / "netblock.ps1").read_text(encoding="utf-8")
        # Only consider the recorded child of a vanished wrapper from this checkout.
        self.assertIn("function Get-Strays", t)
        self.assertIn("$state.wrapper.root -ne $PSScriptRoot", t)
        self.assertIn('Get-Process -Id $wrapperId', t)
        self.assertIn('Get-CimInstance Win32_Process -Filter "ProcessId = $id"', t)
        self.assertIn(r'netblock\.dns_server\s*$', t)
        self.assertIn(r'"netblock\proxy_addon.py"', t)
        self.assertNotIn(".CommandLine.Contains(", t)
        # `stop` clears them unless the boot task refused to stop; `start` clears them before launching a new server
        stop = t[t.index("function Stop-Netblock"):t.index("function Show-Status")]
        self.assertIn("Remove-Strays $n", stop)
        self.assertIn('$left.State -eq "Running"', stop)
        start = t[t.index("function Start-Netblock"):t.index("function Stop-Netblock")]
        self.assertEqual(start.count("Remove-Strays $n"), 2)         # boot-task branch and plain-process branch

    def test_install_tasks_is_least_privilege_and_locks_the_folder(self):
        t = (ROOT / "install_tasks.ps1").read_text(encoding="utf-8")
        self.assertIn("SupportsShouldProcess", t)
        self.assertIn("-LogonType S4U", t)
        self.assertIn("-RunLevel Limited", t)
        self.assertIn("RunAsSystem", t)
        self.assertIn("S-1-5-32-545:(OI)(CI)RX", t)         # Users: read + execute only
        self.assertIn("pyvenv.cfg", t)                       # interpreter location is checked
        self.assertNotRegex(t, r'(?m)^\$principal = New-ScheduledTaskPrincipal -UserId "SYSTEM"')   # SYSTEM only behind a switch

    def test_firewall_script_private_only_with_optin_domain(self):
        t = (ROOT / "setup_firewall.ps1").read_text(encoding="utf-8")
        self.assertIn("IncludeDomain", t)
        self.assertIn('"Private"', t)
        # the rules' profile list never contains Public, and every rule uses that list
        line = next(l for l in t.splitlines() if l.startswith("$profiles ="))
        self.assertNotIn("Public", line)
        self.assertIn("-Profile $profiles", t)
        self.assertNotRegex(t, r"-Profile\s+(?!\$profiles)")
        self.assertNotRegex(t, r"-Profile\s+[^\s]*Public")


if __name__ == "__main__":
    unittest.main()
