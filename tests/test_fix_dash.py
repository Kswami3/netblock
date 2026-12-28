"""Fixes for the independent dashboard / UI / CLI review.

Each test pins one reviewed defect. Everything runs against temp folders and fakes: no real ports besides
127.0.0.1:<ephemeral>, no network, and nothing under the real data/ or data/user is read or written."""
import ast
import contextlib
import io
import json
import os
import pathlib
import re
import shutil
import socket
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import _isolate  # noqa: E402,F401  (temp NETBLOCK_USER_DIR)
from netblock import cli, config, dashboard, healthcheck, tempallow, ui  # noqa: E402
from netblock.devices import DeviceTracker  # noqa: E402
from netblock.proxy_state import ProxyState  # noqa: E402
from test_w2b_dash import ApiCase, CliCase  # noqa: E402


def raw_request(port, payload, timeout=5.0):
    """Send raw bytes, return (status, body bytes). The server may close early; a timeout raises."""
    s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    try:
        s.sendall(payload)
        buf = b""
        while True:
            try:
                chunk = s.recv(65536)
            except ConnectionResetError:
                break
            if not chunk:
                break
            buf += chunk
    finally:
        s.close()
    head, _, body = buf.partition(b"\r\n\r\n")
    m = re.match(rb"HTTP/\d\.\d (\d+)", head)
    return (int(m.group(1)) if m else 0), body


def failing_reads(target):
    """Reads of exactly `target` raise PermissionError (a Windows sharing violation); every other read works."""
    real = pathlib.Path.read_text
    target = pathlib.Path(target)

    def read_text(path, *a, **k):
        if pathlib.Path(path) == target:
            raise PermissionError("sharing violation")
        return real(path, *a, **k)
    return mock.patch.object(pathlib.Path, "read_text", read_text)


# ====================================================================== 1. temp-allow / allow safety
class AllowRefusals(unittest.TestCase):
    def test_refusal_helper(self):
        self.assertIsNone(tempallow.allow_refusal("example.com"))
        self.assertIn("too broad", tempallow.allow_refusal("co.uk"))
        self.assertIn("too broad", tempallow.allow_refusal("com"))
        self.assertIn("protected", tempallow.allow_refusal("windowsupdate.com"))
        self.assertIn("protected", tempallow.allow_refusal("x.update.microsoft.com"))

    def test_add_refuses_suffixes_tlds_and_protected_names(self):
        p = pathlib.Path(tempfile.mkdtemp()) / "ta.json"
        self.addCleanup(shutil.rmtree, p.parent, True)
        for bad in ("co.uk", "com.au", "com", "windowsupdate.com"):
            with self.assertRaises(ValueError, msg=bad):
                tempallow.add(bad, 5, path=p)
        self.assertFalse(tempallow.is_allowed("evil-ad.co.uk", path=p))        # the review's example
        self.assertFalse(p.exists())
        tempallow.add("example.com", 5, path=p)                                 # an ordinary domain still works

    def test_add_rejects_non_numeric_and_infinite_durations(self):
        p = pathlib.Path(tempfile.mkdtemp()) / "ta.json"
        self.addCleanup(shutil.rmtree, p.parent, True)
        for bad in (float("inf"), float("nan"), "soon", None):
            with self.assertRaises(ValueError, msg=repr(bad)):
                tempallow.add("example.com", bad, path=p)


class DashboardAllowSafety(ApiCase):
    def setUp(self):
        super().setUp()
        self.m.block["evil.example.org"] = "threats"
        self.m.block["fake.example.org"] = "lookalike"

    def test_permanent_and_temporary_allow_refuse_public_suffixes(self):
        before = (self.tmp / "allow.txt").exists()
        for path in ("/api/allow", "/api/broken"):
            st, d = self.call("POST", path, {"domain": "co.uk"})
            self.assertEqual(st, 400, path)
            self.assertIn("too broad", d["error"])
        self.assertEqual((self.tmp / "allow.txt").exists(), before)             # nothing written
        self.assertFalse(tempallow.is_allowed("evil-ad.co.uk"))
        self.assertEqual(self.call("POST", "/api/allow", {"domain": "windowsupdate.com"})[0], 400)

    def test_a_security_block_needs_confirmation_and_is_capped(self):
        st, d = self.call("POST", "/api/broken", {"domain": "evil.example.org", "minutes": 600})
        self.assertEqual(st, 400)
        self.assertTrue(d["requires_confirm"])
        self.assertEqual(d["category"], "threats")
        self.assertFalse(tempallow.is_allowed("evil.example.org"))              # nothing was lifted
        st, d = self.call("POST", "/api/broken", {"domain": "evil.example.org", "minutes": 600, "confirm": True})
        self.assertEqual(st, 200)
        self.assertEqual(d["minutes"], 60)                                      # capped
        self.assertAlmostEqual(d["expires"], time.time() + 3600, delta=5)
        self.assertEqual(d["security_category"], "threats")
        self.assertIn("warning", d)
        self.assertTrue(tempallow.is_allowed("evil.example.org"))
        ev = self.r.events.recent(5, kind="broken_site")
        self.assertEqual((len(ev), ev[0]["severity"]), (1, "high"))             # visible, and not just 'info'

    def test_confirm_must_be_the_boolean_true(self):
        for bad in ("true", 1, "yes", None):
            st, d = self.call("POST", "/api/broken", {"domain": "evil.example.org", "confirm": bad})
            self.assertEqual((st, d.get("requires_confirm")), (400, True), repr(bad))

    def test_lookalike_block_is_medium_severity(self):
        self.call("POST", "/api/broken", {"domain": "fake.example.org", "confirm": True})
        self.assertEqual(self.r.events.recent(5, kind="broken_site")[0]["severity"], "medium")

    def test_the_ui_hint_and_recent_events_also_trigger_the_confirmation(self):
        # the matcher does not know this name, but the log row said 'lookalike' (a hint can only be stricter)
        st, d = self.call("POST", "/api/broken", {"domain": "unknown.example.net", "category": "lookalike"})
        self.assertEqual((st, d["requires_confirm"]), (400, True))
        # a recent security EVENT for the name counts as well (detection verdicts are not in the matcher)
        self.r.events.add("dga", "192.168.1.5", "xkqzjw.example.net", "dga", "random-looking")
        self.assertEqual(self.call("POST", "/api/broken", {"domain": "www.xkqzjw.example.net"})[0], 400)
        # an ordinary ad block never needs it, whatever a hostile page claims is NOT a hint for a looser rule
        self.assertEqual(self.call("POST", "/api/broken", {"domain": "ads.example.com", "category": "ads"})[0], 200)


# ====================================================================== 2. CLI
class CliFixes(CliCase):
    def test_migration_runs_before_every_command_that_touches_user_files(self):
        argvs = {"doctor": ["doctor"], "explain": ["explain", "example.com"], "events": ["events"], "devices": ["devices"],
                 "report": ["report"], "allow": ["allow", "example.com"], "block": ["block", "example.com"],
                 "allow-temp": ["allow-temp", "example.com"], "ai": ["ai", "status"]}
        self.assertEqual(set(argvs), set(cli.MIGRATING_COMMANDS))
        handlers = ("run_doctor", "cmd_explain", "cmd_events", "cmd_devices", "cmd_report", "cmd_rule", "cmd_allow_temp",
                    "cmd_ai")
        with contextlib.ExitStack() as st:
            for h in handlers:
                st.enter_context(mock.patch.object(cli, h, return_value=0))
            spy = st.enter_context(mock.patch.object(cli, "migrate_user_files"))
            for name, argv in argvs.items():
                spy.reset_mock()
                self.assertEqual(cli.main(argv), 0, name)
                self.assertEqual(spy.call_count, 1, "%s must migrate the legacy files first" % name)

    def test_home_dir_strips_whitespace_like_config(self):
        self.assertEqual(cli.home_dir({"NETBLOCK_HOME": "  /srv/nb  "}), pathlib.Path("/srv/nb"))
        self.assertEqual(cli.data_dir({"NETBLOCK_HOME": "  /srv/nb  "}), pathlib.Path("/srv/nb") / "data")
        self.assertEqual(cli.data_dir({"NETBLOCK_HOME": "   "}), config.DATA_DIR)        # whitespace only = unset
        self.assertEqual(cli.home_dir({"NETBLOCK_HOME": "   "}), config.ROOT)

    def test_non_ascii_lan_names_do_not_crash_a_windows_console(self):
        t = DeviceTracker(self.data / "devices.json")
        t.update([{"ip": "192.168.1.5", "mac": "aa:bb:cc:00:11:22", "state": "reachable"}])
        t.set_label("192.168.1.5", "Kids \u2603 \u65e5\u672c")
        console = io.TextIOWrapper(io.BytesIO(), encoding="cp1252", errors="strict", write_through=True)
        old = sys.stdout
        sys.stdout = console
        try:
            rc = cli.main(["devices"])
            console.flush()
            data = console.buffer.getvalue().decode("cp1252")
        finally:
            sys.stdout = old
        self.assertEqual(rc, 0)
        self.assertIn("Kids", data)
        self.assertIn("192.168.1.5", data)

    def test_events_and_explain_survive_the_same_console(self):
        from netblock.events import EventStore
        EventStore(self.data / "events.jsonl").add("threat", "192.168.1.5", "xn--e1afmkfd.example", "threats", "caf\u00e9 \u2603 detail")
        console = io.TextIOWrapper(io.BytesIO(), encoding="cp437", errors="strict", write_through=True)
        old = sys.stdout
        sys.stdout = console
        try:
            self.assertEqual(cli.main(["events"]), 0)
        finally:
            sys.stdout = old

    def test_allow_commands_refuse_broad_and_protected_names(self):
        from netblock import lists
        allow = self.tmp / "allow.txt"
        with mock.patch.object(lists, "ALLOWLIST_FILE", allow), mock.patch.object(lists, "CUSTOM_BLOCK_FILE", self.tmp / "block.txt"), \
                mock.patch.object(tempallow, "temp_allow_file", lambda: self.tmp / "ta.json"):
            tempallow.invalidate()
            self.addCleanup(tempallow.invalidate)
            for dom in ("co.uk", "windowsupdate.com"):
                self.assertEqual(cli.cmd_rule("allow", self.args("allow", dom), self.out, notify=lambda: True), 2, dom)
                self.assertEqual(cli.cmd_allow_temp(self.args("allow-temp", dom), self.out), 2, dom)
            self.assertFalse(allow.exists() and allow.read_text().strip())
            self.assertFalse((self.tmp / "ta.json").exists())
            self.assertEqual(cli.cmd_rule("allow", self.args("allow", "example.com"), self.out, notify=lambda: True), 0)

    def test_explain_prints_the_real_allowed_by_keys(self):
        from netblock import lists

        class M:
            def __init__(self, cfg): pass

            def explain(self, name):                      # the shape lists.Matcher.explain really returns
                return {"name": name, "verdict": "allowed-by-rule", "category": None, "matched": None,
                        "sources": [{"type": "list", "name": "ads", "category": "ads", "matched": "example.com", "url": "https://x/y", "line": 7}],
                        "allowed_by": [{"type": "allowlist", "domain": "example.com"},
                                       {"type": "device_policy", "detail": "category ads is switched off for this device"},
                                       {"type": "temp_allow", "domain": "example.com", "expires": int(time.time()) + 600}],
                        "notes": []}
        with mock.patch.object(lists, "Matcher", M), mock.patch.object(tempallow, "temp_allow_file", lambda: self.tmp / "ta.json"):
            tempallow.invalidate()
            self.addCleanup(tempallow.invalidate)
            cli.cmd_explain(self.args("explain", "example.com"), self.out)
        text = "\n".join(self.lines)
        self.assertRegex(text, r"allowed by\s+: allowlist \| example\.com")
        self.assertIn("switched off for this device", text)
        self.assertRegex(text, r"allowed by\s+: temp_allow \| example\.com \| until ")
        self.assertEqual(text.count("temporarily allowed until"), 0)        # not repeated when explain already said it


class MigrationFixes(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="nb-mig-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.legacy, self.target = self.tmp / "code", self.tmp / "user"
        self.legacy.mkdir()
        self.target.mkdir()

    def migrate(self):
        return config.migrate_user_files(legacy_root=self.legacy, user_dir=self.target)

    def test_an_empty_target_does_not_orphan_the_old_list(self):
        (self.legacy / "allowlist.txt").write_text("keep.example.com\n", encoding="utf-8")
        (self.target / "allowlist.txt").write_text("", encoding="utf-8")          # e.g. created by `netblock allow` first
        (self.legacy / "custom_blocklist.txt").write_text("old.example.org\n", encoding="utf-8")
        (self.target / "custom_blocklist.txt").write_text("  \n\n", encoding="utf-8")   # whitespace only
        moved = self.migrate()
        self.assertEqual(sorted(moved), ["allowlist.txt", "custom_blocklist.txt"])
        self.assertEqual((self.target / "allowlist.txt").read_text(), "keep.example.com\n")
        self.assertEqual((self.target / "custom_blocklist.txt").read_text(), "old.example.org\n")
        self.assertFalse((self.legacy / "allowlist.txt").exists())

    def test_a_real_target_is_never_overwritten(self):
        (self.legacy / "allowlist.txt").write_text("legacy.example.com\n", encoding="utf-8")
        (self.target / "allowlist.txt").write_text("mine.example.com\n", encoding="utf-8")
        with self.assertLogs("netblock.config", "WARNING"):
            self.assertEqual(self.migrate(), [])
        self.assertEqual((self.target / "allowlist.txt").read_text(), "mine.example.com\n")
        self.assertTrue((self.legacy / "allowlist.txt").exists())                   # and the old one is kept for a manual merge

    def test_an_empty_legacy_file_never_replaces_anything(self):
        (self.legacy / "allowlist.txt").write_text("", encoding="utf-8")
        (self.target / "allowlist.txt").write_text("mine.example.com\n", encoding="utf-8")
        self.assertEqual(self.migrate(), [])
        self.assertEqual((self.target / "allowlist.txt").read_text(), "mine.example.com\n")

    def test_the_copy_fallback_is_atomic(self):
        (self.legacy / "allowlist.txt").write_text("keep.example.com\n", encoding="utf-8")

        def failing_copy(src, dst, *a, **k):               # dies half way, leaving a partial destination file behind
            pathlib.Path(dst).write_text("kee", encoding="utf-8")
            raise OSError("disk full")
        with mock.patch.object(config.os, "replace", side_effect=OSError("cross-device")), \
                mock.patch.object(config.shutil, "copy2", failing_copy), self.assertLogs("netblock.config", "WARNING"):
            self.assertEqual(self.migrate(), [])
        self.assertFalse((self.target / "allowlist.txt").exists() and (self.target / "allowlist.txt").read_text() == "kee",
                         "a partial copy must never become the target (it would block every later migration)")
        self.assertEqual([p.name for p in self.target.glob("*.migrating")], [])      # temp file cleaned up
        self.assertEqual((self.legacy / "allowlist.txt").read_text(), "keep.example.com\n")


# ====================================================================== 3. health warnings
class HealthFixes(unittest.TestCase):
    NOW = 1_800_000_000

    def _cfg(self, **over):
        cfg = {"dns": {"update_hours": 24}, "filters": {"update_hours": 24, "lists": {"easylist": {"enabled": True, "url": "https://e.example/easylist.txt"}}},
               "categories": {"ads": {"enabled": True, "sources": ["https://a.example/hosts"]},
                              "adult": {"enabled": False, "sources": ["https://n.example/nsfw.txt"]}}}
        for k, v in over.items():
            cfg[k] = v
        return cfg

    MAN = {"https://a.example/hosts": {"fetched": NOW - 20 * 86400, "checked": NOW - 20 * 86400},
           "https://n.example/nsfw.txt": {"fetched": NOW - 20 * 86400, "checked": NOW - 20 * 86400},
           "https://e.example/easylist.txt": {"fetched": NOW - 20 * 86400}}

    def test_disabled_categories_are_not_flagged_forever(self):
        names = [n for n, _ in healthcheck.unconfirmed_lists(self._cfg(), self.MAN, self.NOW)]
        self.assertTrue(any(n.startswith("ads list") for n in names))
        self.assertFalse(any(n.startswith("adult list") for n in names), names)

    def test_the_dashboards_category_toggle_counts_as_disabled(self):
        tmp = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        (tmp / "settings.json").write_text(json.dumps({"categories": {"ads": False}}), encoding="utf-8")
        with mock.patch.dict(os.environ, {"NETBLOCK_SETTINGS": str(tmp / "settings.json")}):
            names = [n for n, _ in healthcheck.unconfirmed_lists(self._cfg(), self.MAN, self.NOW)]
        self.assertFalse(any(n.startswith("ads list") for n in names), names)

    def test_silent_when_automatic_updates_are_off(self):
        cfg = self._cfg(dns={"update_hours": 0})
        names = [n for n, _ in healthcheck.unconfirmed_lists(cfg, self.MAN, self.NOW)]
        self.assertEqual([n for n in names if " list " in n and not n.startswith("filter")], [])      # DNS lists: nothing refreshes them
        self.assertTrue(any(n.startswith("filter list") for n in names))                                # but the filter lists still do
        cfg = self._cfg(dns={"update_hours": 0}, filters={"update_hours": 0, "lists": {"easylist": {"enabled": True, "url": "https://e.example/easylist.txt"}}})
        self.assertEqual(healthcheck.unconfirmed_lists(cfg, self.MAN, self.NOW), [])

    def test_stats_file_honours_the_environment_override(self):
        tmp = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        p = tmp / "stats.json"
        p.write_text(json.dumps({"engine": False}), encoding="utf-8")
        with mock.patch.dict(os.environ, {"NETBLOCK_STATS_FILE": str(p)}):
            self.assertEqual(healthcheck.stats_file(), p)
            self.assertLess(healthcheck.proxy_stats_age_s(), 5)
            self.assertIn("filter engine is not running", healthcheck.proxy_engine_problem(None))

    def test_a_leftover_stats_file_is_not_a_hung_proxy(self):
        common = dict(public_network_names=lambda: [], filter_list_age_hours=lambda *a, **k: None,
                      proxy_engine_problem=lambda *a, **k: None, events_unwritable=lambda *a, **k: None,
                      unconfirmed_lists=lambda *a, **k: [])
        with contextlib.ExitStack() as st:
            for k, v in common.items():
                st.enter_context(mock.patch.object(healthcheck, k, v))
            with mock.patch.object(healthcheck, "proxy_stats_age_s", lambda *a, **k: 9 * 86400):       # DNS-only setup
                self.assertEqual(healthcheck.collect_warnings({}), [])
            with mock.patch.object(healthcheck, "proxy_stats_age_s", lambda *a, **k: 3600):            # recently running, now silent
                self.assertTrue(any("proxy stats file not updated" in w for w in healthcheck.collect_warnings({})))


# ====================================================================== 4/5. explain display, robustness, limits
REAL_EXPLAIN = {"name": "ads.example.com", "verdict": "blocked", "category": "ads", "matched": "ads.example.com",
                "sources": [{"type": "list", "name": "ads", "category": "ads", "matched": "ads.example.com", "enabled": True,
                             "url": "https://x/hosts", "line": 12}],
                "allowed_by": [{"type": "allowlist", "domain": "example.com"},
                               {"type": "device_policy", "detail": "category ads is switched off for this device"}],
                "notes": ["n"]}


class ExplainFixes(ApiCase):
    def test_explain_keeps_real_rows_and_adds_the_temp_allow_row_only_once(self):
        self.m.explain = lambda n: dict(REAL_EXPLAIN, name=n)
        st, d = self.call("GET", "/api/explain?name=ads.example.com")
        self.assertEqual([a["type"] for a in d["allowed_by"]], ["allowlist", "device_policy"])
        self.call("POST", "/api/broken", {"domain": "ads.example.com"})
        d = self.call("GET", "/api/explain?name=ads.example.com")[1]
        self.assertEqual([a["type"] for a in d["allowed_by"]].count("temporary"), 1)         # explain() above has no temp row

        def with_temp(n):                                            # a matcher that already reports the temp allow
            r = dict(REAL_EXPLAIN, name=n)
            r["allowed_by"] = list(r["allowed_by"]) + [{"type": "temp_allow", "domain": n, "expires": int(time.time()) + 60}]
            return r
        self.m.explain = with_temp
        d = self.call("GET", "/api/explain?name=ads.example.com")[1]
        self.assertEqual(len([a for a in d["allowed_by"] if a["type"] in ("temp_allow", "temporary")]), 1)     # not twice

    def test_explain_output_is_capped(self):
        self.m.explain = lambda n: dict(REAL_EXPLAIN, name=n, sources=[{"type": "list", "name": "l%d" % i} for i in range(300)],
                                        allowed_by=[{"type": "allowlist", "domain": "d%d.example.com" % i} for i in range(300)],
                                        notes=["n"] * 100)
        d = self.call("GET", "/api/explain?name=ads.example.com")[1]
        self.assertEqual((len(d["sources"]), len(d["allowed_by"]), len(d["notes"])), (dashboard.EXPLAIN_MAX_ROWS, dashboard.EXPLAIN_MAX_ROWS, 20))

    def test_concurrent_explains_are_bounded(self):
        gate, started = threading.Event(), threading.Semaphore(0)

        def slow(n):
            started.release()
            gate.wait(5)
            return dict(REAL_EXPLAIN, name=n)
        self.m.explain = slow
        results = []
        ts = [threading.Thread(target=lambda: results.append(self.call("GET", "/api/explain?name=ads.example.com")[0]))
              for _ in range(dashboard.EXPLAIN_CONCURRENCY)]
        for t in ts:
            t.start()
        for _ in ts:
            self.assertTrue(started.acquire(timeout=5))
        st, d = self.call("GET", "/api/explain?name=ads.example.com")        # one more than allowed
        self.assertEqual(st, 429)
        self.assertIn("error", d)
        gate.set()
        for t in ts:
            t.join(5)
        self.assertEqual(sorted(results), [200] * dashboard.EXPLAIN_CONCURRENCY)
        self.assertEqual(self.call("GET", "/api/explain?name=ads.example.com")[0], 200)      # the slot was released


class RobustnessFixes(ApiCase):
    def raw_post(self, path, body, headers=None, content_length=None):
        h = {"Host": "localhost:%d" % self.port, "X-Netblock": "1", "Content-Type": "application/json", "Connection": "close",
             "Content-Length": str(len(body) if content_length is None else content_length)}
        h.update(headers or {})
        head = "POST %s HTTP/1.1\r\n%s\r\n\r\n" % (path, "\r\n".join("%s: %s" % kv for kv in h.items()))
        return raw_request(self.port, head.encode() + body)

    def test_negative_content_length_is_a_400_not_a_hang(self):
        t0 = time.time()
        st, _ = self.raw_post("/api/allow", b"", content_length=-5)
        self.assertEqual(st, 400)
        self.assertLess(time.time() - t0, 3)
        self.assertEqual(self.raw_post("/api/allow", b"", content_length="abc")[0], 400)

    def test_nan_and_infinite_numbers_are_answered_not_dropped(self):
        for path, extra in (("/api/broken", {"domain": "ok.example.com"}), ("/api/report/save", {})):
            for bad in (float("inf"), float("-inf"), float("nan")):
                st, d = self.call("POST", path, dict(extra, minutes=bad, days=bad))
                self.assertEqual(st, 400, "%s %r" % (path, bad))
                self.assertIn("error", d)
        self.assertEqual(self.call("POST", "/api/pause", {"minutes": float("inf")})[0], 400)       # no silent 5-minute guess (R1 L9)
        self.call("POST", "/api/resume", {})
        self.assertEqual(self.call("POST", "/api/broken", {"domain": "ok.example.com", "minutes": [5]})[0], 400)
        self.assertEqual(self.call("POST", "/api/broken", {"domain": "ok.example.com", "minutes": True})[0], 400)    # a bool is not a number of minutes

    def test_deeply_nested_json_is_a_400(self):
        body = b"[" * 4000 + b"]" * 4000
        st, _ = self.raw_post("/api/allow", body)
        self.assertEqual(st, 400)

    def test_wrong_typed_device_fields_are_a_400(self):
        for client in ({"name": "x", "ids": 5}, {"name": "x", "ids": "192.168.1.5", "blocked_services": 5},
                       {"name": "x", "ids": "192.168.1.5", "schedules": 5}, {"name": "x", "ids": "192.168.1.5", "categories_on": 5}):
            st, d = self.call("POST", "/api/clients", {"client": client})
            self.assertEqual(st, 400, client)
            self.assertIn("error", d)

    def test_a_failing_endpoint_answers_500_instead_of_dropping_the_connection(self):
        self.r.events.recent = mock.Mock(side_effect=RuntimeError("boom"))
        with self.assertLogs("netblock.dashboard", "ERROR"):
            st, d = self.call("GET", "/api/events")
        self.assertEqual((st, d["error"]), (500, "internal error"))

    def test_report_saving_honours_the_report_dir_variable_and_prunes_old_files(self):
        rep = self.tmp / "custom-reports"
        rep.mkdir()
        for i in range(dashboard.SAVED_REPORTS_KEEP + 5):
            (rep / ("netblock-report-20200101-%06d.md" % i)).write_text("old", encoding="utf-8")
        weekly = rep / "netblock-2020-01-01.md"                     # the weekly series belongs to the DNS side: untouched
        weekly.write_text("weekly", encoding="utf-8")
        with mock.patch.dict(os.environ, {"NETBLOCK_REPORT_DIR": str(rep)}):
            st, d = self.call("POST", "/api/report/save", {"days": 3})
        self.assertEqual(st, 200)
        self.assertTrue((rep / d["file"]).exists())                  # landed in NETBLOCK_REPORT_DIR, not data/reports
        self.assertFalse((self.tmp / "reports").exists())
        mine = sorted(rep.glob("netblock-report-*.md"))
        self.assertEqual(len(mine), dashboard.SAVED_REPORTS_KEEP)
        self.assertIn(d["file"], [p.name for p in mine])             # the newest survived, the oldest went
        self.assertNotIn("netblock-report-20200101-000000.md", [p.name for p in mine])
        self.assertEqual(weekly.read_text(encoding="utf-8"), "weekly")


class TimeoutFixes(ApiCase):
    def setUp(self):
        p = mock.patch.object(dashboard, "SOCKET_TIMEOUT", 1)
        p.start()
        self.addCleanup(p.stop)
        super().setUp()

    def test_an_idle_connection_is_closed_by_the_server(self):
        s = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        self.addCleanup(s.close)
        s.sendall(b"POST /api/allow HTTP/1.1\r\nHost: localhost:%d\r\n" % self.port)     # ... and then nothing
        t0 = time.time()
        try:
            data = s.recv(1024)                                      # the server hangs up after its timeout
        except (ConnectionResetError, ConnectionAbortedError):
            data = b""
        self.assertEqual(data[:0], b"")
        self.assertLess(time.time() - t0, 4)                         # old code: recv timed out after 5 s (never closed)


class AuthAndHostFixes(ApiCase):
    token = "s3cret-token"

    def test_host_mismatch_and_wrong_token(self):
        self.assertEqual(self.call("GET", "/api/status", headers={"X-Netblock-Token": self.token, "Host": "evil.example:80"})[0], 421)
        self.assertEqual(self.call("GET", "/api/status")[0], 401)                                           # no token
        self.assertEqual(self.call("GET", "/api/status", headers={"X-Netblock-Token": "wrong"})[0], 401)
        self.assertEqual(self.call("GET", "/api/status", headers={"X-Netblock-Token": "\u00e9\u00ff"})[0], 401)   # non-ASCII (latin-1) is safe
        self.assertEqual(self.call("GET", "/api/status", headers={"X-Netblock-Token": self.token})[0], 200)
        self.assertEqual(self.call("POST", "/api/allow", {"domain": "x.example.com"})[0], 401)

    def test_absolute_form_request_target_cannot_skip_the_checks(self):
        req = ("POST http://localhost:%d/api/allow HTTP/1.1\r\nHost: localhost:%d\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"
               % (self.port, self.port))
        self.assertEqual(raw_request(self.port, req.encode())[0], 400)
        self.assertFalse((self.tmp / "allow.txt").exists())

    def test_bare_host_is_accepted_when_the_port_is_80(self):
        cfg = {"dashboard": {"host": "127.0.0.1", "port": 80, "token": ""}, "categories": {}, "dns": {"upstream": []}}
        H = dashboard.make_handler(dict(self.cfg, dashboard=cfg["dashboard"]), self.m, self.r, self.r.qlog, self.hist)
        h = H.__new__(H)
        h.path = "/"
        for host, want in (("localhost", 200), ("127.0.0.1", 200), ("localhost:80", 200), ("evil.example", 421)):
            h.headers = {"Host": host}
            self.assertEqual(h._authorized(), want, host)
        H2 = dashboard.make_handler(self.cfg, self.m, self.r, self.r.qlog, self.hist)            # any other port: still strict
        h2 = H2.__new__(H2)
        h2.path = "/"
        h2.headers = {"Host": "localhost"}
        self.assertEqual(h2._authorized(), 421)


class HygieneFixes(unittest.TestCase):
    def test_no_duplicated_top_level_definitions_in_dashboard_py(self):
        tree = ast.parse((ROOT / "netblock" / "dashboard.py").read_text(encoding="utf-8"))
        names = [n.name for n in tree.body if isinstance(n, (ast.FunctionDef, ast.ClassDef))]
        self.assertEqual([n for n in set(names) if names.count(n) > 1], [])


# ====================================================================== 6. reads that fail must not switch rules off
class TempAllowReadFailures(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="nb-ta-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.p = self.tmp / "ta.json"
        tempallow.invalidate()
        self.addCleanup(tempallow.invalidate)

    def test_a_failing_read_never_wipes_the_other_entries(self):
        tempallow.add("a.example.com", 30, path=self.p)
        before = self.p.read_text(encoding="utf-8")
        with failing_reads(self.p):
            with self.assertRaises(OSError):
                tempallow.add("c.example.com", 30, path=self.p)
            with self.assertRaises(OSError):
                tempallow.remove("a.example.com", path=self.p)
        self.assertEqual(self.p.read_text(encoding="utf-8"), before)          # old code wrote back only 'c'
        self.assertTrue(tempallow.is_allowed("a.example.com", path=self.p))

    def test_a_corrupt_file_is_moved_aside_not_silently_destroyed(self):
        self.p.write_text("{this is not json", encoding="utf-8")
        tempallow.invalidate()
        self.assertEqual(tempallow.active(path=self.p), {})                    # the read path never raises
        self.assertFalse(tempallow.is_allowed("a.example.com", path=self.p))
        tempallow.add("c.example.com", 30, path=self.p)
        self.assertTrue(tempallow.is_allowed("c.example.com", path=self.p))
        self.assertEqual(pathlib.Path(str(self.p) + ".corrupt").read_text(encoding="utf-8"), "{this is not json")

    def test_a_failed_read_is_not_cached_as_empty(self):
        tempallow.add("a.example.com", 30, path=self.p)
        self.assertTrue(tempallow.is_allowed("a.example.com", path=self.p))      # primed with good data
        self.p.write_text(json.dumps({"a.example.com": time.time() + 600, "b.example.com": time.time() + 600}), encoding="utf-8")
        tempallow._cache["checked"] = 0.0                                        # force a re-check now
        with failing_reads(self.p):
            self.assertTrue(tempallow.is_allowed("a.example.com", path=self.p))  # still in force (old code: cached {} )
        tempallow._cache["checked"] = 0.0
        self.assertTrue(tempallow.is_allowed("b.example.com", path=self.p))      # and the change is picked up once readable


class ProxyStateReadFailures(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="nb-ps-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.allow, self.pause = self.tmp / "allow.txt", self.tmp / "pause.txt"
        self.state = ProxyState(allowlist_path=self.allow, pause_path=self.pause, config_path=self.tmp / "none.json",
                                settings_path=self.tmp / "none2.json", tempallow_path=self.tmp / "ta.json", check_every=0)

    def _failing(self, target):
        return failing_reads(target)

    def test_the_allowlist_survives_a_failed_read_and_updates_afterwards(self):
        self.allow.write_text("a.example.com\n", encoding="utf-8")
        self.state.refresh(force=True)
        self.assertTrue(self.state.is_allowlisted("www.a.example.com"))
        self.allow.write_text("b.example.com\nc.example.com\n", encoding="utf-8")          # changed on disk ...
        with self._failing(self.allow):                                                      # ... but unreadable right now
            self.state.refresh(force=True)
            self.assertTrue(self.state.is_allowlisted("a.example.com"), "a failed read must keep the previous list in force")
        self.state.refresh(force=True)                                                       # readable again: no further change needed
        self.assertTrue(self.state.is_allowlisted("b.example.com"))
        self.assertFalse(self.state.is_allowlisted("a.example.com"))

    def test_a_failed_pause_read_keeps_the_pause(self):
        self.pause.write_text("%d\n" % (time.time() + 600), encoding="utf-8")
        self.state.refresh(force=True)
        self.assertTrue(self.state.paused())
        self.pause.write_text("%d          \n" % (time.time() + 900), encoding="utf-8")     # longer: the signature surely changes
        with self._failing(self.pause):
            self.state.refresh(force=True)
            self.assertTrue(self.state.paused())
        self.pause.unlink()                                                                  # a missing file is a real "not paused"
        self.state.refresh(force=True)
        self.assertFalse(self.state.paused())


# ====================================================================== 8. UI
class UiFixes(unittest.TestCase):
    JS = ui.JS.decode("ascii")
    HTML = ui.HTML.decode("ascii")
    CSS = ui.CSS.decode("ascii")

    def test_malformed_hash_cannot_break_start_up(self):
        m = re.search(r"decodeURIComponent\(", self.JS)
        self.assertTrue(m)
        before = self.JS[max(0, m.start() - 80):m.start()]
        self.assertIn("try {", before)                                      # the decode sits inside a try block

    def test_one_token_prompt_per_page_load(self):
        self.assertEqual(self.JS.count("prompt('Dashboard token:')"), 2)    # first failure + the explicit "Enter token" button
        self.assertIn("authPrompted", self.JS)
        self.assertIn("if (sent === token) authError()", self.JS)           # calls already in flight with the old token are ignored
        self.assertIn('id="tokenbtn"', self.HTML)

    def test_polling_pauses_and_interactive_rows_are_not_rebuilt_under_the_pointer(self):
        self.assertIn("document.hidden", self.JS)
        self.assertIn("visibilitychange", self.JS)
        self.assertIn("function putLive(", self.JS)
        for table in ("$('log')", "$('events')", "$('topblocked')"):
            self.assertRegex(self.JS, r"putLive\(" + re.escape(table))

    def test_buttons_are_disabled_while_their_request_is_in_flight(self):
        self.assertIn("function guard(", self.JS)
        self.assertIn("b.disabled = true", self.JS)
        for ident in ("pause", "updatelists", "doallow", "doblock", "secclear", "repgo", "repsave", "saveup"):
            self.assertIn("bind('%s'" % ident, self.JS, ident)

    def test_out_of_order_answers_are_ignored(self):
        self.assertIn("var seq = ++logSeq", self.JS)
        self.assertIn("if (seq !== logSeq) return", self.JS)
        self.assertIn("if (mySeq !== secSeq) return", self.JS)

    def test_accessibility_basics(self):
        self.assertIn("role=\"tablist\"", self.HTML)
        self.assertIn("setAttribute('role', 'tab')", self.JS)
        self.assertIn("aria-selected", self.JS)
        self.assertRegex(self.HTML, r'<div id="explain"[^>]*role="dialog"[^>]*aria-live="polite"')
        self.assertIn("box.focus()", self.JS)
        self.assertIn("lastFocus.focus()", self.JS)
        for ident in ("filter", "seckind", "secsev", "newdomain", "customup"):
            self.assertRegex(self.HTML, r'id="%s"[^>]*aria-label=' % ident)

    def test_layout_and_contrast(self):
        self.assertRegex(self.CSS, r"\.actions\{[^}]*flex-wrap:wrap")
        self.assertIn(".tablewrap{overflow-x:auto}", self.CSS)
        for table in ("events", "inventory", "log"):
            self.assertRegex(self.HTML, r'<div class="tablewrap"><table id="%s">' % table)
        self.assertNotIn("#a15c00", self.CSS)                                # the light-only colour that failed in dark mode
        self.assertRegex(self.CSS, r"prefers-color-scheme:dark\)\{:root\{[^}]*--warn:")
        self.assertIn(".sev-medium{color:var(--warn)", self.CSS)

    def test_security_blocks_ask_for_confirmation(self):
        for frag in ("var SECURITY = [", "'lookalike'", "requires_confirm", "err.data", "confirm: risky", "Allow anyway (security risk)"):
            self.assertIn(frag, self.JS, frag)
        self.assertIn("confirm(warn(", self.JS)

    def test_explain_panel_prints_the_keys_the_matcher_really_returns(self):
        self.assertIn("x.domain || x.name", self.JS)
        self.assertIn("x.detail", self.JS)
        self.assertIn("x.matched", self.JS)

    def test_no_more_data_driven_sinks(self):
        js = self.JS
        for bad in ("setAttribute('href'", 'setAttribute("href"', "setAttribute('src'", 'setAttribute("src"', "setAttribute('style'",
                    "setAttribute('class'", "cssText", ".style.", "location.assign", "location.replace", "location.href", "document.cookie",
                    "javascript:", "postMessage", "srcdoc"):
            self.assertNotIn(bad, js, bad)
        # the only `.href =` is the Blob download link (a same-origin blob: URL made from a local string)
        hrefs = re.findall(r"\.href\s*=[^=]", js)
        self.assertEqual(len(hrefs), 1)
        self.assertIn("URL.createObjectURL(", js)
        self.assertIn("a.href = url", js)
        # nothing may assign location from data (reading location.hash for a tab name is fine)
        self.assertIsNone(re.search(r"\blocation(\.\w+)?\s*=[^=]", js))
        # class assignments: only code-owned strings or the whitelisted severity / state maps
        rhs = set(x.strip() for x in re.findall(r"\.className\s*=\s*([^;]+);", js))
        self.assertLessEqual(rhs, {"cls", "on ? 'on' : ''", "'show'", "''"}, rhs)
        self.assertIn("SEV.indexOf(sev) >= 0", js)                          # sevChip() only ever builds a class from SEV

    @unittest.skipUnless(shutil.which("node") or os.path.exists(r"C:\Program Files\nodejs\node.exe"), "node is not installed")
    def test_javascript_still_parses(self):
        import subprocess
        node = shutil.which("node") or r"C:\Program Files\nodejs\node.exe"
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d) / "app.js"
            p.write_bytes(ui.JS)
            r = subprocess.run([node, "--check", str(p)], capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)


if __name__ == "__main__":
    unittest.main()
