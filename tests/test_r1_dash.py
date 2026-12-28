"""Review round 1 fixes for the dashboard / UI / CLI: confirm gate for permanent and parent-domain allows, auth rate
limit and token strength, AI privacy mode on every endpoint, log hygiene, strict booleans, port reuse on Windows,
clean CLI errors for a broken config.json, and mitmdump flow logging.

Everything runs against temp folders and fakes: no real ports besides 127.0.0.1:<ephemeral>, no network."""
import contextlib
import http.client
import io
import json
import logging
import os
import pathlib
import sys
import time
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import _isolate  # noqa: E402,F401  (temp NETBLOCK_USER_DIR)
from netblock import admin as admin_mod, cli, dashboard, tempallow, ui  # noqa: E402
from netblock.config import DEFAULTS  # noqa: E402
from netblock.events import EventStore  # noqa: E402
from test_w2b_dash import ApiCase, CliCase  # noqa: E402
from test_w3_integration import KEY, REMOTE_CFG, AiCase, CliCase as AiCliCase  # noqa: E402


def allow_lines(case):
    p = case.tmp / "allow.txt"
    return [x.strip() for x in p.read_text(encoding="utf-8").splitlines()] if p.exists() else []


# ====================================================================== S2 / S3: confirm gate
class AllowConfirmGate(ApiCase):
    def setUp(self):
        super().setUp()
        self.m.block.update({"evil.example.org": "threats", "fake.example.org": "lookalike",
                             "deep.sub.bad.example.net": "threats", "ads.example.com": "ads"})

    def test_permanent_allow_of_a_security_block_needs_confirm(self):
        st, d = self.call("POST", "/api/allow", {"domain": "evil.example.org"})
        self.assertEqual((st, d.get("requires_confirm"), d.get("category")), (400, True, "threats"))
        self.assertEqual(allow_lines(self), [])                                 # nothing written
        self.assertNotIn("evil.example.org", self.m.hard_allow)                 # nothing changed in memory
        for bad in ("true", 1, None):
            self.assertEqual(self.call("POST", "/api/allow", {"domain": "evil.example.org", "confirm": bad})[0], 400)
        st, d = self.call("POST", "/api/allow", {"domain": "evil.example.org", "confirm": True})
        self.assertEqual(st, 200)
        self.assertEqual(allow_lines(self), ["evil.example.org"])
        self.assertIn("evil.example.org", self.m.hard_allow)

    def test_ordinary_blocks_and_unallow_need_no_confirm(self):
        self.assertEqual(self.call("POST", "/api/allow", {"domain": "ads.example.com"})[0], 200)
        self.assertEqual(self.call("POST", "/api/unallow", {"domain": "ads.example.com"})[0], 200)
        self.assertEqual(self.call("POST", "/api/unallow", {"domain": "evil.example.org"})[0], 200)   # only tightens

    def test_the_ui_hint_can_only_make_the_gate_stricter(self):
        st, d = self.call("POST", "/api/allow", {"domain": "unknown.example.net", "category": "lookalike"})
        self.assertEqual((st, d.get("requires_confirm")), (400, True))

    def test_allowing_a_parent_of_a_security_blocked_name_needs_confirm(self):
        for path in ("/api/allow", "/api/broken"):
            for parent in ("example.org", "sub.bad.example.net", "bad.example.net"):
                st, d = self.call("POST", path, {"domain": parent})
                self.assertEqual((st, d.get("requires_confirm")), (400, True), (path, parent))
                self.assertIn(d["category"], ("threats", "lookalike"))
        self.assertEqual(allow_lines(self), [])
        self.assertFalse(tempallow.is_allowed("evil.example.org"))              # still blocked
        self.assertEqual(self.m.check("evil.example.org"), "threats")

    def test_parent_allow_with_confirm_goes_through_and_broken_stays_capped(self):
        self.assertEqual(self.call("POST", "/api/allow", {"domain": "example.org", "confirm": True})[0], 200)
        st, d = self.call("POST", "/api/broken", {"domain": "bad.example.net", "minutes": 600, "confirm": True})
        self.assertEqual((st, d["minutes"]), (200, 60))

    def test_names_that_merely_share_a_suffix_are_not_children(self):
        self.assertEqual(self.call("POST", "/api/allow", {"domain": "il.example.org"})[0], 200)        # not a parent label
        self.assertEqual(self.call("POST", "/api/allow", {"domain": "example.com"})[0], 200)           # only an ad below it

    def test_a_recent_security_event_below_the_parent_counts(self):
        self.r.events.add("dga", "192.168.1.5", "xkqzjw.example.io", "dga", "random-looking")
        st, d = self.call("POST", "/api/allow", {"domain": "example.io"})
        self.assertEqual((st, d.get("requires_confirm")), (400, True))

    def test_ui_prompts_and_resends_with_confirm_for_allow(self):
        js = ui.JS.decode("utf-8")
        body = js[js.index("function rule(kind, domain, confirmed)"):]
        body = body[:body.index("\n}\n")]
        self.assertIn("requires_confirm", body)
        self.assertIn("confirm(", body)                                          # asks the person
        self.assertIn("body.confirm = true", body)                               # ... and re-sends with confirm
        self.assertIn("rule(kind, domain, true)", body)


# ====================================================================== S7: auth throttling, token strength
class AuthLimit(ApiCase):
    token = "t" * 20

    def hdr(self, token):
        return {"X-Netblock-Token": token}

    def test_ten_failures_a_minute_then_429_with_retry_after(self):
        for i in range(10):
            self.assertEqual(self.call("GET", "/api/status", headers=self.hdr("wrong%d" % i))[0], 401)
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        c.request("GET", "/api/status", None, {"X-Netblock": "1", "Host": "localhost:%d" % self.port,
                                               **self.hdr("wrong-again")})
        r = c.getresponse()
        r.read()
        c.close()
        self.assertEqual(r.status, 429)
        self.assertTrue(1 <= int(r.getheader("Retry-After")) <= 60)
        self.assertEqual(self.call("POST", "/api/pause", {}, headers=self.hdr("zzz"))[0], 429)

    def test_successes_do_not_count_towards_the_limit(self):
        for _ in range(30):
            self.assertEqual(self.call("GET", "/api/status", headers=self.hdr(self.token))[0], 200)
        for i in range(9):
            self.assertEqual(self.call("GET", "/api/status", headers=self.hdr("bad%d" % i))[0], 401)
        self.assertEqual(self.call("GET", "/api/status", headers=self.hdr(self.token))[0], 200)

    def test_limiter_window_expires_and_is_per_client(self):
        lim = dashboard.AuthLimiter(limit=3, window=60.0)
        for _ in range(3):
            self.assertEqual(lim.retry_after("1.1.1.1", now=100.0), 0)
            lim.fail("1.1.1.1", now=100.0)
        self.assertGreater(lim.retry_after("1.1.1.1", now=101.0), 0)
        self.assertEqual(lim.retry_after("2.2.2.2", now=101.0), 0)
        self.assertEqual(lim.retry_after("1.1.1.1", now=161.0), 0)

    def test_limiter_never_asks_for_more_than_the_window(self):
        # Python 3.12's monotonic clock on Windows moves in ~16 ms steps: ten quick failures can share one reading
        for start in (100.0, 515576.3612201837):
            lim = dashboard.AuthLimiter(limit=3, window=60.0)
            for _ in range(3):
                lim.fail("1.1.1.1", now=start)
            self.assertEqual(lim.retry_after("1.1.1.1", now=start), 60)
            self.assertEqual(lim.attempt("1.1.1.1", lambda: False, now=start), (60, False))
            self.assertEqual(lim.retry_after("1.1.1.1", now=start + 59.5), 1)

    def test_limiter_memory_is_bounded(self):
        lim = dashboard.AuthLimiter(limit=3, window=60.0, max_clients=50)
        for i in range(500):
            lim.fail("10.0.%d.%d" % (i // 250, i % 250), now=100.0)
        self.assertLessEqual(len(lim._hits), 50)


class TokenStrength(unittest.TestCase):
    def cfg(self, host, token):
        cfg = {"dashboard": {"host": host, "port": 4999, "token": token}}
        return cfg

    def test_short_token_on_a_lan_bind_is_refused_before_binding(self):
        with mock.patch.object(dashboard, "make_handler") as mh, mock.patch.object(dashboard, "DashboardServer") as srv, \
                mock.patch.object(dashboard.runstate, "update") as upd, self.assertLogs("netblock.dashboard", "ERROR") as lg:
            self.assertIsNone(dashboard.start_dashboard(self.cfg("0.0.0.0", "short-token"), None, None, None))
        srv.assert_not_called()
        mh.assert_not_called()
        self.assertIn("16", lg.output[0])
        self.assertFalse(upd.call_args.kwargs["ok"])

    def test_a_long_token_on_a_lan_bind_starts(self):
        with mock.patch.object(dashboard, "make_handler"), mock.patch.object(dashboard, "DashboardServer") as srv, \
                mock.patch.object(dashboard.runstate, "update"), mock.patch.object(dashboard.threading, "Thread"), \
                mock.patch.object(dashboard, "_clear_pause"):
            self.assertIsNotNone(dashboard.start_dashboard(self.cfg("0.0.0.0", "x" * 16), None, None, None))
        srv.assert_called_once()

    def test_short_token_on_loopback_only_warns(self):
        with mock.patch.object(dashboard, "make_handler"), mock.patch.object(dashboard, "DashboardServer"), \
                mock.patch.object(dashboard.runstate, "update"), mock.patch.object(dashboard.threading, "Thread"), \
                mock.patch.object(dashboard, "_clear_pause"), self.assertLogs("netblock.dashboard", "WARNING") as lg:
            self.assertIsNotNone(dashboard.start_dashboard(self.cfg("127.0.0.1", "abc"), None, None, None))
        self.assertTrue(any("16" in line for line in lg.output))


# ====================================================================== S8: privacy mode on every AI endpoint
class AiPrivacy(AiCase):
    ai_cfg = dict(REMOTE_CFG)
    env_key = KEY

    def test_privacy_mode_refuses_rule_and_summarize_too(self):
        self.r.events = EventStore(self.tmp / "ev-private.jsonl", store_domains=False)
        for path, body in (("/api/ai/explain", {"site": "shop.example", "domains": ["cdn.shop.example"]}),
                           ("/api/ai/rule", {"text": "block tiktok for Kids tablet after 9pm until 7am"}),
                           ("/api/ai/summarize", {"days": 7})):
            st, d = self.call("POST", path, dict(body, confirm_remote=True))
            self.assertEqual(st, 400, path)
            self.assertIn("privacy", d["error"], path)
        self.assertEqual(self.requests, [])

    def test_without_privacy_mode_they_still_work(self):
        st, d = self.call("POST", "/api/ai/summarize", {"days": 7, "confirm_remote": True})
        self.assertEqual(st, 200, d)


class AiPrivacyLocal(AiCase):
    ai_cfg = {"enabled": True}

    def test_a_local_model_is_not_blocked_by_privacy_mode(self):
        self.r.events = EventStore(self.tmp / "ev-private2.jsonl", store_domains=False)
        self.assertEqual(self.call("POST", "/api/ai/summarize", {"days": 7})[0], 200)


# ====================================================================== S14, L9
class RequestHygiene(ApiCase):
    def test_settings_log_never_contains_the_request_body(self):
        junk = "ATTACKER-" + "x" * 5000
        with self.assertLogs("netblock.dashboard", "INFO") as lg:
            self.call("POST", "/api/settings", {"category": "ads", "on": True, "junk": junk})
        text = "\n".join(lg.output)
        self.assertNotIn("ATTACKER", text)
        self.assertLess(max(len(x) for x in lg.output), 400)

    def test_safe_search_needs_a_real_boolean(self):
        for bad in ("false", "true", 0, 1, None, [], "off"):
            st, d = self.call("POST", "/api/safe_search", {"on": bad})
            self.assertEqual(st, 400, repr(bad))
            self.assertIn("error", d)
        st, _ = self.call("POST", "/api/safe_search", {})
        self.assertEqual(st, 400)
        self.assertFalse(self.m.settings.get("safe_search"))                    # nothing switched on by a string
        self.assertEqual(self.call("POST", "/api/safe_search", {"on": True})[0], 200)
        self.assertEqual(self.call("POST", "/api/safe_search", {"on": False})[0], 200)

    def test_pause_rejects_a_bad_duration_instead_of_guessing(self):
        for bad in ("abc", [5], True, float("inf"), float("nan"), {"a": 1}):
            st, d = self.call("POST", "/api/pause", {"minutes": bad})
            self.assertEqual(st, 400, repr(bad))
            self.assertIn("minutes", d["error"])
        self.assertLess(self.r.paused_until, time.time())                        # not paused
        self.assertEqual(self.call("POST", "/api/pause", {})[0], 200)            # no value: the 5 minute default
        self.assertGreater(self.r.paused_until, time.time() + 200)
        self.call("POST", "/api/resume", {})
        self.assertEqual(self.call("POST", "/api/pause", {"minutes": 99999})[0], 200)   # a number is clamped, as before


# ====================================================================== L1b: port reuse
@unittest.skipUnless(os.name == "nt", "SO_REUSEADDR lets a second listener bind on Windows only")
class PortReuse(ApiCase):
    def test_a_second_dashboard_on_the_same_port_does_not_bind(self):
        cfg = dict(self.cfg)
        cfg["dashboard"] = dict(self.cfg["dashboard"])
        second = dashboard.start_dashboard(cfg, self.m, self.r, self.r.qlog, self.hist)
        if second is not None:
            second.shutdown()
            second.server_close()
        self.assertIsNone(second)

    def test_the_server_class_only_reuses_addresses_on_posix(self):
        self.assertFalse(self.srv.allow_reuse_address)


class PortReuseFlag(unittest.TestCase):
    def test_posix_keeps_reuse(self):
        self.assertEqual(dashboard.DashboardServer.allow_reuse_address, os.name != "nt")


# ====================================================================== L3, L5, O5b: CLI
class CliBrokenConfig(CliCase):
    def setUp(self):
        super().setUp()
        bad = self.tmp / "config.json"
        bad.write_text('{ "dashboard": {', encoding="utf-8")
        p = mock.patch.dict(os.environ, {"NETBLOCK_CONFIG": str(bad)})
        p.start()
        self.addCleanup(p.stop)

    def run_cmd(self, fn, *a):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = fn(*a)
        return rc, buf.getvalue()

    def test_config_check_is_the_reference(self):
        rc, text = self.run_cmd(cli.cmd_config, ["check"])
        self.assertEqual(rc, 1)
        self.assertIn("NOT valid", text)

    def test_info_says_the_config_is_invalid_and_exits_1(self):
        rc, text = self.run_cmd(cli.cmd_info, [])
        self.assertEqual(rc, 1)
        self.assertIn("NOT valid", text)
        self.assertNotIn("Traceback", text)
        self.assertNotIn("8080", text)                                          # no defaults shown as if they were real

    def test_explain_is_clean(self):
        rc = cli.cmd_explain(self.args("explain", "example.com"), self.out)
        self.assertEqual(rc, 1)
        self.assertTrue(any("NOT valid" in x for x in self.lines))

    def test_ai_commands_are_clean(self):
        for argv in (("ai", "status"), ("ai", "summarize"), ("ai", "rule", "block tiktok")):
            self.lines.clear()
            rc = cli.cmd_ai(self.args(*argv), self.out)
            self.assertEqual(rc, 1, argv)
            self.assertTrue(any("NOT valid" in x for x in self.lines), argv)

    def test_main_never_shows_a_traceback(self):
        for argv in (["info"], ["explain", "example.com"], ["ai", "status"]):
            buf, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(err):
                rc = cli.main(argv)
            self.assertEqual(rc, 1, argv)
            self.assertNotIn("Traceback", buf.getvalue() + err.getvalue())
            self.assertIn("NOT valid", buf.getvalue())


class CliInfoWithProblems(CliCase):
    def test_a_config_that_loads_but_has_errors_is_flagged(self):
        bad = self.tmp / "config.json"
        bad.write_text(json.dumps({"dashboard": {"port": 99999}}), encoding="utf-8")
        with mock.patch.dict(os.environ, {"NETBLOCK_CONFIG": str(bad)}), \
                mock.patch("netblock.pac.lan_ip", return_value="192.168.1.10"):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                cli.cmd_info([])
        self.assertIn("config check", buf.getvalue())


class CliDomainHint(CliCase):
    def test_non_ascii_domains_point_to_punycode(self):
        for fn in (lambda: cli.cmd_rule("block", self.args("block", "b\u00fccher.de"), self.out),
                   lambda: cli.cmd_rule("allow", self.args("allow", "b\u00fccher.de"), self.out),
                   lambda: cli.cmd_allow_temp(self.args("allow-temp", "b\u00fccher.de"), self.out),
                   lambda: cli.cmd_explain(self.args("explain", "b\u00fccher.de"), self.out)):
            self.lines.clear()
            self.assertEqual(fn(), 2)
            self.assertIn("xn--", "\n".join(self.lines))

    def test_ascii_garbage_gets_no_punycode_hint(self):
        self.assertEqual(cli.cmd_rule("block", self.args("block", "bad name"), self.out), 2)
        self.assertNotIn("xn--", "\n".join(self.lines))

    def test_admin_message_has_the_hint(self):
        msg = admin_mod.invalid_domain_message("b\u00fccher.de")
        self.assertIn("xn--", msg)
        self.assertEqual(admin_mod.invalid_domain_message("bad name"), "invalid domain")


class ProxyCommand(unittest.TestCase):
    def test_mitmdump_does_not_log_one_line_per_flow(self):
        import copy
        cmd = cli.proxy_command(copy.deepcopy(DEFAULTS), mitmdump="mitmdump", confdir="C:/conf")
        i = cmd.index("flow_detail=0")
        self.assertEqual(cmd[i - 1], "--set")


# ====================================================================== fix cycle 2
DGA_NAME = "xkqzjwvbtlpdmn.com"
LOOKALIKE_NAME = "xn--pypal-4ve.com"


class DynamicDetectionGate(ApiCase):
    def test_a_dga_name_needs_confirm_in_privacy_mode(self):
        self.r.events = EventStore(self.tmp / "ev-priv.jsonl", store_domains=False)
        self.r.events.add("dga", "192.168.1.5", DGA_NAME, "dga", "random-looking")
        for path in ("/api/allow", "/api/broken"):
            st, d = self.call("POST", path, {"domain": DGA_NAME})
            self.assertEqual((st, d.get("requires_confirm"), d.get("category")), (400, True, "dga"), path)
        self.assertEqual(allow_lines(self), [])
        self.assertEqual(self.call("POST", "/api/allow", {"domain": DGA_NAME, "confirm": True})[0], 200)

    def test_a_dga_name_needs_confirm_without_any_event_store(self):
        del self.r.events
        st, d = self.call("POST", "/api/allow", {"domain": DGA_NAME})
        self.assertEqual((st, d.get("category")), (400, "dga"))

    def test_a_flood_of_events_cannot_push_a_lookalike_out_of_the_gate(self):
        self.r.events.add("lookalike", "192.168.1.5", LOOKALIKE_NAME, "lookalike", "brand look-alike")
        for i in range(150):
            self.r.events.add("dga", "192.168.1.9", "q%dxkzjwvbtl.com" % i, "dga", "random-looking")
        st, d = self.call("POST", "/api/allow", {"domain": LOOKALIKE_NAME})
        self.assertEqual((st, d.get("requires_confirm"), d.get("category")), (400, True, "lookalike"))

    def test_the_event_window_is_wide_enough_for_a_buried_tunnel_event(self):
        self.r.events.add("tunnel", "192.168.1.5", "exfil.example.io", "tunnel", "beacon")
        for i in range(150):
            self.r.events.add("dga", "192.168.1.9", "q%dxkzjwvbtl.com" % i, "dga", "random-looking")
        st, d = self.call("POST", "/api/allow", {"domain": "exfil.example.io"})
        self.assertEqual((st, d.get("category")), (400, "tunnel"))

    def test_a_detector_switched_off_does_not_gate(self):
        self.r.det = dict(self.r.det, dga="off")
        self.assertEqual(self.call("POST", "/api/allow", {"domain": DGA_NAME})[0], 200)

    def test_the_lookup_has_no_side_effects(self):
        before = len(self.r.events)
        self.call("POST", "/api/allow", {"domain": DGA_NAME})
        self.assertEqual(len(self.r.events), before)


class AuditTrail(ApiCase):
    def setUp(self):
        super().setUp()
        self.m.block["evil.example.org"] = "threats"

    def kinds(self):
        return [(e["kind"], e["category"], e["detail"]) for e in self.r.events.recent(20)]

    def test_a_permanent_allow_of_a_security_block_leaves_an_event(self):
        self.assertEqual(self.call("POST", "/api/allow", {"domain": "evil.example.org", "confirm": True})[0], 200)
        ev = self.r.events.recent(5)
        self.assertEqual((ev[0]["kind"], ev[0]["domain"], ev[0]["category"]), ("broken_site", "evil.example.org", "threats"))
        self.assertIn("permanently", ev[0]["detail"])
        self.assertEqual(ev[0]["severity"], "high")

    def test_an_ordinary_allow_and_a_refused_allow_leave_none(self):
        self.m.block["ads.example.com"] = "ads"
        self.call("POST", "/api/allow", {"domain": "ads.example.com"})
        self.call("POST", "/api/allow", {"domain": "evil.example.org"})            # refused: no confirm
        self.assertEqual(self.r.events.recent(5), [])

    def test_allow_without_an_event_store_still_works(self):
        del self.r.events
        self.assertEqual(self.call("POST", "/api/allow", {"domain": "evil.example.org", "confirm": True})[0], 200)

    def test_switching_threats_off_is_logged_and_recorded(self):
        with self.assertLogs("netblock.dashboard", "INFO") as lg:
            self.assertEqual(self.call("POST", "/api/settings", {"category": "threats", "on": False})[0], 200)
        text = "\n".join(lg.output)
        self.assertIn("threats", text)
        self.assertIn("False", text)
        self.assertEqual([k for k in self.kinds() if k[1] == "settings"],
                         [("schedule_bypass", "settings", "category threats switched off")])

    def test_switching_threats_on_or_another_category_records_nothing(self):
        self.call("POST", "/api/settings", {"category": "threats", "on": True})
        self.call("POST", "/api/settings", {"category": "ads", "on": False})
        self.assertEqual(self.r.events.recent(5), [])

    def test_pause_is_logged_and_recorded(self):
        with self.assertLogs("netblock.dashboard", "INFO") as lg:
            self.assertEqual(self.call("POST", "/api/pause", {"minutes": 7})[0], 200)
        self.assertIn("paused for 7 min", "\n".join(lg.output))
        self.assertEqual([k for k in self.kinds() if k[1] == "pause"],
                         [("schedule_bypass", "pause", "filtering paused for 7 min")])
        self.call("POST", "/api/resume", {})

    def test_settings_and_pause_stay_ungated(self):
        self.assertEqual(self.call("POST", "/api/settings", {"category": "threats", "on": False})[0], 200)
        self.assertEqual(self.call("POST", "/api/pause", {})[0], 200)
        self.call("POST", "/api/resume", {})


class AiPrivacyFromConfig(AiCase):
    ai_cfg = dict(REMOTE_CFG)
    env_key = KEY

    def test_privacy_comes_from_config_even_without_an_event_store(self):
        del self.r.events
        self.cfg["events"]["store_domains"] = False
        for path, body in (("/api/ai/explain", {"site": "shop.example", "domains": ["cdn.shop.example"]}),
                           ("/api/ai/rule", {"text": "block tiktok for Kids tablet after 9pm until 7am"}),
                           ("/api/ai/summarize", {"days": 7})):
            st, d = self.call("POST", path, dict(body, confirm_remote=True))
            self.assertEqual(st, 400, path)
            self.assertIn("privacy", d["error"], path)
        self.assertEqual(self.requests, [])


class AiPrivacyFromConfigLocal(AiCase):
    ai_cfg = {"enabled": True}

    def test_a_local_model_still_works(self):
        del self.r.events
        self.cfg["events"]["store_domains"] = False
        self.assertEqual(self.call("POST", "/api/ai/summarize", {"days": 7})[0], 200)


class CliAiPrivacy(AiCliCase):
    def use_private_cfg(self, ai_section):
        p = self.tmp / "config.json"
        p.write_text(json.dumps({"ai": ai_section, "events": {"enabled": False, "store_domains": False}}), encoding="utf-8")
        q = mock.patch.dict(os.environ, {"NETBLOCK_CONFIG": str(p)})
        q.start()
        self.addCleanup(q.stop)

    def test_remote_is_refused_in_privacy_mode_even_with_the_flag(self):
        self.use_private_cfg(dict(REMOTE_CFG))
        with mock.patch.object(cli, "report_text", lambda days: "queries: 40 blocked: 10"):
            self.assertEqual(self.run_cli("summarize", "--confirm-remote"), cli.AI_PRIVACY_EXIT)
            self.assertEqual(self.run_cli("rule", "block tiktok for Kids tablet after 9pm until 7am", "--confirm-remote"),
                             cli.AI_PRIVACY_EXIT)
        self.assertEqual(self.calls, [])
        self.assertIn("privacy", self.text())

    def test_a_local_model_is_allowed_in_privacy_mode(self):
        self.use_private_cfg({"enabled": True})
        with mock.patch.object(cli, "report_text", lambda days: "queries: 40 blocked: 10"):
            self.assertEqual(self.run_cli("summarize"), 0)


class LimiterAtomic(unittest.TestCase):
    def test_parallel_wrong_guesses_cannot_all_pass_the_check(self):
        import threading
        lim = dashboard.AuthLimiter(limit=3, window=60.0)
        gate, res = threading.Barrier(20), []

        def worker():
            gate.wait()
            res.append(lim.attempt("9.9.9.9", lambda: False))
        ts = [threading.Thread(target=worker) for _ in range(20)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        self.assertEqual(sum(1 for r in res if r == (0, False)), 3)
        self.assertEqual(sum(1 for r in res if r[0] > 0), 17)

    def test_a_right_guess_is_not_counted_and_a_locked_client_is_refused_even_when_right(self):
        lim = dashboard.AuthLimiter(limit=2, window=60.0)
        for _ in range(5):
            self.assertEqual(lim.attempt("1.1.1.1", lambda: True, now=1.0), (0, True))
        lim.attempt("1.1.1.1", lambda: False, now=1.0)
        lim.attempt("1.1.1.1", lambda: False, now=1.0)
        self.assertGreater(lim.attempt("1.1.1.1", lambda: True, now=2.0)[0], 0)


class UiAuthStopsPolling(unittest.TestCase):
    JS = ui.JS.decode("utf-8")

    def api_body(self):
        body = self.JS[self.JS.index("function api(path, body)"):]
        return body[:body.index("\nfunction $(id)")]

    def test_no_request_is_sent_while_the_token_is_wrong_or_locked_out(self):
        self.assertIn("if (authFailed) return Promise.reject", self.api_body())

    def test_a_429_stops_the_polling_and_shows_enter_token(self):
        b = self.api_body()
        self.assertIn("r.status === 429", b)
        self.assertIn("authFailed = true", b)
        self.assertIn("tokenbtn", b)
        self.assertIn("if (document.hidden || authFailed) return;", self.JS)


class DeviceLabelContract(ApiCase):
    class Tracker:
        def __init__(self, result=True, exc=None):
            self.result, self.exc = result, exc

        def set_label(self, dev_id, label):
            if self.exc:
                raise self.exc
            return self.result

        def devices(self):
            return []

    def label(self, **kw):
        self.r.devices = self.Tracker(**kw)
        return self.call("POST", "/api/devices/label", {"id": "aa:bb:cc:dd:ee:ff", "label": "x"})

    def test_unknown_device_is_400(self):
        st, d = self.label(result=False)
        self.assertEqual((st, d["error"]), (400, "unknown device"))

    def test_a_failed_save_is_500_not_unknown_device(self):
        st, d = self.label(exc=OSError("disk full"))
        self.assertEqual(st, 500)
        self.assertIn("could not save the label", d["error"])

    def test_success(self):
        self.assertEqual(self.label(result=True), (200, {"ok": True}))

    def test_the_handler_no_longer_reads_the_private_save_flag(self):
        self.assertNotIn("_save_failed", pathlib.Path(dashboard.__file__).read_text(encoding="utf-8"))


class ScheduleEnd2400(unittest.TestCase):
    JS = ui.JS.decode("utf-8")

    def form(self):
        body = self.JS[self.JS.index("function openForm("):]
        return body[:body.index("\n}\n")]

    def test_24_00_is_shown_as_23_59_with_a_tooltip(self):
        f = self.form()
        self.assertIn("toStored === '24:00' ? '23:59'", f)
        self.assertIn("to.title =", f)

    def test_the_stored_value_is_kept_unless_the_user_edits_it(self):
        self.assertIn("(toStored === '24:00' && to.value === '23:59') ? '24:00' : to.value", self.form())


# ====================================================================== fix cycle 3
class PrivacyFailsClosed(unittest.TestCase):
    def test_only_the_literal_true_stores_domains(self):
        from netblock import ai
        for bad in (False, 0, None, "false", "no", "true", 1, [], "", "0"):
            self.assertTrue(ai.privacy_mode({"events": {"store_domains": bad}}), repr(bad))
            self.assertFalse(EventStore(None, store_domains=bad).store_domains, repr(bad))
        self.assertFalse(ai.privacy_mode({"events": {"store_domains": True}}))
        self.assertTrue(EventStore(None, store_domains=True).store_domains)

    def test_missing_key_or_section_is_the_default_and_a_bad_section_is_private(self):
        from netblock import ai
        self.assertFalse(ai.privacy_mode({}))
        self.assertFalse(ai.privacy_mode({"events": {}}))
        self.assertTrue(ai.privacy_mode({"events": "oops"}))
        self.assertTrue(ai.privacy_mode({"events": []}))

    def test_a_string_false_hashes_domains_in_the_store(self):
        s = EventStore(None, store_domains="false")
        ev = s.add("dga", "c", "evil.example.com", "dga", "x evil.example.com")
        self.assertTrue(ev.domain.startswith("h:"))
        self.assertNotIn("evil.example.com", ev.detail)


class AiPrivacyOddValues(AiCase):
    ai_cfg = dict(REMOTE_CFG)
    env_key = KEY

    def test_dashboard_refuses_remote_for_zero_null_and_string_false(self):
        del self.r.events
        for bad in (0, None, "false"):
            self.cfg["events"]["store_domains"] = bad
            st, d = self.call("POST", "/api/ai/summarize", {"days": 7, "confirm_remote": True})
            self.assertEqual(st, 400, repr(bad))
            self.assertIn("privacy", d["error"])
        self.assertEqual(self.requests, [])


class CliAiPrivacyOddValues(AiCliCase):
    def test_cli_refuses_remote_for_zero_null_and_string_false(self):
        for bad in (0, None, "false"):
            p = self.tmp / "config.json"
            p.write_text(json.dumps({"ai": dict(REMOTE_CFG), "events": {"enabled": False, "store_domains": bad}}),
                         encoding="utf-8")
            with mock.patch.dict(os.environ, {"NETBLOCK_CONFIG": str(p)}), \
                    mock.patch.object(cli, "report_text", lambda days: "queries: 40 blocked: 10"):
                self.assertEqual(self.run_cli("summarize", "--confirm-remote"), cli.AI_PRIVACY_EXIT, repr(bad))
        self.assertEqual(self.calls, [])

    def test_status_says_remote_requests_are_refused_in_privacy_mode(self):
        p = self.tmp / "config.json"
        p.write_text(json.dumps({"ai": dict(REMOTE_CFG), "events": {"store_domains": False}}), encoding="utf-8")
        with mock.patch.dict(os.environ, {"NETBLOCK_CONFIG": str(p)}):
            self.assertEqual(self.run_cli("status"), 0)
        self.assertIn("refused", self.text())
        self.assertNotIn("leave this PC", self.text())

    def test_status_still_warns_when_remote_and_not_private(self):
        p = self.tmp / "config.json"
        p.write_text(json.dumps({"ai": dict(REMOTE_CFG)}), encoding="utf-8")
        with mock.patch.dict(os.environ, {"NETBLOCK_CONFIG": str(p)}):
            self.assertEqual(self.run_cli("status"), 0)
        self.assertIn("leave this PC", self.text())


class EventOnlyKindsInPrivacyMode(ApiCase):
    def setUp(self):
        super().setUp()
        self.r.events = EventStore(self.tmp / "ev-priv2.jsonl", store_domains=False)

    def test_tunnel_and_cname_cloak_names_still_need_confirm(self):
        self.r.events.add("tunnel", "192.168.1.5", "exfil.example.io", "tunnel", "beacon")
        self.r.events.add("cname_cloak", "192.168.1.5", "metrics.example.net", "cname_cloak", "cloaked")
        for name, kind in (("exfil.example.io", "tunnel"), ("metrics.example.net", "cname_cloak")):
            for path in ("/api/allow", "/api/broken"):
                st, d = self.call("POST", path, {"domain": name})
                self.assertEqual((st, d.get("requires_confirm"), d.get("category")), (400, True, kind), (path, name))
        self.assertEqual(allow_lines(self), [])

    def test_an_event_on_a_parent_covers_a_sub_domain(self):
        self.r.events.add("tunnel", "192.168.1.5", "example.io", "tunnel", "beacon")
        self.assertEqual(self.call("POST", "/api/allow", {"domain": "deep.sub.example.io"})[0], 400)

    def test_unrelated_names_are_not_gated_and_confirm_still_works(self):
        self.r.events.add("tunnel", "192.168.1.5", "exfil.example.io", "tunnel", "beacon")
        self.assertEqual(self.call("POST", "/api/allow", {"domain": "fine.example.org"})[0], 200)
        self.assertEqual(self.call("POST", "/api/allow", {"domain": "exfil.example.io", "confirm": True})[0], 200)


class RetryAfterInTheUi(unittest.TestCase):
    JS = ui.JS.decode("utf-8")

    def api_body(self):
        body = self.JS[self.JS.index("function api(path, body)"):]
        return body[:body.index("\nfunction $(id)")]

    def test_a_429_retries_after_the_delay_but_a_401_does_not(self):
        b = self.api_body()
        self.assertIn("Retry-After", b)
        self.assertIn("setTimeout", b)
        self.assertIn("lockRetries < 3", b)
        err = self.JS[self.JS.index("function authError()"):]
        err = err[:err.index("\nfunction api(")]
        self.assertNotIn("setTimeout", err)                              # a wrong token waits for the user
        self.assertIn("lockOnly = false", err)                          # ... and cancels a pending lock-out retry
        self.assertIn("if (authFailed) return Promise.reject", b)       # nothing is sent while waiting


class InvisibleCharactersInEvents(unittest.TestCase):
    def test_bidi_overrides_isolates_and_zero_width_are_stripped(self):
        s = EventStore(None)
        nasty = "a‮b‪c⁦d⁩e​f‎g﻿h⁠i­j"
        ev = s.add("dga" + "‮", "cli‮ent", "evil.example.com", "dga​", "detail " + nasty)
        for field in (ev.kind, ev.client, ev.category, ev.detail):
            for ch in "‪‫‬‭‮⁦⁧⁨⁩​‌‍‎‏⁠﻿­":
                self.assertNotIn(ch, field)
        self.assertEqual(ev.detail, "detail abcdefghij")
        self.assertEqual((ev.kind, ev.client, ev.category), ("dga", "client", "dga"))

    def test_ordinary_non_ascii_text_survives(self):
        s = EventStore(None)
        self.assertEqual(s.add("dga", "c", "x.example.com", "dga", "café 日本").detail, "café 日本")


class RulesFileEncoding(unittest.TestCase):
    def test_a_utf16_rules_file_is_read_cleanly(self):
        import tempfile
        d = pathlib.Path(tempfile.mkdtemp(prefix="nb-rules-"))
        self.addCleanup(__import__("shutil").rmtree, d, True)
        p = d / "allow.txt"
        p.write_bytes("# mine\nold.example.com\nnew.example.org  # note\n".encode("utf-16"))
        self.assertEqual(admin_mod.Admin._read_rules(p), ["old.example.com", "new.example.org"])
        q = d / "plain.txt"
        q.write_text("a.example.com\n", encoding="utf-8")
        self.assertEqual(admin_mod.Admin._read_rules(q), ["a.example.com"])
        self.assertEqual(admin_mod.Admin._read_rules(d / "missing.txt"), [])


if __name__ == "__main__":
    logging.disable(logging.NOTSET)
    unittest.main()
