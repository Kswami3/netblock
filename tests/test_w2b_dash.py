"""Wave 2b: dashboard APIs (security events, devices, explain, "site is broken", report, proxy status), the UI
assets, the proxy honouring temporary allows, the new CLI commands and the extra health warnings.

Everything runs against temp folders and fakes: no real ports besides 127.0.0.1:<ephemeral>, no network, and no
file under the real data/ or data/user is read for assertions or written."""
import contextlib
import http.client
import io
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time
import types
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import _isolate  # noqa: E402,F401  (temp NETBLOCK_USER_DIR)
from netblock import admin as admin_mod, cli, dashboard, healthcheck, tempallow, ui  # noqa: E402
from netblock.config import load_config  # noqa: E402
from netblock.devices import DeviceTracker  # noqa: E402
from netblock.events import EventStore  # noqa: E402
from netblock.history import History  # noqa: E402
from netblock.proxy_state import ProxyState  # noqa: E402
from test_admin import make_admin  # noqa: E402
from test_hardening import free_port  # noqa: E402
from test_proxy_addon import AddonCase  # noqa: E402

NODE = shutil.which("node") or (r"C:\Program Files\nodejs\node.exe" if os.path.exists(r"C:\Program Files\nodejs\node.exe") else None)


class _Env:
    """Patch the file locations the new code reads, so nothing outside a temp folder is touched."""

    def start(self, tmp):
        self.tmp = tmp
        self._env = mock.patch.dict(os.environ, {"NETBLOCK_PAUSE_FILE": str(tmp / "pause.txt"),
                                                  "NETBLOCK_SETTINGS": str(tmp / "settings.json")})
        self._env.start()
        os.environ.pop("NETBLOCK_STATS_FILE", None)
        self._patches = [mock.patch.object(dashboard, "DATA_DIR", tmp), mock.patch.object(admin_mod, "DATA_DIR", tmp),
                         mock.patch.object(tempallow, "temp_allow_file", lambda: tmp / "temp_allow.json"),
                         mock.patch.object(admin_mod, "ALLOWLIST_FILE", tmp / "allow.txt"),
                         mock.patch.object(admin_mod, "CUSTOM_BLOCK_FILE", tmp / "block.txt"),
                         mock.patch.object(dashboard, "ALLOWLIST_FILE", tmp / "allow.txt"),
                         mock.patch.object(dashboard, "CUSTOM_BLOCK_FILE", tmp / "block.txt")]
        for p in self._patches:
            p.start()
        tempallow.invalidate()

    def stop(self):
        for p in self._patches:
            p.stop()
        self._env.stop()
        tempallow.invalidate()


class ApiCase(unittest.TestCase):
    with_events = True
    with_devices = True
    token = ""                       # dashboard.token of the test server ("" = none)

    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="nb-w2b-"))
        self.env = _Env()
        self.env.start(self.tmp)
        self.addCleanup(self.env.stop)
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.port = free_port()
        cfg = load_config()
        cfg["dashboard"].update(port=self.port, host="127.0.0.1", token=self.token)
        self.a, self.m, self.r = make_admin(self.tmp)
        self.m.cfg = cfg
        self.cfg = cfg
        if self.with_events:
            self.r.events = EventStore(self.tmp / "events.jsonl")
        if self.with_devices:
            self.r.devices = DeviceTracker(self.tmp / "devices.json")
        orig = self.r.qlog.snapshot
        self.r.qlog.snapshot = lambda top=15: dict(orig(top), clients={"192.168.1.5": {"total": 10, "blocked": 3, "top_category": "ads"}})
        self.hist = History(self.r.qlog, self.tmp / "h.json")
        self.srv = dashboard.start_dashboard(cfg, self.m, self.r, self.r.qlog, self.hist)
        if self.srv is None:                         # lost a race for the ephemeral port: not a product failure
            self.skipTest("the test dashboard could not bind its port")
        self.addCleanup(self.srv.server_close)       # cleanups run last-in-first-out: shutdown, then close
        self.addCleanup(self.srv.shutdown)

    def call(self, method, path, body=None, headers=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        h = {"X-Netblock": "1", "Host": "localhost:%d" % self.port}
        h.update(headers or {})
        c.request(method, path, json.dumps(body) if body is not None else None, h)
        r = c.getresponse()
        data = r.read()
        c.close()
        try:
            return r.status, json.loads(data)
        except ValueError:
            return r.status, data


# ------------------------------------------------------------------------------------ security events
class EventsApi(ApiCase):
    def test_disabled_when_the_resolver_has_no_store(self):
        del self.r.events
        self.assertEqual(self.call("GET", "/api/events"), (200, {"enabled": False, "events": []}))
        self.assertEqual(self.call("GET", "/api/events/summary"), (200, {"enabled": False}))
        self.assertEqual(self.call("POST", "/api/events/clear", {})[0], 400)

    def test_list_filter_and_summary(self):
        s = self.r.events
        s.add("threat", "192.168.1.5", "evil.example", "threats", "blocked: threats list")
        s.add("dga", "192.168.1.6", "xkqzjw.example", "dga", "random-looking")
        s.add("lookalike", "192.168.1.5", "xn--pypal-4ve.com", "lookalike", "brand look-alike")
        st, d = self.call("GET", "/api/events?limit=10")
        self.assertEqual((st, d["enabled"], len(d["events"])), (200, True, 3))
        self.assertEqual({e["kind"] for e in self.call("GET", "/api/events?kind=dga")[1]["events"]}, {"dga"})
        sev = {e["severity"] for e in self.call("GET", "/api/events?min_severity=high")[1]["events"]}
        self.assertTrue(sev and sev <= {"high", "critical"})
        self.assertEqual(len(self.call("GET", "/api/events?client=192.168.1.6")[1]["events"]), 1)
        self.assertEqual(len(self.call("GET", "/api/events?limit=1")[1]["events"]), 1)
        summ = self.call("GET", "/api/events/summary")[1]
        self.assertTrue(summ["enabled"])
        self.assertEqual(summ["total"], 3)

    def test_bad_query_values_do_not_break_it(self):
        self.r.events.add("threat", "1.2.3.4", "evil.example", "threats", "x")
        for q in ("limit=abc", "limit=-5", "limit=999999", "since=nan", "since=zzz", "min_severity=bogus", "kind=" + "x" * 500):
            st, d = self.call("GET", "/api/events?" + q)
            self.assertEqual(st, 200, q)
            self.assertIn("events", d)

    def test_clear(self):
        self.r.events.add("threat", "1.2.3.4", "evil.example", "threats", "x")
        self.assertEqual(self.call("POST", "/api/events/clear", {}), (200, {"ok": True}))
        self.assertEqual(self.call("GET", "/api/events")[1]["events"], [])

    def test_requires_the_custom_header_like_every_api(self):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        c.request("GET", "/api/events", headers={"Host": "localhost:%d" % self.port})
        self.assertEqual(c.getresponse().status, 403)
        c.close()
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        # no request body: a server that refuses before reading one may reset the connection on Windows
        c.request("POST", "/api/broken", headers={"Host": "localhost:%d" % self.port, "Content-Length": "0"})
        self.assertEqual(c.getresponse().status, 403)
        c.close()

    def test_hostile_domain_is_returned_as_data_only(self):
        self.r.events.add("threat", "1.2.3.4", "<script>alert(1)</script>.example.com", "threats", "<img src=x onerror=1>")
        st, d = self.call("GET", "/api/events")
        self.assertEqual(st, 200)
        self.assertIsInstance(d["events"][0]["domain"], str)


# ------------------------------------------------------------------------------------ devices
class DevicesApi(ApiCase):
    def _seed(self):
        self.r.devices.update([{"ip": "192.168.1.5", "mac": "aa:bb:cc:00:11:22", "state": "reachable"}])

    def test_disabled_without_a_tracker(self):
        del self.r.devices
        self.assertEqual(self.call("GET", "/api/devices"), (200, {"enabled": False, "devices": []}))
        self.assertEqual(self.call("POST", "/api/devices/label", {"id": "x", "label": "y"})[0], 400)

    def test_list_marks_new_devices_and_joins_query_stats(self):
        self._seed()
        st, d = self.call("GET", "/api/devices")
        self.assertTrue(d["enabled"])
        dev = d["devices"][0]
        self.assertEqual((dev["last_ip"], dev["new"]), ("192.168.1.5", True))
        self.assertEqual(dev["stats"], {"queries": 10, "blocked": 3, "top_category": "ads"})

    def test_rows_say_which_adapters_are_virtual(self):
        self._seed()
        self.r.devices.update([{"ip": "172.20.0.2", "mac": "00:15:5d:00:00:01", "state": "reachable"}])
        rows = self.call("GET", "/api/devices")[1]["devices"]
        self.assertEqual({d["last_ip"]: d["virtual"] for d in rows}, {"192.168.1.5": False, "172.20.0.2": True})

    def test_label_roundtrip_and_errors(self):
        self._seed()
        dev_id = self.call("GET", "/api/devices")[1]["devices"][0]["id"]
        self.assertEqual(self.call("POST", "/api/devices/label", {"id": dev_id, "label": "Kids tablet"})[0], 200)
        self.assertEqual(self.call("GET", "/api/devices")[1]["devices"][0]["label"], "Kids tablet")
        self.assertEqual(self.call("POST", "/api/devices/label", {"id": "ff:ff:ff:ff:ff:ff", "label": "x"})[0], 400)
        self.assertEqual(self.call("POST", "/api/devices/label", {"label": "x"})[0], 400)
        self.assertEqual(self.call("POST", "/api/devices/label", {"id": dev_id, "label": "L" * 500})[0], 200)
        self.assertLessEqual(len(self.call("GET", "/api/devices")[1]["devices"][0]["label"]), 40)


# ------------------------------------------------------------------------------------ explain + broken
class ExplainAndBroken(ApiCase):
    def test_explain_uses_the_matcher_when_it_can(self):
        self.m.explain = lambda n: {"name": n, "verdict": "blocked", "category": "ads", "matched": "ads.example.com",
                                    "sources": [{"type": "list", "name": "ads"}], "allowed_by": [], "notes": []}
        st, d = self.call("GET", "/api/explain?name=ADS.example.com")
        self.assertEqual((st, d["verdict"], d["sources"][0]["name"]), (200, "blocked", "ads"))

    def test_explain_falls_back_to_a_plain_verdict(self):
        st, d = self.call("GET", "/api/explain?name=ads.example.com")
        self.assertEqual((st, d["verdict"], d["category"]), (200, "blocked", "ads"))
        self.assertEqual(self.call("GET", "/api/explain?name=fine.example.org")[1]["verdict"], "allowed")

    def test_explain_rejects_garbage(self):
        for bad in ("", "not a domain", "a/b", "x" * 400, "localhost"):
            self.assertEqual(self.call("GET", "/api/explain?name=" + bad.replace(" ", "%20"))[0], 400, bad)

    def test_explain_survives_a_matcher_that_raises(self):
        self.m.explain = mock.Mock(side_effect=RuntimeError("boom"))
        with self.assertLogs("netblock.dashboard", "ERROR"):       # (also keeps a leaked root handler from raising)
            st, d = self.call("GET", "/api/explain?name=ads.example.com")
        self.assertEqual((st, d["verdict"]), (200, "blocked"))

    def test_broken_site_lifecycle(self):
        st, d = self.call("POST", "/api/broken", {"domain": "Broken.Example.com", "minutes": 30})
        self.assertEqual(st, 200)
        self.assertAlmostEqual(d["expires"], time.time() + 1800, delta=5)
        self.assertTrue(tempallow.is_allowed("www.broken.example.com"))
        ents = self.call("GET", "/api/tempallow")[1]["entries"]
        self.assertEqual([e["domain"] for e in ents], ["broken.example.com"])
        ev = self.r.events.recent(5, kind="broken_site")
        self.assertEqual((len(ev), ev[0]["domain"]), (1, "broken.example.com"))
        # the explain panel tells the user it is a temporary allow
        rows = [a for a in self.call("GET", "/api/explain?name=broken.example.com")[1]["allowed_by"]
                if a["type"] in ("temp_allow", "temporary")]
        self.assertEqual(len(rows), 1)                          # exactly one row, whichever side reports it
        self.assertEqual(self.call("POST", "/api/tempallow/remove", {"domain": "broken.example.com"}), (200, {"ok": True, "removed": True}))
        self.assertFalse(tempallow.is_allowed("broken.example.com"))
        self.assertEqual(self.call("POST", "/api/tempallow/remove", {"domain": "broken.example.com"})[1]["removed"], False)

    def test_broken_validation_and_clamping(self):
        self.assertEqual(self.call("POST", "/api/broken", {"domain": "not a domain"})[0], 400)
        self.assertEqual(self.call("POST", "/api/broken", {"domain": ""})[0], 400)
        self.assertEqual(self.call("POST", "/api/broken", {"domain": "ok.example.com", "minutes": "soon"})[0], 400)
        d = self.call("POST", "/api/broken", {"domain": "a.example.com", "minutes": 99999})[1]
        self.assertAlmostEqual(d["expires"], time.time() + 1440 * 60, delta=5)
        d = self.call("POST", "/api/broken", {"domain": "b.example.com", "minutes": 0})[1]
        self.assertAlmostEqual(d["expires"], time.time() + 60, delta=5)
        d = self.call("POST", "/api/broken", {"domain": "c.example.com"})[1]
        self.assertAlmostEqual(d["expires"], time.time() + 900, delta=5)

    def test_broken_works_without_an_event_store(self):
        del self.r.events
        self.assertEqual(self.call("POST", "/api/broken", {"domain": "x.example.com"})[0], 200)

    def test_a_failing_disk_answers_500_not_a_dropped_connection(self):
        with mock.patch.object(tempallow.fsutil, "atomic_write_text", side_effect=PermissionError("locked")),                 self.assertLogs("netblock.dashboard", "ERROR"):
            st, d = self.call("POST", "/api/broken", {"domain": "x.example.com"})
        self.assertEqual(st, 500)
        self.assertFalse(tempallow.is_allowed("x.example.com"))


# ------------------------------------------------------------------------------------ report
class ReportApi(ApiCase):
    def test_report_markdown(self):
        self.r.events.add("threat", "192.168.1.5", "evil.example", "threats", "blocked: threats list")
        st, d = self.call("GET", "/api/report?days=7")
        self.assertEqual(st, 200)
        self.assertIn("# netblock report", d["markdown"])
        self.assertEqual(d["days"], 7)
        self.assertEqual(self.call("GET", "/api/report?days=9999")[1]["days"], 90)
        self.assertEqual(self.call("GET", "/api/report?days=abc")[1]["days"], 7)

    def test_report_neutralises_hostile_domains(self):
        self.r.events.add("threat", "192.168.1.5", "[click](http://evil.example)<img src=x>.com", "threats", "x")
        md = self.call("GET", "/api/report?days=7")[1]["markdown"]
        import re
        outside = re.sub(r"`[^`\n]*`", "", md)                   # whatever is not inside a code span ...
        self.assertNotIn("<img", outside)                        # ... must carry no markup
        self.assertNotIn("](http", outside)
        self.assertIn("`[click](http://evil.example)<img src=x>.com`", md)    # and the domain is shown literally

    def test_save_writes_only_a_generated_name_inside_the_reports_folder(self):
        st, d = self.call("POST", "/api/report/save", {"days": 14, "file": "../../evil.md", "name": "../x"})
        self.assertEqual(st, 200)
        self.assertRegex(d["file"], r"^netblock-report-\d{8}-\d{6}\.md$")
        saved = self.tmp / "reports" / d["file"]
        self.assertTrue(saved.is_file())
        self.assertIn("# netblock report", saved.read_text(encoding="utf-8"))
        self.assertFalse((self.tmp / "evil.md").exists())
        self.assertEqual(self.call("POST", "/api/report/save", {"days": "many"})[0], 400)

    def test_prefers_the_dns_servers_own_generator_when_present(self):
        from netblock import dns_server
        with mock.patch.object(dns_server, "generate_report", lambda *a, **k: "custom body", create=True):
            self.assertEqual(self.call("GET", "/api/report?days=3")[1]["markdown"], "custom body")

    def test_a_crashing_generator_is_a_500_not_a_hang(self):
        from netblock import dns_server
        with mock.patch.object(dns_server, "generate_report", side_effect=RuntimeError("x"), create=True),                 self.assertLogs("netblock.dashboard", "ERROR"):
            self.assertEqual(self.call("GET", "/api/report")[0], 500)


# ------------------------------------------------------------------------------------ proxy status / lists / stats
class ProxyAndLists(ApiCase):
    def test_proxy_status_from_files(self):
        run = self.tmp / "run"
        run.mkdir()
        (run / "proxy_stats.json").write_text(json.dumps({"updated": int(time.time()) - 5, "engine": True, "rules_loaded": 1234,
                                                          "stats": {"blocked": 7, "pages_filtered": 3, "junk": "x"}}), encoding="utf-8")
        (self.tmp / "auto_bypass.json").write_text(json.dumps({
            "app.example.org": {"count": 3, "ts": time.time(), "confirmed": True, "clients": {"a": {}, "b": {}}},
            "maybe.example.org": {"count": 1, "ts": time.time(), "clients": {"a": {}}}}), encoding="utf-8")
        (self.tmp / "filters").mkdir()
        (self.tmp / "filters" / "easylist.txt").write_text("x", encoding="utf-8")
        d = self.call("GET", "/api/proxy")[1]
        self.assertTrue(d["running"] and d["engine"])
        self.assertEqual((d["rules_loaded"], d["stats"], [p["host"] for p in d["pins"]]),
                         (1234, {"blocked": 7, "pages_filtered": 3}, ["app.example.org"]))
        self.assertEqual([x["name"] for x in d["filter_lists"]], ["easylist"])

    def test_proxy_status_without_files_and_with_stale_or_broken_files(self):
        d = self.call("GET", "/api/proxy")[1]
        self.assertEqual((d["seen"], d["running"], d["pins"]), (False, False, []))
        run = self.tmp / "run"
        run.mkdir()
        (run / "proxy_stats.json").write_text(json.dumps({"updated": time.time() - 3600, "engine": False}), encoding="utf-8")
        d = self.call("GET", "/api/proxy")[1]
        self.assertEqual((d["seen"], d["running"], d["engine"]), (True, False, False))
        (run / "proxy_stats.json").write_text("{broken", encoding="utf-8")
        (self.tmp / "auto_bypass.json").write_text("[1,2]", encoding="utf-8")
        self.assertEqual(self.call("GET", "/api/proxy")[0], 200)

    def test_lists_endpoint_has_proxy_lists_and_checked(self):
        (self.tmp / "filters").mkdir()
        (self.tmp / "filters" / "easylist.txt").write_text("x", encoding="utf-8")
        d = self.call("GET", "/api/lists")[1]
        names = {x["name"]: x for x in d["proxy_lists"]}
        self.assertTrue(names["easylist"]["present"])
        self.assertFalse(names["easyprivacy"]["present"])
        self.assertIn("checked", d["categories"][0])

    def test_stats_and_info_carry_detection_counters_and_flags(self):
        self.r.detect_stats = {"lookalike": 2, "dga": 5}
        s = self.call("GET", "/api/stats")[1]
        self.assertEqual(s["detect"], {"lookalike": 2, "dga": 5})
        self.assertIn("loading", s)
        i = self.call("GET", "/api/info")[1]
        self.assertEqual((i["detect"], i["events_enabled"], i["devices_enabled"]), ({"lookalike": 2, "dga": 5}, True, True))

    def test_stats_carry_the_laptop_status(self):
        self.assertIsNone(self.call("GET", "/api/stats")[1]["laptop"])                 # not a laptop, or not checked yet
        want = {"state": "protected", "title": "This laptop: protected", "problems": []}
        self.r.laptop = types.SimpleNamespace(status=lambda: want)
        self.assertEqual(self.call("GET", "/api/stats")[1]["laptop"], want)

    def test_loading_flag_is_exposed(self):
        self.m.loading = True
        self.assertTrue(self.call("GET", "/api/stats")[1]["loading"])
        self.assertTrue(self.call("GET", "/api/info")[1]["loading"])


# ------------------------------------------------------------------------------------ UI assets
class UiAssets(unittest.TestCase):
    JS = ui.JS.decode("ascii")
    HTML = ui.HTML.decode("ascii")

    def test_no_markup_injection_primitives(self):
        for bad in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"):
            self.assertNotIn(bad, self.JS, bad)

    def test_every_tab_exists_and_has_a_loader_where_needed(self):
        for tab in ("Overview", "Security", "Devices", "Blocking", "Lists", "Report", "Settings", "Setup"):
            self.assertIn('data-tab="%s"' % tab, self.HTML)
        for tab in ("Security", "Devices", "Lists", "Report"):
            self.assertIn("loaders.%s = " % tab, self.JS)

    def test_new_features_are_wired_to_the_api(self):
        for frag in ("/api/events", "/api/events/summary", "/api/events/clear", "/api/devices", "/api/devices/label", "/api/explain",
                     "/api/broken", "/api/tempallow", "/api/report", "/api/report/save", "/api/proxy"):
            self.assertIn(frag, self.JS, frag)
        for ident in ("showExplain", "markBroken", "loadInventory", "Make rule", "Site is broken", "Download .md", "banner"):
            self.assertIn(ident, self.JS + self.HTML, ident)

    @unittest.skipUnless(NODE, "node is not installed")
    def test_virtual_adapters_are_hidden_until_asked_for(self):
        start = self.JS.index("var showVirtual")
        code = self.JS[start:self.JS.index("function loadInventory", start)] + """
var rows = [{id: 1, virtual: true}, {id: 2, virtual: false}, {id: 3, virtual: true}];
var ids = function () { return shownDevices(rows).map(function (d) { return d.id; }); };
var hidden = ids(); showVirtual = true;
console.log(JSON.stringify([hidden, ids()]));"""
        r = subprocess.run([NODE, "-e", code], capture_output=True, text=True, timeout=60)
        self.assertEqual(json.loads(r.stdout or "null"), [[2], [1, 2, 3]], r.stderr)
        self.assertIn("Show virtual adapters (", self.JS)
        self.assertIn('id="virtualrow"', self.HTML)

    def test_assets_are_ascii_so_they_survive_the_bytes_literals(self):
        self.assertTrue(ui.JS.isascii() and ui.HTML.isascii() and ui.CSS.isascii())

    def test_page_loads_only_its_own_files(self):
        self.assertIn('<script src="/app.js">', self.HTML)
        self.assertNotIn("<script>", self.HTML)
        self.assertNotIn("style=", self.HTML)
        self.assertNotIn("onclick=", self.HTML)

    @unittest.skipUnless(NODE, "node is not installed")
    def test_javascript_parses(self):
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d) / "app.js"
            p.write_bytes(ui.JS)
            r = subprocess.run([NODE, "--check", str(p)], capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_served_with_the_strict_csp(self):
        tmp = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        env = _Env()
        env.start(tmp)
        self.addCleanup(env.stop)
        port = free_port()
        cfg = load_config()
        cfg["dashboard"].update(port=port, host="127.0.0.1", token="")
        a, m, r = make_admin(tmp)
        m.cfg = cfg
        srv = dashboard.start_dashboard(cfg, m, r, r.qlog, History(r.qlog, tmp / "h.json"))
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        c.request("GET", "/app.js", headers={"Host": "localhost:%d" % port})
        resp = c.getresponse()
        self.assertEqual(resp.status, 200)
        self.assertIn("script-src 'self'", resp.getheader("Content-Security-Policy"))
        self.assertEqual(resp.read(), ui.JS)
        c.close()


# ------------------------------------------------------------------------------------ proxy honours temp allows
class ProxyTempAllow(AddonCase):
    def setUp(self):
        super().setUp()
        self.ta = self.dir / "temp_allow.json"
        if self.ta.exists():
            self.ta.unlink()
        tempallow.invalidate()
        self.addon.state = ProxyState(self.allow, self.pause, self.cfg_path, self.settings, check_every=0,
                                      tempallow_path=self.ta)
        self.addCleanup(tempallow.invalidate)

    def test_state_reason_and_expiry(self):
        st = self.addon.state
        self.assertIsNone(st.passthrough_reason("shop.example.org", "192.168.1.20"))
        tempallow.add("example.org", 5, path=self.ta)
        self.assertEqual(st.passthrough_reason("shop.example.org", "192.168.1.20"), "tempallow")
        self.assertIsNone(st.passthrough_reason("example.net", "192.168.1.20"))
        self.ta.write_text(json.dumps({"example.org": time.time() - 1}), encoding="utf-8")
        tempallow.invalidate()
        self.assertIsNone(st.passthrough_reason("shop.example.org", "192.168.1.20"))

    def test_precedence_pause_and_allowlist_win(self):
        tempallow.add("example.org", 5, path=self.ta)
        self.allow.write_text("example.org\n", encoding="utf-8")
        self.assertEqual(self.addon.state.passthrough_reason("example.org", None), "allowlist")
        self.pause.write_text(str(time.time() + 300), encoding="utf-8")
        self.assertEqual(self.addon.state.passthrough_reason("example.org", None), "paused")

    def test_pages_are_not_injected_and_urls_not_blocked_while_allowed(self):
        tempallow.add("example.org", 5, path=self.ta)
        f = self.flow("http://www.example.org/", client="192.168.1.20")
        self.addon.response(f)
        self.assertFalse(self.injected(f))
        self.assertEqual(self.addon.stats["passthrough:tempallow"], 1)
        hdr = {"Sec-Fetch-Dest": "script"}
        tempallow.add("doubleclick.net", 5, path=self.ta)
        g = self.flow("https://ad.doubleclick.net/x.js", None, req_headers=hdr)
        self.addon.request(g)
        self.assertIsNone(g.error)
        h = self.flow("http://other.example.net/", client="192.168.1.20")
        self.addon.response(h)
        self.assertTrue(self.injected(h))

    def test_tls_is_not_even_decrypted_for_a_temp_allowed_host(self):
        tempallow.add("example.org", 5, path=self.ta)
        data = types.SimpleNamespace(client_hello=types.SimpleNamespace(sni="api.example.org"),
                                     context=types.SimpleNamespace(client=types.SimpleNamespace(peername=("192.168.1.20", 5555))),
                                     ignore_connection=False)
        self.addon.tls_clienthello(data)
        self.assertTrue(data.ignore_connection)
        self.assertEqual(self.addon.stats["tls_passthrough:tempallow"], 1)
        other = types.SimpleNamespace(client_hello=types.SimpleNamespace(sni="example.net"),
                                      context=data.context, ignore_connection=False)
        self.addon.tls_clienthello(other)
        self.assertFalse(other.ignore_connection)


# ------------------------------------------------------------------------------------ CLI
class CliCase(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="nb-cli-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        (self.tmp / "data").mkdir()
        self.data = self.tmp / "data"
        p = mock.patch.dict(os.environ, {"NETBLOCK_HOME": str(self.tmp)})
        p.start()
        self.addCleanup(p.stop)
        self.lines = []
        self.out = self.lines.append

    def args(self, *argv):
        return cli.build_parser().parse_args(list(argv))


class CliEventsDevices(CliCase):
    def _events(self):
        s = EventStore(self.data / "events.jsonl")
        s.add("threat", "192.168.1.5", "evil.example", "threats", "blocked: threats list")
        s.add("threat", "192.168.1.5", "evil.example", "threats", "blocked: threats list")    # coalesced -> duplicate line
        s.add("dga", "192.168.1.6", "xkqzjw.example", "dga", "random-looking")
        return s

    def test_missing_files_are_explained_not_crashes(self):
        self.assertEqual(cli.cmd_events(self.args("events"), self.out), 0)
        self.assertIn("no security events", self.lines[-1])
        self.assertEqual(cli.cmd_devices(self.args("devices"), self.out), 0)
        self.assertIn("no devices", self.lines[-1])

    def test_events_listing_filters_and_json(self):
        self._events()
        cli.cmd_events(self.args("events"), self.out)
        self.assertEqual(len(self.lines), 2)
        self.assertTrue(any("evil.example" in l and "x2" in l for l in self.lines))
        self.lines.clear()
        cli.cmd_events(self.args("events", "--kind", "dga"), self.out)
        self.assertEqual(len(self.lines), 1)
        self.lines.clear()
        cli.cmd_events(self.args("events", "--min-severity", "high", "--json"), self.out)
        rows = json.loads("\n".join(self.lines))
        self.assertTrue(rows and all(r["severity"] in ("high", "critical") for r in rows))

    def test_reading_never_rewrites_the_servers_file(self):
        self._events()
        p = self.data / "events.jsonl"
        before, mtime = p.read_bytes(), p.stat().st_mtime_ns
        self.assertGreater(before.count(b"\n"), 2)                          # a coalesced duplicate line is on disk
        for _ in range(3):
            cli.cmd_events(self.args("events"), self.out)
            cli.cmd_report(self.args("report", "--out", str(self.tmp / "r.md")), self.out)
        self.assertEqual((p.read_bytes(), p.stat().st_mtime_ns), (before, mtime))

    def test_devices_listing(self):
        t = DeviceTracker(self.data / "devices.json")
        t.update([{"ip": "192.168.1.5", "mac": "aa:bb:cc:00:11:22", "state": "reachable"}])
        t.set_label("192.168.1.5", "Kids tablet")
        cli.cmd_devices(self.args("devices"), self.out)
        self.assertIn("Kids tablet", self.lines[0])
        self.assertIn("192.168.1.5", self.lines[0])
        self.lines.clear()
        cli.cmd_devices(self.args("devices", "--json"), self.out)
        self.assertEqual(json.loads("\n".join(self.lines))[0]["label"], "Kids tablet")

    def test_report_to_a_file_and_to_stdout(self):
        self._events()
        out = self.tmp / "sub" / "r.md"
        self.assertEqual(cli.cmd_report(self.args("report", "--days", "3", "--out", str(out)), self.out), 0)
        self.assertIn("# netblock report", out.read_text(encoding="utf-8"))
        self.lines.clear()
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            cli.cmd_report(self.args("report"))
        self.assertIn("# netblock report", buf.getvalue())

    def test_doctor_state_file_checks(self):
        res = {r.name: r for r in cli.check_state_files(self.data)}
        self.assertEqual({r.level for r in res.values()}, {"ok"})
        self.assertIn("not created yet", res["security events"].detail)
        self._events()
        self.assertIn("events.jsonl", {r.name: r for r in cli.check_state_files(self.data)}["security events"].detail)
        with mock.patch("os.access", return_value=False):
            self.assertEqual({r.name: r for r in cli.check_state_files(self.data)}["security events"].level, "warn")


class CliRules(CliCase):
    def setUp(self):
        super().setUp()
        from netblock import lists
        self.allow, self.block = self.tmp / "allow.txt", self.tmp / "block.txt"
        for p in (mock.patch.object(lists, "ALLOWLIST_FILE", self.allow), mock.patch.object(lists, "CUSTOM_BLOCK_FILE", self.block),
                  mock.patch.object(tempallow, "temp_allow_file", lambda: self.tmp / "ta.json")):
            p.start()
            self.addCleanup(p.stop)
        tempallow.invalidate()
        self.addCleanup(tempallow.invalidate)

    def test_allow_and_block_edit_the_files_and_move_between_them(self):
        notified = []
        self.assertEqual(cli.cmd_rule("block", self.args("block", "Bad.Example.com"), self.out, notify=lambda: notified.append(1) or True), 0)
        self.assertEqual(self.block.read_text().split(), ["bad.example.com"])
        cli.cmd_rule("block", self.args("block", "bad.example.com"), self.out, notify=lambda: True)
        self.assertEqual(self.block.read_text().split(), ["bad.example.com"])          # no duplicate
        cli.cmd_rule("allow", self.args("allow", "bad.example.com"), self.out, notify=lambda: False)
        self.assertEqual(self.allow.read_text().split(), ["bad.example.com"])
        self.assertEqual(self.block.read_text().split(), [])                            # allow removes the block line
        cli.cmd_rule("block", self.args("block", "bad.example.com"), self.out, notify=lambda: True)
        self.assertEqual(self.allow.read_text().split(), [])                            # and block removes the allow line
        self.assertEqual(notified, [1])
        self.assertTrue(any("no dashboard reachable" in l for l in self.lines))

    def test_refusals(self):
        self.assertEqual(cli.cmd_rule("block", self.args("block", "co.uk"), self.out, notify=lambda: True), 2)
        self.assertEqual(cli.cmd_rule("allow", self.args("allow", "not a domain"), self.out, notify=lambda: True), 2)
        self.assertFalse(self.block.exists() and self.block.read_text().strip())

    def test_allow_temp(self):
        self.assertEqual(cli.cmd_allow_temp(self.args("allow-temp", "Broken.Example.com", "20"), self.out), 0)
        self.assertTrue(tempallow.is_allowed("x.broken.example.com"))
        self.assertEqual(cli.cmd_allow_temp(self.args("allow-temp", "nope nope"), self.out), 2)
        self.assertEqual(self.args("allow-temp", "x.example.com").minutes, 15)

    def test_explain_with_and_without_detail(self):
        from netblock import lists

        class Old:                                      # a matcher without explain()
            def __init__(self, cfg): pass
            def check(self, name): return "ads" if name == "ads.example.com" else None

        class New(Old):
            def explain(self, name):
                return {"name": name, "verdict": "blocked", "category": "ads", "matched": name,
                        "sources": [{"type": "list", "name": "ads", "url": "https://x/y"}], "allowed_by": [], "notes": ["n1"]}
        with mock.patch.object(lists, "Matcher", Old):
            self.assertEqual(cli.cmd_explain(self.args("explain", "ads.example.com"), self.out), 0)
        self.assertTrue(any("blocked (ads)" in l for l in self.lines))
        self.lines.clear()
        with mock.patch.object(lists, "Matcher", New):
            cli.cmd_explain(self.args("explain", "ads.example.com"), self.out)
        text = "\n".join(self.lines)
        self.assertIn("found in", text)
        self.assertIn("https://x/y", text)
        self.assertEqual(cli.cmd_explain(self.args("explain", "bad domain"), self.out), 2)

    def test_notify_server_never_raises(self):
        cfg = load_config()
        self.assertFalse(cli.notify_server(cfg, post=mock.Mock(side_effect=OSError("down"))))
        ok = mock.Mock()
        self.assertTrue(cli.notify_server(cfg, post=ok))
        req = ok.call_args[0][0]
        self.assertTrue(req.full_url.startswith("http://127.0.0.1:") and req.full_url.endswith("/api/reload"))
        self.assertEqual(req.get_header("X-netblock"), "1")


# ------------------------------------------------------------------------------------ health warnings
class HealthWarnings(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="nb-hc-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_engine_off_is_reported_only_when_it_matters(self):
        p = self.tmp / "s.json"
        self.assertIsNone(healthcheck.proxy_engine_problem(None, p))                    # no file
        p.write_text(json.dumps({"engine": True}), encoding="utf-8")
        self.assertIsNone(healthcheck.proxy_engine_problem(None, p))
        p.write_text(json.dumps({"engine": False}), encoding="utf-8")
        self.assertIn("filter engine is not running", healthcheck.proxy_engine_problem(None, p))
        self.assertIsNone(healthcheck.proxy_engine_problem({"filters": {"enabled": False}}, p))   # off on purpose
        p.write_text("{broken", encoding="utf-8")
        self.assertIsNone(healthcheck.proxy_engine_problem(None, p))

    def test_events_log_must_be_writable(self):
        p = self.tmp / "events.jsonl"
        self.assertIsNone(healthcheck.events_unwritable(p))                              # not created yet: fine
        p.write_text("", encoding="utf-8")
        self.assertIsNone(healthcheck.events_unwritable(p))
        with mock.patch("os.access", return_value=False):
            self.assertIn("not writable", healthcheck.events_unwritable(p))

    def test_unconfirmed_lists(self):
        now = 1_800_000_000
        cfg = {"categories": {"ads": {"sources": ["https://a.example/hosts", "https://b.example/list.txt", "https://c.example/new.txt"]}},
               "filters": {"lists": {"easylist": {"enabled": True, "url": "https://e.example/easylist.txt"},
                                     "off": {"enabled": False, "url": "https://o.example/off.txt"}}}}
        man = {"https://a.example/hosts": {"fetched": now - 10 * 86400, "checked": now - 3600},          # confirmed recently: fine
               "https://b.example/list.txt": {"fetched": now - 10 * 86400, "checked": now - 9 * 86400},   # failing for days
               "https://e.example/easylist.txt": {"fetched": now - 5 * 86400},
               "https://o.example/off.txt": {"fetched": now - 50 * 86400},                                # disabled: ignored
               "https://gone.example/x": {"fetched": now - 50 * 86400}}                                   # not configured: ignored
        got = healthcheck.unconfirmed_lists(cfg, man, now)
        self.assertEqual(len(got), 2)
        self.assertTrue(got[0][0].startswith("ads list") and got[0][1] > 200)
        self.assertTrue(got[1][0].startswith("filter list easylist"))
        self.assertEqual(healthcheck.unconfirmed_lists(None, man, now), [])
        self.assertEqual(healthcheck.unconfirmed_lists(cfg, {}, now), [])

    def test_collect_warnings_includes_the_new_checks_and_stays_non_fatal(self):
        with mock.patch.object(healthcheck, "public_network_names", lambda: []), \
             mock.patch.object(healthcheck, "filter_list_age_hours", lambda *a, **k: None), \
             mock.patch.object(healthcheck, "proxy_stats_age_s", lambda *a, **k: 5), \
             mock.patch.object(healthcheck, "proxy_engine_problem", lambda *a, **k: "ENGINE OFF"), \
             mock.patch.object(healthcheck, "events_unwritable", lambda *a, **k: "EVENTS LOCKED"), \
             mock.patch.object(healthcheck, "unconfirmed_lists", lambda *a, **k: [("ads list x", 100.0)]):
            w = healthcheck.collect_warnings({"x": 1})
        self.assertEqual(len(w), 3)
        self.assertIn("ENGINE OFF", w)
        self.assertIn("EVENTS LOCKED", w)
        self.assertTrue(any("ads list x" in x and "100 h" in x for x in w))
        with mock.patch.object(healthcheck, "public_network_names", lambda: []), \
             mock.patch.object(healthcheck, "filter_list_age_hours", lambda *a, **k: None), \
             mock.patch.object(healthcheck, "proxy_stats_age_s", lambda *a, **k: 5000), \
             mock.patch.object(healthcheck, "proxy_engine_problem", lambda *a, **k: "ENGINE OFF"), \
             mock.patch.object(healthcheck, "events_unwritable", lambda *a, **k: None), \
             mock.patch.object(healthcheck, "unconfirmed_lists", mock.Mock(side_effect=RuntimeError("x"))):
            w = healthcheck.collect_warnings({"x": 1})
        self.assertEqual(len(w), 1)                      # stale stats file only: a stale file's 'engine' flag is not trusted


class AdminProxyLists(unittest.TestCase):
    def test_proxy_lists_reads_files_and_manifest(self):
        tmp = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        (tmp / "filters").mkdir()
        (tmp / "filters" / "easylist.txt").write_text("x", encoding="utf-8")
        a, m, r = make_admin(tmp)
        url = a.cfg["filters"]["lists"]["easylist"]["url"]
        with mock.patch.object(admin_mod, "DATA_DIR", tmp):
            rows = {x["name"]: x for x in a.proxy_lists({url: {"fetched": 1000, "checked": 5000}})}
            self.assertEqual((rows["easylist"]["updated"], rows["easylist"]["checked"]), (1000, 5000))
            self.assertFalse(rows["easyprivacy"]["present"])
            rows = {x["name"]: x for x in a.proxy_lists({})}
            self.assertGreater(rows["easylist"]["updated"], 0)                        # falls back to the file's mtime


if __name__ == "__main__":
    unittest.main()
