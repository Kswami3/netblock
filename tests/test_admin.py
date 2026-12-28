"""Tests for the control surface: device rules from the dashboard, schedules (downtime), upstream
picker, list updates, rules editor, persisted history and the dashboard API on top of them."""
import datetime
import http.client
import json
import os
import pathlib
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from dnslib import DNSRecord, RCODE  # noqa: E402

import os as _os, sys as _sys  # noqa: E401
_sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  (temp NETBLOCK_USER_DIR: tests never touch the real data/user files)
from netblock import admin as admin_mod, config, dashboard, services  # noqa: E402
from netblock.admin import Admin, AdminError, valid_upstream  # noqa: E402
from netblock.config import load_config  # noqa: E402
from netblock.dns_server import FilterResolver  # noqa: E402
from netblock.history import History  # noqa: E402
from netblock.querylog import QueryLog  # noqa: E402
from test_features import make_matcher  # noqa: E402
from test_hardening import _Handler, free_port  # noqa: E402


def make_admin(tmp):
    cfg = load_config()
    m = make_matcher({"ads.example.com": "ads"})
    m.counts, m.dropped = {"ads": 1}, {}
    m.reload = lambda: None
    qlog = QueryLog()
    r = FilterResolver(cfg, m, qlog)
    a = Admin(cfg, m, r, qlog)
    a.probe = lambda servers: {s: None for s in servers}      # set_upstream pre-flights over the network
    return a, m, r


class TempSettings(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp())
        os.environ["NETBLOCK_SETTINGS"] = str(self.tmp / "settings.json")
        self._files = (admin_mod.ALLOWLIST_FILE, admin_mod.CUSTOM_BLOCK_FILE)
        admin_mod.ALLOWLIST_FILE, admin_mod.CUSTOM_BLOCK_FILE = self.tmp / "allow.txt", self.tmp / "block.txt"

    def tearDown(self):
        os.environ.pop("NETBLOCK_SETTINGS", None)
        admin_mod.ALLOWLIST_FILE, admin_mod.CUSTOM_BLOCK_FILE = self._files


class NormalizeTests(unittest.TestCase):
    def test_client_validation_messages(self):
        for bad, frag in [({"name": "", "ids": "1.2.3.4"}, "name"), ({"name": "ok", "ids": ""}, "IP"),
                          ({"name": "ok", "ids": "999.1.1.1"}, "not an IP"), ({"name": "<b>x</b>", "ids": "1.2.3.4"}, "name"),
                          ("nope", "object")]:
            with self.assertRaises(ValueError) as cm:
                services.normalize_client(bad)
            self.assertIn(frag, str(cm.exception))

    def test_client_normalised(self):
        c = services.normalize_client({"name": " Kid's tab ", "ids": "192.168.1.50 , 192.168.1.64/28",
                                       "blocked_services": ["tiktok", "../x"], "categories_on": ["adult", "bad name!"]})
        self.assertEqual(c["ids"], ["192.168.1.50", "192.168.1.64/28"])
        self.assertEqual((c["blocked_services"], c["categories_on"], c["filtering"]), (["tiktok"], ["adult"], True))

    def test_schedule_validation(self):
        for bad in [{"from": "25:00", "to": "07:00"}, {"from": "22:00"}, {"from": "22:00", "to": "07:00", "days": ["xyz"]},
                    {"from": "22:00", "to": "07:00", "block": ["nonsense"]}]:
            with self.assertRaises(ValueError):
                services.normalize_schedule(bad)
        ok = services.normalize_schedule({"from": "9:05", "to": "17:00", "days": ["Fri", "mon"]})
        self.assertEqual((ok["from"], ok["days"], ok["block"]), ("09:05", ["mon", "fri"], ["all"]))

    def test_schedule_windows(self):
        sch = [services._compile_schedule({"from": "22:00", "to": "07:00", "days": ["mon", "tue"]})]
        at = lambda y, m, d, h, mi=0: datetime.datetime(y, m, d, h, mi)          # noqa: E731
        act = lambda dt: services.active_blocks(sch, dt)                          # noqa: E731
        self.assertEqual(act(at(2026, 11, 30, 23)), {"*"})        # Monday night
        self.assertEqual(act(at(2026, 12, 1, 6, 59)), {"*"})      # still Monday's window on Tuesday morning
        self.assertEqual(act(at(2026, 12, 1, 7, 0)), frozenset())
        self.assertEqual(act(at(2026, 12, 2, 3)), {"*"})          # Tuesday night's window, Wednesday 03:00
        self.assertEqual(act(at(2026, 12, 2, 23)), frozenset())   # Wednesday night: not in days
        day = [services._compile_schedule({"from": "08:00", "to": "15:00", "days": ["wed"], "block": ["roblox"]})]
        self.assertEqual(services.active_blocks(day, at(2026, 12, 2, 9)), {"roblox"})
        self.assertEqual(services.active_blocks(day, at(2026, 12, 2, 15)), frozenset())

    def test_upstream_validation(self):
        for good in ["9.9.9.9", "1.1.1.1:5353", "tls://dns.quad9.net", "tls://9.9.9.9:853", "2606:4700:4700::1111"]:
            self.assertTrue(valid_upstream(good), good)
        for bad in ["", "9.9.9.9; rm", "http://x", "a b", "9.9.9.9:99999", "tls://", "x" * 300]:
            self.assertFalse(valid_upstream(bad), bad)


class AdminTests(TempSettings):
    def test_device_crud_persist_and_apply_immediately(self):
        a, m, r = make_admin(self.tmp)
        a.save_client({"name": "Kid", "ids": "192.168.1.50", "blocked_services": ["tiktok"]})
        self.assertEqual(config.load_settings()["clients"][0]["name"], "Kid")          # persisted
        rep = r.resolve(DNSRecord.question("www.tiktok.com"), _Handler("192.168.1.50"))
        self.assertEqual([str(x.rdata) for x in rep.rr], ["0.0.0.0"])                   # applied without restart
        a.save_client({"name": "Kid 2", "ids": "192.168.1.50"}, original="Kid")          # rename + edit
        self.assertEqual([c["name"] for c in a.clients()], ["Kid 2"])
        r._forward = lambda req: None
        self.assertEqual(r.resolve(DNSRecord.question("www.tiktok.com"), _Handler("192.168.1.50")).header.rcode, RCODE.SERVFAIL)
        a.delete_client("Kid 2")
        self.assertEqual(a.clients(), [])
        with self.assertRaises(AdminError):
            a.delete_client("Kid 2")

    def test_duplicates_and_limits(self):
        a, *_ = make_admin(self.tmp)
        a.save_client({"name": "A", "ids": "10.0.0.1"})
        with self.assertRaises(AdminError):
            a.save_client({"name": "a", "ids": "10.0.0.2"})
        with mock.patch.object(admin_mod, "MAX_CLIENTS", 1), self.assertRaises(AdminError):
            a.save_client({"name": "B", "ids": "10.0.0.3"})

    def test_config_json_rules_are_listed_read_only(self):
        a, *_ = make_admin(self.tmp)
        a.cfg["clients"] = [{"name": "FromConfig", "ids": ["10.1.1.1"]}, {"name": "", "ids": ["bad"]}]
        c = a.clients()
        self.assertEqual([(x["name"], x["source"]) for x in c], [("FromConfig", "config.json")])

    def test_downtime_blocks_everything_but_os_essentials(self):
        a, m, r = make_admin(self.tmp)
        a.save_client({"name": "Kid", "ids": "192.168.1.50",
                       "schedules": [{"from": "00:00", "to": "00:00", "block": ["all"]}]})        # always active
        got = lambda n: [str(x.rdata) for x in r.resolve(DNSRecord.question(n), _Handler("192.168.1.50")).rr]  # noqa: E731
        self.assertEqual(got("example.com"), ["0.0.0.0"])
        r._forward = lambda req: req.reply()
        self.assertEqual(got("connectivitycheck.gstatic.com"), [])            # not blocked (went upstream)
        self.assertEqual([str(x.rdata) for x in r.resolve(DNSRecord.question("example.com"), _Handler("192.168.1.77")).rr], [])

    def test_service_schedule_only_blocks_that_service(self):
        a, m, r = make_admin(self.tmp)
        a.save_client({"name": "Kid", "ids": "192.168.1.50",
                       "schedules": [{"from": "00:00", "to": "00:00", "block": ["roblox"]}]})
        r._forward = lambda req: req.reply()
        got = lambda n: [str(x.rdata) for x in r.resolve(DNSRecord.question(n), _Handler("192.168.1.50")).rr]  # noqa: E731
        self.assertEqual(got("www.roblox.com"), ["0.0.0.0"])
        self.assertEqual(got("example.com"), [])

    def test_upstream_preset_and_custom(self):
        a, m, r = make_admin(self.tmp)
        a.set_upstream(preset="google")
        self.assertEqual(a.cfg["dns"]["upstream"], ["8.8.8.8", "8.8.4.4"])
        self.assertEqual([u[0] for u in r.upstreams], ["8.8.8.8", "8.8.4.4"])
        self.assertEqual(config.load_settings()["upstream"], ["8.8.8.8", "8.8.4.4"])
        for bad in (dict(preset="nope"), dict(servers=[]), dict(servers=["9.9.9.9; drop"]), dict(servers="9.9.9.9"),
                    dict(servers=["1.1.1.1"] * 7)):
            with self.assertRaises(AdminError):
                a.set_upstream(**bad)
        self.assertEqual(a.cfg["dns"]["upstream"], ["8.8.8.8", "8.8.4.4"])          # unchanged after rejects

    def test_rules_listing_and_remove_block(self):
        a, *_ = make_admin(self.tmp)
        admin_mod.ALLOWLIST_FILE.write_text("ok.example.com  # note\n\n", encoding="utf-8")
        admin_mod.CUSTOM_BLOCK_FILE.write_text("bad.example.com\nother.example.com\n", encoding="utf-8")
        self.assertEqual(a.rules(), {"allow": ["ok.example.com"], "block": ["bad.example.com", "other.example.com"]})
        a.remove_block("bad.example.com")
        self.assertEqual(a.rules()["block"], ["other.example.com"])
        with self.assertRaises(AdminError):
            a.remove_block("x;y")

    def test_update_lists_runs_once_at_a_time(self):
        a, m, r = make_admin(self.tmp)
        gate = []
        with mock.patch.object(admin_mod, "download_sources", lambda cfg: (gate.append(1), time.sleep(0.4), (3, 0))[2]):
            self.assertTrue(a.update_lists())
            self.assertFalse(a.update_lists())                 # second click while running is ignored
            self.assertTrue(a.lists()["updating"])
            for _ in range(40):
                if not a.updating:
                    break
                time.sleep(0.1)
        self.assertEqual((len(gate), a.last_update["ok"]), (1, 3))

    def test_info_does_not_advertise_a_local_trial_for_router_dns(self):
        a, *_ = make_admin(self.tmp)
        with mock.patch.object(admin_mod.pac, "lan_ip", return_value="192.168.1.10"):
            a.cfg["dns"] = dict(a.cfg["dns"], listen="127.0.0.1", port=5353)
            self.assertTrue(a.info()["dns_loopback"])
            self.assertFalse(a.info()["lan_dns"])
            a.cfg["dns"]["port"] = 53
            self.assertFalse(a.info()["lan_dns"])
            a.cfg["dns"]["listen"] = "0.0.0.0"
            self.assertTrue(a.info()["lan_dns"])
            a.cfg["dns"]["port"] = 5353
            self.assertFalse(a.info()["lan_dns"])

    def test_info(self):
        a, *_ = make_admin(self.tmp)
        with mock.patch.object(admin_mod.pac, "lan_ip", return_value="192.168.1.10"):
            i = a.info()
            self.assertEqual(i["lan_ip"], "192.168.1.10")
            self.assertEqual(i["pac_url"], "http://127.0.0.1:8081/proxy.pac")
            self.assertEqual(i["proxy"], "127.0.0.1:8080")
            self.assertTrue(i["pac_local"] and i["proxy_local"])
            a.cfg["pac"].update(host="0.0.0.0", advertise_host="proxy.example.test")
            a.cfg["proxy"]["listen_host"] = "192.168.1.10"
            i = a.info()
            self.assertEqual(i["lan_ip"], "192.168.1.10")
            self.assertEqual(i["pac_url"], "http://192.168.1.10:8081/proxy.pac")
            self.assertEqual(i["proxy"], "192.168.1.10:8080")
            self.assertFalse(i["pac_local"] or i["proxy_local"])


class HistoryTests(unittest.TestCase):
    def test_tick_accumulates_persists_and_trims(self):
        d = pathlib.Path(tempfile.mkdtemp())
        q = QueryLog()
        h = History(q, d / "h.json", keep_days=2)
        for _ in range(5):
            q.add("c", "a.com", "A", "allowed")
        q.add("c", "ads.com", "A", "blocked", "ads")
        h.tick("2026-11-27")
        q.add("c", "ads.com", "A", "blocked", "ads")
        h.tick("2026-11-27")
        h.tick("2026-11-28")
        h.tick("2026-11-29")
        self.assertEqual([x["day"] for x in h.last()], ["2026-11-28", "2026-11-29"])      # keep_days=2
        h2 = History(q, d / "h.json", keep_days=2)                                           # survives restart
        self.assertEqual([x["day"] for x in h2.last()], ["2026-11-28", "2026-11-29"])
        h3 = History(QueryLog(), d / "x.json")
        h3.tick("2026-11-27")
        QueryLog.add(h3.qlog, "c", "a", "A", "blocked", "ads")
        h3.tick("2026-11-27")
        self.assertEqual(h3.last(), [{"day": "2026-11-27", "total": 1, "blocked": 1}])

    def test_corrupt_file_is_ignored(self):
        d = pathlib.Path(tempfile.mkdtemp())
        (d / "h.json").write_text("{broken", encoding="utf-8")
        self.assertEqual(History(QueryLog(), d / "h.json").last(), [])


class DashboardControlApi(TempSettings):
    def setUp(self):
        super().setUp()
        self.port = free_port()
        cfg = load_config()
        cfg["dashboard"].update(port=self.port, host="127.0.0.1", token="")
        self.a, self.m, self.r = make_admin(self.tmp)
        self.m.cfg = cfg
        self.hist = History(self.r.qlog, self.tmp / "h.json")
        # make_handler creates its own Admin, so the probe on self.a cannot isolate these HTTP calls.
        with mock.patch.object(admin_mod, "probe_upstreams", self.a.probe):
            self.srv = dashboard.start_dashboard(cfg, self.m, self.r, self.r.qlog, self.hist)

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        super().tearDown()

    def call(self, method, path, body=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        c.request(method, path, json.dumps(body) if body is not None else None,
                  {"X-Netblock": "1", "Host": "localhost:%d" % self.port})
        r = c.getresponse()
        return r.status, json.loads(r.read())

    def test_device_roundtrip_through_http(self):
        st, d = self.call("POST", "/api/clients", {"client": {"name": "Kid", "ids": "192.168.1.50",
                                                              "blocked_services": ["roblox"], "safe_search": True,
                                                              "schedules": [{"from": "21:00", "to": "07:00"}]}})
        self.assertEqual(st, 200)
        st, d = self.call("GET", "/api/clients")
        self.assertEqual([(c["name"], c["source"]) for c in d["clients"]], [("Kid", "dashboard")])
        self.assertIn("roblox", [s["id"] for s in d["services"]])
        st, d = self.call("POST", "/api/clients", {"client": {"name": "x", "ids": "nope"}})
        self.assertEqual(st, 400)
        self.assertIn("not an IP", d["error"])
        self.assertEqual(self.call("POST", "/api/clients/delete", {"name": "Kid"})[0], 200)
        self.assertEqual(self.call("POST", "/api/clients/delete", {"name": "Kid"})[0], 400)

    def test_other_endpoints(self):
        self.assertEqual(self.call("GET", "/api/info")[1]["proxy"].rsplit(":", 1)[1], "8080")
        self.assertEqual(self.call("GET", "/api/lists")[1]["categories"][0]["id"], "ads")
        self.assertEqual(self.call("GET", "/api/rules")[1], {"allow": [], "block": []})
        st, d = self.call("GET", "/api/upstream")
        self.assertIn("encrypted", [p["id"] for p in d["presets"]])
        self.assertEqual(self.call("POST", "/api/upstream", {"preset": "quad9"})[0], 200)
        self.assertEqual(self.call("POST", "/api/upstream", {"servers": ["bad value"]})[0], 400)
        self.assertEqual(self.call("POST", "/api/safe_search", {"on": True})[0], 200)
        self.assertTrue(self.call("GET", "/api/settings")[1]["safe_search"])
        self.r.qlog.add("c", "a.com", "A", "allowed")
        self.hist.tick()
        self.assertEqual(self.call("GET", "/api/history")[1][-1]["total"], 1)

    def test_new_routes_still_need_the_custom_header(self):
        for path in ("/api/clients", "/api/lists", "/api/upstream", "/api/info", "/api/history", "/api/rules"):
            c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
            c.request("GET", path, headers={"Host": "localhost:%d" % self.port})
            self.assertEqual(c.getresponse().status, 403, path)


if __name__ == "__main__":
    unittest.main()
