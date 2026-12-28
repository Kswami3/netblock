"""Targeted tests for core fixes, edge cases, and dashboard API enhancements."""
import http.client
import json
import pathlib
import socket
import sys
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import _isolate  # noqa: E402,F401

from netblock import admin as admin_mod
from netblock import ai as ai_mod
from netblock import config as config_mod
from netblock import dashboard as dash_mod
from netblock import devices as devices_mod
from netblock import dns_server
from netblock import lists as lists_mod
from netblock import pac as pac_mod
from netblock import querylog
from netblock import services as services_mod


class CoreFixesTests(unittest.TestCase):
    def test_ipv6_upstreams_and_local_forward(self):
        self.assertEqual(dns_server._parse_upstream("[2606:4700:4700::1111]:53"), ("2606:4700:4700::1111", 53, False))
        self.assertEqual(dns_server._parse_upstream("tls://[2606:4700:4700::1111]:853"), ("2606:4700:4700::1111", 853, True))
        self.assertTrue(admin_mod.valid_upstream("[2606:4700:4700::1111]:53"))
        self.assertTrue(admin_mod.valid_upstream("tls://[2606:4700:4700::1111]"))
        self.assertIsNone(config_mod.validate_local_forward({"domains": ["lan"], "server": "[fd00::1]:53"}))

    def test_normalize_mac_short_macos_octets(self):
        self.assertEqual(devices_mod.normalize_mac("0:1a:2b:3c:4d:5"), "00:1a:2b:3c:4d:05")
        self.assertEqual(devices_mod.normalize_mac("0a-0b-0c-0d-0e-0f"), "0a:0b:0c:0d:0e:0f")

    def test_services_client_name_punctuation_and_safe_search_bare_hosts(self):
        rule = services_mod.normalize_client({"name": "Mom's Phone (5G) & TV", "ids": ["192.168.1.50"]})
        self.assertEqual(rule["name"], "Mom's Phone (5G) & TV")
        self.assertEqual(services_mod.safe_search_target("google.com"), "forcesafesearch.google.com")
        self.assertEqual(services_mod.safe_search_target("bing.com"), "strict.bing.com")
        self.assertEqual(services_mod.safe_search_target("youtube.com"), "restrictmoderate.youtube.com")

    def test_pac_includes_home_arpa_and_local_forward_domains(self):
        pac = pac_mod.build_pac("192.168.1.10", 8080, [], local_domains=["corp.lan"])
        self.assertIn('"home.arpa"', pac)
        self.assertIn('"corp.lan"', pac)

    def test_ai_pseudonyms_mask_ipv4_with_port_and_schedule_does_not_escalate(self):
        ps = ai_mod.Pseudonyms()
        ps.alias_device({"name": "Desk", "ids": ["192.168.1.50"]})
        masked = ps.mask("Client 192.168.1.50:8080 connected")
        self.assertNotIn("192.168.1.50", masked)
        self.assertIn("Device-1:8080", masked)

        def fake_ask(_sys, _user):
            return json.dumps({
                "device": "Device-1",
                "blocked_services": [],
                "schedules": [{"days": ["mon"], "from": "21:00", "to": "07:00", "block": ["totally_unknown_svc"]}],
            })

        res = ai_mod.rule_from_text("some unusual phrasing for Desk",
                                    [{"name": "Desk", "ids": ["192.168.1.50"], "macs": []}], ask=fake_ask)
        self.assertFalse(res.get("ok"))

    def test_lists_custom_counts_and_settings_download_override(self):
        cfg = config_mod.load_config(None)
        m = lists_mod.Matcher(cfg)
        before = m.counts.get("custom", 0)
        m.block_domain("custom-ad-test.example")
        self.assertEqual(m.counts["custom"], before + 1)
        m.unblock_domain("custom-ad-test.example")
        self.assertEqual(m.counts.get("custom", 0), before)

        # download_sources honors settings.json enabling a default-off category like `nrd`
        seen = []
        with mock.patch.object(lists_mod, "load_settings", return_value={"categories": {"nrd": True}}), \
             mock.patch.object(lists_mod.fetch, "fetch", side_effect=lambda cat, url, path, *a: (seen.append((cat, path.name)), ("updated", "ok"))[1]):
            lists_mod.download_sources(cfg)
        self.assertTrue(any(cat == "nrd" for cat, _ in seen), seen)

    def test_explain_typosquat_block_mode(self):
        cfg = config_mod.load_config(None)
        cfg["detection"]["typosquat"] = "block"
        m = lists_mod.Matcher(cfg)
        res = m.explain("paypa1.com")
        self.assertEqual(res["verdict"], "blocked")
        self.assertEqual(res["category"], "typosquat")

    def test_admin_remove_block_handles_abp_hosts_and_comments(self):
        cfg = config_mod.load_config(None)
        m = lists_mod.Matcher(cfg)
        adm = admin_mod.Admin(cfg, m, mock.Mock(), querylog.QueryLog(50))
        path = lists_mod.CUSTOM_BLOCK_FILE
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            "||AdHost.Example^ # inline comment\n"
            "0.0.0.0 adhost.example\n"
            "keep.example\n",
            encoding="utf-8",
        )
        adm.remove_block("adhost.example")
        left = [ln.strip() for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual(left, ["keep.example"])


class DashboardEnhancementsTests(unittest.TestCase):
    def setUp(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        self.cfg = config_mod.load_config(None)
        self.cfg["dashboard"]["host"] = "127.0.0.1"
        self.cfg["dashboard"]["port"] = port
        self.matcher = lists_mod.Matcher(self.cfg)
        self.qlog = querylog.QueryLog(50)
        class _StubResolver:
            paused_until = 0.0
            detect_stats = {}
            events = None
            devices = None

            def rebuild_policies(self):
                pass

        self.resolver = _StubResolver()
        self.srv = dash_mod.start_dashboard(self.cfg, self.matcher, self.resolver, self.qlog, history=None)
        self.addCleanup(self.srv.server_close)
        self.addCleanup(self.srv.shutdown)
        self.port = self.srv.server_address[1]

    def _req(self, method, path, body=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        headers = {"Host": f"127.0.0.1:{self.port}", "X-Netblock": "1"}
        raw = None
        if body is not None:
            raw = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        conn.request(method, path, body=raw, headers=headers)
        resp = conn.getresponse()
        data = resp.read()
        hdrs = dict(resp.getheaders())
        conn.close()
        return resp.status, hdrs, data

    def test_ca_cer_endpoint_serves_public_cert_only(self):
        code, _, _ = self._req("GET", "/api/ca.cer")
        self.assertEqual(code, 404)
        mitm = config_mod.DATA_DIR / "mitm"
        mitm.mkdir(parents=True, exist_ok=True)
        (mitm / "mitmproxy-ca-cert.cer").write_bytes(b"FAKE-PUBLIC-CERT")
        (mitm / "mitmproxy-ca.pem").write_bytes(b"SECRET-PRIVATE-KEY")
        code, hdrs, data = self._req("GET", "/api/ca.cer")
        self.assertEqual(code, 200)
        self.assertEqual(data, b"FAKE-PUBLIC-CERT")
        self.assertIn("netblock-ca.cer", hdrs.get("Content-Disposition", ""))

    def test_pause_returns_paused_until_in_stats_and_status(self):
        code, _, data = self._req("POST", "/api/pause", {"minutes": 10})
        self.assertEqual(code, 200)
        code, _, stats_raw = self._req("GET", "/api/stats")
        stats = json.loads(stats_raw)
        self.assertTrue(stats["paused"])
        self.assertGreater(stats["paused_until"], 0)
        code, _, st_raw = self._req("GET", "/api/status")
        st = json.loads(st_raw)
        self.assertEqual(st["paused_until"], stats["paused_until"])

    def test_proxy_unpin_removes_host_from_auto_bypass(self):
        bp = config_mod.DATA_DIR / "auto_bypass.json"
        bp.parent.mkdir(parents=True, exist_ok=True)
        bp.write_text(json.dumps({"pinned.example": {"ts": 9999999999}, "other.example": {"ts": 9999999999}}), encoding="utf-8")
        code, _, data = self._req("POST", "/api/proxy/unpin", {"host": "pinned.example"})
        self.assertEqual(code, 200)
        res = json.loads(data)
        self.assertTrue(res["removed"])
        saved = json.loads(bp.read_text(encoding="utf-8"))
        self.assertNotIn("pinned.example", saved)
        self.assertIn("other.example", saved)

    def test_allow_removes_entry_from_custom_blocklist(self):
        lists_mod.CUSTOM_BLOCK_FILE.parent.mkdir(parents=True, exist_ok=True)
        lists_mod.CUSTOM_BLOCK_FILE.write_text("custom-site.example\n", encoding="utf-8")
        self.matcher.block_domain("custom-site.example")
        code, _, _ = self._req("POST", "/api/allow", {"domain": "custom-site.example"})
        self.assertEqual(code, 200)
        self.assertNotIn("custom-site.example", lists_mod.CUSTOM_BLOCK_FILE.read_text(encoding="utf-8"))
        self.assertIsNone(self.matcher.check("custom-site.example"))


if __name__ == "__main__":
    unittest.main()
