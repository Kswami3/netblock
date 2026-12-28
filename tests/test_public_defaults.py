"""Fresh install settings, checked without loading a user's configuration or starting a listener."""
import copy
import json
import unittest
from pathlib import Path

from netblock.config import DEFAULTS, _merge
from netblock.pac import setup_addresses


class PublicDefaultsTests(unittest.TestCase):
    def test_network_dns_and_local_proxy(self):
        self.assertEqual(DEFAULTS["dns"]["listen"], "0.0.0.0")
        self.assertEqual(DEFAULTS["pac"]["host"], "127.0.0.1")
        self.assertEqual(DEFAULTS["proxy"]["listen_host"], "127.0.0.1")
        self.assertEqual(DEFAULTS["dashboard"]["host"], "127.0.0.1")

    def test_page_actions_and_weekly_reports_require_opt_in(self):
        self.assertIs(DEFAULTS["proxy"]["strip_csp"], False)
        self.assertIs(DEFAULTS["cosmetic"]["auto_reject_cookies"], False)
        self.assertIs(DEFAULTS["report"]["weekly"], False)

    def test_explicit_lan_address_does_not_enable_page_actions_or_reports(self):
        host = "192.168.1.10"
        cfg = _merge(copy.deepcopy(DEFAULTS), {"pac": {"host": host}, "proxy": {"listen_host": host}})
        self.assertEqual(cfg["pac"]["host"], host)
        self.assertEqual(cfg["proxy"]["listen_host"], host)
        self.assertIs(cfg["proxy"]["strip_csp"], False)
        self.assertIs(cfg["cosmetic"]["auto_reject_cookies"], False)
        self.assertIs(cfg["report"]["weekly"], False)

    def test_distributed_defaults_match_runtime_settings(self):
        path = Path(__file__).resolve().parents[1] / "config.defaults.json"
        self.assertEqual(json.loads(path.read_text(encoding="utf-8")), json.loads(json.dumps(DEFAULTS)))

    def test_setup_displays_the_correct_listener_for_each_service(self):
        cfg = copy.deepcopy(DEFAULTS)
        ip = "192.168.1.10"
        local = setup_addresses(cfg, ip)
        self.assertEqual(local["pac_url"], "http://127.0.0.1:8081/proxy.pac")
        self.assertEqual(local["proxy"], "127.0.0.1:8080")
        self.assertTrue(local["pac_local"] and local["proxy_local"])
        cfg["proxy"]["listen_host"] = "0.0.0.0"
        mixed = setup_addresses(cfg, ip)
        self.assertTrue(mixed["pac_local"])
        self.assertFalse(mixed["proxy_local"])
        self.assertEqual(mixed["proxy"], "192.168.1.10:8080")
        cfg["pac"]["host"] = "192.168.1.11"
        lan = setup_addresses(cfg, ip)
        self.assertEqual(lan["pac_url"], "http://192.168.1.11:8081/proxy.pac")
        self.assertFalse(lan["pac_local"] or lan["proxy_local"])

    def test_no_lan_instructions_for_a_local_only_proxy(self):
        cfg = copy.deepcopy(DEFAULTS)
        cfg["pac"]["host"] = "0.0.0.0"
        ip = "192.168.1.10"
        self.assertEqual(setup_addresses(cfg, ip)["pac_url"], "http://127.0.0.1:8081/proxy.pac")
        cfg["pac"]["host"] = ip
        self.assertEqual(setup_addresses(cfg, ip)["pac_url"], "")
        cfg["proxy"]["enabled"] = False
        self.assertEqual(setup_addresses(cfg, ip)["proxy"], "")
