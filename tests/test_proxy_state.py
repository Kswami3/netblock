"""ProxyState: the proxy process's read-only view of the dashboard's rules (allowlist, pause, devices)."""
import json
import os
import pathlib
import tempfile
import time
import unittest

import os as _os, sys as _sys  # noqa: E401
_sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  (temp NETBLOCK_USER_DIR: tests never touch the real data/user files)
from netblock.proxy_state import ProxyState


class ProxyStateTests(unittest.TestCase):
    def setUp(self):
        self.d = pathlib.Path(tempfile.mkdtemp(prefix="nb-state-"))
        self.allow = self.d / "allowlist.txt"
        self.pause = self.d / "pause_until.txt"
        self.cfg = self.d / "config.json"
        self.settings = self.d / "settings.json"
        self.st = ProxyState(self.allow, self.pause, self.cfg, self.settings, check_every=0)

    def bump(self, p):
        """Make sure the mtime visibly changes, also on coarse clocks and filesystems (never by 0 seconds)."""
        self._t = getattr(self, "_t", 0) + 5
        t = time.time() + self._t
        os.utime(p, (t, t))

    # ---- allowlist ----------------------------------------------------------------------------
    def test_missing_files_mean_no_extra_rules(self):
        self.assertFalse(self.st.paused())
        self.assertFalse(self.st.is_allowlisted("example.com"))
        self.assertFalse(self.st.client_unfiltered("192.168.1.9"))
        self.assertIsNone(self.st.passthrough_reason("example.com", "192.168.1.9"))

    def test_allowlist_matches_domain_and_subdomains_only(self):
        self.allow.write_text("# comment\nexample.com\n||tracker.example.org^\n", encoding="utf-8")
        for host in ("example.com", "www.example.com", "a.b.example.com", "tracker.example.org"):
            self.assertTrue(self.st.is_allowlisted(host), host)
        for host in ("notexample.com", "example.org", "com", "example.com.evil.test", ""):
            self.assertFalse(self.st.is_allowlisted(host), host)

    def test_allowlist_reloaded_when_file_changes(self):
        self.assertFalse(self.st.is_allowlisted("later.example.net"))
        self.allow.write_text("later.example.net\n", encoding="utf-8")
        self.bump(self.allow)
        self.assertTrue(self.st.is_allowlisted("later.example.net"))
        self.allow.write_text("", encoding="utf-8")
        self.bump(self.allow)
        self.assertFalse(self.st.is_allowlisted("later.example.net"))

    def test_not_reread_on_every_call(self):
        self.allow.write_text("one.example.net\n", encoding="utf-8")
        st = ProxyState(self.allow, self.pause, self.cfg, self.settings, check_every=3600)
        self.assertTrue(st.is_allowlisted("one.example.net"))
        self.allow.write_text("two.example.net\n", encoding="utf-8")
        self.bump(self.allow)
        self.assertTrue(st.is_allowlisted("one.example.net"))      # still the cached view
        st.refresh(force=True)
        self.assertTrue(st.is_allowlisted("two.example.net"))

    # ---- pause --------------------------------------------------------------------------------
    def test_pause_until_epoch(self):
        self.pause.write_text(str(time.time() + 600), encoding="utf-8")
        self.assertTrue(self.st.paused())
        self.assertEqual(self.st.passthrough_reason("example.com", None), "paused")
        self.pause.write_text(str(time.time() - 5), encoding="utf-8")
        self.bump(self.pause)
        self.assertFalse(self.st.paused())

    def test_garbage_pause_file_is_ignored(self):
        for junk in ("", "soon", "\x00\x01"):
            self.pause.write_text(junk, encoding="utf-8")
            self.bump(self.pause)
            self.assertFalse(self.st.paused(), repr(junk))

    # ---- per-device ---------------------------------------------------------------------------
    def test_device_with_filtering_off_is_unfiltered(self):
        self.settings.write_text(json.dumps({"clients": [
            {"name": "Debug PC", "ids": ["192.168.1.9"], "filtering": False},
            {"name": "Kids", "ids": ["192.168.1.50/31"], "blocked_services": ["roblox"]}]}), encoding="utf-8")
        self.assertTrue(self.st.client_unfiltered("192.168.1.9"))
        self.assertFalse(self.st.client_unfiltered("192.168.1.50"))     # filtered, merely has extra rules
        self.assertFalse(self.st.client_unfiltered("192.168.1.77"))
        self.assertEqual(self.st.passthrough_reason("example.com", "192.168.1.9"), "client")

    def test_device_rule_from_config_json_and_ipv4_mapped(self):
        self.cfg.write_text(json.dumps({"clients": [{"name": "x", "ids": ["10.0.0.5"], "filtering": False}]}),
                            encoding="utf-8")
        self.assertTrue(self.st.client_unfiltered("10.0.0.5"))
        self.assertTrue(self.st.client_unfiltered("::ffff:10.0.0.5"))
        self.assertFalse(self.st.client_unfiltered("not-an-ip"))

    def test_broken_json_never_raises(self):
        self.settings.write_text("{not json", encoding="utf-8")
        self.cfg.write_text("[[[", encoding="utf-8")
        self.assertFalse(self.st.client_unfiltered("192.168.1.9"))
        self.assertIsNone(self.st.passthrough_reason("example.com", "192.168.1.9"))

    def test_reason_priority(self):
        self.allow.write_text("example.com\n", encoding="utf-8")
        self.assertEqual(self.st.passthrough_reason("www.example.com"), "allowlist")
        self.pause.write_text(str(time.time() + 60), encoding="utf-8")
        self.assertEqual(self.st.passthrough_reason("www.example.com"), "paused")


if __name__ == "__main__":
    unittest.main()
