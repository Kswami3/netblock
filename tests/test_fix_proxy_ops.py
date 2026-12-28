"""Regression tests for the proxy/ops review fixes: destination safety (SSRF), real-host policy, TLS pin hardening,
unpin, TLS passthrough for dashboard rules, CSP / injection robustness (strict-dynamic, CRLF hashes, charsets,
meta tags, missing <head>), the pause file path, the CLI helpers and the install script / Docker structure."""
import asyncio
import contextlib
import html.parser
import io
import ipaddress
import json
import os
import pathlib
import re
import sys
import tempfile
import time
import types
import unittest
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ROOT))

from test_proxy_addon import AddonCase, HTML  # noqa: E402

import os as _os, sys as _sys  # noqa: E401
_sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  (temp NETBLOCK_USER_DIR: tests never touch the real data/user files)
from netblock import cli, proxy_addon  # noqa: E402
from netblock.proxy_state import ProxyState  # noqa: E402

REJ = "The client does not trust the proxy's certificate for %s:443 (tlsv1 alert unknown ca)"


# ============================================================================================ destination safety
class DestinationTests(AddonCase):
    def refused(self, url, **kw):
        f = self.flow(url, body=None, **kw)
        self.addon.request(f)
        return f.response is not None and f.response.status_code == 403

    def test_loopback_dashboard_is_not_reachable_through_the_proxy(self):
        # the attack: a LAN device asks the proxy for the loopback-only dashboard (no token needed there)
        self.assertTrue(self.refused("http://127.0.0.1:3000/api/pause", method="POST",
                                     req_headers={"X-Netblock": "1", "Host": "127.0.0.1:3000"}))
        self.assertEqual(self.addon.stats["destination_refused"], 1)

    def test_all_the_ways_to_say_localhost(self):
        for url in ("http://127.0.0.1/", "http://127.1/", "http://0x7f.1/", "http://2130706433/",
                    "http://[::1]/", "http://[::ffff:127.0.0.1]/", "http://0.0.0.0/", "http://[::]/",
                    "http://169.254.169.254/latest/meta-data/", "http://localhost/", "http://LOCALHOST:3000/",
                    "http://dash.localhost/", "http://127.255.255.254/"):
            self.assertTrue(self.refused(url), url)

    def test_normal_destinations_and_lan_devices_are_fine(self):
        for url in ("http://example.net/", "http://93.184.216.34/", "http://192.168.1.1/", "http://10.0.0.7:8080/",
                    "http://localhost.example.com/", "http://[2001:db8::1]/"):
            self.assertFalse(self.refused(url), url)

    def test_this_machines_own_addresses_are_refused(self):
        self.addon._own.add("192.168.1.10")
        self.assertTrue(self.refused("http://192.168.1.10:3000/"))
        self.assertFalse(self.refused("http://192.168.1.11:3000/"))

    def test_internal_host_still_answers(self):
        f = self.flow("http://netblock.internal/cosmetic", body=None, method="OPTIONS")
        self.addon.request(f)
        self.assertEqual(f.response.status_code, 204)

    def test_refused_even_for_bypass_allowlist_and_paused(self):
        """The check runs BEFORE the bypass / allow-list / pause passthroughs - they must not become a way in."""
        self.allow.write_text("127.0.0.1\nlocalhost\n", encoding="utf-8")
        self.pause.write_text(str(time.time() + 600), encoding="utf-8")
        self.assertTrue(self.refused("http://127.0.0.1:3000/"))
        self.assertTrue(self.refused("http://localhost:3000/"))

    def test_names_resolving_to_loopback_are_refused_from_the_cache(self):
        self.addon._resolved["rebind.example.net"] = (time.monotonic(), [ipaddress.ip_address("127.0.0.1")])
        self.assertTrue(self.refused("http://rebind.example.net/"))
        self.addon._resolved["old.example.net"] = (time.monotonic() - 3600, [ipaddress.ip_address("127.0.0.1")])
        self.assertFalse(self.refused("http://old.example.net/"))      # stale entries are ignored

    def test_server_connect_resolves_without_blocking_and_aborts(self):
        class Loop:
            def __init__(self, ips):
                self.ips = ips

            async def getaddrinfo(self, host, port, type=0):
                return [(2, 1, 6, "", (ip, port)) for ip in self.ips]

        def connect(host, ips):
            data = types.SimpleNamespace(server=types.SimpleNamespace(address=(host, 80), error=None))
            with mock.patch.object(proxy_addon.asyncio, "get_running_loop", return_value=Loop(ips)):
                asyncio.run(self.addon.server_connect(data))
            return data.server.error

        self.assertIn("refuses", connect("evil-rebind.example.net", ["127.0.0.1"]))
        self.assertIn("refuses", connect("evil2.example.net", ["93.184.216.34", "::1"]))     # ANY bad address aborts
        self.assertIsNone(connect("fine.example.net", ["93.184.216.34"]))
        self.assertIn("refuses", connect("127.0.0.1", []))                                  # literal: no lookup needed
        self.assertIsNone(connect("netblock.internal", []))

    def test_server_connect_survives_a_failing_lookup(self):
        class Loop:
            async def getaddrinfo(self, *a, **k):
                raise OSError("nxdomain")

        data = types.SimpleNamespace(server=types.SimpleNamespace(address=("nope.example.net", 80), error=None))
        with mock.patch.object(proxy_addon.asyncio, "get_running_loop", return_value=Loop()):
            asyncio.run(self.addon.server_connect(data))
        self.assertIsNone(data.server.error)

    def test_opt_out_for_tests_and_unusual_setups(self):
        self.addon.cfg["proxy"]["allow_local_destinations"] = True
        try:
            self.assertFalse(self.refused("http://127.0.0.1:3000/"))
        finally:
            del self.addon.cfg["proxy"]["allow_local_destinations"]

    def test_literal_ip_parsing(self):
        lit = proxy_addon.literal_ip
        self.assertEqual(str(lit("127.1")), "127.0.0.1")
        self.assertEqual(str(lit("[::ffff:7f00:1]")), "127.0.0.1")
        self.assertEqual(str(lit("fe80::1%eth0")), "fe80::1")
        for not_ip in ("example.com", "dead.beef", "", "1e3.example", "abc"):
            self.assertIsNone(lit(not_ip), not_ip)


# ============================================================================== policy uses the real host
class RealHostTests(AddonCase):
    def test_spoofed_host_header_cannot_pick_the_bypass_policy(self):
        # destination evil.test, Host header claims a bypassed bank: old code treated it as the bank
        f = self.flow("http://evil.test/dns-query", body=None, req_headers={
            "Host": "www.paypal.com", "Accept": "application/dns-message"})
        self.addon.request(f)
        self.assertEqual(self.addon.stats["doh_blocked"], 1)          # filtered like any other host
        g = self.flow("http://www.paypal.com/dns-query", body=None, req_headers={"Accept": "application/dns-message"})
        self.addon.request(g)
        self.assertEqual(self.addon.stats["doh_blocked"], 1)          # the genuinely bypassed host is left alone

    def test_spoofed_host_header_cannot_pick_the_allowlist_policy(self):
        self.allow.write_text("trusted.example.org\n", encoding="utf-8")
        f = self.flow("http://evil.test/", req_headers={"Host": "trusted.example.org", "Accept": "text/html"},
                      client="192.168.1.20")
        self.addon.response(f)
        self.assertTrue(self.injected(f))
        self.assertEqual(self.addon.stats["passthrough:allowlist"], 0)
        g = self.flow("http://trusted.example.org/", client="192.168.1.20")
        self.addon.response(g)
        self.assertFalse(self.injected(g))

    def test_engine_and_google_redirect_use_the_real_host(self):
        self.addon.cfg["cosmetic"]["hide_ai_summaries"] = True
        self.addon.cfg["cosmetic"]["google_web_only"] = True
        f = self.flow("http://www.google.com/search?q=x", body=None,
                      req_headers={"Sec-Fetch-Dest": "document", "Host": "evil.example"})
        self.addon.request(f)
        self.assertEqual(f.response.status_code, 302)
        self.assertTrue(f.response.headers["Location"].startswith("https://www.google.com/search?"))


# ======================================================================================== TLS pin hardening
class PinCase(AddonCase):
    def setUp(self):
        super().setUp()
        self._file = proxy_addon.AUTO_BYPASS_FILE
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="nb-pin-"))
        proxy_addon.AUTO_BYPASS_FILE = self.tmp / "auto_bypass.json"
        self.addon.pinned = {}
        self.addon.handshakes = {}
        self.addon._pin_saved = float("-inf")
        self.addon._pins_checked = float("-inf")
        self.addon._pins_sig = 0

    def tearDown(self):
        if self.addon._pin_timer is not None:
            self.addon._pin_timer.cancel()
            self.addon._pin_timer = None
        proxy_addon.AUTO_BYPASS_FILE = self._file

    def tls(self, sni, error=None, peer="192.168.1.60"):
        client = types.SimpleNamespace(sni=sni, peername=(peer, 5555), error=error)
        return types.SimpleNamespace(context=types.SimpleNamespace(client=client), conn=client)

    def trust(self, *peers):
        for p in peers:                                      # a device that really completed handshakes with our certificate
            self.addon.trust_client(p, proxy_addon.PIN_TRUST_HANDSHAKES)


class PinAbuseTests(PinCase):
    def test_one_device_repeating_itself_never_pins_quickly(self):
        self.trust("192.168.1.60")
        for _ in range(25):
            self.addon.tls_failed_client(self.tls("victim.example.org", REJ % "victim.example.org"))
        self.assertFalse(self.addon._is_pinned("victim.example.org"))

    def test_hostile_replay_cannot_switch_filtering_off_for_everybody(self):
        # a LAN host that "trusts" the CA (curl -k) and replays unknown-ca alerts for a site it wants unfiltered
        self.trust("192.168.1.99")
        for _ in range(50):
            self.addon.tls_failed_client(self.tls("news.example.org", REJ % "news.example.org", peer="192.168.1.99"))
        d = types.SimpleNamespace(client_hello=types.SimpleNamespace(sni="news.example.org"),
                                  context=types.SimpleNamespace(client=types.SimpleNamespace(peername=("192.168.1.5", 1))),
                                  ignore_connection=False)
        self.addon.tls_clienthello(d)
        self.assertFalse(d.ignore_connection)

    def test_two_distinct_devices_pin(self):
        self.trust("192.168.1.60", "192.168.1.61")
        self.addon.tls_failed_client(self.tls("app.example.org", REJ % "app.example.org"))
        self.assertFalse(self.addon._is_pinned("app.example.org"))
        self.addon.tls_failed_client(self.tls("app.example.org", REJ % "app.example.org", peer="192.168.1.61"))
        self.assertTrue(self.addon._is_pinned("app.example.org"))
        self.assertTrue(self.addon._is_pinned("cdn.app.example.org"))          # subdomains follow
        e = self.addon.pinned["app.example.org"]
        self.assertEqual(set(e["clients"]), {"192.168.1.60", "192.168.1.61"})
        self.assertTrue(e["confirmed"])

    def test_one_device_never_pins_by_default_however_long_it_waits(self):
        self.trust("192.168.1.60")
        now = [1_000_000.0]
        fake = types.SimpleNamespace(time=lambda: now[0], monotonic=time.monotonic, sleep=time.sleep)
        with mock.patch.object(proxy_addon, "time", fake):
            for step in (0, 300, 700, 5000):
                now[0] = 1_000_000.0 + step
                self.addon.trust_client("192.168.1.60", 3, now=now[0])
                self.addon.tls_failed_client(self.tls("slow.example.org", REJ % "slow.example.org"))
            self.assertFalse(self.addon._is_pinned("slow.example.org"))

    def test_single_device_homes_can_opt_in_with_pin_min_clients_1(self):
        self.addon.cfg["proxy"]["pin_min_clients"] = 1
        try:
            now = [1_000_000.0]
            fake = types.SimpleNamespace(time=lambda: now[0], monotonic=time.monotonic, sleep=time.sleep)
            with mock.patch.object(proxy_addon, "time", fake):
                for step in (0, 300, 700):
                    now[0] = 1_000_000.0 + step
                    self.addon.trust_client("192.168.1.60", 3, now=now[0])
                    self.addon.tls_failed_client(self.tls("slow.example.org", REJ % "slow.example.org"))
                    if step < 700:
                        self.assertFalse(self.addon._is_pinned("slow.example.org"), step)
                self.assertTrue(self.addon._is_pinned("slow.example.org"))
        finally:
            self.addon.cfg["proxy"].pop("pin_min_clients", None)

    def test_bad_pin_min_clients_values_fall_back_to_two(self):
        for bad in ("x", 0, -3, 99, None, 1.5e9):
            self.addon.cfg["proxy"]["pin_min_clients"] = bad
            self.assertEqual(self.addon._pin_min_clients(), proxy_addon.PIN_DISTINCT_CLIENTS, bad)
        self.addon.cfg["proxy"].pop("pin_min_clients", None)

    def test_forged_clienthello_without_real_handshakes_cannot_pin(self):
        # two attacker IPs that only claim to trust the CA: one stray handshake each is not evidence
        for p in ("192.168.1.98", "192.168.1.99"):
            self.addon.trust_client(p, proxy_addon.PIN_TRUST_HANDSHAKES - 1)
        for p in ("192.168.1.98", "192.168.1.99"):
            for _ in range(10):
                self.addon.tls_failed_client(self.tls("news.example.org", REJ % "news.example.org", peer=p))
        self.assertFalse(self.addon._is_pinned("news.example.org"))
        self.assertNotIn("news.example.org", self.addon.pinned)

    def test_trust_expires_after_ten_minutes(self):
        now = time.time()
        self.addon.trust_client("192.168.1.60", 3, now=now - proxy_addon.CLIENT_OK_WINDOW - 5)
        self.assertFalse(self.addon.client_trusted("192.168.1.60"))
        self.addon.trust_client("192.168.1.60", 3)
        self.assertTrue(self.addon.client_trusted("192.168.1.60"))

    def test_ipv6_privacy_addresses_of_one_prefix_are_one_device(self):
        a, b = "2001:db8:1:2:aaaa::1", "2001:db8:1:2:bbbb::2"
        self.assertEqual(proxy_addon.client_key(a), proxy_addon.client_key(b))
        self.assertNotEqual(proxy_addon.client_key(a), proxy_addon.client_key("2001:db8:1:3::1"))
        self.assertEqual(proxy_addon.client_key("::ffff:192.168.1.7"), "192.168.1.7")
        self.assertEqual(proxy_addon.client_key("fe80::1%eth0"), proxy_addon.client_key("fe80::2"))   # zone ignored, same /64
        self.assertEqual(proxy_addon.client_key("not-an-ip"), "not-an-ip")
        self.trust(a, b)
        for p in (a, b, a, b):
            self.addon.tls_failed_client(self.tls("v6.example.org", REJ % "v6", peer=p))
        self.assertFalse(self.addon._is_pinned("v6.example.org"))           # still ONE device
        self.assertEqual(len(self.addon.pinned["v6.example.org"]["clients"]), 1)
        self.trust("2001:db8:9:9::5")                                      # a second, different device
        self.addon.tls_failed_client(self.tls("v6.example.org", REJ % "v6", peer="2001:db8:9:9::5"))
        self.assertTrue(self.addon._is_pinned("v6.example.org"))

    def test_per_device_counters_are_capped(self):
        self.trust("192.168.1.60")
        for _ in range(proxy_addon.PIN_MAX_PER_CLIENT + 30):
            self.addon.tls_failed_client(self.tls("cap.example.org", REJ % "cap"))
        e = self.addon.pinned["cap.example.org"]
        self.assertLessEqual(e["clients"]["192.168.1.60"]["n"], proxy_addon.PIN_MAX_PER_CLIENT)
        self.assertLessEqual(e["count"], proxy_addon.PIN_MAX_PER_CLIENT * proxy_addon.PIN_MAX_CLIENTS_PER_HOST)

    def test_auto_pins_expire_after_14_days(self):
        self.assertEqual(proxy_addon.AUTO_BYPASS_DAYS, 14)
        now = time.time()
        self.addon.pinned = {"fresh.example.org": {"count": 3, "ts": now - 13 * 86400, "confirmed": True, "clients": {"a": {}, "b": {}}},
                             "stale.example.org": {"count": 3, "ts": now - 15 * 86400, "confirmed": True, "clients": {"a": {}, "b": {}}}}
        self.assertTrue(self.addon._is_pinned("fresh.example.org"))
        self.assertFalse(self.addon._is_pinned("stale.example.org"))

    def test_pins_are_published_in_the_proxy_stats(self):
        now = time.time()
        self.addon.pinned = {"a.example.org": {"count": 4, "ts": now - 60, "confirmed": True, "clients": {"x": {}, "y": {}}},
                             "old.example.org": {"count": 4, "ts": now - 20 * 86400, "confirmed": True, "clients": {"x": {}, "y": {}}},
                             "maybe.example.org": {"count": 1, "ts": now, "clients": {"x": {"n": 1}}}}
        snap = self.addon.snapshot_stats()
        self.assertEqual([p["host"] for p in snap["pins"]], ["a.example.org"])      # expired + unconfirmed are not listed
        p = snap["pins"][0]
        self.assertEqual((p["clients"], p["failures"]), (2, 4))
        self.assertAlmostEqual(p["expires"], now - 60 + 14 * 86400, delta=2)
        json.dumps(snap)                                                           # must stay JSON-serialisable

    def test_hosts_the_proxy_exists_to_filter_are_never_auto_bypassed(self):
        self.trust("192.168.1.60", "192.168.1.61")
        for host in ("www.youtube.com", "r4---sn.googlevideo.com", "i.ytimg.com", "www.google.com", "google.de"):
            for peer in ("192.168.1.60", "192.168.1.61"):
                self.addon.tls_failed_client(self.tls(host, REJ % host, peer=peer))
            self.assertFalse(self.addon._is_pinned(host), host)
        self.assertGreaterEqual(self.addon.stats["tls_pin_refused"], 10)

    def test_when_youtube_filtering_is_off_the_host_may_be_pinned(self):
        self.addon.cfg["proxy"]["youtube_ads"] = False
        try:
            self.trust("192.168.1.60", "192.168.1.61")
            for peer in ("192.168.1.60", "192.168.1.61"):
                self.addon.tls_failed_client(self.tls("www.youtube.com", REJ % "x", peer=peer))
            self.assertTrue(self.addon._is_pinned("www.youtube.com"))
        finally:
            self.addon.cfg["proxy"]["youtube_ads"] = True

    def test_bypassed_names_do_not_make_a_client_look_trusting(self):
        d = self.tls("www.paypal.com")
        self.addon.tls_established_client(d)
        self.assertNotIn("192.168.1.60", self.addon.handshakes)
        self.addon.tls_established_client(self.tls(None))
        self.assertNotIn("192.168.1.60", self.addon.handshakes)
        self.addon.tls_established_client(self.tls("news.example.org"))
        self.assertIn("192.168.1.60", self.addon.handshakes)

    def test_legacy_entries_stay_pinned_and_are_not_demoted(self):
        self.addon.pinned = {"old.example.org": {"count": 3, "ts": time.time()}}        # written by an older version
        self.assertTrue(self.addon._is_pinned("old.example.org"))
        self.trust("192.168.1.60")
        self.addon.tls_failed_client(self.tls("old.example.org", REJ % "old.example.org"))
        self.assertTrue(self.addon._is_pinned("old.example.org"))

    def test_per_host_client_bookkeeping_is_capped(self):
        for i in range(proxy_addon.PIN_MAX_CLIENTS_PER_HOST + 30):
            ip = "10.1.%d.%d" % (i // 250, i % 250 + 1)
            self.addon.trust_client(ip, proxy_addon.PIN_TRUST_HANDSHAKES)
            self.addon.tls_failed_client(self.tls("many.example.org", REJ % "many", peer=ip))
        self.assertLessEqual(len(self.addon.pinned["many.example.org"]["clients"]), proxy_addon.PIN_MAX_CLIENTS_PER_HOST)


class UnpinTests(PinCase):
    def pins_file(self, data):
        proxy_addon.AUTO_BYPASS_FILE.write_text(json.dumps(data), encoding="utf-8")

    def test_list_and_unpin_functions(self):
        now = time.time()
        self.pins_file({"a.example.org": {"count": 4, "ts": now, "confirmed": True, "clients": {"x": {}, "y": {}}},
                        "api.a.example.org": {"count": 2, "ts": now, "confirmed": True, "clients": {"x": {}}},
                        "maybe.example.org": {"count": 1, "ts": now, "clients": {"x": {"n": 1}}},
                        "legacy.example.org": {"count": 5, "ts": now - 40 * 86400}})
        pins = dict(proxy_addon.list_pins())
        self.assertEqual(set(pins), {"a.example.org", "api.a.example.org", "legacy.example.org"})   # unconfirmed hidden
        self.assertTrue(pins["a.example.org"]["active"])
        self.assertFalse(pins["legacy.example.org"]["active"])                                      # expired
        self.assertEqual(sorted(proxy_addon.unpin("A.Example.org.")), ["a.example.org", "api.a.example.org"])
        self.assertEqual(sorted(json.loads(proxy_addon.AUTO_BYPASS_FILE.read_text())), ["legacy.example.org", "maybe.example.org"])
        self.assertEqual(proxy_addon.unpin("nothing.example.org"), [])
        self.assertEqual(proxy_addon.unpin(""), [])
        self.assertEqual(list(self.tmp.glob("*.tmp")), [])                                          # atomic write cleaned up

    def test_unpin_with_no_file_is_a_noop(self):
        self.assertEqual(proxy_addon.unpin("x.example.org"), [])
        self.assertEqual(proxy_addon.list_pins(), [])

    def test_running_proxy_picks_up_an_outside_unpin(self):
        self.pins_file({"gone.example.org": {"count": 3, "ts": time.time(), "confirmed": True, "clients": {"a": {}, "b": {}}}})
        self.addon.pinned = self.addon._load_pinned()
        self.addon._pins_sig = self.addon._pin_file_sig()
        self.assertTrue(self.addon._is_pinned("gone.example.org"))
        time.sleep(0.02)
        proxy_addon.unpin("gone.example.org")                      # what `netblock unpin` does, from another process
        self.addon._pins_checked = float("-inf")
        self.assertFalse(self.addon._is_pinned("gone.example.org"))

    def test_unsaved_in_memory_pins_are_not_overwritten_by_a_reload(self):
        self.pins_file({})
        self.addon._pins_sig = 0
        self.addon.pinned = {"fresh.example.org": {"count": 2, "ts": time.time(), "confirmed": True, "clients": {}}}
        self.addon._pin_dirty = True
        self.addon._pins_checked = float("-inf")
        try:
            self.assertTrue(self.addon._is_pinned("fresh.example.org"))
        finally:
            self.addon._pin_dirty = False

    def test_cli_unpin_subcommand(self):
        self.pins_file({"p.example.org": {"count": 3, "ts": time.time(), "confirmed": True, "clients": {"a": {}, "b": {}}}})
        out = io.StringIO()
        with contextlib.redirect_stdout(out), mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("NETBLOCK_HOME", None)
            self.assertEqual(cli.main(["unpin", "--list"]), 0)
            self.assertIn("p.example.org", out.getvalue())
            self.assertEqual(cli.main(["unpin", "p.example.org"]), 0)
            self.assertEqual(cli.main(["unpin", "p.example.org"]), 1)        # already gone
            self.assertEqual(cli.main(["unpin"]), 2)
        self.assertEqual(proxy_addon.list_pins(), [])


# ============================================================================== dashboard rules in the TLS hook
class TlsPassthroughTests(AddonCase):
    def hello(self, sni, peer="192.168.1.20"):
        return types.SimpleNamespace(client_hello=types.SimpleNamespace(sni=sni),
                                     context=types.SimpleNamespace(client=types.SimpleNamespace(peername=(peer, 5555))),
                                     ignore_connection=False)

    def test_allowlisted_site_is_not_decrypted(self):
        self.allow.write_text("shop.example.org\n", encoding="utf-8")
        d = self.hello("www.shop.example.org")
        self.addon.tls_clienthello(d)
        self.assertTrue(d.ignore_connection)
        self.assertEqual(self.addon.stats["tls_passthrough:allowlist"], 1)
        d = self.hello("news.example.net")
        self.addon.tls_clienthello(d)
        self.assertFalse(d.ignore_connection)

    def test_paused_proxy_decrypts_nothing(self):
        self.pause.write_text(str(time.time() + 600), encoding="utf-8")
        d = self.hello("news.example.net")
        self.addon.tls_clienthello(d)
        self.assertTrue(d.ignore_connection)
        self.assertEqual(self.addon.stats["tls_passthrough:paused"], 1)
        self.pause.write_text("0", encoding="utf-8")
        d = self.hello("news.example.net")
        self.addon.tls_clienthello(d)
        self.assertFalse(d.ignore_connection)

    def test_unfiltered_device_is_not_decrypted(self):
        self.settings.write_text(json.dumps({"clients": [
            {"name": "Debug PC", "ids": ["192.168.1.9"], "filtering": False}]}), encoding="utf-8")
        d = self.hello("news.example.net", peer="192.168.1.9")
        self.addon.tls_clienthello(d)
        self.assertTrue(d.ignore_connection)
        self.assertEqual(self.addon.stats["tls_passthrough:client"], 1)
        d = self.hello("news.example.net", peer="192.168.1.10")
        self.addon.tls_clienthello(d)
        self.assertFalse(d.ignore_connection)

    def test_no_sni_and_missing_context_do_not_crash(self):
        d = self.hello(None)
        self.addon.tls_clienthello(d)
        self.assertFalse(d.ignore_connection)
        bare = types.SimpleNamespace(client_hello=types.SimpleNamespace(sni="news.example.net"), ignore_connection=False)
        self.addon.tls_clienthello(bare)
        self.assertFalse(bare.ignore_connection)


class PauseFileTests(unittest.TestCase):
    def test_proxy_state_follows_config_pause_file_and_its_env_override(self):
        d = pathlib.Path(tempfile.mkdtemp(prefix="nb-pause-"))
        pause = d / "elsewhere" / "pause_until.txt"
        pause.parent.mkdir()
        with mock.patch.dict(os.environ, {"NETBLOCK_PAUSE_FILE": str(pause)}):
            st = ProxyState(d / "allow.txt", None, d / "c.json", d / "s.json", check_every=0)
            self.assertFalse(st.paused())
            pause.write_text(str(time.time() + 300), encoding="utf-8")
            self.assertTrue(st.paused())                    # the dashboard's file, wherever it points
            self.assertEqual(st.passthrough_reason("x.example.org"), "paused")


# ======================================================================== CSP / injection robustness
class StrictDynamicTests(unittest.TestCase):
    H = ["'sha256-abc='"]

    def test_unsafe_inline_with_strict_dynamic_still_gets_our_hash(self):
        # CSP3: with 'strict-dynamic' browsers ignore 'unsafe-inline' (and host lists) for scripts, but hashes work
        out, _ = proxy_addon.rewrite_csp("script-src 'unsafe-inline' 'strict-dynamic' https:", self.H, ())
        self.assertIn("'sha256-abc='", out)
        self.assertIn("'strict-dynamic'", out)

    def test_plain_unsafe_inline_is_still_left_alone(self):
        out, _ = proxy_addon.rewrite_csp("script-src 'unsafe-inline' https:", self.H, ())
        self.assertNotIn("sha256", out)

    def test_strict_dynamic_with_a_nonce_reuses_the_nonce(self):
        out, nonce = proxy_addon.rewrite_csp("script-src 'nonce-xyz' 'strict-dynamic'", self.H, ())
        self.assertEqual(nonce, "xyz")
        self.assertNotIn("sha256", out)


class InjectionTextTests(AddonCase):
    PAGE_CSP = {"Content-Security-Policy": "script-src 'self'; style-src 'self'"}

    def blocks(self, text):
        return (re.findall(r"<script[^>]*data-netblock[^>]*>(.*?)</script>", text, re.S),
                re.findall(r"<style[^>]*data-netblock[^>]*>(.*?)</style>", text, re.S))

    def with_css(self, css):
        old = self.addon.css
        self.addon.css = css
        self.addCleanup(setattr, self.addon, "css", old)

    def test_crlf_is_normalised_before_hashing_and_injecting(self):
        self.with_css(".a{color:red}\r\n.b{color:blue}\r\n.c{x:y}\r.d{z:w}")
        f = self.flow("http://example.net/", resp_headers=self.PAGE_CSP)
        self.addon.response(f)
        scripts, styles = self.blocks(f.response.text)
        self.assertEqual(len(styles), 1)
        self.assertNotIn("\r", styles[0])                          # what the browser's parser will actually see
        self.assertIn(".a{color:red}\n.b{color:blue}\n.c{x:y}\n.d{z:w}", styles[0])
        csp = f.response.headers["Content-Security-Policy"]
        browser_view = styles[0].replace("\r\n", "\n").replace("\r", "\n")        # the HTML parser's normalisation
        self.assertIn(proxy_addon.csp_hash(browser_view), csp)

    def test_unnormalised_hash_would_have_mismatched(self):
        self.assertNotEqual(proxy_addon.csp_hash("a\r\nb"), proxy_addon.csp_hash("a\nb"))   # why the fix matters

    def test_non_utf8_page_gets_ascii_only_injection_with_matching_hash(self):
        self.with_css('.x[title="caf\u00e9 \U0001F600"]{display:none}')
        for charset in ("windows-1252", "iso-8859-1", "shift_jis"):
            f = self.flow("http://example.net/", body=HTML.replace(b"hi", b"h\xe9"),
                          ctype="text/html; charset=" + charset, resp_headers=self.PAGE_CSP)
            self.addon.response(f)
            raw = f.response.content
            _, styles = self.blocks(raw.decode("latin-1"))
            self.assertTrue(styles[0].isascii(), charset)                   # safe in any ASCII-compatible encoding
            self.assertIn("caf\\e9  \\1f600 ", styles[0])                     # CSS escapes (1st space ends the escape)
            self.assertIn(b"h\xe9", raw)                                    # the page's own bytes are untouched
            self.assertIn(proxy_addon.csp_hash(styles[0]), f.response.headers["Content-Security-Policy"])

    def test_utf8_page_keeps_real_characters_and_hash_of_utf8_bytes(self):
        self.with_css('.x[title="caf\u00e9"]{display:none}')
        f = self.flow("http://example.net/", ctype="text/html; charset=utf-8", resp_headers=self.PAGE_CSP)
        self.addon.response(f)
        _, styles = self.blocks(f.response.content.decode("utf-8"))
        self.assertIn("caf\u00e9", styles[0])
        self.assertIn(proxy_addon.csp_hash(styles[0]), f.response.headers["Content-Security-Policy"])

    def test_charset_from_meta_tag_and_bom_is_respected(self):
        self.with_css('.x[title="\u00e9"]{display:none}')
        meta_page = b'<html><head><meta charset="windows-1252"></head><body></body></html>'
        f = self.flow("http://example.net/", body=meta_page, ctype="text/html")          # no charset in the header
        self.addon.response(f)
        self.assertTrue(self.blocks(f.response.content.decode("latin-1"))[1][0].isascii())
        bom_page = b"\xef\xbb\xbf" + HTML
        g = self.flow("http://example.net/", body=bom_page, ctype="text/html")
        self.addon.response(g)
        self.assertIn("\u00e9", self.blocks(g.response.content.decode("utf-8"))[1][0])     # BOM => UTF-8: no escaping

    def test_utf16_pages_are_left_alone(self):
        body = HTML.decode().encode("utf-16")
        f = self.flow("http://example.net/", body=body, ctype="text/html; charset=utf-16",
                      resp_headers=self.PAGE_CSP)
        self.addon.response(f)
        self.assertEqual(f.response.content, body)
        self.assertEqual(f.response.headers["Content-Security-Policy"], self.PAGE_CSP["Content-Security-Policy"])
        self.assertEqual(self.addon.stats["skipped_charset"], 1)
        g = self.flow("http://example.net/", body=body, ctype="text/html")               # BOM only
        self.addon.response(g)
        self.assertEqual(g.response.content, body)

    def test_end_tags_are_neutralised_in_any_case(self):
        self.assertNotIn("</SCRIPT", proxy_addon.prepare_inline("a</SCRIPT>b", "script"))
        self.assertNotIn("</ScRiPt", proxy_addon.prepare_inline("a</ScRiPt>b", "script"))
        self.assertNotIn("</STYLE", proxy_addon.prepare_inline("a</STYLE>b", "style"))
        self.assertIn("<\\/script", proxy_addon.prepare_inline("</script", "script"))
        self.assertEqual(proxy_addon.prepare_inline("a</b>c", "script"), "a</b>c")          # other tags untouched

    def test_js_escape_handles_astral_characters(self):
        self.assertEqual(proxy_addon.prepare_inline("var s='\u00e9\U0001F600';", "script", True),
                         "var s='\\u00e9\\ud83d\\ude00';")


class MissingHeadTests(AddonCase):
    def inject(self, body):
        f = self.flow("http://example.net/", body=body)
        self.addon.response(f)
        return f.response.content

    def test_snippet_goes_after_the_doctype_not_before_it(self):
        out = self.inject(b"<!DOCTYPE html>\n<p>hi</p>")
        self.assertTrue(out.startswith(b"<!DOCTYPE html>"))                   # quirks mode is not triggered
        self.assertLess(out.index(b"data-netblock"), out.index(b"<p>hi</p>"))
        self.assertIn(b"\n<p>hi</p>", out)

    def test_bom_and_doctype(self):
        out = self.inject(b"\xef\xbb\xbf<!doctype html><p>x</p>")
        self.assertTrue(out.startswith(b"\xef\xbb\xbf<!doctype html>"))

    def test_no_doctype_no_head_is_prepended_after_bom(self):
        out = self.inject(b"<p>hi</p>")
        self.assertTrue(out.startswith(b"<style") or out.startswith(b"<script"))
        self.assertTrue(out.endswith(b"<p>hi</p>"))
        out = self.inject(b"\xef\xbb\xbf<p>hi</p>")
        self.assertTrue(out.startswith(b"\xef\xbb\xbf<"))
        self.assertTrue(out.endswith(b"<p>hi</p>"))

    def test_head_still_preferred(self):
        out = self.inject(b"<!doctype html><html><head><title>t</title></head><body></body></html>")
        self.assertLess(out.index(b"<head>"), out.index(b"data-netblock"))
        self.assertLess(out.index(b"data-netblock"), out.index(b"<title>"))

    def test_insert_snippet_unit(self):
        self.assertEqual(proxy_addon.insert_snippet(b"<!doctype html><b>", b"S"), b"<!doctype html>S<b>")
        self.assertEqual(proxy_addon.insert_snippet(b"<header>x</header>", b"S"), b"S<header>x</header>")


class _Collect(html.parser.HTMLParser):
    def __init__(self):
        super().__init__()
        self.metas, self.text, self._skip = [], [], 0

    def handle_starttag(self, tag, attrs):
        if tag == "meta":
            self.metas.append(dict(attrs))
        if tag in ("script", "style", "title"):
            self._skip += 1

    def handle_endtag(self, tag):
        if tag in ("script", "style", "title"):
            self._skip -= 1

    def handle_data(self, data):
        if not self._skip and data.strip():
            self.text.append(data)


class MetaCspTests(AddonCase):
    def run_page(self, head):
        page = b"<html><head>" + head + b"<title>t</title></head><body><p>b</p></body></html>"
        f = self.flow("http://example.net/", body=page)
        self.addon.response(f)
        p = _Collect()
        p.feed(f.response.text)
        return p, f

    def test_unquoted_content_value_is_kept_not_deleted(self):
        p, f = self.run_page(b"<meta http-equiv=Content-Security-Policy content=upgrade-insecure-requests>")
        self.assertEqual(len(p.metas), 1)                                 # the old regex needed quotes and DELETED it
        self.assertEqual(p.metas[0]["content"], "upgrade-insecure-requests")
        self.assertTrue(self.injected(f))

    def test_unquoted_http_equiv_with_policy_gets_hashes(self):
        p, _ = self.run_page(b"<meta http-equiv=content-security-policy content=\"script-src 'self'\">")
        self.assertIn("sha256-", p.metas[0]["content"])

    def test_greater_than_inside_a_quoted_value_does_not_garble_the_head(self):
        p, _ = self.run_page(b"<meta http-equiv=\"Content-Security-Policy\" content=\"script-src 'self'; "
                             b"report-uri /r?a>b; img-src *\">")
        self.assertEqual(p.text, ["b"])                                   # only the <p>; no stray `b; img-src *">` text
        self.assertEqual(len(p.metas), 1)
        self.assertIn("img-src *", p.metas[0]["content"])
        self.assertIn("a>b", p.metas[0]["content"])
        self.assertIn("sha256-", p.metas[0]["content"])

    def test_single_quotes_and_attribute_order_and_case(self):
        p, _ = self.run_page(b"<META CONTENT='script-src &#39;self&#39;' HTTP-EQUIV='Content-Security-Policy' />")
        self.assertEqual(len(p.metas), 1)
        self.assertIn("sha256-", p.metas[0]["content"])

    def test_other_meta_tags_are_untouched_byte_for_byte(self):
        head = b"<meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
        _, f = self.run_page(head)
        t = f.response.text
        self.assertIn('<meta charset="utf-8">', t)
        self.assertIn('<meta name="viewport" content="width=device-width, initial-scale=1">', t)
        self.assertLess(t.index('<meta charset="utf-8">'), t.index("data-netblock"))   # the snippet follows the charset meta

    def test_unparseable_meta_is_left_alone(self):
        _, f = self.run_page(b"<meta http-equiv=\"Content-Security-Policy\" content=\"script-src 'self'\"")   # never closes
        self.assertTrue(self.injected(f))


# ======================================================================================= CLI helpers
class CliHelperTests(unittest.TestCase):
    def test_find_mitmdump_prefers_the_interpreters_own_environment(self):
        d = pathlib.Path(tempfile.mkdtemp(prefix="nb-venv-"))
        name = "mitmdump.exe" if os.name == "nt" else "mitmdump"
        (d / name).write_text("", encoding="utf-8")
        self.assertEqual(cli.find_mitmdump(d, which=lambda _n: "/usr/bin/mitmdump"), str(d / name))
        empty = pathlib.Path(tempfile.mkdtemp(prefix="nb-venv-"))
        self.assertEqual(cli.find_mitmdump(empty, which=lambda _n: "/usr/bin/mitmdump"), "/usr/bin/mitmdump")
        self.assertEqual(cli.find_mitmdump(empty, which=lambda _n: None), str(empty / name))

    def test_proxy_command_uses_the_venv_mitmdump_by_default(self):
        cmd = cli.proxy_command(cli.load_config_problems()[0] or {"proxy": {"listen_host": "0.0.0.0", "listen_port": 8080}},
                                confdir="C:/conf")
        self.assertEqual(cmd[0], cli.find_mitmdump())

    def test_netblock_home(self):
        self.assertEqual(cli.home_dir({"NETBLOCK_HOME": "/srv/nb"}), pathlib.Path("/srv/nb"))
        self.assertEqual(cli.data_dir({"NETBLOCK_HOME": "/srv/nb"}), pathlib.Path("/srv/nb") / "data")
        self.assertEqual(cli.home_dir({}), cli.ROOT)
        self.assertEqual(cli.data_dir({}), cli.DATA_DIR)

    def test_doctor_warns_about_site_packages_without_home(self):
        self.assertEqual(cli.check_home({}, in_site=True).level, "warn")
        self.assertIn("NETBLOCK_HOME", cli.check_home({}, in_site=True).detail)
        self.assertEqual(cli.check_home({"NETBLOCK_HOME": "/x"}, in_site=True).level, "ok")
        self.assertEqual(cli.check_home({}, in_site=False).level, "ok")
        self.assertTrue(cli.in_site_packages("/py/lib/site-packages/netblock/cli.py"))
        self.assertFalse(cli.in_site_packages("/home/me/netblock/netblock/cli.py"))

    def test_license_exists_for_the_declared_mit_license(self):
        text = (ROOT / "LICENSE").read_text(encoding="utf-8")
        self.assertTrue(text.startswith("MIT License"))
        self.assertIn("2026 netblock contributors", text)


# ================================================================================ install script + docs
class InstallScriptTests(unittest.TestCase):
    def setUp(self):
        self.t = (ROOT / "install_tasks.ps1").read_text(encoding="utf-8")

    def test_every_icacls_call_goes_through_the_exit_code_check(self):
        # the only direct `icacls` call lives inside Invoke-Icacls, which throws on a non-zero exit code
        direct = [ln for ln in self.t.splitlines()
                  if re.match(r"^\s*(&\s*)?icacls\b", ln) and not ln.lstrip().startswith("#")]
        self.assertEqual(direct, [], direct)
        self.assertIn("& icacls @IcaclsArgs", self.t)
        self.assertIn("$LASTEXITCODE -ne 0", self.t)
        self.assertIn("throw", self.t.split("function Invoke-Icacls")[1].split("function Get-WriterIdentities")[0])

    def test_failure_rolls_back_before_any_task_is_registered(self):
        acl = self.t.split("# ---- 1. folder permissions")[1].split("# ---- 2. scheduled tasks")[0]
        self.assertIn("catch", acl)
        self.assertIn('"/reset"', acl)                                    # rollback
        self.assertIn("Install aborted BEFORE any scheduled task", acl)
        self.assertLess(self.t.index("# ---- 1. folder permissions"), self.t.index("Register-ScheduledTask"))

    def test_dev_dirs_are_not_part_of_the_lock(self):
        self.assertIn('".git"', self.t)
        self.assertIn("$devDirs", self.t)
        self.assertRegex(self.t, r"keep \$d writable for you")

    def test_remove_undoes_the_lock_and_is_optional(self):
        rm = self.t.split("# ---- uninstall")[1].split("$me = ")[0]
        self.assertIn('"/reset"', rm)
        self.assertIn("-KeepAcl", self.t)
        self.assertIn("acl-lock.json", self.t)
        self.assertIn("data\\mitm keeps its private ACL", rm)             # the CA key folder must not be reset
        self.assertNotRegex(rm, r'"/reset",\s*"/t"')                      # not recursive

    def test_project_root_is_not_writable_for_the_runtime_user(self):
        # the user text files live in data\user now (inside data\, which is granted), so there is NO grant on the
        # project root itself and no CREATOR OWNER entry any more
        self.assertNotIn("S-1-3-0", self.t)
        self.assertNotIn('@($root, "/grant:r", "*${meSid}:M")', self.t)
        user_block = self.t.split("if ($runUser) {")[1]
        self.assertIn('"*${meSid}:(OI)(CI)M"', user_block)                 # data\ and logs\ only
        self.assertIn('@("data", "logs")', user_block)
        self.assertIn('"data\\user"', self.t)                              # the folder is created
        for name in ("allowlist.txt", "custom_blocklist.txt", "rewrites.txt", "custom_filters.txt"):
            self.assertNotIn('"$root\\%s"' % name, self.t)                 # no per-file grants on root files

    def test_legacy_user_files_are_migrated_before_the_lock(self):
        self.assertIn("migrate_user_files", self.t)
        self.assertLess(self.t.index("migrate_user_files"), self.t.index('"lock the project folder"'))

    def test_script_parses(self):
        import shutil
        import subprocess
        ps = shutil.which("powershell") or shutil.which("pwsh")
        if not ps:
            self.skipTest("PowerShell not available")
        code = ("$e=$null;$t=$null;[void][System.Management.Automation.Language.Parser]::ParseFile("
                "(Resolve-Path 'install_tasks.ps1').Path,[ref]$t,[ref]$e); if ($e) { $e[0].Message; exit 1 }")
        r = subprocess.run([ps, "-NoProfile", "-NonInteractive", "-Command", code], cwd=str(ROOT),
                           capture_output=True, text=True, timeout=120)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)


class DocsTests(unittest.TestCase):
    def test_security_md_matches_the_code(self):
        t = (ROOT / "SECURITY.md").read_text(encoding="utf-8")
        self.assertNotIn("removes a page's CSP", t)
        for needle in ("sha256", "Log on as a batch job", "reboot once", "data\\user", "requirements.lock",
                       "allow_local_destinations", "netblock unpin", "/app/data/user"):
            self.assertIn(needle, t)

    def test_ci_installs_from_the_lock_file(self):
        wf = (ROOT / ".github" / "workflows" / "checks.yml").read_text(encoding="utf-8")
        self.assertIn("-r requirements.lock", wf)
        self.assertNotIn("-r requirements.txt", wf)
        for tool in ("pytest", "ruff", "pip-audit"):
            self.assertIn(tool, wf)

    def test_compose_keeps_the_user_files_in_the_shared_data_volume(self):
        c = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
        self.assertIn("/app/data/user", c)
        self.assertIn("same volume the PROXY sees", c)
        self.assertNotIn("CAVEAT - user files", c)                         # the old "lost on re-create" caveat is gone
        self.assertNotIn("./allowlist.txt:/app/allowlist.txt", c)
        self.assertEqual(c.count("netblock-data:/app/data"), 1)            # one shared block, both services merge it


if __name__ == "__main__":
    unittest.main()
