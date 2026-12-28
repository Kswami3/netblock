"""Regression tests for the independent review of the DNS / config side (FIXER-DNS).

Every test here fails on the code as it was at commit aac625d. No real network, no real ports (everything binds
127.0.0.1:0), nothing is written outside temp directories."""
import http.client
import http.server
import json
import os
import pathlib
import socket
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))
os.environ.setdefault("NETBLOCK_ONLINE", "0")

from dnslib import DNSRecord, QTYPE, RR, A  # noqa: E402

import os as _os, sys as _sys  # noqa: E401
_sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
import _isolate  # noqa: E402,F401  (temp NETBLOCK_USER_DIR: tests never touch the real data/user files)
from netblock import admin as admin_mod  # noqa: E402
from netblock import config, dashboard, dns_server, fetch, fsutil, lists  # noqa: E402
from netblock.admin import AdminError, upstream_problem  # noqa: E402
from netblock.config import ConfigError, load_config  # noqa: E402
from netblock.dns_server import DotPool  # noqa: E402
from test_admin import TempSettings, make_admin  # noqa: E402
from test_hardening import free_port, make_resolver  # noqa: E402
from test_wave1_dns import _DotServer, _EtagServer  # noqa: E402  (helpers only - not test cases)


def tmpdir():
    return pathlib.Path(tempfile.mkdtemp())


# ------------------------------------------------------------------------------------ 1. dashboard auth
class DashBase(TempSettings):
    token = "secret"

    def setUp(self):
        super().setUp()
        self.pause = self.tmp / "pause_until.txt"
        os.environ["NETBLOCK_PAUSE_FILE"] = str(self.pause)
        self._df = (dashboard.ALLOWLIST_FILE, dashboard.CUSTOM_BLOCK_FILE)
        dashboard.ALLOWLIST_FILE, dashboard.CUSTOM_BLOCK_FILE = self.tmp / "allow.txt", self.tmp / "block.txt"
        self.port = free_port()
        cfg = load_config(self.tmp / "absent.json")
        cfg["dashboard"].update(port=self.port, host="127.0.0.1", token=self.token)
        self.a, self.m, self.r = make_admin(self.tmp)
        self.m.reload = lambda: None
        self.m.cfg = cfg
        self.m.block = {"ads.example.com": "ads"}
        self.srv = dashboard.start_dashboard(cfg, self.m, self.r, self.r.qlog)

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        dashboard.ALLOWLIST_FILE, dashboard.CUSTOM_BLOCK_FILE = self._df
        os.environ.pop("NETBLOCK_PAUSE_FILE", None)
        super().tearDown()

    def raw(self, data):
        """Send raw bytes, return (status or None, parsed JSON body or None)."""
        s = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        buf = b""
        try:
            s.sendall(data)
            while True:
                try:
                    chunk = s.recv(65536)
                except OSError:
                    break
                if not chunk:
                    break
                buf += chunk
        finally:
            s.close()
        if not buf.startswith(b"HTTP/"):
            return None, None
        head, _, body = buf.partition(b"\r\n\r\n")
        try:
            return int(head.split(b" ", 2)[1]), json.loads(body or b"null")
        except ValueError:
            return int(head.split(b" ", 2)[1]), None

    def host(self):
        return b"Host: localhost:%d\r\n" % self.port

    def call(self, method, path, body=None, token=None, netblock="1"):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        h = {"Host": "localhost:%d" % self.port}
        if netblock:
            h["X-Netblock"] = netblock
        if token is not None:
            h["X-Netblock-Token"] = token
        c.request(method, path, json.dumps(body) if body is not None else None, h)
        r = c.getresponse()
        return r.status, json.loads(r.read())


class DashboardAuthTests(DashBase):
    def test_absolute_form_request_target_cannot_skip_the_token(self):
        st, _ = self.raw(b"GET http://localhost:%d/api/stats HTTP/1.1\r\n" % self.port + self.host() + b"\r\n")
        self.assertEqual(st, 400)                                  # was 200 for anybody who could reach the port

    def test_absolute_form_post_writes_nothing(self):
        body = b'{"domain": "evil.example.com"}'
        st, _ = self.raw(b"POST http://localhost:%d/api/allow HTTP/1.1\r\n" % self.port + self.host() +
                         b"Content-Length: %d\r\n\r\n" % len(body) + body)
        self.assertEqual(st, 400)
        self.assertFalse(dashboard.ALLOWLIST_FILE.exists())

    def test_double_slash_target_is_still_checked(self):
        st, _ = self.raw(b"GET //evil.example/api/stats HTTP/1.1\r\n" + self.host() + b"\r\n")
        self.assertIn(st, (403, 400, 404))                         # never a 200 with data

    def test_normal_requests_still_need_header_and_token(self):
        self.assertEqual(self.call("GET", "/api/stats", token="secret")[0], 200)
        self.assertEqual(self.call("GET", "/api/stats", token="wrong")[0], 401)
        self.assertEqual(self.call("GET", "/api/stats")[0], 401)
        self.assertEqual(self.call("GET", "/api/stats", token="secret", netblock="")[0], 403)

    def test_non_ascii_token_header_is_a_401_not_a_dropped_connection(self):
        st, _ = self.raw(b"GET /api/stats HTTP/1.1\r\n" + self.host() + b"X-Netblock: 1\r\n"
                         b"X-Netblock-Token: \xe9\xe9\r\n\r\n")
        self.assertEqual(st, 401)                                  # was: TypeError in compare_digest, no response


class DotenvTests(unittest.TestCase):
    def test_inline_comment_is_not_part_of_the_value(self):
        p = tmpdir() / ".env"
        p.write_text("A=abc123   # my note\nB='q # kept' # note\nC=a#b\nD=\"tok\"\nexport E = v # c\n", encoding="utf-8")
        env = config.read_dotenv(p)
        self.assertEqual(env["A"], "abc123")                       # was "abc123   # my note"
        self.assertEqual(env["B"], "q # kept")
        self.assertEqual(env["C"], "a#b")                          # '#' without leading space belongs to the value
        self.assertEqual(env["D"], "tok")
        self.assertEqual(env["E"], "v")


# ------------------------------------------------------------------------------------ 2. loops + local_forward
class UpstreamLoopTests(TempSettings):
    def test_localhost_and_odd_ipv4_forms_are_refused(self):
        self.assertIn("loop", upstream_problem("localhost", 53))
        self.assertIn("loop", upstream_problem("localhost:53", 53))
        self.assertIn("loop", upstream_problem("tls://localhost:53", 53))
        self.assertIn("unusual", upstream_problem("0x7f.1", 53))
        self.assertTrue(upstream_problem("0177.1", 53))               # all-digit spellings are rejected as invalid
        self.assertTrue(upstream_problem("2130706433", 53))
        self.assertIn("unusual", upstream_problem("0x7f000001", 53))
        self.assertIsNone(upstream_problem("localhost:5353", 53))     # a local unbound on another port is fine

    def test_a_host_name_that_resolves_to_this_machine_is_refused(self):
        with mock.patch.object(admin_mod, "own_ips", lambda: {"192.168.9.9"}), \
                mock.patch.object(admin_mod, "_resolve_host", lambda h: ["192.168.9.9"]):
            self.assertIn("loop", upstream_problem("my-pc.lan:53", 53))
            self.assertIsNone(upstream_problem("my-pc.lan:5353", 53))
        with mock.patch.object(admin_mod, "_resolve_host", lambda h: ["127.0.0.1"]):
            self.assertIn("loop", upstream_problem("alias.example:53", 53))
        with mock.patch.object(admin_mod, "_resolve_host", lambda h: []):   # lookup failure is tolerated
            self.assertIsNone(upstream_problem("alias.example:53", 53))

    def test_set_upstream_refuses_localhost_and_changes_nothing(self):
        a, m, r = make_admin(self.tmp)
        before = list(a.cfg["dns"]["upstream"])
        with self.assertRaises(AdminError) as cm:
            a.set_upstream(servers=["localhost"])
        self.assertIn("loop", str(cm.exception))
        self.assertEqual(a.cfg["dns"]["upstream"], before)

    def test_resolve_host_is_bounded_and_tolerates_failure(self):
        def hang(*a, **k):
            time.sleep(5)
        t = time.time()
        with mock.patch.object(dns_server.socket, "getaddrinfo", hang):
            self.assertEqual(dns_server.resolve_host("slow.example", timeout=0.2), [])
        self.assertLess(time.time() - t, 2)
        with mock.patch.object(dns_server.socket, "getaddrinfo", side_effect=OSError("nope")):
            self.assertEqual(dns_server.resolve_host("x.example", timeout=1), [])


class LocalForwardLoopTests(unittest.TestCase):
    def test_a_router_address_that_is_this_server_disables_local_forwarding(self):
        with self.assertLogs("netblock.dns", "ERROR") as cm:
            r = make_resolver(local_forward={"domains": ["lan"], "server": "127.0.0.1"})        # our own port 53
        self.assertIsNone(r.local_up)
        self.assertFalse(r.is_local("printer.lan"))                 # no loop: names go to the normal path
        self.assertIn("DISABLED", cm.output[0])
        with self.assertLogs("netblock.dns", "ERROR"):
            r = make_resolver(local_forward={"domains": ["lan"], "server": "localhost"})
        self.assertIsNone(r.local_up)

    def test_a_real_router_or_another_port_is_kept(self):
        r = make_resolver(local_forward={"domains": ["lan"], "server": "203.0.113.1"})
        self.assertIsNotNone(r.local_up)
        self.assertTrue(r.is_local("printer.lan"))
        r = make_resolver(local_forward={"domains": ["lan"], "server": "127.0.0.1:5353"})
        self.assertIsNotNone(r.local_up)

    def test_wildcard_only_domain_never_matches_everything(self):
        r = make_resolver(local_forward={"domains": ["*.", "*", " ", "lan"], "server": "203.0.113.1"})
        self.assertEqual(r.local_domains, ("lan",))                 # was ("", "lan"): "" matched the root zone
        self.assertFalse(r.is_local("example.com"))


class LocalForwardConfigTests(unittest.TestCase):
    def load(self, lf):
        p = tmpdir() / "c.json"
        p.write_text(json.dumps({"dns": {"local_forward": lf}}), encoding="utf-8")
        return load_config(p)

    def test_normalised_and_valid(self):
        cfg = self.load({"domains": ["*.LAN", " .home.arpa. ", "lan"], "server": " 192.168.1.1:53 "})
        self.assertEqual(cfg["dns"]["local_forward"], {"domains": ["lan", "home.arpa"], "server": "192.168.1.1:53"})
        self.load({"domains": [], "server": ""})
        self.load({"domains": ["lan"], "server": "router.lan"})
        self.load({"domains": ["lan"], "server": "tls://192.168.1.1:853"})

    def test_clearly_wrong_values_raise_a_readable_config_error(self):
        for bad, frag in [({"domains": ["*."], "server": ""}, "domains"), ({"domains": ["*"]}, "domains"),
                          ({"domains": [5]}, "domains"), ({"domains": "lan"}, "domains"),
                          ({"domains": ["a b"]}, "domains"), (5, "local_forward"), ({"server": 5}, "server"),
                          ({"server": "bad host!"}, "server"), ({"server": "192.168.1.1:99999"}, "server"),
                          ({"server": "192.168.1.1:x"}, "server")]:
            with self.assertRaises(ConfigError, msg=str(bad)) as cm:
                self.load(bad)
            self.assertIn(frag, str(cm.exception))

    def test_dns_section_must_be_an_object(self):
        p = tmpdir() / "c.json"
        p.write_text('{"dns": 5}', encoding="utf-8")
        with self.assertRaises(ConfigError):
            load_config(p)


# ------------------------------------------------------------------------------------ 3 + 6. fsutil
class FsUtilFixTests(unittest.TestCase):
    def test_unreadable_file_is_never_mistaken_for_an_empty_one(self):
        p = tmpdir() / "list.txt"
        p.write_text("keep1.example.com\nkeep2.example.com\n", encoding="utf-8")
        real = pathlib.Path.read_text

        def locked(self, *a, **k):
            if self.name == "list.txt":
                raise PermissionError("sharing violation")
            return real(self, *a, **k)
        with mock.patch.object(pathlib.Path, "read_text", locked):
            with self.assertRaises(PermissionError):
                fsutil.edit_lines(p, lambda ls: ls + ["new.example.com"])
            with self.assertRaises(PermissionError):
                fsutil.read_text(p)
        self.assertEqual(p.read_text(encoding="utf-8").split(), ["keep1.example.com", "keep2.example.com"])  # intact

    def test_transient_read_error_is_retried(self):
        p = tmpdir() / "t.txt"
        p.write_text("x\n", encoding="utf-8")
        real, n = pathlib.Path.read_text, []

        def flaky(self, *a, **k):
            if self.name == "t.txt" and len(n) < 2:
                n.append(1)
                raise PermissionError("busy")
            return real(self, *a, **k)
        with mock.patch.object(pathlib.Path, "read_text", flaky):
            self.assertEqual(fsutil.read_text(p), "x\n")
        self.assertEqual(len(n), 2)

    def test_missing_file_is_the_default(self):
        d = tmpdir()
        self.assertEqual(fsutil.read_text(d / "nope.txt"), "")
        self.assertEqual(fsutil.read_text(d / "nope.txt", default="d"), "d")

    def test_nested_file_lock_is_reentrant_and_fast(self):
        p = tmpdir() / "x"
        t = time.monotonic()
        with fsutil.file_lock(p) as outer:
            with fsutil.file_lock(p, timeout=5) as inner:          # was: waited the whole 5 s, then locked=False
                self.assertEqual(inner, outer)
                with fsutil.file_lock(p) as innermost:
                    self.assertEqual(innermost, outer)
        self.assertLess(time.monotonic() - t, 2)

    def test_edit_lines_inside_a_lock_on_the_same_file_does_not_stall(self):
        p = tmpdir() / "l.txt"
        t = time.monotonic()
        with fsutil.file_lock(p):
            fsutil.edit_lines(p, lambda ls: ls + ["a"])             # was: a 10 s stall
        self.assertLess(time.monotonic() - t, 3)
        self.assertEqual(p.read_text().split(), ["a"])

    def test_lock_is_released_after_the_outermost_exit(self):
        p = tmpdir() / "y"
        with fsutil.file_lock(p):
            with fsutil.file_lock(p):
                pass
        done = []

        def other():
            with fsutil.file_lock(p, timeout=3) as got:
                done.append(got)
        th = threading.Thread(target=other)
        th.start()
        th.join(5)
        self.assertEqual(done, [True])                               # another thread can take it now

    def test_other_threads_still_wait_for_the_outer_lock(self):
        p = tmpdir() / "z"
        order = []
        with fsutil.file_lock(p):
            def other():
                with fsutil.file_lock(p, timeout=5):
                    order.append("other")
            th = threading.Thread(target=other)
            th.start()
            time.sleep(0.3)
            order.append("main-done")
        th.join(5)
        self.assertEqual(order, ["main-done", "other"])


# ------------------------------------------------------------------------------------ 4. download races
class DownloadRaceTests(unittest.TestCase):
    def cfg(self, n=2):
        return {"categories": {"ads": {"enabled": True, "sources": ["https://a.test/%d" % i for i in range(n)]}},
                "safety": {}}

    def test_a_second_concurrent_download_is_refused_not_run_in_parallel(self):
        entered, release, calls, out = threading.Event(), threading.Event(), [], []

        def slow(cat, url, dest, counter, safety=None, **k):
            calls.append(url)
            entered.set()
            release.wait(5)
            return "updated", "x"
        with mock.patch.object(lists.fetch, "fetch", slow), mock.patch.object(lists, "_prune_cache", lambda c: None):
            t = threading.Thread(target=lambda: out.append(lists.download_sources(self.cfg())))
            t.start()
            self.assertTrue(entered.wait(5))
            second = lists.download_sources(self.cfg())
            self.assertTrue(second.busy)
            self.assertEqual(tuple(second), (0, 0))
            self.assertEqual(len(calls), 1)                         # the second call fetched nothing
            self.assertTrue(lists.download_running())
            release.set()
            t.join(10)
        self.assertFalse(lists.download_running())
        self.assertFalse(out[0].busy)
        self.assertEqual(tuple(out[0]), (2, 0))

    def test_result_still_unpacks_like_a_tuple(self):
        with mock.patch.object(lists.fetch, "fetch", lambda *a, **k: ("updated", "")), \
                mock.patch.object(lists, "_prune_cache", lambda c: None):
            ok, fail = lists.download_sources(self.cfg(3))
        self.assertEqual((ok, fail), (3, 0))

    def test_one_failing_source_never_aborts_the_rest(self):
        def fetch_(cat, url, *a, **k):
            if url.endswith("/0"):
                raise RuntimeError("boom")
            return "updated", ""
        with mock.patch.object(lists.fetch, "fetch", fetch_), mock.patch.object(lists, "_prune_cache", lambda c: None), \
                self.assertLogs("netblock.lists", "WARNING"):
            res = lists.download_sources(self.cfg(3))
        self.assertEqual(tuple(res), (2, 1))
        self.assertFalse(lists.download_running())                   # lock released after a failure too

    def test_lock_is_released_even_if_pruning_explodes(self):
        def boom(cfg):
            raise OSError("disk")
        with mock.patch.object(lists.fetch, "fetch", lambda *a, **k: ("unchanged", "")), \
                mock.patch.object(lists, "_prune_cache", boom), self.assertLogs("netblock.lists", "ERROR"):
            res = lists.download_sources(self.cfg(1))
        self.assertEqual(tuple(res), (1, 0))
        self.assertFalse(lists.download_running())

    def test_auto_updater_skips_the_reload_when_another_download_owns_it(self):
        m = types.SimpleNamespace(cfg={}, reload=mock.Mock())

        class BusyResult(tuple):                                     # independent of lists.DownloadResult on purpose
            busy = True
        stop = mock.Mock()
        stop.wait.side_effect = [False, True]                        # one round
        with mock.patch.object(lists, "download_sources", return_value=BusyResult((0, 0))) as dl:
            lists._update_loop(m, lists.UpdateSchedule(1), stop)
        dl.assert_called_once_with(m.cfg)
        m.reload.assert_not_called()                                 # was: reloaded although a download was running


class FetchStoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tmpdir()
        self._m = fetch.MANIFEST
        fetch.MANIFEST = self.tmp / "manifest.json"
        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _EtagServer)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.url = "http://127.0.0.1:%d/list" % self.srv.server_address[1]
        self.dest = self.tmp / "l.txt"

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        fetch.MANIFEST = self._m

    def go(self):
        return fetch.fetch("t", self.url, self.dest, lists.count_entries, {"allow_http": True})

    def leftovers(self):
        return [p.name for p in self.tmp.iterdir() if p.name.endswith(".tmp")]

    def test_a_windows_sharing_violation_during_replace_is_retried(self):
        real, calls = os.replace, []

        def flaky(a, b):
            calls.append(1)
            if len(calls) <= 2:
                raise PermissionError("in use by a list reload")
            return real(a, b)
        with mock.patch.object(os, "replace", flaky):
            status, _ = self.go()                                    # was: PermissionError escaped, update aborted
        self.assertEqual(status, "updated")
        self.assertIn("host0.example.com", self.dest.read_text())
        self.assertEqual(self.leftovers(), [])

    def test_a_replace_that_never_works_is_reported_not_raised(self):
        with mock.patch.object(os, "replace", side_effect=PermissionError("locked")):
            status, detail = self.go()
        self.assertEqual(status, "error")
        self.assertIn("could not store", detail)
        self.assertFalse(self.dest.exists())
        self.assertEqual(self.leftovers(), [])

    def test_temp_files_are_unique_per_call(self):
        seen = []
        real = fsutil.replace_file

        def spy(src, dst, *a, **k):
            seen.append(pathlib.Path(src).name)
            return real(src, dst, *a, **k)
        with mock.patch.object(fsutil, "replace_file", spy):
            self.go()
            self.dest.unlink()
            fetch.MANIFEST.unlink()
            self.go()
        data_tmps = [n for n in seen if n.startswith("l.txt.")]
        self.assertEqual(len(data_tmps), 2)
        self.assertEqual(len(set(data_tmps)), 2)                     # no fixed 'l.txt.tmp' two writers can share


class LoaderTests(unittest.TestCase):
    def test_a_failing_first_load_does_not_skip_the_download(self):
        calls = []

        def reload_():
            calls.append("reload")
            if calls.count("reload") == 1:
                raise RuntimeError("corrupt cache file")
        m = types.SimpleNamespace(reload=reload_, loading=True)
        with mock.patch.object(dns_server, "download_sources",
                               lambda cfg: (calls.append("download"), (2, 0))[1]), \
                self.assertLogs("netblock.dns", "ERROR"):
            dns_server._lists_in_background(m, {}, skip_download=False)
        self.assertEqual(calls, ["reload", "download", "reload"])    # was ["reload"]: nothing else ran
        self.assertFalse(m.loading)

    def test_a_failing_download_still_gets_the_final_reload(self):
        calls = []
        m = types.SimpleNamespace(reload=lambda: calls.append("reload"), loading=True)

        def boom(cfg):
            raise RuntimeError("network down")
        with mock.patch.object(dns_server, "download_sources", boom), self.assertLogs("netblock.dns", "ERROR"):
            dns_server._lists_in_background(m, {}, skip_download=False)
        self.assertEqual(calls, ["reload", "reload"])
        self.assertFalse(m.loading)

    def test_busy_download_is_handled(self):
        calls = []
        m = types.SimpleNamespace(reload=lambda: calls.append("reload"), loading=True)
        with mock.patch.object(dns_server, "download_sources", lambda cfg: lists.DownloadResult(0, 0, busy=True)):
            dns_server._lists_in_background(m, {}, skip_download=False)
        self.assertFalse(m.loading)
        self.assertEqual(calls[0], "reload")

    def test_the_window_is_logged(self):
        m = types.SimpleNamespace(reload=lambda: None, loading=True)
        with self.assertLogs("netblock.dns", "INFO") as cm:
            dns_server._lists_in_background(m, {}, skip_download=True)
        text = "\n".join(cm.output)
        self.assertIn("loading", text)
        self.assertIn("built-in rules only", text)
        self.assertIn("loaded", text)


class AdminUpdateBusyTests(TempSettings):
    def test_manual_update_while_a_download_runs_does_not_reload(self):
        a, m, r = make_admin(self.tmp)
        m.reload = mock.Mock()
        with mock.patch.object(admin_mod, "download_sources", lambda cfg: lists.DownloadResult(0, 0, busy=True)):
            self.assertTrue(a.update_lists())
            for _ in range(100):
                if not a.updating:
                    break
                time.sleep(0.05)
        self.assertTrue(a.last_update.get("busy"))
        m.reload.assert_not_called()


# ------------------------------------------------------------------------------------ 5. loading flag
class LoadingFlagTests(DashBase):
    token = ""

    def test_matcher_quick_start_is_loading_until_the_first_full_reload(self):
        d = tmpdir()
        (d / "ads.txt").write_text("tracker.example.net\n")
        (d / "c.txt").write_text("")
        (d / "a.txt").write_text("")
        cfg = load_config(d / "absent.json")
        cfg["categories"] = {"ads": {"enabled": True, "sources": ["https://x.test/l"]}}
        with mock.patch.object(lists, "cache_path", lambda c, u: d / "ads.txt"), \
                mock.patch.object(lists, "ALLOWLIST_FILE", d / "a.txt"), \
                mock.patch.object(lists, "CUSTOM_BLOCK_FILE", d / "c.txt"), \
                mock.patch.dict(os.environ, {"NETBLOCK_SETTINGS": str(d / "s.json")}):
            m = lists.Matcher(cfg, quick=True)
            self.assertTrue(m.loading)
            m.reload()
            self.assertFalse(m.loading)
            self.assertFalse(lists.Matcher(cfg).loading)             # a normal start is never "loading"

    def test_stats_and_info_expose_it(self):
        self.m.loading = True
        st, d = self.call("GET", "/api/stats")
        self.assertEqual(st, 200)
        self.assertIs(d["loading"], True)
        self.assertIs(self.call("GET", "/api/info")[1]["loading"], True)
        self.m.loading = False
        self.assertIs(self.call("GET", "/api/stats")[1]["loading"], False)


# ------------------------------------------------------------------------------------ 7. IPv6 ACL warning
class Ipv6WarningTests(unittest.TestCase):
    def test_warns_when_listening_on_v6_without_a_global_prefix_allowed(self):
        dns = load_config(tmpdir() / "x.json")["dns"]
        dns["listen6"] = "::"
        with self.assertLogs("netblock.dns", "WARNING") as cm:
            self.assertTrue(dns_server.warn_ipv6_acl(dns))
        self.assertIn("allowed_networks", cm.output[0])
        self.assertIn("REFUSED", cm.output[0])

    def test_quiet_when_a_global_prefix_is_allowed_or_v6_is_off(self):
        dns = load_config(tmpdir() / "x.json")["dns"]
        self.assertFalse(dns_server.warn_ipv6_acl(dns))              # IPv4 only: nothing to say
        dns["listen6"] = "::"
        dns["allowed_networks"] = list(dns["allowed_networks"]) + ["2001:db8:1234::/48"]
        self.assertFalse(dns_server.warn_ipv6_acl(dns))
        dns2 = {"listen": ["10.0.0.1", "::"], "allowed_networks": ["10.0.0.0/8", "::1/128", "fc00::/7"]}
        with self.assertLogs("netblock.dns", "WARNING"):
            self.assertTrue(dns_server.warn_ipv6_acl(dns2))


# ------------------------------------------------------------------------------------ 8 + 10. dashboard persistence
class DashboardPersistTests(DashBase):
    token = ""

    def test_block_that_cannot_be_saved_is_a_500_and_changes_nothing_in_memory(self):
        def boom(path, domain):
            raise PermissionError("antivirus has the file")
        with mock.patch.object(dashboard, "_append_line", boom):
            st, d = self.call("POST", "/api/block", {"domain": "new.example.org"})
        self.assertEqual(st, 500)                                    # was: no response at all
        self.assertIn("could not write", d["error"])
        self.assertIsNone(self.m.check("new.example.org"))           # memory did not run ahead of the file
        self.assertEqual(self.call("GET", "/api/stats")[0], 200)     # server still alive

    def test_allow_that_cannot_be_saved_changes_nothing_in_memory(self):
        def boom(path, domain):
            raise PermissionError("locked")
        with mock.patch.object(dashboard, "_append_line", boom):
            st, _ = self.call("POST", "/api/allow", {"domain": "ads.example.com"})
        self.assertEqual(st, 500)
        self.assertEqual(self.m.check("ads.example.com"), "ads")     # still blocked

    def test_block_persists_before_it_applies(self):
        order = []
        real_append, real_block = dashboard._append_line, self.m.block_domain
        self.m.block_domain = lambda d: (order.append("memory"), real_block(d))[1]
        dashboard._append_line = lambda p, d: (order.append("file"), real_append(p, d))[1]
        try:
            self.assertEqual(self.call("POST", "/api/block", {"domain": "new.example.org"})[0], 200)
        finally:
            dashboard._append_line = real_append
        self.assertEqual(order, ["file", "memory"])                  # was memory first

    def test_refused_broad_block_writes_nothing(self):
        st, d = self.call("POST", "/api/block", {"domain": "co.uk"})
        self.assertEqual(st, 400)
        self.assertIn("too broad", d["error"])
        self.assertFalse(dashboard.CUSTOM_BLOCK_FILE.exists())

    def test_settings_toggle_that_cannot_be_saved_is_a_500_and_changes_nothing(self):
        def boom(settings, *a, **k):
            raise PermissionError("read-only disk")
        with mock.patch.object(dashboard, "save_settings", boom):
            st, _ = self.call("POST", "/api/settings", {"service": "roblox", "on": True})
        self.assertEqual(st, 500)
        self.assertNotIn("roblox", self.m.settings["services"])      # was: already switched on in memory

    def test_settings_toggle_still_works(self):
        self.assertEqual(self.call("POST", "/api/settings", {"service": "roblox", "on": True})[0], 200)
        self.assertTrue(self.m.settings["services"]["roblox"])
        self.assertTrue(config.load_settings()["services"]["roblox"])

    def test_pause_and_resume_are_serialised(self):
        entered, release, real, out = threading.Event(), threading.Event(), dashboard._write_pause, {}

        def slow(until):
            entered.set()
            release.wait(5)
            real(until)
        with mock.patch.object(dashboard, "_write_pause", slow):
            a = threading.Thread(target=lambda: out.__setitem__("pause", self.call("POST", "/api/pause", {"minutes": 5})))
            a.start()
            self.assertTrue(entered.wait(5))
            b = threading.Thread(target=lambda: out.__setitem__("resume", self.call("POST", "/api/resume", {})))
            b.start()
            time.sleep(0.4)                                          # resume must be waiting for the pause to finish
            release.set()
            a.join(10)
            b.join(10)
        self.assertEqual((out["pause"][0], out["resume"][0]), (200, 200))
        self.assertFalse(self.pause.exists())                        # was: file re-created AFTER the resume cleared it
        self.assertEqual(self.r.paused_until, 0.0)


class AdminPersistTests(TempSettings):
    def test_device_rule_that_cannot_be_saved_leaves_live_settings_untouched(self):
        a, m, r = make_admin(self.tmp)

        def boom(settings, *a, **k):
            raise PermissionError("disk")
        with mock.patch.object(admin_mod, "save_settings", boom):
            with self.assertRaises(OSError):
                a.save_client({"name": "Kid", "ids": "192.168.1.50"})
            with self.assertRaises(OSError):
                a.set_safe_search(True)
            with self.assertRaises(OSError):
                a.set_upstream(servers=["9.9.9.9"])
        self.assertEqual(m.settings.get("clients", []), [])          # was: the rule was already in memory
        self.assertFalse(m.settings.get("safe_search"))
        self.assertNotEqual(a.cfg["dns"]["upstream"], ["9.9.9.9"])

    def test_saving_still_works_and_swaps_settings_in(self):
        a, m, r = make_admin(self.tmp)
        a.save_client({"name": "Kid", "ids": "192.168.1.50"})
        self.assertEqual([c["name"] for c in m.settings["clients"]], ["Kid"])
        self.assertEqual([c["name"] for c in config.load_settings()["clients"]], ["Kid"])
        a.delete_client("Kid")
        self.assertEqual(m.settings["clients"], [])


# ------------------------------------------------------------------------------------ 9. DotPool / servers
class _SilentDot(_DotServer):
    """First connection answers one query, then goes silent (a NAT silently dropped the flow); every later
    connection answers normally."""

    def _serve(self, raw):
        first = self.accepted == 1
        s = raw
        try:
            s = self.ctx.wrap_socket(raw, server_side=True)
            n = 0
            while True:
                hdr = dns_server._recv_exact(s, 2)
                q = DNSRecord.parse(dns_server._recv_exact(s, int.from_bytes(hdr, "big")))
                if first and n >= 1:
                    time.sleep(30)                                  # never answers
                    return
                a = q.reply()
                a.add_answer(RR(q.q.qname, QTYPE.A, rdata=A("10.9.8.7"), ttl=60))
                p = a.pack()
                s.sendall(len(p).to_bytes(2, "big") + p)
                n += 1
        except Exception:  # noqa: BLE001
            pass
        finally:
            try:
                s.close()
            except OSError:
                pass


class DotPoolFixTests(unittest.TestCase):
    def setUp(self):
        self.d = tmpdir()

    def test_silently_dead_pooled_connection_costs_the_short_timeout_not_the_full_one(self):
        srv, pool = _SilentDot(self.d), DotPool()
        pool.reuse_timeout = 0.4
        raw = DNSRecord.question("example.com").pack()
        try:
            with mock.patch.object(dns_server, "_tls_context", lambda: srv.client_ctx):
                self.assertEqual(str(DNSRecord.parse(pool.query("127.0.0.1", srv.port, raw, 4)).rr[0].rdata), "10.9.8.7")
                t = time.monotonic()
                data = pool.query("127.0.0.1", srv.port, raw, 4)     # reused connection is silent now
                took = time.monotonic() - t
            self.assertEqual(str(DNSRecord.parse(data).rr[0].rdata), "10.9.8.7")   # retried on a fresh one
            self.assertLess(took, 2.0)                                # was ~4 s (the full timeout) before the retry
            self.assertEqual(pool.opened, 2)
        finally:
            srv.close()
            pool.close_all()

    def test_fresh_connections_keep_the_full_timeout(self):
        seen = []

        class FakeSock:
            def settimeout(self, t):
                seen.append(t)

            def sendall(self, b):
                pass

            def close(self):
                pass
        pool = DotPool()
        s = FakeSock()
        pool._open = lambda host, port, timeout: s
        with mock.patch.object(dns_server, "_recv_exact", side_effect=OSError("stop")):
            with self.assertRaises(OSError):
                pool.query("h", 853, b"x" * 12, 4)
        self.assertEqual(seen, [4])                                   # a fresh connection is never shortened

    def test_set_upstreams_drops_idle_tls_connections(self):
        closed = []

        class FakeSock:
            def close(self):
                closed.append(1)
        dns_server.DOT_POOL.close_all()
        dns_server.DOT_POOL.idle[("old.example", 853)] = [(FakeSock(), time.monotonic())]
        try:
            r = make_resolver()
            r.set_upstreams(["9.9.9.9"])
            self.assertEqual(dns_server.DOT_POOL.idle, {})            # was: kept open for a server no longer used
            self.assertEqual(closed, [1])
        finally:
            dns_server.DOT_POOL.close_all()


class StartServersFixTests(unittest.TestCase):
    def test_udp_half_is_closed_when_the_tcp_half_cannot_bind(self):
        made = []

        def fake(*a, **k):
            if made:
                raise OSError("tcp port taken")
            obj = types.SimpleNamespace(server=mock.Mock())
            made.append(obj)
            return obj
        with mock.patch.object(dns_server, "DNSServer", fake):
            with self.assertRaises(OSError):
                dns_server.start_servers(make_resolver(), ["127.0.0.1"], 0)
        made[0].server.server_close.assert_called_once()             # was: left bound, never served

    def test_extra_address_failure_also_releases_its_udp_half(self):
        made = []

        def fake(*a, **k):
            if len(made) == 3:                                        # 1st address: UDP+TCP fine; 2nd: UDP ok, TCP no
                raise OSError("tcp port taken")
            obj = types.SimpleNamespace(server=mock.Mock(), start_thread=mock.Mock(), stop=mock.Mock())
            made.append(obj)
            return obj
        with mock.patch.object(dns_server, "DNSServer", fake), self.assertLogs("netblock.dns", "WARNING"):
            servers = dns_server.start_servers(make_resolver(), ["127.0.0.1", "::1"], 0)
        self.assertEqual(len(servers), 2)                             # only the first address is served
        made[2].server.server_close.assert_called_once()              # the half-started second UDP server is closed


# ------------------------------------------------------------------------------------ 10. test isolation
class TestSuiteIsolationTests(unittest.TestCase):
    def test_end_to_end_subprocess_uses_temp_pause_and_settings_files(self):
        src = (ROOT / "tests" / "test_netblock.py").read_text(encoding="utf-8")
        start = src.index("class DnsEndToEnd")
        block = src[start:src.index("def tearDownClass", start)]
        self.assertIn("NETBLOCK_PAUSE_FILE", block)                   # the server must never touch the real files
        self.assertIn("NETBLOCK_SETTINGS", block)


if __name__ == "__main__":
    unittest.main()
