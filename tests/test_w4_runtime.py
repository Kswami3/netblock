"""Wave 4: runtime hardening - startup validation, bind retry + status file, UDP loss handling, per-request PAC,
dashboard Host allow-list, NXDOMAIN tunnel detection, offline list loading, safe settings writes, shrink guard,
health-check / logging robustness, router-relay warning.   Run:  .venv\\Scripts\\python.exe -m unittest tests.test_w4_runtime
"""
import http.client
import http.server
import json
import logging
import os
import pathlib
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import uuid
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from dnslib import A, DNSRecord, QTYPE, RCODE, RR  # noqa: E402

import _isolate  # noqa: E402,F401  (temp NETBLOCK_USER_DIR / NETBLOCK_STATUS_FILE)
from netblock import config, dashboard, dns_server, fetch, healthcheck, pac, runstate  # noqa: E402
from netblock.config import load_config  # noqa: E402
from netblock.dns_server import FilterResolver  # noqa: E402
from netblock.lists import DownloadResult  # noqa: E402
from netblock.querylog import QueryLog  # noqa: E402
from test_hardening import _StubMatcher, ask, free_port  # noqa: E402
from test_w2b_dash import ApiCase  # noqa: E402


def tmpdir():
    d = pathlib.Path(tempfile.mkdtemp(prefix="nb-w4-"))
    return d


def fresh_cfg(**dns):
    cfg = load_config(tmpdir() / "absent.json")
    cfg["dns"].update(dns)
    return cfg


# =================================================================================================== 1. startup validation
class UpstreamSanitizeTests(unittest.TestCase):
    def test_bad_entries_are_dropped_and_logged(self):
        with self.assertLogs("netblock.config", "ERROR") as cm:
            out = config.sanitize_upstreams(["1.1.1.1:abc", "9.9.9.9", "", "tls://dns.quad9.net:99999"])
        self.assertEqual(out, ["9.9.9.9"])
        self.assertEqual(sum("ignoring resolver" in m for m in cm.output), 3)

    def test_nothing_usable_falls_back_to_the_defaults(self):
        with self.assertLogs("netblock.config", "ERROR"):
            out = config.sanitize_upstreams(["nonsense value", None, 5])
        self.assertEqual(out, config.DEFAULTS["dns"]["upstream"])
        with self.assertLogs("netblock.config", "ERROR"):
            self.assertEqual(config.sanitize_upstreams([], default=["8.8.8.8"]), ["8.8.8.8"])

    def test_upstream_problem(self):
        for good in ("1.1.1.1", "1.1.1.1:5353", "tls://dns.quad9.net", "2606:4700:4700::1111", "tls://9.9.9.9:853"):
            self.assertIsNone(config.upstream_problem(good), good)
        for bad in ("1.1.1.1:abc", "", "  ", None, "a b", "1.1.1.1:0", "1.1.1.1:70000", "http://x"):
            self.assertTrue(config.upstream_problem(bad), repr(bad))

    def test_resolver_construction_never_raises_on_bad_user_data(self):
        with self.assertLogs("netblock.dns", "ERROR"):
            r = FilterResolver(fresh_cfg(upstream=["1.1.1.1:abc", ""]), _StubMatcher(), QueryLog())
        self.assertEqual([u[1] for u in r.upstreams], config.DEFAULTS["dns"]["upstream"])

    def test_resolver_keeps_the_good_entries(self):
        with self.assertLogs("netblock.dns", "ERROR"):
            r = FilterResolver(fresh_cfg(upstream=["1.1.1.1:abc", "9.9.9.9"]), _StubMatcher(), QueryLog())
        self.assertEqual([u[1:] for u in r.upstreams], [("9.9.9.9", 53, False)])

    def test_set_upstreams_ignores_bad_entries(self):
        r = FilterResolver(fresh_cfg(), _StubMatcher(), QueryLog())
        with self.assertLogs("netblock.dns", "ERROR"):
            r.set_upstreams(["x:abc", "tls://9.9.9.9"])
        self.assertEqual([u[1:] for u in r.upstreams], [("9.9.9.9", 853, True)])

    def test_bad_local_forward_server_does_not_raise(self):
        cfg = fresh_cfg()
        cfg["dns"]["local_forward"] = {"domains": ["lan"], "server": "192.168.1.1:abc"}
        with self.assertLogs("netblock.dns", "ERROR"):
            r = FilterResolver(cfg, _StubMatcher(), QueryLog())
        self.assertIsNone(r.local_up)


class StartupGateTests(unittest.TestCase):
    def cfg(self):
        return load_config(tmpdir() / "absent.json")

    def test_fatal_problems_stop_the_server(self):
        c = self.cfg()
        c["dns"]["port"] = 70000
        fatal, _ = config.startup_validate(c)
        self.assertTrue(any("ports must be" in m for m in fatal), fatal)
        c = self.cfg()
        c["dashboard"]["port"] = c["dns"]["port"]
        fatal, _ = config.startup_validate(c)
        self.assertTrue(any("own port" in m for m in fatal), fatal)
        c = self.cfg()
        c["dns"]["allowed_networks"] = ["not-a-network"]
        self.assertTrue(config.startup_validate(c)[0])
        c = self.cfg()
        c["dns"]["block_mode"] = "banana"
        self.assertTrue(config.startup_validate(c)[0])

    def test_everything_else_is_only_logged(self):
        c = self.cfg()
        c["detection"]["dga"] = "banana"                      # typo in a detector mode
        c["categories"]["ads"]["sources"] = ["http://not-https.example/list"]
        fatal, other = config.startup_validate(c)
        self.assertEqual(fatal, [])
        self.assertTrue(any("detection.dga" in m for m in other))

    def test_bad_upstream_is_repaired_not_fatal(self):
        c = self.cfg()
        c["dns"]["upstream"] = ["1.1.1.1:abc"]
        with self.assertLogs("netblock.config", "ERROR"):
            fatal, _ = config.startup_validate(c)
        self.assertEqual(fatal, [])
        self.assertEqual(c["dns"]["upstream"], config.DEFAULTS["dns"]["upstream"])

    def test_empty_upstream_list_is_repaired_not_a_config_error(self):
        c = self.cfg()
        c["dns"]["upstream"] = []
        with self.assertLogs("netblock.config", "ERROR"):
            fatal, other = config.startup_validate(c)
        self.assertEqual(fatal, [])
        self.assertEqual(c["dns"]["upstream"], config.DEFAULTS["dns"]["upstream"])

    def write(self, obj):
        p = tmpdir() / "config.json"
        p.write_text(json.dumps(obj), encoding="utf-8")
        return p

    def test_load_config_or_exit_exits_2_with_one_clear_line(self):
        p = self.write({"dns": {"port": 3000}, "dashboard": {"port": 3000}})
        with mock.patch("sys.stderr") as err, self.assertRaises(SystemExit) as cm, self.assertLogs("netblock.config", "ERROR"):
            config.load_config_or_exit(p, validate=True)
        self.assertEqual(cm.exception.code, 2)
        printed = "".join(c.args[0] for c in err.write.call_args_list)
        self.assertEqual(printed.count("\n"), 1)
        self.assertIn("configuration error", printed)

    def test_load_config_or_exit_survives_a_bad_upstream(self):
        p = self.write({"dns": {"upstream": ["1.1.1.1:abc"]}})
        with self.assertLogs("netblock.config", "ERROR"):
            cfg = config.load_config_or_exit(p, validate=True)
        self.assertEqual(cfg["dns"]["upstream"], config.DEFAULTS["dns"]["upstream"])

    def test_without_validate_nothing_changes(self):
        p = self.write({"dns": {"port": 3000}, "dashboard": {"port": 3000}})
        self.assertEqual(config.load_config_or_exit(p)["dns"]["port"], 3000)


class CorruptSettingsTests(unittest.TestCase):
    def test_corrupt_file_is_ignored_and_a_copy_kept(self):
        p = tmpdir() / "settings.json"
        p.write_text('{"upstream": ["9.9.9.9"', encoding="utf-8")          # truncated JSON
        with self.assertLogs("netblock.config", "WARNING") as cm:
            st = config.load_settings(p)
        self.assertIsNone(st["upstream"])
        self.assertTrue(p.with_name("settings.json.corrupt").exists())
        self.assertIn("settings.json.corrupt", " ".join(cm.output))
        with self.assertNoLogs("netblock.config", "WARNING"):                # warned once per file state
            config.load_settings(p)

    def test_non_object_json_is_treated_as_corrupt(self):
        p = tmpdir() / "settings.json"
        p.write_text("[1, 2]", encoding="utf-8")
        with self.assertLogs("netblock.config", "WARNING"):
            self.assertEqual(config.load_settings(p)["clients"], [])
        self.assertTrue(p.with_name("settings.json.corrupt").exists())

    def test_missing_file_is_silent(self):
        with self.assertNoLogs("netblock.config", "WARNING"):
            self.assertIsNone(config.load_settings(tmpdir() / "nope.json")["upstream"])

    def test_settings_upstream_is_sanitised_with_the_config_upstream_as_default(self):
        with self.assertLogs("netblock.config", "ERROR"):
            out = config.sanitize_upstreams(["1.2.3.4:x"], "settings.json upstream", default=["9.9.9.9"])
        self.assertEqual(out, ["9.9.9.9"])


class ServerProcessTests(unittest.TestCase):
    """The real server, as a subprocess, in a throw-away NETBLOCK_HOME."""

    def run_server(self, config_obj, args, wait_port=None, timeout=25):
        home = tmpdir()
        (home / "config.json").write_text(json.dumps(config_obj), encoding="utf-8")
        env = dict(os.environ, NETBLOCK_HOME=str(home), NETBLOCK_ONLINE="0", PYTHONIOENCODING="utf-8")
        for k in ("NETBLOCK_CONFIG", "NETBLOCK_SETTINGS", "NETBLOCK_EVENTS_FILE", "NETBLOCK_DEVICES_FILE",
                  "NETBLOCK_PAUSE_FILE", "NETBLOCK_STATUS_FILE", "NETBLOCK_USER_DIR", "NETBLOCK_REPORT_DIR"):
            env.pop(k, None)
        proc = subprocess.Popen([sys.executable, "-m", "netblock.dns_server"] + args, cwd=str(ROOT), env=env,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.addCleanup(shutil.rmtree, home, True)
        if wait_port is None:
            out, err = proc.communicate(timeout=timeout)
            return proc.returncode, out, err, None
        self.addCleanup(lambda: proc.poll() is None and proc.kill())
        end = time.monotonic() + timeout
        answer = None
        while time.monotonic() < end and proc.poll() is None:
            try:
                answer = DNSRecord.parse(DNSRecord.question("connect.facebook.net").send("127.0.0.1", wait_port, timeout=1))
                break
            except Exception:  # noqa: BLE001
                time.sleep(0.3)
        proc.terminate()
        try:
            out, err = proc.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            out, err = proc.communicate()
        return proc.returncode, out, err, answer

    def test_unusable_config_exits_2_with_one_line_not_a_traceback(self):
        rc, _, err, _ = self.run_server({"dns": {"port": 3000}, "dashboard": {"port": 3000}}, ["--no-update"])
        self.assertEqual(rc, 2)
        self.assertIn("configuration error", err)
        self.assertNotIn("Traceback", err)

    def test_bad_upstream_does_not_stop_the_server(self):
        port = free_port()
        cfg = {"dns": {"listen": "127.0.0.1", "port": port, "upstream": ["1.1.1.1:abc"], "update_hours": 0},
               "dashboard": {"enabled": False}, "pac": {"enabled": False}}
        rc, _, err, answer = self.run_server(cfg, ["--no-update", "--no-dashboard"], wait_port=port)
        self.assertIsNotNone(answer, err[-800:])
        self.assertEqual([str(r.rdata) for r in answer.rr], ["0.0.0.0"])       # built-in social-tracking block
        self.assertIn("ignoring resolver", err)
        self.assertNotIn("Traceback", err)


# =================================================================================================== 2. bind retry + status
class BindRetryTests(unittest.TestCase):
    def test_retries_with_growing_backoff_until_the_port_is_free(self):
        calls, sleeps = [], []

        def fake_start(resolver, addrs, port):
            calls.append(port)
            if len(calls) < 4:
                raise OSError(10048, "address already in use")
            return ["ok"]
        with mock.patch.object(dns_server, "start_servers", fake_start), self.assertLogs("netblock.dns", "ERROR") as cm:
            out = dns_server.start_servers_with_retry(None, ["0.0.0.0"], 53, total=1000, sleep=sleeps.append,
                                                      owner=lambda p: "PID 9 (svchost.exe)")
        self.assertEqual(out, ["ok"])
        self.assertEqual(len(calls), 4)
        self.assertEqual(sleeps, sorted(sleeps))
        self.assertGreater(sleeps[-1], sleeps[0])
        self.assertIn("PID 9 (svchost.exe)", " ".join(cm.output))          # says who holds the port

    def test_gives_up_and_raises_the_last_error(self):
        with mock.patch.object(dns_server, "start_servers", side_effect=OSError(10048, "in use")), \
                self.assertLogs("netblock.dns", "ERROR") as cm, self.assertRaises(OSError):
            dns_server.start_servers_with_retry(None, ["0.0.0.0"], 53, total=0.0, sleep=lambda s: None,
                                                owner=lambda p: "")
        self.assertIn("giving up", " ".join(cm.output))

    def test_a_failing_owner_lookup_never_masks_the_bind_error(self):
        def boom(p):
            raise RuntimeError("netstat missing")
        with mock.patch.object(dns_server, "start_servers", side_effect=OSError(1, "in use")), \
                self.assertLogs("netblock.dns", "ERROR"), self.assertRaises(OSError):
            dns_server.start_servers_with_retry(None, ["0.0.0.0"], 53, total=0.0, sleep=lambda s: None, owner=boom)

    def test_port_owner_windows(self):
        netstat = ("Active Connections\n  Proto  Local Address  Foreign Address  State  PID\n"
                   "  TCP    0.0.0.0:53     0.0.0.0:0   LISTENING   4321\n"
                   "  TCP    10.0.0.5:5300  10.0.0.9:80 ESTABLISHED 77\n"
                   "  UDP    0.0.0.0:53     *:*                     4321\n")
        tasklist = '"svchost.exe","4321","Services","0","12,000 K"\n'

        def run(cmd):
            return netstat if cmd[0] == "netstat" else tasklist
        self.assertEqual(dns_server.port_owner(53, run=run, windows=True), "PID 4321 (svchost.exe)")
        self.assertEqual(dns_server.port_owner(9999, run=run, windows=True), "")

    def test_port_owner_linux(self):
        ss = 'UNCONN 0 0 0.0.0.0:53 0.0.0.0:* users:(("systemd-resolve",pid=812,fd=13))\n'
        self.assertEqual(dns_server.port_owner(53, run=lambda cmd: ss, windows=False), "PID 812 (systemd-resolve)")

    def test_port_owner_never_raises(self):
        def boom(cmd):
            raise FileNotFoundError("no netstat")
        self.assertEqual(dns_server.port_owner(53, run=boom, windows=True), "")


def hold_port():
    """A listening socket nobody else can bind (SO_EXCLUSIVEADDRUSE on Windows: plain SO_REUSEADDR would let the
    dashboard's HTTPServer bind the same port there)."""
    s = socket.socket()
    if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
        s.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
    s.bind(("127.0.0.1", 0))
    s.listen(1)
    return s, s.getsockname()[1]


class RunStateTests(unittest.TestCase):
    def setUp(self):
        self.p = tmpdir() / "run" / "status.json"

    def test_update_read_merge_reset(self):
        self.assertEqual(runstate.read(self.p), {})
        self.assertTrue(runstate.update("dns", self.p, ok=True, port=53))
        self.assertTrue(runstate.update("dashboard", self.p, ok=False, error="in use"))
        st = runstate.read(self.p)
        self.assertEqual((st["dns"]["ok"], st["dashboard"]["error"]), (True, "in use"))
        self.assertEqual(st["pid"], os.getpid())
        runstate.update("dns", self.p, error="later")
        self.assertEqual(runstate.read(self.p)["dns"]["port"], 53)           # merged, not replaced
        runstate.reset(self.p)
        self.assertEqual(runstate.read(self.p), {})

    def test_never_raises(self):
        self.p.parent.mkdir(parents=True)
        self.p.write_text("{not json", encoding="utf-8")
        self.assertEqual(runstate.read(self.p), {})
        self.assertTrue(runstate.update("dns", self.p, ok=True))              # a corrupt file is simply replaced
        bad = tmpdir() / "file"
        bad.write_text("x")
        self.assertFalse(runstate.update("dns", bad / "sub" / "s.json", ok=True))


class DashboardStatusTests(ApiCase):
    def test_a_running_dashboard_records_ok(self):
        d = runstate.read()["dashboard"]
        self.assertTrue(d["ok"])
        self.assertEqual(d["port"], self.port)

    def test_a_taken_port_is_recorded_with_the_reason_and_dns_keeps_going(self):
        held, port = hold_port()
        self.addCleanup(held.close)
        cfg = load_config()
        cfg["dashboard"].update(port=port, host="127.0.0.1", token="")
        with self.assertLogs("netblock.dashboard", "ERROR") as cm:
            self.assertIsNone(dashboard.start_dashboard(cfg, self.m, self.r, self.r.qlog))
        d = runstate.read()["dashboard"]
        self.assertFalse(d["ok"])
        self.assertIn("cannot listen", d["error"])
        self.assertIn("dashboard.port", " ".join(cm.output))

    def test_a_refused_configuration_is_recorded(self):
        cfg = load_config()
        cfg["dashboard"].update(host="192.168.1.5", token="")
        with self.assertLogs("netblock.dashboard", "ERROR"):
            self.assertIsNone(dashboard.start_dashboard(cfg, self.m, self.r, self.r.qlog))
        self.assertIn("no dashboard.token", runstate.read()["dashboard"]["error"])


class HealthcheckStatusTests(unittest.TestCase):
    cfg = {"dashboard": {"enabled": True, "port": 3000, "host": "127.0.0.1"}}

    def test_dashboard_down_per_status_file(self):
        msg = healthcheck.dashboard_problem(self.cfg, status={"dashboard": {"ok": False, "error": "port 3000 is in use"}})
        self.assertIn("port 3000 is in use", msg)

    def test_nothing_listening_is_reported_when_the_status_is_silent(self):
        def refuse(host, port):
            raise ConnectionRefusedError()
        msg = healthcheck.dashboard_problem(self.cfg, status={}, probe=refuse)
        self.assertIn("nothing is listening", msg)
        self.assertIsNone(healthcheck.dashboard_problem(self.cfg, status={}, probe=lambda h, p: None))

    def test_disabled_dashboard_is_never_a_problem(self):
        self.assertIsNone(healthcheck.dashboard_problem({"dashboard": {"enabled": False, "port": 3000}}, status={}))

    def test_dns_start_failure(self):
        self.assertIn("cannot listen", healthcheck.dns_start_problem({"dns": {"ok": False, "error": "cannot listen"}}))
        self.assertIsNone(healthcheck.dns_start_problem({"dns": {"ok": True}}))
        self.assertIsNone(healthcheck.dns_start_problem({}))


# =================================================================================================== 3. UDP loss
class FakeDns:
    """A UDP DNS server on 127.0.0.1 that ignores the first `drop` datagrams, then answers every one."""

    def __init__(self, drop=0, rcode=RCODE.NOERROR):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self.drop, self.rcode, self.seen, self.stop = drop, rcode, 0, False
        self.t = threading.Thread(target=self.loop, daemon=True)
        self.t.start()

    def loop(self):
        while not self.stop:
            try:
                data, addr = self.sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                return
            self.seen += 1
            if self.seen <= self.drop:
                continue
            q = DNSRecord.parse(data)
            r = q.reply()
            r.header.rcode = self.rcode
            if self.rcode == RCODE.NOERROR:
                r.add_answer(RR(q.q.qname, QTYPE.A, rdata=A("93.184.216.34"), ttl=60))
            self.sock.sendto(r.pack(), addr)

    def close(self):
        self.stop = True
        self.t.join(1)
        self.sock.close()


class UdpLossTests(unittest.TestCase):
    def srv(self, **kw):
        s = FakeDns(**kw)
        self.addCleanup(s.close)
        return s

    def test_a_lost_first_packet_is_recovered_by_the_hedged_resend(self):
        s = self.srv(drop=1)
        raw = DNSRecord.question("example.com").pack()
        t = time.monotonic()
        data = dns_server._udp(raw, "127.0.0.1", s.port, 3.0, hedge=0.2)
        self.assertEqual(DNSRecord.parse(data).header.rcode, RCODE.NOERROR)
        self.assertLess(time.monotonic() - t, 1.5)
        self.assertEqual(s.seen, 2)

    def test_without_the_hedge_the_old_behaviour_times_out(self):
        s = self.srv(drop=1)
        with self.assertRaises(socket.timeout):
            dns_server._udp(DNSRecord.question("example.com").pack(), "127.0.0.1", s.port, 0.5)

    def test_a_whole_lost_attempt_is_retried_once_on_a_fresh_socket(self):
        s = self.srv(drop=2)                         # the first attempt's send + its hedged resend are both lost
        with mock.patch.object(dns_server, "UDP_HEDGE", 0.15), mock.patch.object(dns_server, "UDP_RETRY_BACKOFF", 0.05):
            data = dns_server._udp_with_retry(DNSRecord.question("example.com").pack(), "127.0.0.1", s.port, timeout=0.5)
        self.assertEqual(DNSRecord.parse(data).header.rcode, RCODE.NOERROR)
        self.assertEqual(s.seen, 3)

    def test_a_dead_server_fails_after_exactly_one_retry(self):
        s = self.srv(drop=10 ** 6)
        with mock.patch.object(dns_server, "UDP_HEDGE", 0.1), mock.patch.object(dns_server, "UDP_RETRY_BACKOFF", 0.05), \
                self.assertRaises(socket.timeout):
            dns_server._udp_with_retry(DNSRecord.question("example.com").pack(), "127.0.0.1", s.port, timeout=0.3)
        self.assertEqual(s.seen, 4)                  # (send + hedge) x (attempt + one retry)

    def test_resolver_answers_instead_of_servfail_when_one_packet_is_lost(self):
        s = self.srv(drop=1)
        cfg = fresh_cfg(upstream=["127.0.0.1:%d" % s.port], upstream_mode="failover", cache=False)
        r = FilterResolver(cfg, _StubMatcher(), QueryLog())
        with mock.patch.object(dns_server, "UDP_HEDGE", 0.2):
            out, _ = ask(r, "example.com")
        self.assertEqual(out.header.rcode, RCODE.NOERROR)
        self.assertEqual([str(x.rdata) for x in out.rr], ["93.184.216.34"])


# =================================================================================================== 4. PAC
class PacPerRequestTests(unittest.TestCase):
    def cfg(self, advertise=""):
        c = load_config(tmpdir() / "absent.json")
        c["pac"].update(host="127.0.0.1", port=free_port(), advertise_host=advertise)
        return c

    def test_loopback_address_is_never_served_as_a_pac(self):
        src = pac.PacSource(self.cfg(), lan=lambda: "127.0.0.1")
        status, text = src.get()
        self.assertEqual(status, 503)
        self.assertNotIn("FindProxyForURL", text)

    def test_the_address_is_followed_not_frozen_at_start(self):
        now = [1000.0]
        lan = ["127.0.0.1"]
        src = pac.PacSource(self.cfg(), lan=lambda: lan[0], clock=lambda: now[0])
        self.assertEqual(src.get()[0], 503)
        lan[0] = "192.168.1.9"                       # the network came up / DHCP changed the address
        self.assertEqual(src.get()[0], 503)          # still cached for a moment
        now[0] += pac.PAC_CACHE_SECONDS + 1
        status, text = src.get()
        self.assertEqual(status, 200)
        self.assertIn("PROXY 192.168.1.9:8080; DIRECT", text)

    def test_advertise_host_wins_and_is_always_ok(self):
        src = pac.PacSource(self.cfg(advertise="pc.home"), lan=lambda: "127.0.0.1")
        status, text = src.get()
        self.assertEqual(status, 200)
        self.assertIn("pc.home:8080", text)

    def test_server_answers_503_then_200(self):
        lan = ["127.0.0.1"]
        c = self.cfg()
        c["proxy"]["listen_host"] = "192.168.1.9"    # not on loopback: this machine then gets the LAN address as well
        srv = pac.start_pac_server(c, lan=lambda: lan[0])
        self.addCleanup(srv.server_close)            # (cleanups run last-in-first-out: shutdown first, then close)
        self.addCleanup(srv.shutdown)

        def get():
            conn = http.client.HTTPConnection("127.0.0.1", c["pac"]["port"], timeout=5)
            conn.request("GET", "/proxy.pac")
            r = conn.getresponse()
            return r.status, r.getheader("Content-Type"), r.getheader("Cache-Control"), r.read()
        st, ct, cc, body = get()
        self.assertEqual(st, 503)
        self.assertTrue(ct.startswith("text/plain"))
        self.assertEqual(cc, "no-store")
        lan[0] = "192.168.1.9"
        srv.pac_source._at = None                    # (instead of waiting 30 s)
        st, ct, cc, body = get()
        self.assertEqual((st, ct), (200, "application/x-ns-proxy-autoconfig"))
        self.assertIn(b"192.168.1.9:8080", body)


# =================================================================================================== 5. dashboard Host allow-list
class AllowedHostsTests(unittest.TestCase):
    def cfg(self, host="127.0.0.1", port=3000, extra=()):
        c = load_config(tmpdir() / "absent.json")
        c["dashboard"].update(host=host, port=port, allowed_hosts=list(extra), token="x")
        return c

    def test_loopback_dashboard_allows_only_local_names_and_the_extras(self):
        h = dashboard.allowed_host_values(self.cfg(extra=["nas.home"]), lan=lambda: ["192.168.1.5"])
        self.assertEqual(h, {"localhost:3000", "127.0.0.1:3000", "[::1]:3000", "nas.home:3000"})

    def test_lan_dashboard_also_answers_to_this_pcs_own_addresses(self):
        h = dashboard.allowed_host_values(self.cfg(host="0.0.0.0"), lan=lambda: ["192.168.1.5", "PC-One", "fe80::1"])
        self.assertIn("192.168.1.5:3000", h)
        self.assertIn("pc-one:3000", h)
        self.assertIn("[fe80::1]:3000", h)
        self.assertNotIn("evil.example:3000", h)

    def test_port_80_accepts_bare_hosts(self):
        h = dashboard.allowed_host_values(self.cfg(port=80, extra=["nas.home"]))
        self.assertIn("nas.home", h)
        self.assertIn("localhost", h)

    def test_lan_host_names_excludes_loopback_and_never_raises(self):
        names = dashboard.lan_host_names()
        self.assertFalse(any(n.startswith("127.") or n == "[::1]" or n == "localhost" for n in names), names)
        with mock.patch.object(dashboard.socket, "gethostname", side_effect=OSError("no")):
            self.assertIsInstance(dashboard.lan_host_names(), set)

    def test_defaults_and_validation(self):
        self.assertEqual(config.DEFAULTS["dashboard"]["allowed_hosts"], [])
        self.assertEqual(config.unknown_keys({"dashboard": {"allowed_hosts": ["x"]}}), [])
        c = self.cfg()
        c["dashboard"]["allowed_hosts"] = "nas.home"
        self.assertTrue(any("allowed_hosts" in m for lvl, m in config.validate_config(c) if lvl == "error"))
        c["dashboard"]["allowed_hosts"] = ["nas.home", "192.168.1.5", "bad host!"]
        probs = config.validate_config(c)
        self.assertEqual([m for lvl, m in probs if "allowed_hosts" in m and lvl == "error"], [])
        self.assertTrue(any("bad host!" in m for lvl, m in probs if lvl == "warning"))


class AllowedHostsServerTests(ApiCase):
    def test_extra_host_header_is_accepted_and_others_are_not(self):
        # ApiCase's dashboard config has no extras: the existing 421 rule still holds
        st, _ = self.call("GET", "/api/stats", headers={"Host": "evil.example:%d" % self.port})
        self.assertEqual(st, 421)
        st, _ = self.call("GET", "/api/stats")
        self.assertEqual(st, 200)


# =================================================================================================== 6. tunnel + NXDOMAIN
class TunnelNxdomainTests(unittest.TestCase):
    def resolver(self, mode="log"):
        cfg = fresh_cfg()
        cfg["detection"]["tunnel"] = mode
        return FilterResolver(cfg, _StubMatcher(), QueryLog())

    @staticmethod
    def answer(name, rcode):
        r = DNSRecord.question(name).reply()
        r.header.rcode = rcode
        return r

    def burst(self, r, rcode, n=70, suffix="exfil-c2.example"):
        policy = r.policies.for_client("192.168.1.5")
        res = []
        for _ in range(n):
            name = "%s.%s" % (uuid.uuid4().hex + uuid.uuid4().hex[:8], suffix)       # 40 hex characters
            res.append(r._answer_checks("192.168.1.5", name, "A", self.answer(name, rcode), policy))
        return res

    def test_an_nxdomain_exfiltration_burst_is_flagged(self):
        r = self.resolver()
        self.burst(r, RCODE.NXDOMAIN)
        self.assertGreater(r.detect_stats["tunnel_logged"], 0)

    def test_nodata_answers_are_seen_too(self):
        r = self.resolver()
        self.burst(r, RCODE.NOERROR)                                                # NOERROR without records = NODATA
        self.assertGreater(r.detect_stats["tunnel_logged"], 0)

    def test_block_mode_blocks_the_burst(self):
        r = self.resolver("block")
        res = self.burst(r, RCODE.NXDOMAIN)
        self.assertIn("tunnel", res)

    def test_readable_nxdomain_traffic_is_not_a_tunnel(self):
        r = self.resolver()
        policy = r.policies.for_client("192.168.1.5")
        words = ("apple banana cherry orange lemon grape melon peach plum mango pear fig kiwi lime date nectarine "
                 "papaya guava apricot coconut quince raspberry strawberry blueberry blackberry cranberry pumpkin "
                 "tomato potato carrot onion garlic pepper celery cabbage lettuce spinach radish turnip beetroot "
                 "cucumber zucchini broccoli cauliflower mushroom asparagus").split()
        for w in words:
            name = "%s.example.com" % w
            r._answer_checks("192.168.1.5", name, "A", self.answer(name, RCODE.NXDOMAIN), policy)
        self.assertEqual(r.detect_stats["tunnel_logged"], 0)

    def test_servfail_is_ignored_and_dga_still_needs_a_real_answer(self):
        r = self.resolver()
        self.assertIsNone(r._answer_checks("192.168.1.5", "a.example.com", "A", self.answer("a.example.com", RCODE.SERVFAIL),
                                           r.policies.for_client("192.168.1.5")))
        self.assertEqual(r.detect_stats["tunnel_logged"], 0)
        r.det["dga"] = "block"                       # an NXDOMAIN for a DGA-looking name must NOT be turned into a block
        name = "xkqzvbnmwtrplgh.com"
        self.assertIsNone(r._answer_checks("192.168.1.5", name, "A", self.answer(name, RCODE.NXDOMAIN),
                                           r.policies.for_client("192.168.1.5")))

    def test_end_to_end_through_resolve_with_a_real_upstream_answering_nxdomain(self):
        s = FakeDns(rcode=RCODE.NXDOMAIN)
        self.addCleanup(s.close)
        cfg = fresh_cfg(upstream=["127.0.0.1:%d" % s.port], upstream_mode="failover", cache=False)
        r = FilterResolver(cfg, _StubMatcher(), QueryLog())
        for _ in range(60):
            ask(r, "%s.exfil-c2.example" % (uuid.uuid4().hex + uuid.uuid4().hex[:8]))
        self.assertGreater(r.detect_stats["tunnel_logged"], 0)


# =================================================================================================== 7. offline list loading
class _LoaderMatcher:
    def __init__(self):
        self.loading, self.lists_offline, self.reloads, self.block = True, False, 0, {}

    def reload(self):
        self.reloads += 1


class OfflineLoaderTests(unittest.TestCase):
    def run_loader(self, results, delays=(60, 120, 300), **kw):
        m, sleeps, it = _LoaderMatcher(), [], iter(results)

        def fake_download(cfg):
            r = next(it)
            if isinstance(r, Exception):
                raise r
            return r
        with mock.patch.object(dns_server, "download_sources", fake_download), self.assertLogs("netblock.dns"):
            dns_server._lists_in_background(m, {}, False, sleep=sleeps.append, delays=delays)
        return m, sleeps

    def test_retries_with_backoff_until_the_first_success(self):
        m, sleeps = self.run_loader([DownloadResult(0, 3), DownloadResult(0, 3), DownloadResult(10, 0)])
        self.assertEqual(sleeps, [60, 120])
        self.assertFalse(m.lists_offline)
        self.assertFalse(m.loading)
        self.assertGreaterEqual(m.reloads, 3)

    def test_the_last_delay_repeats(self):
        _, sleeps = self.run_loader([DownloadResult(0, 1)] * 4 + [DownloadResult(1, 0)], delays=(1, 2))
        self.assertEqual(sleeps, [1, 2, 2, 2])

    def test_offline_is_flagged_while_retrying(self):
        flags = []
        m, it = _LoaderMatcher(), iter([DownloadResult(0, 2), DownloadResult(4, 0)])
        with mock.patch.object(dns_server, "download_sources", lambda cfg: next(it)), self.assertLogs("netblock.dns") as cm:
            dns_server._lists_in_background(m, {}, False, sleep=lambda s: flags.append(m.lists_offline), delays=(5,))
        self.assertEqual(flags, [True])
        self.assertTrue(any("could not be downloaded" in line and "cached/built-in" in line for line in cm.output))

    def test_a_partial_success_returns_to_the_normal_schedule(self):
        _, sleeps = self.run_loader([DownloadResult(5, 2)])
        self.assertEqual(sleeps, [])

    def test_a_busy_download_or_a_crash_is_not_treated_as_offline(self):
        _, sleeps = self.run_loader([DownloadResult(0, 0, busy=True)])
        self.assertEqual(sleeps, [])
        _, sleeps = self.run_loader([RuntimeError("bug")])
        self.assertEqual(sleeps, [])

    def test_no_download_when_skipped(self):
        m = _LoaderMatcher()
        with mock.patch.object(dns_server, "download_sources", side_effect=AssertionError("must not download")), \
                self.assertLogs("netblock.dns"):
            dns_server._lists_in_background(m, {}, True, sleep=lambda s: None)
        self.assertFalse(m.loading)


# =================================================================================================== fetch: deadline + shrink guard
class _DripHandler(http.server.BaseHTTPRequestHandler):
    routes = {}

    def do_GET(self):
        kind, payload = self.routes[self.path]
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        try:
            if kind == "drip":                       # a server that never finishes: a few bytes every 0.3 s
                for i in range(60):
                    self.wfile.write(("d%d.example.com\n" % i).encode())
                    self.wfile.flush()
                    time.sleep(0.3)
            else:
                self.wfile.write(payload)
        except OSError:
            pass

    def log_message(self, *a):
        pass


class FetchRuntimeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.port = free_port()
        cls.srv = http.server.ThreadingHTTPServer(("127.0.0.1", cls.port), _DripHandler)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.tmp = tmpdir()
        cls._manifest = fetch.MANIFEST
        fetch.MANIFEST = cls.tmp / "manifest.json"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()
        fetch.MANIFEST = cls._manifest

    def go(self, path, **safety):
        from netblock.lists import count_entries
        url = "http://127.0.0.1:%d%s" % (self.port, path)
        dest = self.tmp / (path.strip("/") + ".txt")
        return fetch.fetch("t", url, dest, count_entries, dict({"allow_http": True}, **safety)), url, dest

    def test_a_slow_drip_server_cannot_hold_the_download_past_the_deadline(self):
        _DripHandler.routes["/drip"] = ("drip", None)
        t = time.monotonic()
        (st, why), _, dest = self.go("/drip", download_timeout_s=1)
        self.assertEqual(st, "error")
        self.assertIn("took longer", why)
        self.assertLess(time.monotonic() - t, 6)
        self.assertFalse(dest.exists())

    def test_shrink_guard_now_covers_small_lists_and_counts_rejections(self):
        url = "http://127.0.0.1:%d/small" % self.port
        dest = self.tmp / "small.txt"
        fetch.update_manifest(url, lambda e: {"name": "t", "sha256": "x", "entries": 150, "fetched": 1, "checked": 1})
        dest.write_text("keep me\n")
        _DripHandler.routes["/small"] = ("body", "\n".join("n%d.example.com" % i for i in range(60)).encode())
        for n in (1, 2, 3):
            (st, why), _, _ = self.go("/small", min_entries=10)
            self.assertEqual(st, "rejected")
            self.assertIn("shrank from 150 to 60", why)
            self.assertEqual(fetch.load_manifest()[url]["rejected_count"], n)
        self.assertEqual(dest.read_text(), "keep me\n")                                # never auto-accepted
        listed = fetch.rejected_lists()
        self.assertEqual([(u, c) for u, _n, c, _r in listed], [(url, 3)])
        self.assertEqual(fetch.rejected_lists(threshold=4), [])

    def test_tiny_lists_below_the_floor_are_not_size_checked(self):
        url = "http://127.0.0.1:%d/tiny" % self.port
        fetch.update_manifest(url, lambda e: {"name": "t", "sha256": "x", "entries": 80, "fetched": 1, "checked": 1})
        _DripHandler.routes["/tiny"] = ("body", "\n".join("n%d.example.com" % i for i in range(60)).encode())
        (st, _), _, _ = self.go("/tiny", min_entries=10)
        self.assertEqual(st, "updated")

    def test_a_good_update_clears_the_rejection_counter(self):
        url = "http://127.0.0.1:%d/recover" % self.port
        fetch.update_manifest(url, lambda e: {"name": "t", "sha256": "x", "entries": 200, "fetched": 1, "checked": 1,
                                              "rejected_count": 5, "rejected_reason": "shrank"})
        _DripHandler.routes["/recover"] = ("body", "\n".join("n%d.example.com" % i for i in range(190)).encode())
        (st, _), _, _ = self.go("/recover", min_entries=10)
        self.assertEqual(st, "updated")
        self.assertNotIn("rejected_count", fetch.load_manifest()[url])

    def test_dashboard_and_healthcheck_surface_repeated_rejections(self):
        manifest = {"https://x.example/list": {"name": "ads", "rejected_count": 3, "rejected_reason": "shrank from 9 to 2"},
                    "https://y.example/list": {"name": "ok", "rejected_count": 1}}
        msgs = healthcheck.rejected_list_problems(manifest)
        self.assertEqual(len(msgs), 1)
        self.assertIn("ads", msgs[0])
        with mock.patch.object(fetch, "rejected_lists", return_value=[("u", "ads", 3, "shrank")]):
            self.assertTrue(any("rejected" in w for w in dashboard.runtime_warnings(None, None)))


# =================================================================================================== 8. settings writes
class SettingsWriteTests(unittest.TestCase):
    def test_concurrent_saves_never_fail_and_leave_no_temp_files(self):
        p = tmpdir() / "settings.json"
        errors = []

        def writer(tag):
            for i in range(60):
                try:
                    config.save_settings({"categories": {tag: i % 2 == 0}, "services": {}, "clients": []}, p)
                except Exception as e:  # noqa: BLE001
                    errors.append(e)
        ts = [threading.Thread(target=writer, args=(t,)) for t in "abcd"]
        [t.start() for t in ts]
        [t.join() for t in ts]
        self.assertEqual(errors, [])
        self.assertEqual([f.name for f in p.parent.iterdir()], ["settings.json"])
        json.loads(p.read_text())                                       # never a half-written file


class SettingsEndpointTests(ApiCase):
    def test_parallel_toggles_through_the_api_lose_nothing(self):
        cats = [c for c in self.cfg["categories"]][:2]
        results = []

        def toggle(kind, ident, n):
            for i in range(n):
                body = {kind: ident, "on": i % 2 == 0}
                results.append(self.call("POST", "/api/settings", body)[0])
        ts = [threading.Thread(target=toggle, args=("category", cats[0], 15)),
              threading.Thread(target=toggle, args=("category", cats[1], 15)),
              threading.Thread(target=toggle, args=("service", "roblox", 15))]
        [t.start() for t in ts]
        [t.join() for t in ts]
        self.assertEqual(set(results), {200})
        saved = json.loads(pathlib.Path(os.environ["NETBLOCK_SETTINGS"]).read_text())
        self.assertEqual(saved["categories"][cats[0]], True)           # 15 toggles: the last one (i=14) is on
        self.assertEqual(saved["categories"][cats[1]], True)
        self.assertEqual(saved["services"]["roblox"], True)


# =================================================================================================== 10. health check + logging
class HealthcheckRobustnessTests(unittest.TestCase):
    def test_events_file_override_is_honoured(self):
        p = tmpdir() / "events.jsonl"
        p.write_text("")
        with mock.patch.dict(os.environ, {"NETBLOCK_EVENTS_FILE": str(p)}), \
                mock.patch("os.access", return_value=False):
            msg = healthcheck.events_unwritable()
        self.assertIn(str(p), msg)

    def test_storage_problems_unwritable_logs_and_low_disk(self):
        logs, data = tmpdir(), tmpdir()
        with mock.patch("os.access", return_value=False):
            msgs = healthcheck.storage_problems(log_dir=logs, data_dir=data, min_free_mb=0)
        self.assertTrue(any("logs folder" in m and "not writable" in m for m in msgs), msgs)
        self.assertTrue(any("data folder" in m for m in msgs), msgs)
        msgs = healthcheck.storage_problems(log_dir=logs, data_dir=data, min_free_mb=10 ** 9)
        self.assertTrue(any("MB free" in m for m in msgs), msgs)
        self.assertEqual(healthcheck.storage_problems(log_dir=logs, data_dir=data, min_free_mb=0), [])

    def test_storage_problems_missing_folders_are_fine(self):
        base = tmpdir()
        self.assertEqual(healthcheck.storage_problems(log_dir=base / "no" / "logs", data_dir=base / "no" / "data",
                                                      min_free_mb=0), [])

    def test_collect_warnings_includes_the_new_checks(self):
        cfg = {"dashboard": {"enabled": True, "port": 3000, "host": "127.0.0.1"}, "filters": {"enabled": False},
               "categories": {}}
        with mock.patch.object(healthcheck, "dns_start_problem", return_value="DNS dead"), \
                mock.patch.object(healthcheck, "dashboard_problem", return_value="dash dead"), \
                mock.patch.object(healthcheck, "storage_problems", return_value=["disk full"]), \
                mock.patch.object(healthcheck, "rejected_list_problems", return_value=["list shrank"]):
            w = healthcheck.collect_warnings(cfg)
        for needle in ("DNS dead", "dash dead", "disk full", "list shrank"):
            self.assertIn(needle, w)


class LoggingFallbackTests(unittest.TestCase):
    def test_an_unwritable_logs_folder_does_not_stop_startup(self):
        blocker = tmpdir() / "not-a-folder"
        blocker.write_text("x")                                        # LOG_DIR below a FILE: mkdir must fail
        root = logging.getLogger("netblock")
        before, level = list(root.handlers), root.level
        self.addCleanup(root.setLevel, level)                          # setup_logging() sets INFO: never leak that
        self.addCleanup(lambda: [root.removeHandler(h) for h in list(root.handlers) if h not in before])
        with mock.patch.object(dns_server, "LOG_DIR", blocker / "logs"), self.assertLogs("netblock.dns", "WARNING") as cm:
            dns_server.setup_logging()                                 # old code: raises FileExistsError / NotADirectoryError
        self.assertIn("console only", " ".join(cm.output))
        self.assertEqual(len(root.handlers) - len(before), 1)          # the console handler only


# =================================================================================================== 11. router relay
class _Q:
    def __init__(self, clients, verdict="allowed"):
        self.events = [{"client": c, "verdict": verdict} for c in clients]


class RouterRelayTests(unittest.TestCase):
    def test_all_queries_from_the_gateway_is_flagged(self):
        w = dns_server.router_relay_warning(_Q(["192.168.1.1"] * 300), "192.168.1.1")
        self.assertIn("router relays DNS", w)
        self.assertIn("192.168.1.1", w)

    def test_normal_networks_are_left_alone(self):
        gw = "192.168.1.1"
        self.assertIsNone(dns_server.router_relay_warning(_Q(["192.168.1.1"] * 300), ""))           # gateway unknown
        self.assertIsNone(dns_server.router_relay_warning(_Q(["192.168.1.1"] * 100), gw))           # too little data
        self.assertIsNone(dns_server.router_relay_warning(_Q(["192.168.1.1"] * 150 + ["192.168.1.7"] * 150), gw))
        self.assertIsNone(dns_server.router_relay_warning(_Q(["192.168.1.7"] * 300), gw))           # one busy PC, not the router
        self.assertIsNone(dns_server.router_relay_warning(_Q(["192.168.1.1"] * 300, verdict="refused"), gw))

    def test_only_the_last_500_count(self):
        gw = "192.168.1.1"
        q = _Q(["192.168.1.1"] * 400 + ["192.168.1.7"] * 500)
        self.assertIsNone(dns_server.router_relay_warning(q, gw))

    def test_gateway_discovery_windows(self):
        out = ("IPv4 Route Table\n===\nActive Routes:\nNetwork Destination  Netmask  Gateway  Interface  Metric\n"
               "          0.0.0.0          0.0.0.0     192.168.1.1   192.168.1.50     35\n"
               "          0.0.0.0          0.0.0.0     10.0.0.1      10.0.0.7        500\n"
               "        127.0.0.0        255.0.0.0         On-link        127.0.0.1    331\n")
        self.assertEqual(dns_server.default_gateway(run=lambda cmd: out, windows=True), "192.168.1.1")

    def test_gateway_discovery_linux_and_failures(self):
        self.assertEqual(dns_server.default_gateway(run=lambda cmd: "default via 10.0.0.1 dev eth0 proto dhcp\n",
                                                    windows=False), "10.0.0.1")

        def boom(cmd):
            raise FileNotFoundError()
        self.assertEqual(dns_server.default_gateway(run=boom, windows=False), "")
        self.assertEqual(dns_server.default_gateway(run=lambda cmd: "garbage", windows=True), "")


class WarningsEndpointTests(ApiCase):
    def test_stats_exposes_runtime_warnings(self):
        st, d = self.call("GET", "/api/stats")
        self.assertEqual((st, d["warnings"]), (200, []))
        self.r.warnings["router_relay"] = "all clients appear as 192.168.1.1: your router relays DNS"
        self.m.lists_offline = True
        manifest = self.tmp / "manifest.json"
        manifest.write_text(json.dumps({"https://x.example/l": {"name": "ads", "rejected_count": 3,
                                                                "rejected_reason": "shrank from 9 to 2"}}))
        with mock.patch.object(fetch, "MANIFEST", manifest):
            st, d = self.call("GET", "/api/stats")
        text = " | ".join(d["warnings"])
        self.assertIn("router relays DNS", text)
        self.assertIn("could not be downloaded", text)
        self.assertIn("rejected", text)

    def test_runtime_warnings_never_raise(self):
        self.assertEqual(dashboard.runtime_warnings(object(), object())[:0], [])
        self.assertIsInstance(dashboard.runtime_warnings(None, None), list)


if __name__ == "__main__":
    unittest.main()
