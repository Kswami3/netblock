"""Tests for the address-following DNS listeners: listen modes, ListenerSet, the Internet-Connection-Sharing fallback,
the instance lock in main(), dns.rebind_seconds / dns.listen validation and healthcheck.probe_host("auto").

Offline and fast: real sockets only on 127.0.0.x with ephemeral ports (never 53 / 8080 / 8081 / 3000); everything
else (detect, bind, retry, port owner) is injected, and the real netwatch module is never needed."""
import atexit
import contextlib
import copy
import io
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
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))
os.environ.setdefault("NETBLOCK_ONLINE", "0")
if "NETBLOCK_LOCK_DIR" not in os.environ:      # the machine-wide instance lock must never land in the real ProgramData / temp folder
    _lock_dir = tempfile.mkdtemp(prefix="nb-lock-")
    os.environ["NETBLOCK_LOCK_DIR"] = _lock_dir
    atexit.register(shutil.rmtree, _lock_dir, True)

import _isolate  # noqa: E402,F401  (temp NETBLOCK_USER_DIR / status file: tests never touch the real data)
from dnslib import A, DNSRecord, QTYPE, RR  # noqa: E402
from dnslib.server import BaseResolver  # noqa: E402

from netblock import cli, config, dns_server, healthcheck, netwatch, runstate  # noqa: E402
from netblock.dns_server import ListenerSet, listen_mode  # noqa: E402
from test_hardening import free_port  # noqa: E402


# ------------------------------------------------------------------------------------------------ helpers
class _Resolver(BaseResolver):
    def resolve(self, request, handler):
        reply = request.reply()
        reply.add_answer(RR(request.q.qname, QTYPE.A, rdata=A("1.2.3.4"), ttl=60))
        return reply


def free_port_for(addrs):
    """An ephemeral port that is free for UDP and TCP on every address of `addrs` (skips the test when impossible)."""
    for _ in range(40):
        port = free_port()
        socks = []
        try:
            for a in addrs:
                for kind in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
                    s = socket.socket(socket.AF_INET, kind)
                    socks.append(s)
                    s.bind((a, port))
            return port
        except OSError:
            continue
        finally:
            for s in socks:
                s.close()
    raise unittest.SkipTest("no free port on %s" % ", ".join(addrs))


def ask(addr, port, timeout=2.0):
    """The A answer of a real UDP query to addr:port, or None when nothing answered."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        s.sendto(DNSRecord.question("a.example.com").pack(), (addr, port))
        try:
            data = s.recv(4096)
        except OSError:
            return None
    rr = DNSRecord.parse(data).rr
    return str(rr[0].rdata) if rr else None


def can_bind(addr, port):
    """True when a plain UDP and TCP socket can take addr:port right now (i.e. nobody holds it)."""
    socks = []
    try:
        for kind in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
            s = socket.socket(socket.AF_INET, kind)
            socks.append(s)
            s.bind((addr, port))
        return True
    except OSError:
        return False
    finally:
        for s in socks:
            s.close()


def loopback2_ok():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.bind(("127.0.0.2", 0))
        return True
    except OSError:
        return False
    finally:
        s.close()


class _FakeDnsServer:
    """Stands in for a started DNSServer: remembers stop() / close and which address it was bound to."""

    def __init__(self, addr, closed_log):
        self.addr, self.stopped, self.closed = addr, False, False
        self.server = self
        self.server_address = (addr, 0)
        self._log = closed_log

    def stop(self):
        self.stopped = True

    def server_close(self):
        self.closed = True
        self._log.append(self.addr)


class FakeBinder:
    """start_pair replacement: records binds, can fail chosen addresses, hands out _FakeDnsServer pairs."""

    def __init__(self, fail=()):
        self.fail = set(fail)
        self.bound, self.closed, self.calls = [], [], []
        self.pairs = {}

    def __call__(self, resolver, addrs, port):
        (addr,) = addrs
        self.calls.append(addr)
        if addr in self.fail:
            raise OSError(10049, "cannot assign requested address")
        pair = [_FakeDnsServer(addr, self.closed), _FakeDnsServer(addr, self.closed)]
        self.bound.append(addr)
        self.pairs[addr] = pair
        return pair


def wait_for(cond, timeout=3.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if cond():
            return True
        time.sleep(0.01)
    return cond()


def dcfg(**over):
    d = copy.deepcopy(config.DEFAULTS["dns"])
    d.update(over)
    return d


# ------------------------------------------------------------------------------------------------ modes
class ListenModeTests(unittest.TestCase):
    def test_listen_mode_table(self):
        table = [
            ({}, "wildcard"),
            ({"listen": "0.0.0.0"}, "wildcard"),
            ({"listen": ["0.0.0.0"]}, "wildcard"),
            ({"listen": " 0.0.0.0 "}, "wildcard"),
            ({"listen": "auto"}, "auto"),
            ({"listen": "AUTO"}, "auto"),
            ({"listen": ["auto"]}, "auto"),
            ({"listen": ["auto", "192.168.1.5"]}, "auto"),
            ({"listen": "127.0.0.1"}, "static"),
            ({"listen": "192.168.1.5"}, "static"),
            ({"listen": ["127.0.0.1", "192.168.1.5"]}, "static"),
            ({"listen": ["0.0.0.0", "::"]}, "static"),
            ({"listen": "::"}, "static"),
            ({"listen": []}, "static"),
        ]
        for d, want in table:
            self.assertEqual(listen_mode(d), want, d)

    def test_listen_addresses_never_yields_the_word_auto(self):
        self.assertEqual(dns_server.listen_addresses({"listen": "auto"}), ["127.0.0.1"])
        self.assertEqual(dns_server.listen_addresses({"listen": ["auto"], "listen6": "::"}), ["127.0.0.1", "::"])
        self.assertEqual(dns_server.listen_addresses({"listen": ["AUTO", "192.168.1.5"]}), ["127.0.0.1", "192.168.1.5"])
        for d in ({"listen": "auto"}, {"listen": ["auto", "10.0.0.2"], "listen6": "::"}):
            self.assertFalse([a for a in dns_server.listen_addresses(d) if a.lower() == "auto"])

    def test_listen_addresses_unchanged_for_the_other_modes(self):
        self.assertEqual(dns_server.listen_addresses({}), ["0.0.0.0"])
        self.assertEqual(dns_server.listen_addresses({"listen": "0.0.0.0", "listen6": "::"}), ["0.0.0.0", "::"])
        self.assertEqual(dns_server.listen_addresses({"listen": ["1.2.3.4", "::"], "listen6": "::"}), ["1.2.3.4", "::"])
        self.assertEqual(dns_server.listen_addresses({"listen": "127.0.0.1"}), ["127.0.0.1"])

    def test_address_in_use_detection(self):
        class WinErr(OSError):
            winerror = 10048

        self.assertTrue(dns_server.is_address_in_use(OSError(98, "Address already in use")))
        self.assertTrue(dns_server.is_address_in_use(OSError(48, "Address already in use")))
        self.assertTrue(dns_server.is_address_in_use(OSError(10048, "Only one usage of each socket address")))
        self.assertTrue(dns_server.is_address_in_use(WinErr(0, "x")))
        self.assertTrue(dns_server.is_address_in_use(OSError(__import__("errno").EADDRINUSE, "x")))
        for e in (OSError(13, "denied"), OSError(10013, "denied"), OSError(10049, "not assignable"),
                  OSError(99, "x"), ValueError("x"), None):
            self.assertFalse(dns_server.is_address_in_use(e), e)

    def test_rebind_seconds_helper_falls_back_on_bad_values(self):
        self.assertEqual(dns_server.rebind_seconds({}), 15.0)
        self.assertEqual(dns_server.rebind_seconds({"rebind_seconds": 30}), 30.0)
        for bad in (1, 4.9, 3601, "15", None, True, float("nan")):
            self.assertEqual(dns_server.rebind_seconds({"rebind_seconds": bad}), 15.0, bad)

    def test_the_udp_reuse_rule_is_untouched(self):
        self.assertFalse(dns_server._reuse_address(socket.SOCK_DGRAM, "posix"))
        self.assertFalse(dns_server._reuse_address(socket.SOCK_DGRAM, "nt"))


# ------------------------------------------------------------------------------------------------ real sockets
@unittest.skipUnless(loopback2_ok(), "127.0.0.2 cannot be bound here")
class ListenerSetRealSocketTests(unittest.TestCase):
    def setUp(self):
        self.port = free_port_for(("127.0.0.1", "127.0.0.2"))
        self.ls = ListenerSet(_Resolver(), self.port)
        self.addCleanup(self.ls.stop)

    def test_sync_binds_answers_closes_and_rebinds(self):
        self.assertTrue(self.ls.sync(["127.0.0.1", "127.0.0.2"]))
        self.assertEqual(self.ls.addresses(), ["127.0.0.1", "127.0.0.2"])
        self.assertEqual(ask("127.0.0.1", self.port), "1.2.3.4")
        self.assertEqual(ask("127.0.0.2", self.port), "1.2.3.4")
        self.assertFalse(self.ls.sync(["127.0.0.1", "127.0.0.2"]))               # nothing new: no change
        with self.assertLogs("netblock.dns", "INFO") as cm:
            self.assertTrue(self.ls.sync(["127.0.0.1"]))
        self.assertTrue(any("stopped listening on 127.0.0.2" in m for m in cm.output), cm.output)
        self.assertEqual(self.ls.addresses(), ["127.0.0.1"])
        self.assertTrue(can_bind("127.0.0.2", self.port), "the port of a removed address must be free again")
        self.assertEqual(ask("127.0.0.1", self.port), "1.2.3.4")                  # the other one keeps working
        with self.assertLogs("netblock.dns", "INFO") as cm:
            self.assertTrue(self.ls.sync(["127.0.0.1", "127.0.0.2"]))
        self.assertTrue(any("listening on 127.0.0.2" in m for m in cm.output), cm.output)
        self.assertEqual(ask("127.0.0.2", self.port), "1.2.3.4")

    def test_loopback_is_never_closed_even_when_absent_from_desired(self):
        self.ls.sync(["127.0.0.1", "127.0.0.2"])
        self.ls.sync([])
        self.assertEqual(self.ls.addresses(), ["127.0.0.1"])
        self.assertEqual(ask("127.0.0.1", self.port), "1.2.3.4")
        self.ls.sync(["127.0.0.2"])                                               # 127.0.0.1 is implied
        self.assertEqual(sorted(self.ls.addresses()), ["127.0.0.1", "127.0.0.2"])

    def test_stop_closes_everything_and_later_syncs_do_nothing(self):
        self.ls.sync(["127.0.0.1", "127.0.0.2"])
        self.ls.stop()
        self.ls.stop()                                                            # idempotent
        self.assertEqual(self.ls.addresses(), [])
        self.assertTrue(can_bind("127.0.0.1", self.port))
        self.assertTrue(can_bind("127.0.0.2", self.port))
        self.assertFalse(self.ls.sync(["127.0.0.1"]))
        self.assertTrue(can_bind("127.0.0.1", self.port))

    def test_a_second_listener_set_on_the_same_address_does_not_share_the_port_on_windows(self):
        if os.name != "nt":
            self.skipTest("on POSIX the UDP bind conflict depends on the kernel; Windows is the case that matters")
        self.ls.sync(["127.0.0.1"])
        other = ListenerSet(_Resolver(), self.port)
        self.addCleanup(other.stop)
        with self.assertLogs("netblock.dns", "WARNING"):
            other.sync(["127.0.0.1"])
        self.assertEqual(other.addresses(), [])


# ------------------------------------------------------------------------------------------------ ListenerSet logic (fakes)
class ListenerSetLogicTests(unittest.TestCase):
    def make(self, **kw):
        self.binder = kw.pop("binder", None) or FakeBinder()
        kw.setdefault("interval", 0.02)
        ls = ListenerSet(None, 5300, start_pair=self.binder, **kw)
        self.addCleanup(ls.stop)
        return ls

    def test_a_failing_address_is_logged_once_until_it_comes_back(self):
        ls = self.make(binder=FakeBinder(fail={"10.0.0.9"}))
        with self.assertLogs("netblock.dns", "WARNING") as cm:
            for _ in range(5):
                ls.sync(["127.0.0.1", "10.0.0.9"])
        warned = [m for m in cm.output if "10.0.0.9" in m]
        self.assertEqual(len(warned), 1, cm.output)
        self.assertEqual(ls.addresses(), ["127.0.0.1"])
        ls.sync(["127.0.0.1"])                                                    # it disappears ...
        with self.assertLogs("netblock.dns", "WARNING") as cm:                    # ... and comes back: one more warning
            ls.sync(["127.0.0.1", "10.0.0.9"])
            ls.sync(["127.0.0.1", "10.0.0.9"])
        self.assertEqual(len([m for m in cm.output if "10.0.0.9" in m]), 1, cm.output)
        self.binder.fail.clear()
        self.assertTrue(ls.sync(["127.0.0.1", "10.0.0.9"]))                       # and binds once it can
        self.assertEqual(ls.addresses(), ["127.0.0.1", "10.0.0.9"])

    def test_one_failing_address_does_not_stop_the_others(self):
        ls = self.make(binder=FakeBinder(fail={"10.0.0.9"}))
        with self.assertLogs("netblock.dns", "WARNING"):
            ls.sync(["10.0.0.9", "192.168.1.5"])
        self.assertEqual(ls.addresses(), ["127.0.0.1", "192.168.1.5"])

    def test_extras_are_always_wanted_and_never_closed(self):
        ls = self.make(extras=["::"])
        ls.sync(["192.168.1.5"])
        self.assertEqual(sorted(ls.addresses()), ["127.0.0.1", "192.168.1.5", "::"])
        ls.sync([])
        self.assertEqual(sorted(ls.addresses()), ["127.0.0.1", "::"])

    def test_closed_servers_are_stopped_then_closed(self):
        ls = self.make()
        ls.sync(["127.0.0.1", "192.168.1.5"])
        pair = self.binder.pairs["192.168.1.5"]
        ls.sync(["127.0.0.1"])
        self.assertTrue(all(s.stopped and s.closed for s in pair))
        self.assertFalse(any(s.stopped for s in self.binder.pairs["127.0.0.1"]))

    def test_confirm_requires_consecutive_misses(self):
        ls = self.make()
        ls.sync(["127.0.0.1", "192.168.1.5"])
        ls.sync(["127.0.0.1"], confirm=2)
        self.assertIn("192.168.1.5", ls.addresses())                              # one miss: still bound
        ls.sync(["127.0.0.1", "192.168.1.5"], confirm=2)                          # it is back: the count restarts
        ls.sync(["127.0.0.1"], confirm=2)
        self.assertIn("192.168.1.5", ls.addresses())
        ls.sync(["127.0.0.1"], confirm=2)
        self.assertNotIn("192.168.1.5", ls.addresses())

    def test_the_allow_filter_keeps_unwanted_addresses_out(self):
        ls = self.make(allow=dns_server.bind_guard(dcfg()))
        ls.sync(["127.0.0.1", "8.8.8.8", "127.0.0.2", "169.254.3.4", "224.0.0.251", "0.0.0.0", "not-an-ip",
                 "192.168.1.5", "10.1.2.3", "::1"])
        self.assertEqual(self.binder.calls, ["127.0.0.1", "192.168.1.5", "10.1.2.3"])

    def test_on_change_runs_only_when_something_changed(self):
        seen = []
        ls = self.make(on_change=lambda s: seen.append(s.addresses()))
        ls.sync(["127.0.0.1", "10.0.0.2"])
        ls.sync(["127.0.0.1", "10.0.0.2"])
        ls.sync(["127.0.0.1"])
        self.assertEqual(seen, [["127.0.0.1", "10.0.0.2"], ["127.0.0.1"]])

    def test_a_failing_on_change_callback_does_not_break_sync(self):
        def boom(_):
            raise RuntimeError("x")
        ls = self.make(on_change=boom)
        self.assertTrue(ls.sync(["127.0.0.1", "10.0.0.2"]))
        self.assertEqual(ls.addresses(), ["127.0.0.1", "10.0.0.2"])

    def test_adopt_groups_servers_by_their_bound_address(self):
        ls = self.make()
        closed = []
        ls.adopt([_FakeDnsServer("127.0.0.1", closed), _FakeDnsServer("127.0.0.1", closed),
                  _FakeDnsServer("::", closed), _FakeDnsServer("::", closed)])
        self.assertEqual(ls.addresses(), ["127.0.0.1", "::"])
        self.assertEqual(len(ls.servers()), 4)
        ls.stop()
        self.assertEqual(sorted(closed), ["127.0.0.1", "127.0.0.1", "::", "::"])


class WatcherTests(unittest.TestCase):
    def watcher(self, detect, binder=None, **kw):
        binder = binder or FakeBinder()
        self.binder = binder
        ls = ListenerSet(None, 5300, detect=detect, start_pair=binder, interval=0.02, **kw)
        self.addCleanup(ls.stop)
        return ls

    def test_watcher_follows_changing_addresses(self):
        calls = []
        script = [["127.0.0.1", "192.168.1.5"], ["127.0.0.1", "192.168.1.5", "10.8.0.2"], ["127.0.0.1", "10.8.0.2"]]

        def detect():
            calls.append(1)
            return script[min(len(calls) - 1, len(script) - 1)]

        changes = []
        ls = self.watcher(detect, on_change=lambda s: changes.append(s.addresses()))
        ls.sync(["127.0.0.1"])
        ls.start_watcher()
        self.assertTrue(wait_for(lambda: ls.addresses() == ["127.0.0.1", "192.168.1.5", "10.8.0.2"]), ls.addresses())
        # 192.168.1.5 vanishes for good: closed once it was missing in two checks in a row
        self.assertTrue(wait_for(lambda: ls.addresses() == ["127.0.0.1", "10.8.0.2"]), ls.addresses())
        self.assertIn("192.168.1.5", self.binder.closed)
        self.assertGreaterEqual(len(changes), 2)
        ls.stop()
        self.assertFalse(ls._thread.is_alive())

    def test_an_address_missing_for_one_check_is_rebound_fresh_when_it_returns(self):
        seq = iter([["127.0.0.1", "192.168.1.5"], ["127.0.0.1"], ["127.0.0.1", "192.168.1.5"]])
        done = threading.Event()

        def detect():
            try:
                return next(seq)
            except StopIteration:
                done.set()
                return ["127.0.0.1", "192.168.1.5"]

        ls = self.watcher(detect)
        with self.assertLogs("netblock.dns", "INFO") as cm:
            ls.start_watcher()
            self.assertTrue(done.wait(3.0))
            ls.stop()
        self.assertEqual(self.binder.calls.count("192.168.1.5"), 2, "a returning address needs a fresh socket")
        self.assertEqual(self.binder.closed.count("192.168.1.5"), 4, "the old pair was closed, then the new one by stop()")
        self.assertEqual(len([m for m in cm.output if "is back" in m]), 1, cm.output)

    def test_watcher_survives_exceptions_and_logs_once(self):
        calls = []
        recovered = threading.Event()

        def detect():
            calls.append(1)
            if len(calls) <= 3:
                raise RuntimeError("netsh went away")
            recovered.set()
            return ["127.0.0.1", "10.0.0.7"]

        ls = self.watcher(detect)
        with self.assertLogs("netblock.dns", "WARNING") as cm:
            ls.start_watcher()
            self.assertTrue(recovered.wait(3.0))
            self.assertTrue(wait_for(lambda: "10.0.0.7" in ls.addresses()))
        self.assertEqual(len([m for m in cm.output if "address watcher" in m]), 1, cm.output)
        self.assertTrue(ls._thread.is_alive())

    def test_stop_ends_the_watcher_quickly_even_with_a_long_interval(self):
        ls = ListenerSet(None, 5300, detect=lambda: ["127.0.0.1"], start_pair=FakeBinder(), interval=3600)
        ls.start_watcher()
        t0 = time.monotonic()
        ls.stop()
        self.assertLess(time.monotonic() - t0, 2.0)
        self.assertFalse(ls._thread.is_alive())

    def test_injected_wait_drives_the_cycles(self):
        ticks = iter([False, False, True])
        detects = []
        ls = ListenerSet(None, 5300, detect=lambda: detects.append(1) or ["127.0.0.1"], start_pair=FakeBinder(),
                         wait=lambda t: next(ticks))
        self.addCleanup(ls.stop)
        ls.start_watcher()
        ls._thread.join(3.0)
        self.assertFalse(ls._thread.is_alive())
        self.assertEqual(len(detects), 2)

    def test_no_watcher_without_detect(self):
        ls = ListenerSet(None, 5300, start_pair=FakeBinder())
        self.assertIsNone(ls.start_watcher())


# ------------------------------------------------------------------------------------------------ start_listeners
class StartListenersTests(unittest.TestCase):
    def run_start(self, d, binder=None, retry=None, detect=None, owner=lambda p: "PID 7 (svchost.exe)"):
        self.binder = binder or FakeBinder()
        self.retried = []

        def default_retry(resolver, addrs, port, **k):
            self.retried.append(list(addrs))
            out = []
            for a in addrs:
                out.extend(self.binder(resolver, [a], port))
            return out

        ls = dns_server.start_listeners(None, d, 5300, detect=detect or (lambda: ["127.0.0.1"]),
                                        start=self.binder_multi, retry=retry or default_retry, owner=owner,
                                        on_change=None, wait=lambda t: True)
        self.addCleanup(ls.stop)
        return ls

    def binder_multi(self, resolver, addrs, port):
        out = []
        for a in addrs:
            out.extend(self.binder(resolver, [a], port))
        return out

    def test_static_mode_uses_the_retrying_path_and_no_watcher(self):
        ls = self.run_start(dcfg(listen="127.0.0.1"))
        self.assertEqual(self.retried, [["127.0.0.1"]])
        self.assertEqual(ls.addresses(), ["127.0.0.1"])
        self.assertIsNone(ls._thread)

    def test_static_mode_errors_propagate(self):
        def retry(*a, **k):
            raise OSError(98, "in use")
        with self.assertRaises(OSError):
            self.run_start(dcfg(listen=["127.0.0.1", "192.168.1.5"]), retry=retry)

    def test_wildcard_success_binds_once_without_retry_and_without_watcher(self):
        ls = self.run_start(dcfg())
        self.assertEqual(self.retried, [])
        self.assertEqual(self.binder.calls, ["0.0.0.0"])
        self.assertEqual(ls.addresses(), ["0.0.0.0"])
        self.assertIsNone(ls._thread)

    def test_wildcard_in_use_falls_back_to_the_pcs_own_addresses(self):
        calls = []

        class Busy(FakeBinder):
            def __call__(self, resolver, addrs, port):
                if "0.0.0.0" in addrs:
                    calls.append(list(addrs))
                    raise OSError(10048, "Only one usage of each socket address")
                return super().__call__(resolver, addrs, port)

        with self.assertLogs("netblock.dns", "WARNING") as cm:
            ls = self.run_start(dcfg(), binder=Busy(),
                                detect=lambda: ["127.0.0.1", "192.168.1.5", "172.20.0.2"])
        self.assertEqual(calls, [["0.0.0.0"]])
        self.assertEqual(self.retried, [["127.0.0.1"]])                          # 127.0.0.1 via the retrying path
        self.assertEqual(ls.addresses(), ["127.0.0.1", "192.168.1.5", "172.20.0.2"])
        text = "\n".join(cm.output)
        self.assertIn("0.0.0.0:5300 is held by PID 7 (svchost.exe)", text)
        self.assertIn("Internet Connection Sharing", text)
        self.assertIn("following address changes", text)
        self.assertIsNotNone(ls._thread)                                          # the watcher is running

    def test_wildcard_other_errors_take_the_old_retry_path(self):
        class Broken(FakeBinder):
            def __call__(self, resolver, addrs, port):
                if "0.0.0.0" in addrs and not self.retrying:
                    raise OSError(10049, "cannot assign requested address")
                return super().__call__(resolver, addrs, port)
        b = Broken()
        b.retrying = False

        def retry(resolver, addrs, port, **k):
            self.retried.append(list(addrs))
            b.retrying = True
            return b(resolver, addrs, port)

        self.retried = []
        ls = dns_server.start_listeners(None, dcfg(), 5300, detect=lambda: ["127.0.0.1", "10.0.0.2"], start=b,
                                        retry=retry, owner=lambda p: "", on_change=None, wait=lambda t: True)
        self.addCleanup(ls.stop)
        self.assertEqual(self.retried, [["0.0.0.0"]])
        self.assertEqual(ls.addresses(), ["0.0.0.0"])
        self.assertIsNone(ls._thread)                                             # no fallback happened

    def test_wildcard_other_error_that_ends_busy_still_falls_back(self):
        class Flaky(FakeBinder):
            def __call__(self, resolver, addrs, port):
                if "0.0.0.0" in addrs:
                    raise OSError(10049, "not yet")
                return super().__call__(resolver, addrs, port)
        n = []

        def retry(resolver, addrs, port, **k):
            n.append(list(addrs))
            if "0.0.0.0" in addrs:
                raise OSError(10048, "in use now")
            return self.binder(resolver, addrs, port)

        with self.assertLogs("netblock.dns", "WARNING"):
            ls = self.run_start(dcfg(), binder=Flaky(), retry=retry)
        self.assertEqual(n, [["0.0.0.0"], ["127.0.0.1"]])
        self.assertEqual(ls.addresses(), ["127.0.0.1"])

    def test_wildcard_error_that_never_clears_raises(self):
        def retry(*a, **k):
            raise OSError(10049, "still no")

        class Broken(FakeBinder):
            def __call__(self, resolver, addrs, port):
                raise OSError(10049, "no")
        with self.assertRaises(OSError):
            self.run_start(dcfg(), binder=Broken(), retry=retry)

    def test_auto_mode_skips_the_wildcard_entirely_and_keeps_listen6(self):
        ls = self.run_start(dcfg(listen="auto", listen6="::"), detect=lambda: ["127.0.0.1", "192.168.1.5"])
        self.assertNotIn("0.0.0.0", self.binder.calls)
        self.assertEqual(self.retried, [["127.0.0.1"]])                          # 127.0.0.1 via the retrying path
        self.assertEqual(ls.addresses(), ["127.0.0.1", "::", "192.168.1.5"])
        self.assertIsNotNone(ls._thread)
        ls.stop()
        self.assertEqual(ls.addresses(), [])

    def test_auto_mode_without_any_bindable_loopback_raises(self):
        def retry(*a, **k):
            raise OSError(98, "in use (foreign wildcard on Linux)")
        with self.assertRaises(OSError):
            self.run_start(dcfg(listen="auto"), retry=retry)

    def test_auto_mode_survives_a_failing_detect_at_start(self):
        def detect():
            raise RuntimeError("boom")
        with self.assertLogs("netblock.dns", "WARNING"):
            ls = self.run_start(dcfg(listen="auto"), detect=detect)
        self.assertEqual(ls.addresses(), ["127.0.0.1"])

    def test_a_public_address_is_never_bound(self):
        """Even if detect() (a buggy netwatch) returned them: public, link-local, multicast, other loopback, wildcard."""
        found = ["127.0.0.1", "8.8.8.8", "1.2.3.4", "169.254.9.9", "224.0.0.1", "127.0.0.2", "0.0.0.0", "192.168.7.7"]
        ls = self.run_start(dcfg(listen="auto"), detect=lambda: found)
        self.assertEqual(ls.addresses(), ["127.0.0.1", "192.168.7.7"])
        for bad in ("8.8.8.8", "1.2.3.4", "169.254.9.9", "224.0.0.1", "127.0.0.2", "0.0.0.0"):
            self.assertNotIn(bad, self.binder.calls)

    def test_a_private_address_outside_allowed_networks_is_not_bound(self):
        ls = self.run_start(dcfg(listen="auto", allowed_networks=["192.168.0.0/16"]),
                            detect=lambda: ["127.0.0.1", "192.168.1.5", "10.0.0.2"])
        self.assertEqual(ls.addresses(), ["127.0.0.1", "192.168.1.5"])

    def test_default_detect_uses_netwatch_with_allowed_networks(self):
        seen = {}

        def bindable(found, nets):
            seen["found"], seen["nets"] = found, nets
            return ["127.0.0.1", "192.168.1.9"]

        self.binder = FakeBinder()
        self.retried = []
        with mock.patch.object(netwatch, "local_ipv4_addresses", return_value={"192.168.1.9", "8.8.8.8"}), \
                mock.patch.object(netwatch, "bindable_addresses", side_effect=bindable):
            ls = dns_server.start_listeners(
                None, dcfg(listen="auto", allowed_networks=["192.168.0.0/16"]), 5300, start=self.binder_multi,
                retry=lambda r, a, p, **k: self.binder_multi(r, a, p), on_change=None, wait=lambda t: True)
        self.addCleanup(ls.stop)
        self.assertEqual(seen, {"found": {"192.168.1.9", "8.8.8.8"}, "nets": ["192.168.0.0/16"]})
        self.assertEqual(ls.addresses(), ["127.0.0.1", "192.168.1.9"])

    def test_changes_are_published_to_the_run_status(self):
        runstate.reset()
        ls = dns_server.start_listeners(None, dcfg(listen="auto"), 5300, detect=lambda: ["127.0.0.1", "192.168.1.5"],
                                        start=self.binder_multi_new(), retry=self.retry_new(), wait=lambda t: True)
        self.addCleanup(ls.stop)
        st = runstate.read()["dns"]
        self.assertEqual((st["ok"], st["error"], st["listen"], st["port"]), (True, "", ["127.0.0.1", "192.168.1.5"], 5300))
        ls.sync(["127.0.0.1"])
        self.assertEqual(runstate.read()["dns"]["listen"], ["127.0.0.1"])

    def binder_multi_new(self):
        self.binder = FakeBinder()
        return self.binder_multi

    def retry_new(self):
        return lambda r, a, p, **k: self.binder_multi(r, a, p)


@unittest.skipUnless(os.name == "nt", "stands in for Windows Internet Connection Sharing (UDP 0.0.0.0:P)")
class WildcardHolderTests(unittest.TestCase):
    """A plain UDP socket on 0.0.0.0:P (no SO_REUSEADDR) plays the part of ICS. P is ephemeral, never 53."""

    def test_fallback_binds_specific_addresses_next_to_the_wildcard_holder(self):
        port = free_port_for(("127.0.0.1",))
        holder = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(holder.close)
        try:
            holder.bind(("0.0.0.0", port))
        except OSError:
            self.skipTest("cannot take 0.0.0.0:%d here" % port)
        with self.assertRaises(OSError):                                          # the wildcard really is blocked
            dns_server.start_servers(_Resolver(), ["0.0.0.0"], port)
        with self.assertLogs("netblock.dns", "WARNING") as cm:
            ls = dns_server.start_listeners(_Resolver(), dcfg(port=port), port, detect=lambda: ["127.0.0.1"],
                                            retry=lambda r, a, p, **k: dns_server.start_servers(r, a, p),
                                            owner=lambda p: "PID 4 (svchost.exe)", on_change=None,
                                            wait=lambda t: True)
        self.addCleanup(ls.stop)
        self.assertIn("is held by PID 4 (svchost.exe)", "\n".join(cm.output))
        self.assertEqual(ls.addresses(), ["127.0.0.1"])
        self.assertEqual(ask("127.0.0.1", port), "1.2.3.4")


# ------------------------------------------------------------------------------------------------ instance locks
def fake_lock(held=True, degraded=False):
    return mock.Mock(held=held, degraded=degraded)


class InstanceLockTests(unittest.TestCase):
    def setUp(self):
        runstate.reset()
        self.addCleanup(runstate.reset)

    def test_lock_paths_are_keyed_on_the_port(self):
        a, b = dns_server.instance_lock_paths(5300), dns_server.instance_lock_paths(5301)
        self.assertEqual([p.name for p in a], ["dns-5300.lock", "dns-5300.lock"])
        self.assertEqual(a[0], dns_server.DATA_DIR / "run" / "dns-5300.lock")
        self.assertEqual(a[1].parent, pathlib.Path(os.environ["NETBLOCK_LOCK_DIR"]))
        self.assertNotEqual(a[0], b[0])
        self.assertNotEqual(a[1], b[1])

    def test_machine_wide_lock_lives_in_programdata_or_the_temp_folder(self):
        env = {k: v for k, v in os.environ.items() if k != "NETBLOCK_LOCK_DIR"}
        env["ProgramData"] = os.path.join(tempfile.gettempdir(), "pd-test")
        with mock.patch.dict(os.environ, env, clear=True):
            machine = dns_server.instance_lock_paths(53)[1]
        root = env["ProgramData"] if os.name == "nt" else tempfile.gettempdir()
        self.assertEqual(machine, pathlib.Path(root) / "netblock" / "dns-53.lock")

    def test_refused_lock_exits_1_writes_nothing_and_prints_the_error(self):
        err = io.StringIO()
        with mock.patch.object(netwatch, "acquire_instance_lock", return_value=None) as acq, \
                mock.patch.object(sys, "stderr", err), self.assertLogs("netblock.dns", "ERROR") as cm:
            with self.assertRaises(SystemExit) as ex:
                dns_server.take_instance_locks(5300)
        self.assertEqual(ex.exception.code, 1)
        args, kw = acq.call_args
        self.assertEqual(pathlib.Path(args[0]).name, "dns-5300.lock")
        self.assertEqual(kw.get("wait", args[1] if len(args) > 1 else None), 20)
        for text in ("\n".join(cm.output), err.getvalue()):
            self.assertIn("another netblock DNS server is already running on port 5300", text)
            self.assertIn("not starting a second one", text)
        self.assertEqual(runstate.read(), {}, "a refused start must not touch status.json")
        self.assertFalse(runstate.status_file().exists())

    def test_refusal_leaves_a_running_first_instances_status_alone(self):
        runstate.update("dns", ok=True, error="", listen=["0.0.0.0"], port=5300)
        before = runstate.read()
        with mock.patch.object(netwatch, "acquire_instance_lock", return_value=None), \
                mock.patch.object(sys, "stderr", io.StringIO()), self.assertLogs("netblock.dns", "ERROR"):
            with self.assertRaises(SystemExit):
                dns_server.take_instance_locks(5300)
        self.assertEqual(runstate.read(), before)

    def test_a_refused_second_lock_releases_the_first(self):
        first = fake_lock()
        with mock.patch.object(netwatch, "acquire_instance_lock", side_effect=[first, None]), \
                mock.patch.object(sys, "stderr", io.StringIO()), self.assertLogs("netblock.dns", "ERROR") as cm:
            with self.assertRaises(SystemExit) as ex:
                dns_server.take_instance_locks(5300)
        self.assertEqual(ex.exception.code, 1)
        first.release.assert_called_once_with()
        self.assertIn(dns_server.instance_lock_paths(5300)[1].name, "\n".join(cm.output))

    def test_both_locks_are_taken_and_returned(self):
        a, b = fake_lock(), fake_lock()
        with mock.patch.object(netwatch, "acquire_instance_lock", side_effect=[a, b]) as acq:
            self.assertEqual(dns_server.take_instance_locks(5300), [a, b])
        self.assertEqual([pathlib.Path(c.args[0]) for c in acq.call_args_list], dns_server.instance_lock_paths(5300))

    def test_a_degraded_lock_warns_once_and_carries_on(self):
        a, b = fake_lock(), fake_lock(held=False, degraded=True)
        with mock.patch.object(netwatch, "acquire_instance_lock", side_effect=[a, b]), \
                self.assertLogs("netblock.dns", "WARNING") as cm:
            self.assertEqual(dns_server.take_instance_locks(5300), [a, b])
        self.assertEqual(len(cm.output), 1)
        self.assertIn("without protection", cm.output[0])

    def test_an_unexpected_exception_from_the_lock_does_not_stop_the_server(self):
        with mock.patch.object(netwatch, "acquire_instance_lock", side_effect=OSError("disk gone")), \
                self.assertLogs("netblock.dns", "WARNING") as cm:
            self.assertEqual(dns_server.take_instance_locks(5300), [])
        self.assertEqual(len(cm.output), 1)
        self.assertIn("without protection", cm.output[0])

    # -- real locks -------------------------------------------------------------------------------
    def data_dir(self):
        d = tempfile.mkdtemp(prefix="nb-data-")
        self.addCleanup(shutil.rmtree, d, True)
        return pathlib.Path(d)

    def test_two_different_ports_both_acquire(self):
        with mock.patch.object(dns_server, "DATA_DIR", self.data_dir()):
            one = dns_server.take_instance_locks(5311)
            two = dns_server.take_instance_locks(5312)
        self.addCleanup(dns_server._release_locks, one + two)
        self.assertEqual(len(one), 2)
        self.assertEqual(len(two), 2)
        self.assertTrue(all(lock.held for lock in one + two))

    def holder(self, path):
        """A real second process that holds the lock file `path` until its stdin is closed."""
        code = ("import sys; sys.path.insert(0, sys.argv[1]); from netblock import netwatch; "
                "l = netwatch.acquire_instance_lock(sys.argv[2], wait=0); print('READY' if l and l.held else 'FAIL', flush=True); "
                "sys.stdin.readline()")
        proc = subprocess.Popen([sys.executable, "-c", code, str(ROOT), str(path)], stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, text=True)

        def end():
            try:
                proc.stdin.close()
            except OSError:
                pass
            proc.wait(10)
            proc.stdout.close()
        self.addCleanup(end)
        self.assertEqual(proc.stdout.readline().strip(), "READY")
        return proc

    def test_same_port_in_another_data_folder_is_refused_by_the_machine_wide_lock(self):
        machine = dns_server.instance_lock_paths(5313)[1]
        self.holder(machine)
        with mock.patch.object(dns_server, "DATA_DIR", self.data_dir()), \
                mock.patch.object(sys, "stderr", io.StringIO()), self.assertLogs("netblock.dns", "ERROR"):
            with self.assertRaises(SystemExit) as ex:
                dns_server.take_instance_locks(5313, wait=0)
        self.assertEqual(ex.exception.code, 1)
        self.assertEqual(netwatch._LOCKS.get(os.path.normcase(os.path.abspath(
            str(dns_server.DATA_DIR / "run" / "dns-5313.lock")))), None)
        with mock.patch.object(dns_server, "DATA_DIR", self.data_dir()):      # another port is not affected
            other = dns_server.take_instance_locks(5314, wait=0)
        self.addCleanup(dns_server._release_locks, other)
        self.assertTrue(all(lock.held for lock in other))

    def test_same_port_same_data_folder_is_refused_by_the_folder_lock(self):
        data = self.data_dir()
        self.holder(data / "run" / "dns-5315.lock")
        with mock.patch.object(dns_server, "DATA_DIR", data), \
                mock.patch.object(sys, "stderr", io.StringIO()), self.assertLogs("netblock.dns", "ERROR"):
            with self.assertRaises(SystemExit):
                dns_server.take_instance_locks(5315, wait=0)

    def test_unusable_machine_folder_degrades_without_blocking(self):
        blocker = self.data_dir() / "blocker"
        blocker.write_text("a file where the folder should be")
        with mock.patch.object(dns_server, "DATA_DIR", self.data_dir()), \
                mock.patch.dict(os.environ, {"NETBLOCK_LOCK_DIR": str(blocker / "sub")}), \
                self.assertLogs("netblock.dns", "WARNING") as cm:
            locks = dns_server.take_instance_locks(5316, wait=0)
        self.addCleanup(dns_server._release_locks, locks)
        self.assertEqual(len(cm.output), 1)
        self.assertTrue(locks[0].held)
        self.assertTrue(locks[1].degraded)


class MainLockTests(unittest.TestCase):
    """main(): the locks use the real dns.port (--port or config.json), and both are released on every way out."""

    def setUp(self):
        runstate.reset()
        self.addCleanup(runstate.reset)
        self.locks = [fake_lock(), fake_lock()]

    def run_main(self, *argv, listeners=None, listen_error=None):
        patches = [
            mock.patch.object(sys, "argv", ["dns_server", "--no-dashboard", "--no-update"] + list(argv)),
            mock.patch.object(dns_server, "setup_logging"),
            mock.patch.object(netwatch, "acquire_instance_lock", side_effect=list(self.locks)),
            mock.patch.object(dns_server, "Matcher"), mock.patch.object(dns_server, "QueryLog"),
            mock.patch.object(dns_server, "FilterResolver"), mock.patch.object(dns_server, "build_event_store",
                                                                                  return_value=None),
            mock.patch.object(dns_server, "_lists_in_background"), mock.patch.object(dns_server, "start_auto_update"),
            mock.patch.object(dns_server, "start_device_tracker"), mock.patch.object(dns_server, "start_report_thread"),
            mock.patch.object(dns_server, "DOT_POOL"),
            mock.patch("netblock.devices.DeviceTracker"), mock.patch("netblock.history.History"),
            mock.patch.object(dns_server.time, "sleep", side_effect=KeyboardInterrupt),
        ]
        start = mock.patch.object(dns_server, "start_listeners", side_effect=listen_error, return_value=listeners)
        with contextlib.ExitStack() as stack:
            for p in patches:
                stack.enter_context(p)
            self.start = stack.enter_context(start)
            try:
                dns_server.main()
            except SystemExit as e:
                return e.code
        return None

    def test_both_locks_are_released_when_binding_fails(self):
        code = self.run_main("--port", "5392", listen_error=OSError(98, "in use"))
        self.assertEqual(code, 1)
        for lock in self.locks:
            lock.release.assert_called_once_with()

    def test_both_locks_are_released_in_the_finally(self):
        ls = mock.Mock(**{"addresses.return_value": ["127.0.0.1"]})
        self.run_main("--port", "5393", listeners=ls)
        ls.stop.assert_called_once_with()
        for lock in self.locks:
            lock.release.assert_called_once_with()

    def test_a_refused_start_never_binds_and_leaves_the_status_alone(self):
        self.locks = [None]
        err = io.StringIO()
        with mock.patch.object(sys, "stderr", err), self.assertLogs("netblock.dns", "ERROR"):
            code = self.run_main("--port", "5394", listeners=mock.Mock())
        self.assertEqual(code, 1)
        self.start.assert_not_called()
        self.assertIn("already running on port 5394", err.getvalue())
        self.assertEqual(runstate.read(), {})

    def test_lock_file_names_carry_the_port_from_the_command_line_and_the_config(self):
        seen = []

        def acquire(path, wait=20):
            seen.append(pathlib.Path(str(path)).name)
            return fake_lock()
        ls = mock.Mock(**{"addresses.return_value": ["127.0.0.1"]})
        self.locks = []
        with mock.patch.object(netwatch, "acquire_instance_lock", side_effect=acquire):
            self._run_with_own_acquire(["--port", "5395"], ls)
            self._run_with_own_acquire([], ls, cfg_port=5396)
        self.assertEqual(seen, ["dns-5395.lock", "dns-5395.lock", "dns-5396.lock", "dns-5396.lock"])

    def _run_with_own_acquire(self, argv, ls, cfg_port=None):
        cfg = config.load_config()
        if cfg_port:
            cfg["dns"]["port"] = cfg_port
        with mock.patch.object(sys, "argv", ["dns_server", "--no-dashboard", "--no-update"] + argv), \
                mock.patch.object(dns_server, "setup_logging"), \
                mock.patch.object(dns_server, "load_config_or_exit", return_value=cfg), \
                mock.patch.object(dns_server, "start_listeners", return_value=ls), \
                mock.patch.object(dns_server, "Matcher"), mock.patch.object(dns_server, "QueryLog"), \
                mock.patch.object(dns_server, "FilterResolver"), \
                mock.patch.object(dns_server, "build_event_store", return_value=None), \
                mock.patch.object(dns_server, "_lists_in_background"), mock.patch.object(dns_server, "start_auto_update"), \
                mock.patch.object(dns_server, "start_device_tracker"), \
                mock.patch.object(dns_server, "start_report_thread"), mock.patch.object(dns_server, "DOT_POOL"), \
                mock.patch("netblock.devices.DeviceTracker"), mock.patch("netblock.history.History"), \
                mock.patch.object(dns_server.time, "sleep", side_effect=KeyboardInterrupt):
            dns_server.main()


# ------------------------------------------------------------------------------------------------ config / healthcheck
class ConfigTests(unittest.TestCase):
    def problems(self, **over):
        cfg = config.load_config()
        cfg["dns"].update(over)
        return [m for lvl, m in config.validate_config(cfg) if "rebind_seconds" in m or "dns.listen" in m]

    def test_default_is_15_and_valid(self):
        self.assertEqual(config.DEFAULTS["dns"]["rebind_seconds"], 15)
        self.assertEqual(self.problems(), [])

    def test_rebind_seconds_accepts_5_to_3600(self):
        for v in (5, 15, 30.5, 3600):
            self.assertEqual(self.problems(rebind_seconds=v), [], v)

    def test_rebind_seconds_rejects_everything_else(self):
        for v in (0, 4, 4.99, 3601, -1, "15", None, True, [15], float("nan")):
            msgs = self.problems(rebind_seconds=v)
            self.assertEqual(len(msgs), 1, v)
            self.assertIn("dns.rebind_seconds must be a number between 5 and 3600", msgs[0])

    def test_listen_auto_and_the_other_forms_are_accepted(self):
        for v in ("auto", ["auto"], "0.0.0.0", ["0.0.0.0"], "127.0.0.1", ["127.0.0.1", "192.168.1.5"]):
            self.assertEqual(self.problems(listen=v), [], v)

    def test_listen_of_the_wrong_shape_is_reported(self):
        for v in (5, None, "", [], [""], [1, 2], {"a": 1}):
            msgs = self.problems(listen=v)
            self.assertEqual(len(msgs), 1, v)
            self.assertIn("dns.listen must be", msgs[0])

    def test_rebind_seconds_is_a_known_setting(self):
        self.assertEqual(config.unknown_keys({"dns": {"rebind_seconds": 20, "listen": "auto"}}), [])

    def test_a_bad_rebind_value_never_makes_the_server_refuse_to_start(self):
        cfg = config.load_config()
        cfg["dns"]["rebind_seconds"] = 1
        fatal, other = config.startup_validate(cfg)
        self.assertFalse([m for m in fatal if "rebind" in m])
        self.assertTrue([m for m in other if "rebind_seconds" in m])


class ProbeHostTests(unittest.TestCase):
    def test_auto_is_probed_on_loopback(self):
        for v in ("auto", "AUTO", ["auto"], ["auto", "192.168.1.5"]):
            self.assertEqual(healthcheck.probe_host(v), "127.0.0.1", v)

    def test_the_other_values_are_unchanged(self):
        self.assertEqual(healthcheck.probe_host("0.0.0.0"), "127.0.0.1")
        self.assertEqual(healthcheck.probe_host(None), "127.0.0.1")
        self.assertEqual(healthcheck.probe_host("192.168.1.5"), "192.168.1.5")
        self.assertEqual(healthcheck.probe_host(["10.0.0.2", "127.0.0.1"]), "10.0.0.2")


# ------------------------------------------------------------------------------------------------ fix cycle 1
def busy_wildcard_binder(extra_fail=()):
    """A start_pair / start replacement: any bind that includes 0.0.0.0 fails with WinError 10048, the rest works."""
    class Busy(FakeBinder):
        def __call__(self, resolver, addrs, port):
            if "0.0.0.0" in addrs:
                raise OSError(10048, "Only one usage of each socket address")
            return super().__call__(resolver, addrs, port)
    return Busy(fail=extra_fail)


class HolderTests(unittest.TestCase):
    """Item 1b: the address fallback is for foreign holders (svchost ...), never for another netblock."""

    def start(self, owner, retry=None, d=None):
        self.binder = busy_wildcard_binder()
        self.retried = []

        def default_retry(resolver, addrs, port, **k):
            self.retried.append(list(addrs))
            if "0.0.0.0" in addrs:
                raise OSError(10048, "still in use")
            return self.binder(resolver, addrs, port)
        ls = dns_server.start_listeners(None, d or dcfg(), 5300, detect=lambda: ["127.0.0.1", "192.168.1.5"],
                                        start=self.binder, retry=retry or default_retry, owner=lambda p: owner,
                                        on_change=None, wait=lambda t: True)
        self.addCleanup(ls.stop)
        return ls

    def test_a_python_or_netblock_holder_is_refused_with_a_clear_error(self):
        for who in ("PID 4321 (python.exe)", "PID 9 (PYTHONW.EXE)", "PID 1 (netblock.exe), PID 2 (svchost.exe)"):
            with self.assertLogs("netblock.dns", "ERROR") as cm, self.assertRaises(OSError) as ex:
                self.start(who)
            self.assertIn("UDP 5300 is held by %s - another netblock?" % who, str(ex.exception))
            self.assertIn("another netblock?", "\n".join(cm.output))
            self.assertEqual(self.retried, [["0.0.0.0"]], "the old retry-then-exit path must have run on the wildcard")
            self.assertEqual(self.binder.calls, [], "nothing may have been bound as a fallback")

    def test_a_predecessor_that_leaves_during_the_retry_lets_the_start_succeed(self):
        binder = FakeBinder()

        def retry(resolver, addrs, port, **k):
            return binder(resolver, addrs, port)
        self.binder = busy_wildcard_binder()
        with self.assertLogs("netblock.dns", "ERROR"):
            ls = self.start("PID 4321 (python.exe)", retry=retry)
        self.assertEqual(ls.addresses(), ["0.0.0.0"])

    def test_a_foreign_holder_still_gets_the_fallback(self):
        with self.assertLogs("netblock.dns", "WARNING") as cm:
            ls = self.start("PID 4 (svchost.exe)")
        self.assertEqual(ls.addresses(), ["127.0.0.1", "192.168.1.5"])
        self.assertIn("held by PID 4 (svchost.exe)", "\n".join(cm.output))

    def test_an_unknown_holder_falls_back_and_says_so(self):
        with self.assertLogs("netblock.dns", "INFO") as cm:
            ls = self.start("")
        self.assertEqual(ls.addresses(), ["127.0.0.1", "192.168.1.5"])
        self.assertIn("cannot tell who holds", "\n".join(cm.output))

    def test_the_holder_helper(self):
        for who, want in (("PID 1 (python.exe)", True), ("pid 2 (Netblock)", True), ("PID 3 (svchost.exe)", False),
                          ("", False), (None, False)):
            self.assertEqual(dns_server.holder_is_netblock(who), want, who)


class FollowAddressesTests(unittest.TestCase):
    def test_false_turns_the_wildcard_fallback_off(self):
        binder = busy_wildcard_binder()
        retried = []

        def retry(resolver, addrs, port, **k):
            retried.append(list(addrs))
            raise OSError(10048, "in use after the retries")
        with self.assertRaises(OSError):
            dns_server.start_listeners(None, dcfg(follow_addresses=False), 5300, detect=lambda: ["127.0.0.1"],
                                       start=binder, retry=retry, owner=lambda p: "PID 4 (svchost.exe)",
                                       on_change=None, wait=lambda t: True)
        self.assertEqual(retried, [["0.0.0.0"]])
        self.assertEqual(binder.calls, [])

    def test_true_is_the_default(self):
        self.assertIs(config.DEFAULTS["dns"]["follow_addresses"], True)
        ls = dns_server.start_listeners(None, dcfg(), 5300, detect=lambda: ["127.0.0.1"], start=busy_wildcard_binder(),
                                        retry=lambda r, a, p, **k: FakeBinder()(r, a, p), owner=lambda p: "PID 4 (svchost.exe)",
                                        on_change=None, wait=lambda t: True)
        self.addCleanup(ls.stop)
        self.assertEqual(ls.addresses(), ["127.0.0.1"])

    def test_auto_mode_ignores_it(self):
        ls = dns_server.start_listeners(None, dcfg(listen="auto", follow_addresses=False), 5300,
                                        detect=lambda: ["127.0.0.1", "10.0.0.2"], start=FakeBinder(),
                                        retry=lambda r, a, p, **k: FakeBinder()(r, a, p), on_change=None,
                                        wait=lambda t: True)
        self.addCleanup(ls.stop)
        self.assertEqual(ls.addresses(), ["127.0.0.1", "10.0.0.2"])

    def test_config_validation(self):
        base = config.load_config()
        for v in (True, False):
            base["dns"]["follow_addresses"] = v
            self.assertEqual([m for lvl, m in config.validate_config(base) if "follow_addresses" in m], [])
        for v in ("yes", 1, 0, None, [True]):
            base["dns"]["follow_addresses"] = v
            msgs = [m for lvl, m in config.validate_config(base) if "follow_addresses" in m]
            self.assertEqual(len(msgs), 1, v)
            self.assertIn("dns.follow_addresses must be true or false", msgs[0])

    def test_defaults_file_has_the_key(self):
        import json
        ref = json.loads((ROOT / "config.defaults.json").read_text(encoding="utf-8"))
        self.assertIs(ref["dns"]["follow_addresses"], True)
        self.assertEqual(ref["dns"]["rebind_seconds"], 15)


class FollowAddressesValueTests(unittest.TestCase):
    """N5: tolerant reading of dns.follow_addresses (the validation still reports a wrong type)."""

    def test_off_values(self):
        for v in (False, 0, 0.0, "false", "FALSE", " False ", "no", "No", "off", "OFF", "0", " 0 "):
            self.assertFalse(dns_server.follow_addresses({"follow_addresses": v}), repr(v))

    def test_on_values(self):
        for v in (True, 1, "true", "yes", "on", "1", "", "maybe", None, [], {"a": 1}):
            self.assertTrue(dns_server.follow_addresses({"follow_addresses": v}), repr(v))
        self.assertTrue(dns_server.follow_addresses({}))

    def test_an_off_value_of_any_accepted_spelling_turns_the_fallback_off(self):
        for v in (0, "false", " No ", "OFF", "0", False):
            binder = busy_wildcard_binder()
            retried = []

            def retry(resolver, addrs, port, **k):
                retried.append(list(addrs))
                raise OSError(10048, "in use after the retries")
            with self.assertRaises(OSError):
                dns_server.start_listeners(None, dcfg(follow_addresses=v), 5300, detect=lambda: ["127.0.0.1"],
                                           start=binder, retry=retry, owner=lambda p: "PID 4 (svchost.exe)",
                                           on_change=None, wait=lambda t: True)
            self.assertEqual(retried, [["0.0.0.0"]], repr(v))
            self.assertEqual(binder.calls, [], repr(v))

    def test_an_on_value_keeps_the_fallback(self):
        for v in (True, 1, "yes", "true", "garbage"):
            ls = dns_server.start_listeners(None, dcfg(follow_addresses=v), 5300, detect=lambda: ["127.0.0.1"],
                                            start=busy_wildcard_binder(),
                                            retry=lambda r, a, p, **k: FakeBinder()(r, a, p),
                                            owner=lambda p: "PID 4 (svchost.exe)", on_change=None, wait=lambda t: True)
            self.addCleanup(ls.stop)
            self.assertEqual(ls.addresses(), ["127.0.0.1"], repr(v))


class WhitespaceTests(unittest.TestCase):
    def test_whitespace_is_stripped_in_the_mode_and_in_the_addresses(self):
        self.assertEqual(listen_mode({"listen": "  auto "}), "auto")
        self.assertEqual(listen_mode({"listen": [" 0.0.0.0 "]}), "wildcard")
        self.assertEqual(dns_server.listen_addresses({"listen": " 192.168.1.5 "}), ["192.168.1.5"])
        self.assertEqual(dns_server.listen_addresses({"listen": [" 10.0.0.2", "10.0.0.3 "], "listen6": " :: "}),
                         ["10.0.0.2", "10.0.0.3", "::"])
        self.assertEqual(dns_server.listen_addresses({"listen": " auto ", "listen6": " ::1 "}), ["127.0.0.1", "::1"])
        self.assertEqual(dns_server.listen_extras({"listen": [" auto", " 10.0.0.2 "], "listen6": ""}), ["10.0.0.2"])

    def test_a_padded_listen_value_reaches_the_bind_stripped(self):
        binder = FakeBinder()
        ls = dns_server.start_listeners(None, dcfg(listen=" 127.0.0.1 "), 5300, start=binder,
                                        retry=lambda r, a, p, **k: binder(r, a, p), on_change=None)
        self.addCleanup(ls.stop)
        self.assertEqual(binder.calls, ["127.0.0.1"])


class WeirdAddressTests(unittest.TestCase):
    """Item 7: any exception from one address is that address's problem only."""

    def test_a_non_oserror_failure_is_logged_once_and_the_others_still_bind(self):
        class Weird(FakeBinder):
            def __call__(self, resolver, addrs, port):
                if addrs[0] == "10.9.9.9":
                    raise UnicodeError("label empty or too long")
                if addrs[0] == "10.8.8.8":
                    raise ValueError("bad address")
                return super().__call__(resolver, addrs, port)
        binder = Weird()
        ls = ListenerSet(None, 5300, start_pair=binder)
        self.addCleanup(ls.stop)
        with self.assertLogs("netblock.dns", "WARNING") as cm:
            for _ in range(3):
                ls.sync(["10.9.9.9", "10.8.8.8", "192.168.1.5"])
        self.assertEqual(ls.addresses(), ["127.0.0.1", "192.168.1.5"])
        self.assertEqual(len([m for m in cm.output if "10.9.9.9" in m]), 1, cm.output)
        self.assertEqual(len([m for m in cm.output if "10.8.8.8" in m]), 1, cm.output)

    def test_the_initial_sync_of_start_listeners_survives_a_weird_address(self):
        class Weird(FakeBinder):
            def __call__(self, resolver, addrs, port):
                if addrs[0] == "10.9.9.9":
                    raise UnicodeError("boom")
                return super().__call__(resolver, addrs, port)
        binder = Weird()
        with self.assertLogs("netblock.dns", "WARNING"):
            ls = dns_server.start_listeners(None, dcfg(listen="auto"), 5300, start=binder,
                                            retry=lambda r, a, p, **k: binder(r, a, p),
                                            detect=lambda: ["127.0.0.1", "10.9.9.9", "192.168.1.5"],
                                            on_change=None, wait=lambda t: True)
        self.addCleanup(ls.stop)
        self.assertEqual(ls.addresses(), ["127.0.0.1", "192.168.1.5"])

    def test_the_watcher_cycle_survives_a_weird_address(self):
        class Weird(FakeBinder):
            def __call__(self, resolver, addrs, port):
                if addrs[0] == "10.9.9.9":
                    raise UnicodeError("boom")
                return super().__call__(resolver, addrs, port)
        binder = Weird()
        seen = threading.Event()
        n = []

        def detect():
            n.append(1)
            if len(n) > 2:
                seen.set()
            return ["127.0.0.1", "10.9.9.9", "192.168.1.5"]
        ls = ListenerSet(None, 5300, detect=detect, start_pair=binder, interval=0.02)
        self.addCleanup(ls.stop)
        with self.assertLogs("netblock.dns", "WARNING") as cm:
            ls.start_watcher()
            self.assertTrue(seen.wait(3.0))
            ls.stop()
        self.assertEqual(ls.addresses(), [])
        self.assertEqual(len([m for m in cm.output if "10.9.9.9" in m]), 1, cm.output)
        self.assertEqual(len([m for m in cm.output if "address watcher" in m]), 0, "the cycle itself must not have failed")
        self.assertIn("192.168.1.5", binder.bound)

    def test_non_text_addresses_are_ignored(self):
        binder = FakeBinder()
        ls = ListenerSet(None, 5300, start_pair=binder, allow=dns_server.bind_guard(dcfg()))
        self.addCleanup(ls.stop)
        ls.sync([None, 5, b"10.0.0.2", ["10.0.0.3"], "192.168.1.5"])
        self.assertEqual(ls.addresses(), ["127.0.0.1", "192.168.1.5"])


class AddressRuleAgreementTests(unittest.TestCase):
    """Item 4 / 12d: bind_guard and netwatch.bindable_addresses are the same rule."""

    ADDRS = ["127.0.0.1", "127.0.0.2", "0.0.0.0", "0.1.2.3", "10.1.2.3", "100.64.0.9", "100.101.1.1", "169.254.4.4",
             "172.16.5.5", "172.32.0.1", "192.168.137.1", "192.168.1.5", "198.18.0.5", "203.0.113.9", "224.0.0.9",
             "240.0.0.5", "255.255.255.255", "8.8.8.8", "not-an-ip", "", "::1", "10.0.0.1/8"]
    NETWORKS = [
        ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10"],
        ["100.64.0.0/10", "192.168.0.0/16"],
        ["0.0.0.0/0"],
        ["198.18.0.0/15", "240.0.0.0/4", "0.0.0.0/8", "224.0.0.0/4"],
        [],
    ]

    def test_guard_and_bindable_addresses_agree_on_every_address(self):
        for nets in self.NETWORKS:
            guard = dns_server.bind_guard({"allowed_networks": nets})
            bindable = set(netwatch.bindable_addresses(self.ADDRS, nets))
            for a in self.ADDRS:
                self.assertEqual(guard(a), a in bindable, "%s with %s" % (a, nets))
            self.assertIn("127.0.0.1", bindable)

    def test_specific_cases(self):
        guard = dns_server.bind_guard({"allowed_networks": ["100.64.0.0/10", "0.0.0.0/0"]})
        self.assertTrue(guard("100.101.1.1"))                       # allowed by the user: bound (was dropped silently)
        self.assertTrue(guard("198.18.0.5"))                        # inside 0.0.0.0/0 and not special
        for special in ("0.0.0.0", "0.1.2.3", "224.0.0.9", "240.0.0.5", "255.255.255.255", "169.254.4.4", "127.0.0.2"):
            self.assertFalse(guard(special), special)
        self.assertFalse(dns_server.bind_guard({"allowed_networks": ["192.168.0.0/16"]})("100.101.1.1"))
        self.assertFalse(dns_server.bind_guard({"allowed_networks": ["192.168.0.0/16"]})("198.18.0.5"))

    def test_the_skipped_address_is_logged_once_at_info(self):
        netwatch._skip_logged = set()
        self.addCleanup(setattr, netwatch, "_skip_logged", set())
        with self.assertLogs("netblock.netwatch", "INFO") as cm:
            for _ in range(4):
                netwatch.bindable_addresses(["192.168.1.5", "100.101.1.1"], ["192.168.0.0/16"])
        self.assertEqual(len(cm.output), 1, cm.output)
        self.assertIn("not listening on 100.101.1.1: not in dns.allowed_networks", cm.output[0])
        netwatch.bindable_addresses(["192.168.1.5"], ["192.168.0.0/16"])             # it vanishes ...
        with self.assertLogs("netblock.netwatch", "INFO") as cm:                       # ... and comes back: logged again
            netwatch.bindable_addresses(["100.101.1.1"], ["192.168.0.0/16"])
        self.assertEqual(len(cm.output), 1)

    def test_special_addresses_are_not_logged_as_outside_the_acl(self):
        netwatch._skip_logged = set()
        self.addCleanup(setattr, netwatch, "_skip_logged", set())
        with self.assertNoLogs("netblock.netwatch", "INFO"):
            netwatch.bindable_addresses(["169.254.1.1", "224.0.0.1", "127.0.0.2", "0.0.0.0", "240.0.0.1"], ["0.0.0.0/0"])


class PortOwnerCheckTests(unittest.TestCase):
    """Item 10: `netblock doctor` must not warn when netblock listens on specific addresses next to a foreign wildcard."""
    CFG = {"dns": {"port": 53}, "dashboard": {"port": 3000}}
    FOUND = [{"address": "0.0.0.0", "pid": 4, "name": "svchost"},
             {"address": "127.0.0.1", "pid": 777, "name": "python"},
             {"address": "192.168.1.5", "pid": 777, "name": "python"}]

    def check(self, status, found=None, listening=lambda h, p: False):
        return cli.check_dns_port_owner(self.CFG, listening=listening, owners=lambda p: found or self.FOUND,
                                        status=lambda: status)

    def status(self, **dns):
        d = {"ok": True, "error": "", "listen": ["127.0.0.1", "192.168.1.5"], "port": 53}
        d.update(dns)
        return {"pid": 777, "dns": d}

    def test_specific_listeners_next_to_a_foreign_wildcard_is_ok(self):
        r = self.check(self.status())
        self.assertEqual(r.level, "ok")
        self.assertIn("netblock listens on specific addresses (127.0.0.1, 192.168.1.5)", r.detail)
        self.assertIn("svchost on 0.0.0.0 pid 4 holds the wildcard", r.detail)

    def test_still_a_warning_when_the_status_does_not_back_it_up(self):
        for st in ({}, {"pid": 777, "dns": {"ok": False, "listen": ["127.0.0.1"]}},
                   self.status(listen=["0.0.0.0"]), self.status(listen=[]), self.status(ok=None),
                   {"pid": 999, "dns": self.status()["dns"]}):
            r = self.check(st)
            self.assertEqual(r.level, "warn", st)

    def test_the_old_cases_are_unchanged(self):
        owner = lambda p: [{"address": "0.0.0.0:53", "pid": 4, "name": "svchost"}]  # noqa: E731
        self.assertEqual(cli.check_dns_port_owner(self.CFG, listening=lambda h, p: False, owners=owner,
                                                  status=lambda: {}).level, "warn")
        self.assertEqual(cli.check_dns_port_owner(self.CFG, listening=lambda h, p: True, owners=owner,
                                                  status=lambda: {}).level, "ok")
        self.assertEqual(cli.check_dns_port_owner(self.CFG, owners=lambda p: [], status=lambda: {}).level, "ok")


if __name__ == "__main__":
    unittest.main()
