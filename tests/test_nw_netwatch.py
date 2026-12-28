"""Tests for netblock.netwatch: local address discovery, the bindable-address filter and the one-instance lock.

Fully offline: getaddrinfo / `ip` output are faked, the lock tests use temp folders (and a real second process).
"""
import os
import pathlib
import shutil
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

import _isolate  # noqa: E402,F401  (temp NETBLOCK_HOME / user dir: tests never touch the real data)

from netblock import netwatch  # noqa: E402

IP_OUTPUT = """\
1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever preferred_lft forever
2: eth0    inet 192.168.1.20/24 brd 192.168.1.255 scope global dynamic eth0\\       valid_lft 86000sec
3: docker0    inet 172.17.0.1/16 brd 172.17.255.255 scope global docker0\\       valid_lft forever
4: tailscale0    inet 100.101.102.103/32 scope global tailscale0\\       valid_lft forever
5: weird    inet 999.1.1.1/24 scope global weird
"""


def gai_result(*addrs):
    return [(2, 1, 6, "", (a, 0)) for a in addrs]


def fake_gai(*addrs):
    return lambda host, port, family: gai_result(*addrs)


def no_lan():
    return mock.patch.object(netwatch, "lan_ip", return_value="127.0.0.1")


class LocalAddressTests(unittest.TestCase):
    def test_union_of_sources_with_validation(self):
        # not Linux (Windows): lan_ip() + getaddrinfo(hostname) are unioned, `ip` is never run
        with mock.patch.object(netwatch, "lan_ip", return_value="192.168.1.20"), \
                mock.patch.object(netwatch, "_is_linux", return_value=False):
            found = netwatch.local_ipv4_addresses(
                getaddrinfo=fake_gai("10.0.0.5", "not-an-ip", "192.168.1.20"),
                hostname=lambda: "box", run=lambda cmd: IP_OUTPUT)
        self.assertEqual(found, {"192.168.1.20", "10.0.0.5"})

    def test_linux_union_of_lan_ip_and_the_ip_command(self):
        with mock.patch.object(netwatch, "lan_ip", return_value="192.168.1.99"), \
                mock.patch.object(netwatch, "_is_linux", return_value=True):
            found = netwatch.local_ipv4_addresses(getaddrinfo=fake_gai("10.0.0.5"), hostname=lambda: "box",
                                                  run=lambda cmd: IP_OUTPUT)
        self.assertEqual(found, {"192.168.1.99", "192.168.1.20", "127.0.0.1", "172.17.0.1", "100.101.102.103"})

    def test_linux_does_not_ask_getaddrinfo_when_ip_produced_addresses(self):
        calls = []

        def gai(host, port, family):
            calls.append(host)
            return gai_result("10.0.0.5")
        with no_lan(), mock.patch.object(netwatch, "_is_linux", return_value=True):
            found = netwatch.local_ipv4_addresses(getaddrinfo=gai, hostname=lambda: "box", run=lambda cmd: IP_OUTPUT)
        self.assertEqual(calls, [], "the host name must not be sent to the resolver every check")
        self.assertNotIn("10.0.0.5", found)

    def test_linux_asks_getaddrinfo_when_ip_produced_nothing(self):
        for out in ("", None, "garbage", "inet 300.1.1.1/8"):
            calls = []

            def gai(host, port, family, calls=calls):
                calls.append(host)
                return gai_result("10.0.0.5")
            with no_lan(), mock.patch.object(netwatch, "_is_linux", return_value=True):
                found = netwatch.local_ipv4_addresses(getaddrinfo=gai, hostname=lambda: "box", run=lambda cmd, o=out: o)
            self.assertEqual(calls, ["box"], out)
            self.assertEqual(found, {"10.0.0.5"})

    def test_off_linux_getaddrinfo_is_always_asked(self):
        calls = []

        def gai(host, port, family):
            calls.append(host)
            return gai_result("10.0.0.5")
        with no_lan(), mock.patch.object(netwatch, "_is_linux", return_value=False):
            netwatch.local_ipv4_addresses(getaddrinfo=gai, hostname=lambda: "box")
        self.assertEqual(calls, ["box"])

    def test_point_to_point_addresses_are_found(self):
        out = ("5: tun0    inet 10.8.0.1 peer 10.8.0.2/32 scope global tun0\\       valid_lft forever\n"
               "6: wg0    inet 10.66.66.2/32 scope global wg0\\       valid_lft forever\n"
               "7: ppp0    inet 100.64.5.5 peer 100.64.0.1/32 scope global ppp0\\\n")
        self.assertEqual(sorted(netwatch._INET_RE.findall(out)), ["10.66.66.2", "10.8.0.1", "100.64.5.5"])
        with no_lan(), mock.patch.object(netwatch, "_is_linux", return_value=True):
            found = netwatch.local_ipv4_addresses(getaddrinfo=fake_gai(), hostname=lambda: "h", run=lambda c: out)
        self.assertEqual(found, {"10.8.0.1", "10.66.66.2", "100.64.5.5"})
        self.assertNotIn("10.8.0.2", found)                       # the peer is the other end, not ours

    def test_loopback_lan_ip_is_ignored(self):
        with mock.patch.object(netwatch, "lan_ip", return_value="127.0.0.1"), \
                mock.patch.object(netwatch, "_is_linux", return_value=False):
            found = netwatch.local_ipv4_addresses(getaddrinfo=fake_gai(), hostname=lambda: "box")
        self.assertEqual(found, set())

    def test_getaddrinfo_called_with_hostname_and_af_inet(self):
        calls = []

        def gai(host, port, family):
            calls.append((host, port, family))
            return gai_result("10.1.1.1")
        with no_lan(), mock.patch.object(netwatch, "_is_linux", return_value=False):
            found = netwatch.local_ipv4_addresses(getaddrinfo=gai, hostname=lambda: "myhost")
        self.assertEqual(calls, [("myhost", None, netwatch.socket.AF_INET)])
        self.assertEqual(found, {"10.1.1.1"})

    def test_getaddrinfo_raising_contributes_nothing(self):
        def boom(*a):
            raise OSError("no resolver")
        with mock.patch.object(netwatch, "lan_ip", return_value="192.168.7.7"), \
                mock.patch.object(netwatch, "_is_linux", return_value=False):
            self.assertEqual(netwatch.local_ipv4_addresses(getaddrinfo=boom, hostname=lambda: "h"), {"192.168.7.7"})

    def test_hostname_raising_contributes_nothing(self):
        def boom():
            raise OSError("no hostname")
        with no_lan(), mock.patch.object(netwatch, "_is_linux", return_value=False):
            self.assertEqual(netwatch.local_ipv4_addresses(getaddrinfo=fake_gai("10.0.0.1"), hostname=boom), set())

    def test_getaddrinfo_garbage_shape_does_not_raise(self):
        with no_lan(), mock.patch.object(netwatch, "_is_linux", return_value=False):
            found = netwatch.local_ipv4_addresses(getaddrinfo=lambda *a: [None, (1,), 5], hostname=lambda: "h")
        self.assertEqual(found, set())

    def test_hanging_getaddrinfo_is_abandoned(self):
        release = threading.Event()

        def hang(*a):
            release.wait(10)
            return gai_result("10.9.9.9")
        try:
            with no_lan(), mock.patch.object(netwatch, "_is_linux", return_value=False), \
                    mock.patch.object(netwatch, "GETADDRINFO_TIMEOUT", 0.2):
                t0 = time.monotonic()
                found = netwatch.local_ipv4_addresses(getaddrinfo=hang, hostname=lambda: "h")
                elapsed = time.monotonic() - t0
        finally:
            release.set()
        self.assertEqual(found, set())
        self.assertLess(elapsed, 3.0)

    def test_lan_ip_raising_is_survived(self):
        with mock.patch.object(netwatch, "lan_ip", side_effect=RuntimeError("x")), \
                mock.patch.object(netwatch, "_is_linux", return_value=False):
            self.assertEqual(netwatch.local_ipv4_addresses(getaddrinfo=fake_gai("10.2.2.2"), hostname=lambda: "h"),
                             {"10.2.2.2"})

    def test_ip_command_not_used_off_linux(self):
        run = mock.Mock(return_value=IP_OUTPUT)
        with no_lan(), mock.patch.object(netwatch, "_is_linux", return_value=False):
            found = netwatch.local_ipv4_addresses(getaddrinfo=fake_gai(), hostname=lambda: "h", run=run)
        run.assert_not_called()
        self.assertEqual(found, set())

    def test_ip_command_receives_expected_argv(self):
        run = mock.Mock(return_value="")
        with no_lan(), mock.patch.object(netwatch, "_is_linux", return_value=True):
            netwatch.local_ipv4_addresses(getaddrinfo=fake_gai(), hostname=lambda: "h", run=run)
        run.assert_called_once_with(["ip", "-4", "-o", "addr", "show"])

    def test_ip_command_failures_contribute_nothing(self):
        for exc in (FileNotFoundError("ip"), subprocess.TimeoutExpired("ip", 3), OSError("x")):
            def run(cmd, exc=exc):
                raise exc
            with no_lan(), mock.patch.object(netwatch, "_is_linux", return_value=True):
                self.assertEqual(
                    netwatch.local_ipv4_addresses(getaddrinfo=fake_gai("10.3.3.3"), hostname=lambda: "h", run=run),
                    {"10.3.3.3"})

    def test_ip_command_garbage_output(self):
        for out in ("", "inet", "inet 1.2.3/24", "inet 300.1.1.1/8", None, 7, "\x00\xff garbage"):
            with no_lan(), mock.patch.object(netwatch, "_is_linux", return_value=True):
                self.assertEqual(
                    netwatch.local_ipv4_addresses(getaddrinfo=fake_gai(), hostname=lambda: "h", run=lambda c, o=out: o),
                    set(), out)

    def test_default_run_missing_ip_binary(self):
        with mock.patch.object(netwatch.subprocess, "run", side_effect=FileNotFoundError("ip")):
            self.assertEqual(netwatch._default_run(["ip"]), "")
        with mock.patch.object(netwatch.subprocess, "run", side_effect=subprocess.TimeoutExpired("ip", 3)):
            self.assertEqual(netwatch._default_run(["ip"]), "")

    def test_default_run_uses_timeout_and_capture(self):
        fake = mock.Mock(stdout="inet 10.0.0.9/8")
        with mock.patch.object(netwatch.subprocess, "run", return_value=fake) as r:
            self.assertEqual(netwatch._default_run(["ip", "-4"]), "inet 10.0.0.9/8")
        kwargs = r.call_args.kwargs
        self.assertEqual(kwargs["timeout"], 3.0)
        self.assertTrue(kwargs["capture_output"])
        self.assertEqual(kwargs["errors"], "replace")

    def test_real_call_never_raises_and_returns_valid_set(self):
        # Uses the real lan_ip / getaddrinfo(hostname): no packet is sent, nothing binds.
        found = netwatch.local_ipv4_addresses()
        self.assertIsInstance(found, set)
        for a in found:
            netwatch.ipaddress.IPv4Address(a)


class BindableTests(unittest.TestCase):
    PRIVATE = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]

    def test_always_starts_with_loopback(self):
        self.assertEqual(netwatch.bindable_addresses([], []), ["127.0.0.1"])
        self.assertEqual(netwatch.bindable_addresses(None, None), ["127.0.0.1"])
        self.assertEqual(netwatch.bindable_addresses(["192.168.1.2"], []), ["127.0.0.1"])

    def test_private_included_public_excluded(self):
        got = netwatch.bindable_addresses(["192.168.1.20", "8.8.8.8", "203.0.113.9"], self.PRIVATE)
        self.assertEqual(got, ["127.0.0.1", "192.168.1.20"])

    def test_public_included_only_when_allowed(self):
        got = netwatch.bindable_addresses(["203.0.113.9"], ["203.0.113.0/24"])
        self.assertEqual(got, ["127.0.0.1", "203.0.113.9"])

    def test_special_addresses_excluded_even_when_allowed(self):
        found = ["169.254.10.10", "127.0.0.2", "0.0.0.0", "224.0.0.251", "255.255.255.255", "127.0.0.1"]
        got = netwatch.bindable_addresses(found, ["0.0.0.0/0"])
        self.assertEqual(got, ["127.0.0.1"])

    def test_tailscale_excluded_by_default_acl(self):
        self.assertEqual(netwatch.bindable_addresses(["100.101.102.103"], self.PRIVATE), ["127.0.0.1"])

    def test_wsl_address_included(self):
        got = netwatch.bindable_addresses(["172.25.16.1", "192.168.0.5"], self.PRIVATE)
        self.assertEqual(got, ["127.0.0.1", "172.25.16.1", "192.168.0.5"])

    def test_numeric_not_lexical_order_and_no_duplicates(self):
        found = ["192.168.1.100", "192.168.1.20", "10.0.0.9", "10.0.0.10", "192.168.1.20", "10.0.0.9"]
        got = netwatch.bindable_addresses(found, self.PRIVATE)
        self.assertEqual(got, ["127.0.0.1", "10.0.0.9", "10.0.0.10", "192.168.1.20", "192.168.1.100"])

    def test_accepts_any_iterable(self):
        got = netwatch.bindable_addresses({"10.0.0.2"}, iter(self.PRIVATE))
        self.assertEqual(got, ["127.0.0.1", "10.0.0.2"])

    def test_garbage_in_found_is_ignored(self):
        found = ["", "abc", "1.2.3", "300.1.1.1", None, 5, b"10.0.0.1", "10.0.0.1/8", "::1", "10.0.0.3"]
        self.assertEqual(netwatch.bindable_addresses(found, self.PRIVATE), ["127.0.0.1", "10.0.0.3"])

    def test_garbage_in_networks_is_ignored(self):
        nets = ["", "nonsense", None, 7, "10.0.0.0/99", "fe80::/10", "192.168.0.0/16"]
        got = netwatch.bindable_addresses(["192.168.4.4", "10.1.1.1"], nets)
        self.assertEqual(got, ["127.0.0.1", "192.168.4.4"])

    def test_slash32_and_slash0_respected(self):
        self.assertEqual(netwatch.bindable_addresses(["10.0.0.1", "10.0.0.2"], ["10.0.0.2/32"]),
                         ["127.0.0.1", "10.0.0.2"])
        self.assertEqual(netwatch.bindable_addresses(["10.0.0.1", "8.8.8.8"], ["0.0.0.0/0"]),
                         ["127.0.0.1", "10.0.0.1"])             # 8.8.8.8 is public: never, even with 0.0.0.0/0

    def test_bare_address_and_host_bits_accepted(self):
        self.assertEqual(netwatch.bindable_addresses(["10.0.0.7"], ["10.0.0.7"]), ["127.0.0.1", "10.0.0.7"])
        self.assertEqual(netwatch.bindable_addresses(["192.168.9.9"], ["192.168.1.5/16"]),
                         ["127.0.0.1", "192.168.9.9"])

    def test_whitespace_tolerated(self):
        self.assertEqual(netwatch.bindable_addresses([" 10.0.0.4 "], [" 10.0.0.0/8 "]), ["127.0.0.1", "10.0.0.4"])


class ListenCandidateTests(unittest.TestCase):
    """is_listen_candidate / is_special_address: the one rule that bind_guard and bindable_addresses share."""

    def test_special_addresses_are_never_candidates(self):
        for a in ("0.0.0.0", "0.1.2.3", "127.0.0.2", "127.255.255.255", "169.254.1.1", "224.0.0.1", "239.255.255.250",
                  "240.0.0.1", "255.255.255.254", "255.255.255.255", "not-an-ip", "", None, 7, "::1", "10.0.0.1/8"):
            self.assertTrue(netwatch.is_special_address(a) or netwatch._valid_ipv4(a) is None, a)
            self.assertFalse(netwatch.is_listen_candidate(a, ["0.0.0.0/0"]), a)

    def test_ordinary_addresses_depend_only_on_the_networks(self):
        for a in ("10.1.2.3", "100.101.1.1", "192.168.137.1", "198.18.0.5", "203.0.113.9", "8.8.8.8"):
            self.assertFalse(netwatch.is_special_address(a), a)
            # public (is_global) addresses are never candidates; the others depend on the networks only
            self.assertEqual(netwatch.is_listen_candidate(a, ["0.0.0.0/0"]), not netwatch.ipaddress.ip_address(a).is_global, a)
            self.assertFalse(netwatch.is_listen_candidate(a, []), a)
        self.assertTrue(netwatch.is_listen_candidate("100.101.1.1", ["100.64.0.0/10"]))
        self.assertFalse(netwatch.is_listen_candidate("100.101.1.1", ["192.168.0.0/16"]))

    def test_loopback_is_always_a_candidate(self):
        self.assertTrue(netwatch.is_listen_candidate("127.0.0.1", []))
        self.assertFalse(netwatch.is_special_address("127.0.0.1"))

    def test_networks_may_be_strings_or_parsed(self):
        net = netwatch.ipaddress.ip_network("192.168.0.0/16")
        self.assertTrue(netwatch.is_listen_candidate("192.168.1.1", [net]))
        self.assertEqual(netwatch.parse_networks(["10.0.0.0/8", net, None, "x", "fe80::/10", 5]),
                         [netwatch.ipaddress.ip_network("10.0.0.0/8"), net])

    def test_bindable_addresses_applies_the_same_rule(self):
        found = ["100.64.0.9", "198.18.0.5", "240.0.0.5", "0.1.2.3", "192.168.1.5"]
        got = netwatch.bindable_addresses(found, ["100.64.0.0/10", "198.18.0.0/15", "240.0.0.0/4", "0.0.0.0/8",
                                                   "192.168.0.0/16"])
        self.assertEqual(got, ["127.0.0.1", "100.64.0.9", "192.168.1.5", "198.18.0.5"])


class PublicAddressTests(unittest.TestCase):
    """N2: an automatic listener is never opened on a globally routable address."""
    FOUND = ["8.8.8.8", "203.0.113.5", "192.168.1.5", "100.101.1.1", "1.1.1.1", "172.32.0.1"]

    def test_public_addresses_never_come_back_even_with_0_0_0_0_slash_0(self):
        got = netwatch.bindable_addresses(self.FOUND, ["0.0.0.0/0"])
        want = ["127.0.0.1"] + [str(a) for a in sorted(netwatch.ipaddress.IPv4Address(f) for f in self.FOUND
                                                       if not netwatch.ipaddress.ip_address(f).is_global)]
        self.assertEqual(got, want)
        self.assertEqual(got[1:3], ["100.101.1.1", "192.168.1.5"])                    # CGNAT and private stay
        for public in ("8.8.8.8", "1.1.1.1"):
            self.assertNotIn(public, got)
            self.assertFalse(netwatch.is_listen_candidate(public, ["0.0.0.0/0"]))
            self.assertTrue(netwatch.is_public_address(public))
        self.assertFalse(netwatch.is_public_address("100.101.1.1"))
        self.assertFalse(netwatch.is_public_address("not-an-ip"))

    def test_cgnat_is_bindable_when_allowed_and_only_then(self):
        self.assertEqual(netwatch.bindable_addresses(["100.101.1.1"], ["100.64.0.0/10"]), ["127.0.0.1", "100.101.1.1"])
        self.assertEqual(netwatch.bindable_addresses(["100.101.1.1"], ["192.168.0.0/16"]), ["127.0.0.1"])

    def test_a_public_address_is_logged_once_at_info(self):
        netwatch._public_logged = set()
        self.addCleanup(setattr, netwatch, "_public_logged", set())
        with self.assertLogs("netblock.netwatch", "INFO") as cm:
            for _ in range(3):
                netwatch.bindable_addresses(["8.8.8.8", "192.168.1.5"], ["0.0.0.0/0"])
        self.assertEqual(len([m for m in cm.output if "8.8.8.8" in m]), 1, cm.output)
        self.assertIn("not listening on 8.8.8.8: public address", cm.output[0])


class LockFileSafetyTests(unittest.TestCase):
    """N1: the lock file is never trusted: no truncating or overwriting of foreign content."""

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="nb-lockfile-")
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.victim = os.path.join(self.dir, "victim.txt")
        self.content = b"IMPORTANT " * 20                                            # 200 bytes
        with open(self.victim, "wb") as f:
            f.write(self.content)

    def victim_unchanged(self):
        with open(self.victim, "rb") as f:
            return f.read() == self.content

    def acquire(self, path):
        lock = netwatch.acquire_instance_lock(path, wait=0)
        if lock is not None:
            self.addCleanup(lock.release)
        return lock

    def test_a_hard_link_to_a_big_file_is_never_modified(self):
        link = os.path.join(self.dir, "dns.lock")
        try:
            os.link(self.victim, link)
        except OSError:
            self.skipTest("hard links are not available here")
        lock = self.acquire(link)
        self.assertIsNotNone(lock)
        lock.release()                                                               # (byte 0 is unreadable while locked on Windows)
        self.assertTrue(self.victim_unchanged())
        self.assertEqual(os.path.getsize(self.victim), 200)

    def test_a_symlink_to_a_victim_never_modifies_it(self):
        link = os.path.join(self.dir, "dns.lock")
        try:
            os.symlink(self.victim, link)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks are not permitted here")
        lock = self.acquire(link)
        self.assertIsNotNone(lock)
        if hasattr(os, "O_NOFOLLOW"):
            self.assertTrue(lock.degraded)
            self.assertFalse(lock.held)
        lock.release()                                                               # (byte 0 is unreadable while locked on Windows)
        self.assertTrue(self.victim_unchanged())

    def test_a_big_file_at_the_lock_path_is_not_truncated_but_still_locks(self):
        lock = self.acquire(self.victim)
        self.assertIsNotNone(lock)
        self.assertTrue(lock.held)
        lock.release()
        self.assertTrue(self.victim_unchanged())

    def test_write_pid_never_truncates_a_big_file(self):
        fd = os.open(self.victim, os.O_RDWR)
        try:
            with mock.patch.object(netwatch.os, "ftruncate", side_effect=AssertionError("ftruncate on a big file")):
                netwatch._write_pid(fd)
        finally:
            os.close(fd)
        self.assertTrue(self.victim_unchanged())

    def test_a_small_or_empty_lock_file_still_gets_the_pid(self):
        for initial in (b"", b"old pid"):
            path = os.path.join(self.dir, "small-%d.lock" % len(initial))
            with open(path, "wb") as f:
                f.write(initial)
            lock = self.acquire(path)
            self.assertTrue(lock.held)
            lock.release()
            with open(path, "rb") as f:
                f.seek(16)
                self.assertEqual(f.read().decode("ascii"), str(os.getpid()))

    @unittest.skipIf(os.name == "nt", "owner check is POSIX only")
    def test_a_file_owned_by_another_user_is_degraded(self):
        path = os.path.join(self.dir, "dns.lock")
        with open(path, "wb"):
            pass
        me = os.geteuid()
        if me == 0:
            self.skipTest("root may use any file")
        with mock.patch.object(netwatch.os, "geteuid", return_value=me + 1):
            lock = self.acquire(path)
        self.assertTrue(lock.degraded)
        self.assertFalse(lock.held)

    @unittest.skipIf(os.name == "nt", "nlink guard is POSIX only")
    def test_nlink_guard_skips_the_pid_for_a_linked_small_file(self):
        small = os.path.join(self.dir, "small.txt")
        with open(small, "wb") as f:
            f.write(b"abc")
        link = os.path.join(self.dir, "dns.lock")
        os.link(small, link)
        lock = self.acquire(link)
        self.assertTrue(lock.held)
        with open(small, "rb") as f:
            self.assertEqual(f.read(), b"abc")


# Child process: try to take the lock and report (optionally reading the pid text another process wrote).
CHILD = r"""
import os, sys
sys.path.insert(0, sys.argv[1])
os.environ.setdefault("NETBLOCK_ONLINE", "0")
from netblock import netwatch
path = sys.argv[2]
lock = netwatch.acquire_instance_lock(path, wait=0)
if lock is None:
    print("NONE")
else:
    print("LOCK held=%s degraded=%s" % (lock.held, lock.degraded))
    lock.release()
"""

CHILD_READ_PID = r"""
import sys
with open(sys.argv[1], "rb") as f:
    f.seek(16)
    print(f.read().decode("ascii"))
"""


def run_child(code, *args):
    env = dict(os.environ)
    proc = subprocess.run([sys.executable, "-c", code, *args], capture_output=True, text=True, timeout=60, env=env)
    return proc.stdout.strip(), proc.stderr


class FakeTime:
    def __init__(self):
        self.now = 1000.0
        self.sleeps = []

    def clock(self):
        return self.now

    def sleep(self, s):
        self.sleeps.append(s)
        self.now += s


class InstanceLockTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="nw-lock-")
        self.path = os.path.join(self.dir, "sub", "dns.lock")
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.locks = []
        self.addCleanup(self._release_all)

    def _release_all(self):
        for lock in self.locks:
            lock.release()

    def acquire(self, *a, **kw):
        lock = netwatch.acquire_instance_lock(*a, **kw)
        if lock is not None:
            self.locks.append(lock)
        return lock

    def test_acquire_creates_folder_and_file_and_records_pid(self):
        lock = self.acquire(self.path, wait=0)
        self.assertIsNotNone(lock)
        self.assertTrue(lock.held)
        self.assertFalse(lock.degraded)
        self.assertTrue(os.path.isfile(self.path))
        with open(self.path, "rb") as f:
            f.seek(16)                        # byte 0 is the locked byte: a whole-file read fails on Windows
            self.assertEqual(f.read().decode("ascii"), str(os.getpid()))

    def test_release_then_reacquire(self):
        first = self.acquire(self.path, wait=0)
        first.release()
        self.assertFalse(first.held)
        first.release()                       # idempotent
        second = self.acquire(self.path, wait=0)
        self.assertIsNotNone(second)
        self.assertTrue(second.held)
        self.assertIsNot(first, second)

    def test_same_process_reentrancy_returns_same_object(self):
        first = self.acquire(self.path, wait=0)
        again = self.acquire(self.path, wait=0)
        self.assertIs(first, again)
        # a differently spelled path (case on Windows, dot segments everywhere) is the same lock
        spelled = os.path.join(self.dir, "sub", "..", "sub", "dns.lock")
        self.assertIs(self.acquire(spelled, wait=0), first)

    def test_different_paths_are_independent(self):
        a = self.acquire(self.path, wait=0)
        b = self.acquire(os.path.join(self.dir, "other.lock"), wait=0)
        self.assertIsNot(a, b)
        a.release()
        self.assertTrue(b.held)

    def test_release_removes_registry_key(self):
        lock = self.acquire(self.path, wait=0)
        key = os.path.normcase(os.path.abspath(self.path))
        self.assertIn(key, netwatch._LOCKS)
        lock.release()
        self.assertNotIn(key, netwatch._LOCKS)

    def test_real_second_process_contention(self):
        lock = self.acquire(self.path, wait=0)
        out, err = run_child(CHILD, str(ROOT), self.path)
        self.assertEqual(out, "NONE", err)
        lock.release()
        out, err = run_child(CHILD, str(ROOT), self.path)
        self.assertEqual(out, "LOCK held=True degraded=False", err)

    def test_pid_readable_from_another_process_while_locked(self):
        lock = self.acquire(self.path, wait=0)
        self.assertTrue(lock.held)
        out, err = run_child(CHILD_READ_PID, self.path)
        self.assertEqual(out, str(os.getpid()), err)

    def test_child_holding_blocks_parent_and_dying_releases(self):
        code = (
            "import os, sys, time\n"
            "sys.path.insert(0, sys.argv[1])\n"
            "from netblock import netwatch\n"
            "lock = netwatch.acquire_instance_lock(sys.argv[2], wait=0)\n"
            "print('READY' if lock and lock.held else 'FAIL', flush=True)\n"
            "sys.stdin.readline()\n"
        )
        proc = subprocess.Popen([sys.executable, "-c", code, str(ROOT), self.path], stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, text=True)
        try:
            self.assertEqual(proc.stdout.readline().strip(), "READY")
            self.assertIsNone(self.acquire(self.path, wait=0))
            proc.stdin.write("\n")
            proc.stdin.flush()
            proc.wait(timeout=30)
        finally:
            if proc.poll() is None:
                proc.kill()
            proc.wait()
            proc.stdin.close()
            proc.stdout.close()
        self.assertIsNotNone(self.acquire(self.path, wait=0))

    def test_wait_retries_with_injected_sleep_and_clock(self):
        t = FakeTime()
        attempts = []

        def fake_try(fd):
            attempts.append(t.now)
            return len(attempts) >= 4          # free on the 4th attempt
        with mock.patch.object(netwatch, "_try_lock", side_effect=fake_try):
            lock = self.acquire(self.path, wait=20, sleep=t.sleep, clock=t.clock)
        self.assertIsNotNone(lock)
        self.assertEqual(len(attempts), 4)
        self.assertEqual(t.sleeps, [0.5, 0.5, 0.5])

    def test_wait_gives_up_after_deadline(self):
        t = FakeTime()
        with mock.patch.object(netwatch, "_try_lock", return_value=False) as tl:
            lock = self.acquire(self.path, wait=2.0, sleep=t.sleep, clock=t.clock)
        self.assertIsNone(lock)
        self.assertAlmostEqual(sum(t.sleeps), 2.0)
        self.assertTrue(all(s <= 0.5 for s in t.sleeps))
        self.assertEqual(tl.call_count, len(t.sleeps) + 1)
        key = os.path.normcase(os.path.abspath(self.path))
        self.assertNotIn(key, netwatch._LOCKS)

    def test_wait_zero_does_not_sleep(self):
        t = FakeTime()
        with mock.patch.object(netwatch, "_try_lock", return_value=False):
            self.assertIsNone(self.acquire(self.path, wait=0, sleep=t.sleep, clock=t.clock))
        self.assertEqual(t.sleeps, [])

    def test_failed_acquire_leaks_no_descriptor(self):
        before = os.dup(0)
        os.close(before)
        t = FakeTime()
        with mock.patch.object(netwatch, "_try_lock", return_value=False):
            self.assertIsNone(self.acquire(self.path, wait=1.0, sleep=t.sleep, clock=t.clock))
        after = os.dup(0)
        os.close(after)
        self.assertEqual(before, after)

    def test_degraded_when_parent_is_a_file(self):
        blocker = os.path.join(self.dir, "iamafile")
        with open(blocker, "w") as f:
            f.write("x")
        lock = self.acquire(os.path.join(blocker, "dns.lock"), wait=0)
        self.assertIsNotNone(lock)
        self.assertFalse(lock.held)
        self.assertTrue(lock.degraded)
        lock.release()                       # no-op, must not raise
        self.assertFalse(lock.held)

    def test_degraded_is_not_registered_and_retries_next_time(self):
        blocker = os.path.join(self.dir, "iamafile")
        with open(blocker, "w") as f:
            f.write("x")
        bad = os.path.join(blocker, "dns.lock")
        a = self.acquire(bad, wait=0)
        b = self.acquire(bad, wait=0)
        self.assertTrue(a.degraded and b.degraded)
        self.assertIsNot(a, b)

    def test_unexpected_lock_error_is_degraded_not_contention(self):
        with mock.patch.object(netwatch, "_try_lock", side_effect=OSError(errno_other(), "weird")):
            lock = self.acquire(self.path, wait=0)
        self.assertIsNotNone(lock)
        self.assertTrue(lock.degraded)
        self.assertFalse(lock.held)

    def test_concurrent_threads_get_the_same_lock(self):
        results = []

        def work():
            results.append(netwatch.acquire_instance_lock(self.path, wait=0))
        threads = [threading.Thread(target=work) for _ in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(30)
        self.locks.extend(r for r in results[:1] if r is not None)
        self.assertEqual(len(results), 6)
        self.assertTrue(all(r is results[0] for r in results))
        self.assertTrue(results[0].held)


def errno_other():
    import errno
    return errno.ENOSPC


if __name__ == "__main__":
    unittest.main()
