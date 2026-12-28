"""Which local addresses netblock's DNS server should listen on, and a one-instance lock.

Nothing here raises on a normal machine; every external call is bounded by a timeout.
"""
import errno
import ipaddress
import logging
import os
import re
import socket
import subprocess
import sys
import threading
import time

from .pac import lan_ip

log = logging.getLogger("netblock.netwatch")

GETADDRINFO_TIMEOUT = 5.0     # getaddrinfo(hostname) can hang on a broken resolver; patched by tests
IP_COMMAND_TIMEOUT = 3.0
LOCK_POLL = 0.5               # retry interval of acquire_instance_lock
_PID_OFFSET = 16              # the pid text lives here; the locked byte is at 0 (a locked range is unreadable on Windows)
# `inet 192.168.1.5/24 ...`, and the point-to-point form `inet 10.8.0.1 peer 10.8.0.2/32 ...` (VPN tunnels): the local address
_INET_RE = re.compile(r"\binet\s+(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(?=/\d{1,2}\b|\s+peer\b)")


def _valid_ipv4(value):
    """The canonical dotted string of `value` when it is a valid IPv4 address string, else None."""
    if not isinstance(value, str):
        return None
    try:
        return str(ipaddress.IPv4Address(value.strip()))
    except ValueError:
        return None


def _getaddrinfo_addresses(getaddrinfo, hostname):
    """IPv4 strings from getaddrinfo(hostname(), None, AF_INET), run in a daemon thread bounded by
    GETADDRINFO_TIMEOUT. Nothing on timeout or error."""
    box = []

    def work():
        try:
            infos = getaddrinfo(hostname(), None, socket.AF_INET)
            box.append([info[4][0] for info in infos])
        except Exception:
            box.append([])

    t = threading.Thread(target=work, name="netwatch-getaddrinfo", daemon=True)
    t.start()
    t.join(GETADDRINFO_TIMEOUT)
    return list(box[0]) if box else []


def _default_run(cmd):
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=IP_COMMAND_TIMEOUT)
    except (OSError, subprocess.SubprocessError):
        return ""
    return proc.stdout or ""


def _is_linux():
    return os.name == "posix" and sys.platform.startswith("linux")


def _ip_command_addresses(run):
    """IPv4 strings from `ip -4 -o addr show` (Linux only); nothing when `ip` is missing or fails."""
    if not _is_linux():
        return []
    try:
        out = (run or _default_run)(["ip", "-4", "-o", "addr", "show"])
    except Exception:
        return []
    if not isinstance(out, str):
        return []
    return _INET_RE.findall(out)


def local_ipv4_addresses(getaddrinfo=socket.getaddrinfo, hostname=socket.gethostname, run=None):
    """Set of this machine's IPv4 addresses as dotted strings (valid addresses only). Union of: the address the OS
    would use to reach the internet (pac.lan_ip(), ignored when it is loopback), getaddrinfo(hostname, AF_INET)
    (bounded to ~5 s in a helper thread; [] on timeout or error) and on Linux the output of `ip -4 -o addr show`
    (`run(cmd) -> str` injectable, 3 s timeout, ignored when `ip` is missing). On Linux getaddrinfo is only asked
    when `ip` produced nothing (it would send the host name to the resolver - netblock itself - and upstream on every
    check). Never raises."""
    candidates = []
    try:
        ip = lan_ip()
        if isinstance(ip, str) and not ip.strip().startswith("127."):
            candidates.append(ip)
    except Exception:
        pass
    from_ip = []
    try:
        from_ip = _ip_command_addresses(run)
    except Exception:
        pass
    candidates.extend(from_ip)
    if not any(_valid_ipv4(a) for a in from_ip):
        try:
            candidates.extend(_getaddrinfo_addresses(getaddrinfo, hostname))
        except Exception:
            pass
    found = set()
    for c in candidates:
        v = _valid_ipv4(c)
        if v:
            found.add(v)
    return found


def parse_networks(allowed_networks):
    """IPv4 networks of `allowed_networks` (strings or ip_network objects; bad entries ignored)."""
    nets = []
    for n in allowed_networks or ():
        if isinstance(n, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
            net = n
        elif isinstance(n, str):
            try:
                net = ipaddress.ip_network(n.strip(), strict=False)
            except ValueError:
                continue
        else:
            continue
        if net.version == 4:
            nets.append(net)
    return nets


_ZERO_NET = ipaddress.IPv4Network("0.0.0.0/8")


def is_special_address(value):
    """True for an IPv4 address that must never get a DNS listener, whatever the configuration says: unspecified,
    0.0.0.0/8, loopback other than 127.0.0.1, link-local, multicast, reserved 240.0.0.0/4 (and broadcast), or not
    an IPv4 address at all. 127.0.0.1 itself is not special."""
    v = _valid_ipv4(value)
    if v is None:
        return True
    a = ipaddress.IPv4Address(v)
    if str(a) == "127.0.0.1":
        return False
    return (a.is_loopback or a.is_unspecified or a.is_multicast or a.is_link_local or a.is_reserved
            or a in _ZERO_NET or str(a) == "255.255.255.255")


def is_public_address(value):
    """True for a globally routable IPv4 address (Python's is_global: not private, shared / CGNAT 100.64.0.0/10,
    documentation, benchmarking ...). Such an address never gets an automatic listener."""
    v = _valid_ipv4(value)
    return v is not None and ipaddress.IPv4Address(v).is_global


def is_listen_candidate(value, networks):
    """THE rule for "may the DNS server listen on this address automatically": 127.0.0.1 always; any other address only
    when it is not special (see is_special_address), not public (is_public_address - even when the user's networks
    contain it, e.g. 0.0.0.0/0) AND lies inside one of `networks` (dns.allowed_networks, strings or parsed networks).
    Addresses the user lists in `dns.listen` himself are not subject to this rule."""
    v = _valid_ipv4(value)
    if v is None or is_special_address(v):
        return False
    if v == "127.0.0.1":
        return True
    a = ipaddress.IPv4Address(v)
    if a.is_global:
        return False
    return any(a in net for net in parse_networks(networks))


_skip_logged = set()           # outside-the-ACL addresses already reported (replaced on every check: logs again after a gap)
_public_logged = set()         # public addresses already reported (same rule)


def bindable_addresses(found, allowed_networks):
    """Sorted list of the addresses worth listening on: always "127.0.0.1" first, then every address of `found` for which
    is_listen_candidate() holds - i.e. inside one of `allowed_networks` (strings such as "192.168.0.0/16"; bad entries
    ignored) and not link-local, multicast, unspecified, 0.0.0.0/8, reserved, public or loopback other than 127.0.0.1. A public
    address is never returned, whatever allowed_networks says. A detected address that is skipped only because it is
    outside allowed_networks, or because it is public, is logged once at INFO."""
    nets = parse_networks(allowed_networks)
    out, skipped, public = set(), set(), set()
    for f in found or ():
        v = _valid_ipv4(f)
        if v is None or is_special_address(v) or v == "127.0.0.1":
            continue
        addr = ipaddress.IPv4Address(v)
        if addr.is_global:
            public.add(v)
        elif any(addr in net for net in nets):
            out.add(addr)
        else:
            skipped.add(v)
    global _skip_logged, _public_logged
    for v in sorted(skipped - _skip_logged, key=ipaddress.IPv4Address):
        log.info("not listening on %s: not in dns.allowed_networks", v)
    for v in sorted(public - _public_logged, key=ipaddress.IPv4Address):
        log.info("not listening on %s: public address", v)
    _skip_logged, _public_logged = skipped, public
    return ["127.0.0.1"] + [str(a) for a in sorted(out)]


# --- one-instance lock ---------------------------------------------------------------------------------------------

_LOCKS = {}                           # normcased absolute path -> live InstanceLock
_REGISTRY_LOCK = threading.Lock()     # guards _LOCKS
_ACQUIRE_LOCK = threading.Lock()      # serialises acquire_instance_lock inside the process


def _try_lock(fd):
    """One non-blocking attempt. True when taken, False when another process holds it; OSError for anything else."""
    try:
        if os.name == "nt":
            import msvcrt
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return True
    except OSError as exc:
        if exc.errno in (errno.EACCES, errno.EAGAIN, errno.EDEADLK, errno.EWOULDBLOCK):
            return False
        raise


def _unlock(fd):
    try:
        if os.name == "nt":
            import msvcrt
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        else:
            import fcntl
            fcntl.flock(fd, fcntl.LOCK_UN)
    except (OSError, ImportError):
        pass


class InstanceLock:
    """Exclusive OS-level lock on a file for the life of the process (released automatically if the process dies).

    `held` is True while the OS lock is taken. `degraded` is True for a stand-in returned when the lock file could
    not be used for a reason other than contention (unwritable folder, ...): it never holds anything (`held` is
    False) and `release()` is a no-op."""

    def __init__(self, key=None, fd=None, degraded=False):
        self._key = key
        self._fd = fd
        self.degraded = degraded
        self._mutex = threading.Lock()

    def release(self):
        with self._mutex:
            fd, self._fd = self._fd, None
        if fd is None:
            return
        with _REGISTRY_LOCK:
            if _LOCKS.get(self._key) is self:
                del _LOCKS[self._key]
        _unlock(fd)
        try:
            os.close(fd)
        except OSError:
            pass

    @property
    def held(self):
        return self._fd is not None


_MAX_LOCK_FILE = 64           # a lock file bigger than this is not ours: never truncated, never written


def _write_pid(fd):
    """Record the pid, but only in a file that is evidently a lock file: at most _MAX_LOCK_FILE bytes and, on POSIX,
    not hard-linked to anything else (a link to a victim file would otherwise let us truncate it). The lock itself works
    either way."""
    try:
        st = os.fstat(fd)
        if st.st_size > _MAX_LOCK_FILE or (os.name != "nt" and st.st_nlink != 1):
            return
        os.ftruncate(fd, _PID_OFFSET)
        os.lseek(fd, _PID_OFFSET, os.SEEK_SET)
        os.write(fd, str(os.getpid()).encode("ascii"))
    except OSError:
        pass


class _UnsafeLockFile(OSError):
    """The lock file is owned by somebody else (POSIX): it is not used."""


def _check_owner(fd):
    if os.name == "nt":
        return
    uid = os.fstat(fd).st_uid
    if uid not in (os.geteuid(), 0):
        raise _UnsafeLockFile("lock file owned by uid %d" % uid)


def acquire_instance_lock(path, wait=20.0, sleep=None, clock=None):
    """Take the lock on `path` (created with its folder when missing; the process id is recorded in it for
    diagnostics, as ASCII text from byte 16 on - the locked byte is byte 0, so other processes can read the pid
    even on Windows). Retries every ~0.5 s for up to `wait` seconds, so a restart whose predecessor is still exiting
    succeeds. Returns an InstanceLock, or None when another PROCESS still holds it. Re-entrant inside one process:
    asking again for the same path returns the same held lock (so in-process tests that start the server twice do
    not lock themselves out). Uses msvcrt.locking on Windows and fcntl.flock elsewhere.

    None means real contention ONLY. When the lock file cannot be used for any other OS reason (unwritable or
    missing folder, a file where the folder should be, ...) the function does not raise and does not return None:
    it returns an InstanceLock with held == False and degraded == True, so an unrelated problem never stops the DNS
    server from starting (callers just proceed without the one-instance guarantee)."""
    sleep = sleep or time.sleep
    clock = clock or time.monotonic
    try:
        key = os.path.normcase(os.path.abspath(path))
    except (OSError, ValueError, TypeError):
        return InstanceLock(degraded=True)
    with _ACQUIRE_LOCK:
        with _REGISTRY_LOCK:
            existing = _LOCKS.get(key)
        if existing is not None and existing.held:
            return existing
        fd = None
        try:
            folder = os.path.dirname(key)
            if folder:
                os.makedirs(folder, exist_ok=True)
            fd = os.open(key, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o644)    # a symlink: ELOOP -> degraded
            _check_owner(fd)
            deadline = clock() + max(0.0, float(wait))
            while not _try_lock(fd):
                remaining = deadline - clock()
                if remaining <= 0:
                    os.close(fd)
                    return None
                sleep(min(LOCK_POLL, remaining))
            _write_pid(fd)
        except (OSError, ValueError, TypeError, ImportError):
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
            return InstanceLock(degraded=True)
        lock = InstanceLock(key, fd)
        with _REGISTRY_LOCK:
            _LOCKS[key] = lock
        return lock
