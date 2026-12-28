"""Filtering DNS server: answers "blocked" for ad/tracker domains, forwards the rest upstream.

Point your router's DHCP DNS (or each device's DNS) at the machine running this.

Features: UDP+TCP listener, client access control (private networks only by default), per-client
rate limit, optimistic cache (serve stale + refresh), parallel/failover upstreams incl. DNS-over-TLS,
local rewrites (rewrites.txt), block modes, pause switch, query log for the dashboard.
"""
import argparse
import concurrent.futures
import datetime
import errno
import functools
import ipaddress
import logging
import logging.handlers
import os
import pathlib
import queue
import re
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
from collections import Counter, OrderedDict

from dnslib import AAAA, A, DNSError, DNSHeader, DNSRecord, QTYPE, RCODE, RR
from dnslib.label import DNSLabelError
from dnslib.server import BaseResolver, DNSHandler, DNSLogger, DNSServer
from dnslib.server import TCPServer as _DnsTCPServer, UDPServer as _DnsUDPServer

from . import config, detect, fsutil, netwatch, runstate, tempallow
from . import netdns
from .builtin import DOH_CANARY, HEALTH_NAME
from .config import (DATA_DIR, DEFAULTS, LOG_DIR, REWRITES_FILE, load_config_or_exit, load_settings,
                     migrate_user_files, pause_file)
from .lists import CLOAK_CATEGORIES, Matcher, download_sources, start_auto_update
from .querylog import QueryLog
from .safety import unsafe_reason_os
from .services import ClientPolicies, active_blocks, safe_search_target

log = logging.getLogger("netblock.dns")

_warn_at, _warn_guard = {}, threading.Lock()
WARN_KEYS_MAX = 1024


def _warn_limited(key, msg, *args, every=60.0):
    """log.warning at most once per `every` seconds for each `key` (a flood must not become a log flood). The key table
    is bounded: entries older than an hour go first, then the oldest half."""
    now = time.monotonic()
    with _warn_guard:
        if now - _warn_at.get(key, -1e9) < every:
            return
        if len(_warn_at) >= WARN_KEYS_MAX:
            for k in [k for k, t in _warn_at.items() if now - t > 3600]:
                del _warn_at[k]
            if len(_warn_at) >= WARN_KEYS_MAX:
                for k, _t in sorted(_warn_at.items(), key=lambda kv: kv[1])[:WARN_KEYS_MAX // 2]:
                    del _warn_at[k]
        _warn_at[key] = now
    log.warning(msg, *args)


@functools.lru_cache(maxsize=4096)
def client_key(addr):
    """The identity a client is counted under: no %scope, IPv4-mapped IPv6 as plain IPv4, IPv6 as its /64 (one host
    owns a whole /64 of privacy addresses). Anything that is not an IP stays as it is."""
    try:
        ip = ipaddress.ip_address(str(addr).split("%")[0])
    except ValueError:
        return str(addr)
    if ip.version == 6:
        if ip.ipv4_mapped:
            return str(ip.ipv4_mapped)
        return str(ipaddress.ip_network((ip, 64), strict=False))
    return str(ip)


def _note_denied(resolver, key):
    """A source outside allowed_networks was ignored: count it and say so (once a minute per source)."""
    try:
        resolver.acl_denied += 1
    except AttributeError:
        pass
    _warn_limited("denied:" + key, "ignoring %s: not in allowed_networks (probing or a misconfigured device)", key)


# CNAME uncloaking only blocks / reports targets listed as plain ad, tracker or threat domains: the matcher's own set
CLOAK_FROM = CLOAK_CATEGORIES


# ---------------------------------------------------------------------------------------------
LOCAL_SUFFIXES = (".lan", ".home", ".home.arpa", ".local")      # home-network names no public server knows
# Routers with a public-looking name of their own. Asked of the network's DNS first; everywhere else they are normal names.
ROUTER_NAMES = ("fritz.box", "speedport.ip", "router.asus.com", "asusrouter.com", "tplinkwifi.net", "tplinklogin.net",
                "routerlogin.net", "routerlogin.com", "miwifi.com", "tendawifi.com")
_NEVER_ASKED = object()                 # the pool was so busy that no server was asked
FALLBACK_TTL = 10                       # an answer that may come from a Wi-Fi login page must not outlive the login
FALLBACK_WARNING = ("The configured DNS servers are not reachable on this network - using the network's own DNS. "
                    "Blocking still works.")


class RateLimiter:
    """Token bucket per client IP (burst = 2 x rate)."""

    def __init__(self, qps):
        self.qps, self.buckets, self.lock = qps, {}, threading.Lock()

    def allow(self, client):
        if not self.qps:
            return True
        now = time.monotonic()
        with self.lock:
            if len(self.buckets) > 5000:
                self.buckets = {k: v for k, v in self.buckets.items() if now - v[1] < 10}
            tokens, last = self.buckets.get(client, (self.qps * 2.0, now))
            tokens = min(self.qps * 2.0, tokens + (now - last) * self.qps)
            if tokens < 1:
                self.buckets[client] = (tokens, now)
                return False
            self.buckets[client] = (tokens - 1, now)
            return True


class Rewrites:
    """rewrites.txt:  `name ip`  (e.g. `nas.home 192.168.1.10`, `*.lab.home 10.0.0.5`)."""

    def __init__(self, path=REWRITES_FILE):
        self.exact, self.wild = {}, {}
        if not path.exists():
            return
        for line in fsutil.read_text(path).splitlines():
            parts = line.split("#", 1)[0].split()
            if len(parts) != 2:
                continue
            name, ip = parts[0].lower().rstrip("."), parts[1]
            try:
                ipaddress.ip_address(ip)
            except ValueError:
                log.warning("rewrites.txt: ignoring invalid address %r", ip)
                continue
            (self.wild if name.startswith("*.") else self.exact).setdefault(name.lstrip("*."), []).append(ip)

    def lookup(self, name):
        if name in self.exact:
            return self.exact[name]
        parts = name.split(".")
        for i in range(1, len(parts)):
            ips = self.wild.get(".".join(parts[i:]))
            if ips:
                return ips
        return None


UDP_HEDGE = 0.7             # no answer after this long: send the SAME query again on the same socket (a lost packet)
UDP_RETRY_BACKOFF = 0.8     # still nothing when the attempt times out: one fresh socket after this pause


def _question_key(msg):
    """The first question of a DNS message as bytes (name lower-cased, then type and class), or None."""
    if len(msg) < 17 or msg[4:6] == b"\x00\x00":
        return None
    i = 12
    while i < len(msg) and msg[i]:
        if msg[i] & 0xC0:
            return None
        i += 1 + msg[i]
    end = i + 5
    return msg[12:i].lower() + msg[i:end] if end <= len(msg) else None


def _reply_matches(raw, data):
    """True when `data` answers the query `raw`: same ID and the same question (name case-insensitive, type, class).
    An error reply (FORMERR / SERVFAIL / REFUSED ...) may legitimately carry no question section."""
    if len(data) < 12 or data[:2] != raw[:2] or not data[2] & 0x80:
        return False
    if data[4:6] == b"\x00\x00":
        return data[3] & 0x0F not in (RCODE.NOERROR, RCODE.NXDOMAIN)
    key = _question_key(raw)
    return key is not None and key == _question_key(data)


def _udp(raw, host, port, timeout, hedge=0.0, accept=None):
    """One UDP exchange. With `hedge` > 0 the query is sent a second time on the same socket when no answer arrived
    after `hedge` seconds (UDP loses packets; DNS clients normally retry, and this server is the client here).
    Datagrams `accept(data)` rejects are ignored (the wait goes on), so a stray or forged reply cannot end it."""
    fam = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(fam, socket.SOCK_DGRAM) as s:
        s.connect((host, port))
        deadline = time.monotonic() + timeout
        s.send(raw)
        resent = not hedge
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                raise socket.timeout("timed out")
            s.settimeout(left if resent else min(left, hedge))
            try:
                data = s.recv(65535)
            except socket.timeout:
                if resent or time.monotonic() >= deadline:
                    raise
                resent = True
                s.send(raw)
                continue
            if accept is None or accept(data):
                return data


def _udp_with_retry(raw, host, port, timeout=2.5, accept=None):
    """_udp with the hedged resend, and ONE retry on a fresh socket after a short pause when the whole attempt got no
    answer. A refused port (ICMP unreachable) is not retried: nobody is listening."""
    try:
        return _udp(raw, host, port, timeout, hedge=UDP_HEDGE, accept=accept)
    except (socket.timeout, TimeoutError):
        time.sleep(UDP_RETRY_BACKOFF)
        return _udp(raw, host, port, timeout, hedge=UDP_HEDGE, accept=accept)


def _recv_exact(s, n):
    buf = b""
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("closed")
        buf += chunk
    return buf


_tls_ctx = None
_tls_ctx_lock = threading.Lock()


def _tls_context():
    """One shared client SSLContext (loading the system CA store is expensive - never per query).
    Certificates and host names are verified (create_default_context defaults)."""
    global _tls_ctx
    if _tls_ctx is None:
        with _tls_ctx_lock:
            if _tls_ctx is None:
                _tls_ctx = ssl.create_default_context()
    return _tls_ctx


def _tcp(raw, host, port, timeout, tls=False):
    """One-shot DNS-over-TCP / DNS-over-TLS exchange on a fresh connection."""
    with socket.create_connection((host, port), timeout=timeout) as raw_sock:
        s = _tls_context().wrap_socket(raw_sock, server_hostname=host) if tls else raw_sock
        s.settimeout(timeout)
        s.sendall(struct.pack("!H", len(raw)) + raw)
        n = struct.unpack("!H", _recv_exact(s, 2))[0]
        return _recv_exact(s, n)


def _close_quiet(s):
    try:
        s.close()
    except Exception:  # noqa: BLE001
        pass


class DotPool:
    """Small pool of persistent DNS-over-TLS connections per (host, port).

    A TLS handshake costs 2-3 round trips, so opening one per query makes encrypted upstreams several
    times slower than plain DNS. Idle connections are reused (a connection is exclusively owned while a
    query is in flight); stale ones are dropped after `idle_seconds`; a reused connection that turns out
    to be dead is replaced transparently with one retry on a fresh connection."""

    reuse_timeout = 1.5          # a pooled connection that does not answer within this is presumed dead (NAT drop)

    def __init__(self, max_idle=4, idle_seconds=25.0):
        self.max_idle, self.idle_seconds = max_idle, idle_seconds
        self.lock = threading.Lock()
        self.idle = {}                                  # (host, port) -> [(sock, last_used), ...]
        self.opened = 0                                 # connections opened (for tests / stats)

    def _open(self, host, port, timeout):
        raw_sock = socket.create_connection((host, port), timeout=timeout)
        try:
            s = _tls_context().wrap_socket(raw_sock, server_hostname=host)
        except Exception:
            _close_quiet(raw_sock)
            raise
        self.opened += 1
        return s

    def _take(self, key):
        now = time.monotonic()
        with self.lock:
            lst = self.idle.get(key) or []
            while lst:
                s, last = lst.pop()
                if now - last <= self.idle_seconds:
                    return s
                _close_quiet(s)
        return None

    def _give(self, key, s):
        with self.lock:
            lst = self.idle.setdefault(key, [])
            if len(lst) < self.max_idle:
                lst.append((s, time.monotonic()))
                return
        _close_quiet(s)

    def query(self, host, port, raw, timeout):
        key = (host, port)
        s = self._take(key)
        reused = s is not None
        for attempt in (0, 1):
            if s is None:
                s = self._open(host, port, timeout)     # a failure on a fresh connection is a real failure
                reused = False
            try:
                # a silently dead pooled connection must cost ~1.5 s, not the full timeout (then the retry on
                # a fresh connection still fits inside the caller's overall deadline)
                s.settimeout(min(timeout, self.reuse_timeout) if reused else timeout)
                s.sendall(struct.pack("!H", len(raw)) + raw)
                n = struct.unpack("!H", _recv_exact(s, 2))[0]
                data = _recv_exact(s, n)
            except (OSError, ssl.SSLError):
                _close_quiet(s)
                s = None
                if reused and attempt == 0:
                    reused = False
                    continue                            # the idle connection had died: retry once, fresh
                raise
            self._give(key, s)
            return data

    def close_all(self):
        with self.lock:
            socks = [s for lst in self.idle.values() for s, _ in lst]
            self.idle.clear()
        for s in socks:
            _close_quiet(s)


DOT_POOL = DotPool()


def _parse_upstream(u):
    tls = u.startswith("tls://")
    u = re.sub(r"^\w+://", "", u).strip()
    if u.startswith("["):
        end = u.find("]")
        if end < 0:
            raise ValueError("unclosed IPv6 bracket in %r" % u)
        host = u[1:end]
        tail = u[end + 1:]
        if not tail:
            port = None
        elif tail.startswith(":"):
            port = tail[1:]
        else:
            raise ValueError("unexpected trailing text in %r" % u)
    elif u.count(":") == 1:
        host, port = u.rsplit(":", 1)
    else:
        host, port = u, None
    return host, int(port) if port else (853 if tls else 53), tls


def _safe_upstreams(urls, where="dns.upstream"):
    """[(url, host, port, tls)] for the usable entries of `urls`. A malformed entry ('1.1.1.1:abc', '', None) is
    logged and skipped - bad user data must never stop the resolver from being built. When nothing usable is left the
    built-in defaults are used, so there is always somewhere to send queries."""
    out = []
    for u in urls if isinstance(urls, (list, tuple)) else ():
        try:
            if not isinstance(u, str) or config.upstream_problem(u):
                raise ValueError(config.upstream_problem(u) or "not text")
            out.append((u,) + _parse_upstream(u))
        except (ValueError, TypeError) as e:
            log.error("%s: ignoring resolver %r (%s)", where, u, e)
    if not out:
        log.error("%s: no usable resolver - using the defaults %s", where, DEFAULTS["dns"]["upstream"])
        out = [(u,) + _parse_upstream(u) for u in DEFAULTS["dns"]["upstream"]]
    return out


_LOOPBACK_NAMES = frozenset({"localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback"})


def _norm_ip(a):
    try:
        return str(ipaddress.ip_address(str(a).split("%")[0]))
    except ValueError:
        return None


def own_addresses():
    """Addresses that mean 'this machine' (an upstream / forwarder at one of them, on our own DNS port, is a loop)."""
    ips = {"127.0.0.1", "::1", "0.0.0.0", "::"}
    try:
        from .pac import lan_ip
        ips.add(lan_ip())
        for info in socket.getaddrinfo(socket.gethostname(), None):
            ips.add(info[4][0].split("%")[0])
    except OSError:
        pass
    return {n for n in (_norm_ip(a) for a in ips) if n}


def resolve_host(host, timeout=2.0):
    """Addresses of a host name via the OS resolver, [] on failure. Bounded by `timeout` (getaddrinfo itself
    cannot be): the lookup runs in a daemon thread that is abandoned when it takes too long."""
    out = []

    def work():
        try:
            out.extend(i[4][0].split("%")[0] for i in socket.getaddrinfo(host, None))
        except (OSError, TypeError, ValueError, IndexError):
            pass          # a failed or odd lookup just means 'no addresses'
    t = threading.Thread(target=work, daemon=True, name="resolve-host")
    t.start()
    t.join(timeout)
    return list(out)


def self_loop_reason(host, port, dns_port, own=None, resolve=None):
    """Why `host:port` points back at THIS DNS server (an upstream/forwarder that is ourselves would recurse
    forever), or None. Only the DNS port itself is a loop: 127.0.0.1:5353 (a local unbound/dnscrypt) is fine.
    Names are resolved (bounded, failure-tolerant); `localhost` is always the local machine."""
    if port != dns_port:
        return None
    h = str(host).strip("[]").lower().rstrip(".")
    if h in _LOOPBACK_NAMES or h.endswith(".localhost"):
        return "%s is the local machine" % host
    own = {n for n in (_norm_ip(a) for a in (own_addresses() if own is None else own)) if n}
    literal = _norm_ip(h)
    addrs = [h] if literal else (resolve or resolve_host)(h)
    for a in addrs:
        ip = _norm_ip(a)
        if ip is None:
            continue
        addr = ipaddress.ip_address(ip)
        if addr.is_loopback or addr.is_unspecified or ip in own:
            return "%s is this machine" % host if literal else "%s resolves to this machine (%s)" % (host, ip)
    return None


def _private_answer(resp):
    """True when an answer holds a private address, as the login page of a Wi-Fi network gives for every name."""
    for rr in resp.rr:
        if rr.rtype == QTYPE.A and str(rr.rdata) != "0.0.0.0":
            ip = ipaddress.ip_address(str(rr.rdata))
            if ip.is_private or ip.is_link_local:
                return True
    return False


def _usable(resp):
    """True for an answer, or a definite "no such name"; False for an error or nothing."""
    return resp is not None and resp.header.rcode in (RCODE.NOERROR, RCODE.NXDOMAIN)


def _short_lived(resp):
    """Mark an answer so that netblock does not cache it and the client forgets it soon."""
    resp.nb_fallback = True
    for rr in resp.rr:
        rr.ttl = min(rr.ttl, FALLBACK_TTL)


def is_private_reverse(name):
    """True for reverse-lookup names of private address space: RFC1918 + link-local (in-addr.arpa) and
    unique-local fc00::/7 + link-local fe80::/10 (ip6.arpa). Public ranges never match."""
    n = name.lower().rstrip(".")
    if n.endswith(".in-addr.arpa"):
        parts = n[:-len(".in-addr.arpa")].split(".")[::-1]          # most significant octet first
        if parts[0] == "10":
            return True
        if len(parts) >= 2:
            if parts[0] == "192" and parts[1] == "168":
                return True
            if parts[0] == "169" and parts[1] == "254":
                return True
            if parts[0] == "172" and parts[1].isdigit() and 16 <= int(parts[1]) <= 31:
                return True
        return False
    if n.endswith(".ip6.arpa"):
        nib = n[:-len(".ip6.arpa")].split(".")                      # least significant nibble first
        if len(nib) >= 2 and nib[-1] == "f" and nib[-2] in ("c", "d"):
            return True                                              # fc00::/7
        if len(nib) >= 3 and nib[-1] == "f" and nib[-2] == "e" and nib[-3] in ("8", "9", "a", "b"):
            return True                                              # fe80::/10
    return False


# ---------------------------------------------------------------------------------------------
class FilterResolver(BaseResolver):
    FORWARD_TIMEOUT = 6.5              # seconds _forward waits for the parallel upstreams
    up_workers = 48                    # upstream pool size
    up_max_pending = 512               # cache-miss queries in flight (each is 3-4 asks); more is answered SERVFAIL at once
    up_client_hard = 256               # ... of which one client may have this many, whatever else is going on
    up_fair_cap = None                 # asks one client may have in flight once the pool is busy (None: max(8, workers // 4))
    up_recent = 10.0                   # seconds a client counts as "failing" after one of its lookups got no answer
    refresh_max = 64                   # stale-while-revalidate refreshes queued or running
    cache_max = 50_000                 # evict the least recently used entry when full

    def __init__(self, cfg, matcher, qlog):
        self.cfg = cfg["dns"]
        self.matcher, self.qlog = matcher, qlog
        self.upstreams = _safe_upstreams(self.cfg.get("upstream"))
        self.warnings = {}                  # key -> short text for the dashboard (router relay, lists offline ...)
        self.network_dns = lambda: []       # () -> DNS servers of the current network (main() attaches netdns.NetworkDns)
        self.network_domains = lambda: []   # () -> domains the current network calls its own (main() attaches it too)
        self.up_health = netdns.UpstreamHealth()
        self._probe_now = threading.Event()
        self._up_addresses = {}             # (upstream host name, type) -> last good answer
        self._last_dead = None              # last name nobody answered: asking it again proves nothing new
        self._setup_local_forward()
        self.networks = [ipaddress.ip_network(n, strict=False) for n in self.cfg["allowed_networks"]]
        self.limiter = RateLimiter(self.cfg.get("ratelimit_qps", 0))
        self.pre_limiter = RateLimiter(2 * (self.cfg.get("ratelimit_qps", 0) or 0))     # before parsing: only drops a flood
        self.acl_denied = self.pre_dropped = 0
        self.rewrites = Rewrites()
        self.cache, self.cache_lock, self.refreshing = OrderedDict(), threading.Lock(), set()
        self.pool = concurrent.futures.ThreadPoolExecutor(max_workers=self.up_workers, thread_name_prefix="up")
        self.refresh_pool = concurrent.futures.ThreadPoolExecutor(max_workers=4, thread_name_prefix="refresh")
        self._up_queries, self._up_asks, self._up_lock = 0, 0, threading.Lock()
        self._up_cq, self._up_ca = Counter(), Counter()                     # per client: queries, asks in flight
        self._up_bad = {}                                   # per client: when a lookup of it last got no answer
        self._inline = threading.local()
        self._ctx = threading.local()                       # .client: who the current _forward is for
        self.paused_until = 0.0
        self.full_cfg = cfg
        # ---- detection / events / devices (attached by main(); all optional, all fail open) ----------------
        self.det = dict(DEFAULTS["detection"])
        self.det.update(cfg.get("detection") or {})
        self.events = None                  # EventStore - read by the dashboard (recent / summary)
        self.hooks = None                   # EventHooks - decides which blocks / detections become events
        self.devices = None                 # DeviceTracker - MAC-based device identity
        self.laptop = None                  # selfcheck.LaptopCheck (Windows): is this PC itself protected?
        self.detect_stats = Counter()       # lookalike_blocked, dga_logged, cname_cloak_blocked, events_dropped ...
        self.tunnel = detect.TunnelDetector()
        self._detect_cache = OrderedDict()  # (kind, registrable domain) -> reason | None (small LRU)
        self._detect_lock = threading.Lock()
        self._tunnel_block = {}             # (client, registrable domain) -> monotonic deadline (mode "block")
        self._cloak_seen = {}               # (client, cloaked name) -> monotonic time its event was last emitted
        self._event_seen = {}               # (kind, client, name) -> monotonic time (weak-signal event throttle)
        self._dga_seen = set()              # (client, registrable domain) already reported as DGA-like
        self._eq = queue.Queue(maxsize=1000)  # events are written by a worker thread, never on the query path
        self._event_thread = None
        self.rebuild_policies()

    def rebuild_policies(self):
        """(Re)build per-client rules from config.json + the dashboard's runtime settings."""
        st = getattr(self.matcher, "settings", None) or {}
        self.policies = ClientPolicies(self.full_cfg, lambda: getattr(self.matcher, "active_services", lambda: ())(),
                                       extra_clients=st.get("clients") or (), global_safe=st.get("safe_search"),
                                       ip_for_mac=lambda m: self.devices.ip_for_mac(m) if self.devices else None,
                                       mac_for_ip=lambda ip: self.devices.mac_for_ip(ip) if self.devices else None)

    # ---- events ---------------------------------------------------------------------------------------
    def attach_events(self, store, hooks=None):
        """Use `store` (an EventStore) for security events. Writing happens on a worker thread."""
        from .events import EventHooks
        self.events = store
        self.hooks = hooks or EventHooks(store)
        if self._event_thread is None:
            self._event_thread = threading.Thread(target=self._event_worker, daemon=True, name="events")
            self._event_thread.start()

    def _event_worker(self):
        while True:
            fn, args = self._eq.get()
            try:
                fn(*args)
            except Exception:  # noqa: BLE001
                log.debug("event write failed", exc_info=True)
            finally:
                self._eq.task_done()

    def _emit(self, fn, *args):
        """Queue an event write; a full queue (event storm) drops the event rather than slowing DNS down."""
        if self.hooks is None:
            return
        try:
            self._eq.put_nowait((fn, args))
        except queue.Full:
            self.detect_stats["events_dropped"] += 1

    def flush_events(self, timeout=3.0):
        """Wait until queued events are written (tests / shutdown). True if the queue drained in time."""
        end = time.monotonic() + timeout
        while self._eq.unfinished_tasks and time.monotonic() < end:
            time.sleep(0.01)
        return not self._eq.unfinished_tasks

    # ---- detection ------------------------------------------------------------------------------------
    def _mode(self, kind):
        """"block" | "log" | "off" for one detector (everything is off when detection.enabled is false)."""
        return detect.detection_mode(self.det, kind)      # case-insensitive; a typo falls back to the DEFAULT, not "off"

    def _name_allowed(self, name):
        """Allow-list (permanent or temporary) always beats a heuristic."""
        fn = getattr(self.matcher, "is_allowed", None)
        return bool(fn(name)) if fn else tempallow.is_allowed(name)

    def _cached_detect(self, kind, name, fn):
        """fn(name) memoised per (kind, registrable domain): the heuristics are cheap but names repeat endlessly."""
        reg = detect.split_domain(name)[1] or name
        key = (kind, reg)
        with self._detect_lock:
            if key in self._detect_cache:
                self._detect_cache.move_to_end(key)
                return self._detect_cache[key]
        val = fn(name)
        with self._detect_lock:
            self._detect_cache[key] = val
            if len(self._detect_cache) > 4096:
                self._detect_cache.popitem(last=False)
        return val

    THROTTLED_KINDS = frozenset(("lookalike", "mixed_script", "typosquat"))
    EVENT_THROTTLE_SECONDS = 600.0

    def _event_due(self, kind, client, name):
        """Weak-signal detections (look-alike / mixed script / typosquat) raise at most one event per
        (device, name) per 10 minutes: a device that retries the same name does not flood the store."""
        if kind not in self.THROTTLED_KINDS:
            return True
        key, now = (kind, client, name), time.monotonic()
        with self._detect_lock:
            last = self._event_seen.get(key)
            if last is not None and now - last < self.EVENT_THROTTLE_SECONDS:
                return False
            if len(self._event_seen) > 5000:
                self._event_seen.clear()
            self._event_seen[key] = now
        return True

    def _flag(self, kind, mode, client, name, reason, severity=None):
        """Count + record one detection; returns True when the query must be answered as blocked."""
        blocked = mode == "block"
        with self._detect_lock:
            self.detect_stats["%s_%s" % (kind, "blocked" if blocked else "logged")] += 1
        if self.hooks is not None and self._event_due(kind, client, name):
            args = (kind, client, name, reason) + ((severity,) if severity else ())
            self._emit(self.hooks.on_detect, *args)
        return blocked

    def _pre_detect(self, client, name):
        """Checks that need no answer: IDN look-alikes (xn-- names only) and, if enabled, typosquats.
        Returns the blocked category or None."""
        if "xn--" in name:
            hit = detect.classify_homograph(name, self.det)         # same function Matcher.explain() uses
            if hit:
                kind, mode, reason = hit
                if mode != "off" and not self._name_allowed(name):
                    # a script mix is a weak signal: "medium" when only logged, "high" once the user blocks on it;
                    # a brand look-alike keeps its default (high)
                    sev = ("high" if mode == "block" else "medium") if kind == "mixed_script" else None
                    if self._flag(kind, mode, client, name, reason, sev):
                        return kind
        if self._mode("typosquat") != "off":
            reason = self._cached_detect("typosquat", name, detect.typosquat_reason)
            if reason and not self._name_allowed(name):
                if self._flag("typosquat", self._mode("typosquat"), client, name, reason):
                    return "typosquat"
        if self._tunnel_block:
            reg = detect.split_domain(name, multi_tenant=True)[1]      # the detector's key: one tenant, not all of github.io
            with self._detect_lock:
                until = self._tunnel_block.get((client, reg))
                if until is not None:
                    if until > time.monotonic():
                        return "tunnel"
                    self._tunnel_block.pop((client, reg), None)
        return None

    def _cloak_scan(self, name, resp, policy, holder=None):
        """CNAME uncloaking: (category, target) when the answer's CNAME chain ends at a blocked ad / tracker /
        threat domain and the query itself is not allowed, else None. The policy-independent part is memoised on
        the cached response object (`holder`) together with the rule-set generation, so cached answers cost one
        attribute read."""
        check = getattr(self.matcher, "check_cname", None)
        if check is None:
            return None
        gen = getattr(self.matcher, "generation", 0)
        # temp-allows change without the rule set changing: they are part of the memo key (expiry included)
        sig = tuple(sorted(tempallow.active()))
        memo = getattr(holder if holder is not None else resp, "nb_cloak", None)
        if memo is not None and memo[0] == gen and memo[1] == sig:
            hits = memo[2]
        else:
            hits = []
            own = detect.split_domain(name)[1]
            for rr in resp.rr:
                if rr.rtype == QTYPE.CNAME:
                    target = str(rr.rdata.label).rstrip(".").lower()
                    # a chain that stays inside the queried name's own registrable domain is not "cloaking"
                    if target and target != name and detect.split_domain(target)[1] != own:
                        cat = check(target)
                        if cat in CLOAK_FROM:
                            hits.append((cat, target))
            try:
                (holder if holder is not None else resp).nb_cloak = (gen, sig, tuple(hits))
            except AttributeError:
                pass
        for cat, target in hits:
            if cat not in policy.skip and not self._name_allowed(name):
                return cat, target
        return None

    def _tunnel_check(self, client, name, qtype):
        """Feed one answered query to the tunnel detector. Returns "tunnel" only in mode 'block' when it fired.
        Never raises (the caller's try/except is the safety net, this keeps the empty-answer path equally safe)."""
        try:
            if self._name_allowed(name):
                return None
            tmode = self._mode("tunnel")
            if tmode == "off":
                return None
            reason = self.tunnel.observe(client, name, qtype)
            if not reason:
                return None
            if tmode == "block":
                with self._detect_lock:
                    if len(self._tunnel_block) > 1000:
                        self._tunnel_block.clear()
                    self._tunnel_block[(client, detect.split_domain(name, multi_tenant=True)[1])] = time.monotonic() + 60
            if self._flag("tunnel", tmode, client, name, reason, "high" if tmode == "block" else "medium") \
                    and tmode == "block":
                return "tunnel"
        except Exception:  # noqa: BLE001
            with self._detect_lock:
                self.detect_stats["detect_errors"] += 1
            log.debug("tunnel check failed for %s", name, exc_info=True)
        return None

    def _answer_checks(self, client, name, qtype, resp, policy, holder=None):
        """Checks that need the answer: CNAME cloaking, then DGA / tunnelling. Returns the blocked category or None.
        Never raises (a detector bug must not take DNS down)."""
        try:
            if resp.header.rcode not in (RCODE.NOERROR, RCODE.NXDOMAIN):
                return None
            if resp.header.rcode != RCODE.NOERROR or not resp.rr:
                # An empty answer (NXDOMAIN / NODATA): exfiltration over DNS is mostly NXDOMAIN noise to a name that
                # carries the data. CNAME-cloak and DGA judge resolving names only; the tunnel detector sees these too.
                return self._tunnel_check(client, name, qtype)
            mode = self._mode("cname_cloak")
            if mode != "off":
                hit = self._cloak_scan(name, resp, policy, holder)
                if hit:
                    now = time.monotonic()
                    seen_key = (client, name)                                 # per device: a 2nd device still gets its event
                    with self._detect_lock:
                        fresh = now - self._cloak_seen.get(seen_key, -1e9) > 3600
                        if fresh:
                            if len(self._cloak_seen) > 5000:
                                self._cloak_seen.clear()
                            self._cloak_seen[seen_key] = now
                        self.detect_stats["cname_cloak_%s" % ("blocked" if mode == "block" else "logged")] += 1
                    if fresh and self.hooks is not None:
                        self._emit(self.hooks.on_detect, "cname_cloak", client, name,
                                   "CNAME target %s is a blocked %s domain" % (hit[1], hit[0]))
                    if mode == "block":
                        return "cname_cloak"
            if self._name_allowed(name):
                return None
            if self._tunnel_check(client, name, qtype):
                return "tunnel"
            dmode = self._mode("dga")
            if dmode != "off":
                reason = self._cached_detect("dga", name, detect.dga_reason)
                if reason:
                    reg = detect.split_domain(name)[1]
                    with self._detect_lock:
                        first = (client, reg) not in self._dga_seen
                        if first:
                            if len(self._dga_seen) > 5000:
                                self._dga_seen.clear()
                            self._dga_seen.add((client, reg))
                        elif dmode == "block":
                            self.detect_stats["dga_blocked"] += 1
                    if first:
                        self._flag("dga", dmode, client, name, reason)
                    if dmode == "block":
                        return "dga"
        except Exception:  # noqa: BLE001
            with self._detect_lock:
                self.detect_stats["detect_errors"] += 1
            log.debug("detection failed for %s", name, exc_info=True)
        return None

    def set_upstreams(self, urls):
        upstreams = _safe_upstreams(urls, "upstream")
        with self.cache_lock:
            self.upstreams = upstreams
            self.cache.clear()
        self.up_health.reset()
        self._last_dead = None
        self._note_fallback()
        DOT_POOL.close_all()                           # idle connections to servers we no longer use

    # ---- local forwarding (router names / private reverse zones) --------------------------------
    def _setup_local_forward(self):
        lf = self.cfg.get("local_forward") or {}
        server = str(lf.get("server") or "").strip()
        doms = set()
        for d in (lf.get("domains") or []):
            c = d.strip().lower() if isinstance(d, str) else ""
            while c.startswith("*."):
                c = c[2:]
            c = c.strip(".")
            if c and "*" not in c:                     # "" / "*" would match the root: never a valid zone
                doms.add(c)
        self.local_domains = tuple(sorted(doms))
        self.local_up = None
        if server:
            try:
                host, port, tls = _parse_upstream(server)
            except (ValueError, TypeError):
                log.error("dns.local_forward.server %r is not a valid address - local forwarding is DISABLED", server)
                return
            why = self_loop_reason(host, port, self.cfg.get("port", 53))
            if why:
                log.error("dns.local_forward.server %s: %s - every local name would loop back into this "
                          "server; local forwarding is DISABLED", server, why)
            else:
                self.local_up = (server, host, port, tls)

    def is_local(self, name):
        """Names that belong to the local network and are asked of the router only."""
        if self.local_up is None:
            if not (is_private_reverse(name) or name.endswith(LOCAL_SUFFIXES) or (name and "." not in name)):
                return False
            return bool(self.network_dns())
        for d in self.local_domains:
            if name == d or name.endswith("." + d):
                return True
        return is_private_reverse(name)

    # ---- access ---------------------------------------------------------------------------
    def client_allowed(self, client):
        try:
            ip = ipaddress.ip_address(client.split("%")[0])
        except ValueError:
            return False
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        return any(ip in n for n in self.networks)

    # ---- the network's own DNS (fallback, local names) ------------------------------------
    def _network_ups(self, client=None):
        """The current network's DNS servers as upstream tuples, without `client`: a router that forwards to netblock
        would send the question straight back."""
        out = []
        for server in self.network_dns():
            try:
                host, port, tls = _parse_upstream(server)
            except (ValueError, TypeError):
                continue
            if client is None or client_key(host) != client:
                out.append(("network %s" % server, host, port, tls))
        return out

    def _on_this_network(self, request, name, client):
        """The answer of the network's own DNS for a name that belongs to the network, else None: look it up normally."""
        if not any(name == d or name.endswith("." + d) for d in (*ROUTER_NAMES, *self.network_domains())):
            return None
        resp = self._forward_inline(request, self._network_ups(client))
        return resp if resp is not None and resp.header.rcode == RCODE.NOERROR else None

    def _is_upstream_name(self, name):
        """Is this the host name of a configured server, as in tls://dns.quad9.net?"""
        return any(str(up[1]).lower().rstrip(".") == name for up in (*self.upstreams, *filter(None, [self.local_up])))

    def _upstream_address(self, request, reply, name):
        """Where is our own upstream? Windows asks netblock, so the question must not go to that same server, and the
        block list (which holds public DNS servers) does not apply."""
        ups = [up for up in self.upstreams if _norm_ip(up[1])] + self._network_ups()
        key = (name, request.q.qtype)
        resp = self._forward_inline(request, ups)
        if resp is None or resp.header.rcode != RCODE.NOERROR:
            resp = self._up_addresses.get(key)
            if resp is None:
                reply.header.rcode = RCODE.SERVFAIL
                return reply
        elif resp.rr and not _private_answer(resp):
            self._up_addresses[key] = resp
        for rr in resp.rr:
            rr.ttl = min(rr.ttl, 60)
            reply.add_answer(rr)
        return reply

    def _note_fallback(self):
        if self.up_health.use_network and self.up_health.can_resolve:
            if "upstream_fallback" not in self.warnings:
                log.warning(FALLBACK_WARNING)
            self.warnings["upstream_fallback"] = FALLBACK_WARNING
        elif self.warnings.pop("upstream_fallback", None):
            log.info("the configured DNS servers are in use again" if self.up_health.can_resolve
                     else "no DNS server answers: no internet, or this network blocks DNS")

    def probe_upstreams(self):
        """One step back towards the configured upstreams. Does nothing while they answer. Only a real address counts
        here: a server that answers everything with an error is of no use."""
        if not self.up_health.suspect:
            return
        raw = DNSRecord.question("example.com").pack()

        def answers(ups):
            for up in ups:
                try:
                    resp = self._ask(up, raw)
                    if resp.header.rcode == RCODE.NOERROR and resp.rr:
                        return True
                except Exception:  # noqa: BLE001
                    continue
            return False
        if answers(self.upstreams):
            self.up_health.primary_ok()
        else:
            sure = self.up_health.doubtful                  # errors for several names, and now for this one as well
            self.up_health.down(primary=True) if sure else self.up_health.primary_fail()
            if answers(self._network_ups()):
                self.up_health.network_ok()
            else:
                self.up_health.down(network=True) if sure else self.up_health.network_fail()
        self._note_fallback()

    def start_upstream_probe(self, interval=15.0):
        def loop():
            while True:
                early = self._probe_now.wait(interval)
                self._probe_now.clear()
                try:
                    self.probe_upstreams()
                except Exception:  # noqa: BLE001
                    log.debug("upstream probe failed", exc_info=True)
                if early:
                    time.sleep(2)                           # a page full of broken names must not become a flood
        t = threading.Thread(target=loop, daemon=True, name="upstream-probe")
        t.start()
        return t

    # ---- upstream -------------------------------------------------------------------------
    def _ask(self, up, raw):
        name, host, port, tls = up
        t = time.monotonic()
        try:
            if tls:
                data = DOT_POOL.query(host, port, raw, 4)
            else:
                data = _udp_with_retry(raw, host, port, 2.0, accept=lambda d: _reply_matches(raw, d))
                if len(data) >= 3 and data[2] & 0x02:          # TC bit -> retry over TCP
                    data = _tcp(raw, host, port, 4)
            if not _reply_matches(raw, data):
                raise ValueError("reply does not answer the question (id / name / type mismatch)")
            self.qlog.upstream_result(name, True, (time.monotonic() - t) * 1000)
            return DNSRecord.parse(data)
        except Exception as e:  # noqa: BLE001
            self.qlog.upstream_result(name, False, 0)
            log.debug("upstream %s failed: %s", name, e)
            raise

    def _forward_inline(self, request, ups=None, heard=None):
        """Ask the upstreams one after the other in THIS thread: the first usable answer wins. `heard` (a list) receives
        an entry when a server answered at all, whatever it said."""
        raw = request.pack()
        for up in (self.upstreams if ups is None else ups):
            try:
                r = self._ask(up, raw)
                if heard is not None:
                    heard.append(up)
                if r.header.rcode in (RCODE.NOERROR, RCODE.NXDOMAIN):
                    return r
            except Exception:  # noqa: BLE001
                continue
        return None

    def _contested(self, key, now):
        """True when `key` should be shed: it has its fair share of asks in flight, the pool is half used, and its own
        recent lookups got no answer (it is querying a dead zone). A healthy client - a browser, a relay - may burst
        freely even while others are active: its asks finish in milliseconds. Call under the lock."""
        fair = self.up_fair_cap or max(8, self.up_workers // 4)
        if self._up_ca.get(key, 0) < fair or self._up_asks < self.up_workers // 2:
            return False
        return self._up_bad.get(key, -1e9) > now - self.up_recent

    def _forward(self, request):
        """Upstream answer for a cache miss, or None (nothing asked: the caller answers SERVFAIL at once)."""
        if getattr(self._inline, "on", False):                   # a background refresh: never on the main pool
            return self._forward_routed(request, self._forward_inline)
        key, now, why = getattr(self._ctx, "client", None), time.monotonic(), None
        with self._up_lock:
            if self._up_queries >= self.up_max_pending:
                why = "the upstream pool is overloaded (%d lookups in flight)" % self._up_queries
            elif key is not None and self._up_cq[key] >= self.up_client_hard:
                why = "%s has %d lookups in flight" % (key, self._up_cq[key])
            elif key is not None and self._contested(key, now):
                why = "%s uses more than its share of a busy upstream pool" % key
            else:
                self._up_queries += 1
                if key is not None:
                    self._up_cq[key] += 1
        if why:
            _warn_limited("up_shed:" + why.split(" ")[0], "answering SERVFAIL at once: %s", why)
            return None
        resp = None
        try:
            resp = self._forward_routed(request, lambda req, ups, heard: self._forward_parallel(req, key, ups, heard), key)
            return resp
        finally:
            with self._up_lock:
                if resp is None and key is not None:
                    self._up_bad[key] = time.monotonic()
                    if len(self._up_bad) > 1024:
                        self._up_bad = {k: t for k, t in self._up_bad.items() if t > time.monotonic() - self.up_recent}
                self._up_queries -= 1
                if key is not None:
                    self._up_cq[key] -= 1
                    if self._up_cq[key] <= 0:
                        del self._up_cq[key]

    def _forward_routed(self, request, ask, client=None):
        """`ask(request, ups, heard)` with the configured upstreams, and with the network's own servers when none of
        them answers (or first, once that has happened a few times in a row)."""
        health, name = self.up_health, str(request.q.qname).lower()

        def primary():
            heard = []
            resp = ask(request, self.upstreams, heard)
            if heard == [_NEVER_ASKED]:
                return None, True                               # says nothing about the upstreams: do not count it
            if heard and not _usable(resp):
                health.primary_error(name)
                if health.doubtful and not health.use_network:
                    self._probe_now.set()
            elif heard:
                health.primary_ok()
                self._last_dead = None
                if resp is not None and _private_answer(resp):
                    _short_lived(resp)                          # a login page that answers for every server
            return resp, bool(heard)

        def network():
            ups, heard = self._network_ups(client), []
            resp = ask(request, ups, heard) if ups else None
            if heard and heard != [_NEVER_ASKED] and resp is not None:
                if _usable(resp):
                    health.network_ok()
                _short_lived(resp)
            return resp, bool(heard)

        try:
            if health.use_network:
                resp, answered = network()
                if answered:
                    return resp
                resp, answered = primary()
                if answered:
                    return resp
            else:
                resp, answered = primary()
                if answered:
                    return resp
                if name != self._last_dead:
                    health.primary_fail()
                resp, answered = network()
                if answered:
                    self._last_dead = name
                    return resp
            if name != self._last_dead:
                health.network_fail()
            self._last_dead = name
            return None
        finally:
            self._note_fallback()

    def _forward_parallel(self, request, key=None, ups=None, heard=None):
        ups = self.upstreams if ups is None else ups
        if self.cfg.get("upstream_mode") == "failover":
            return self._forward_inline(request, ups, heard)
        raw = request.pack()
        futs = [self._submit(self._ask, up, raw, key=key) for up in ups]
        fallback = None
        try:
            for f in concurrent.futures.as_completed(futs, timeout=self.FORWARD_TIMEOUT):
                try:
                    r = f.result()
                except Exception:  # noqa: BLE001
                    continue
                if heard is not None:
                    heard.append(r)
                if r.header.rcode in (RCODE.NOERROR, RCODE.NXDOMAIN):
                    return r
                fallback = fallback or r
        except concurrent.futures.TimeoutError:
            pass
        finally:
            for f in futs:                 # asks nobody is waiting for any more must not clog the pool after a network drop
                f.cancel()
            if heard is not None and futs and all(f.cancelled() for f in futs):
                heard.append(_NEVER_ASKED)
        return fallback

    def _submit(self, fn, *args, key=None):
        """Run `fn` on the upstream pool; the ask counts against `key` until it has finished (or was cancelled)."""
        with self._up_lock:
            self._up_asks += 1
            self._up_ca[key] += 1
        try:
            fut = self.pool.submit(fn, *args)
        except Exception:
            self._ask_done(key)
            raise
        fut.add_done_callback(lambda _f: self._ask_done(key))
        return fut

    def _ask_done(self, key):
        with self._up_lock:
            self._up_asks -= 1
            self._up_ca[key] -= 1
            if self._up_ca[key] <= 0:
                del self._up_ca[key]

    # ---- cache ----------------------------------------------------------------------------
    @staticmethod
    def _with_ttl(resp, ttl):
        out = DNSRecord.parse(resp.pack())
        for rr in out.rr + out.auth + out.ar:
            if rr.rtype != QTYPE.OPT:
                rr.ttl = ttl
        return out

    def _store(self, key, resp, upstreams=None):
        if resp.header.rcode not in (RCODE.NOERROR, RCODE.NXDOMAIN) or getattr(resp, "nb_fallback", False):
            return
        ttls = [rr.ttl for rr in resp.rr] or [60]
        ttl = max(20, min(min(ttls), 3600))
        stale = self.cfg.get("stale_seconds", 0) if self.cfg.get("optimistic_cache") else 0
        now = time.time()
        with self.cache_lock:
            # set_upstreams replaces the list. A late answer from the previous provider
            # can finish the original request, but must not repopulate the cleared cache.
            if upstreams is not None and upstreams is not self.upstreams:
                return
            self.cache[key] = (now + ttl, now + ttl + stale, resp)
            self.cache.move_to_end(key)
            if len(self.cache) > self.cache_max:
                self.cache.popitem(last=False)

    def _refresh(self, key, raw):
        upstreams = self.upstreams
        try:
            if self.is_local(key[0]):
                resp = self._ask(self.local_up, raw) if self.local_up else None
            else:
                self._inline.on = True                       # its asks run in this thread: the main pool may be full of its own
                resp = self._forward(DNSRecord.parse(raw))
            if resp is not None:
                self._store(key, resp, upstreams)
        finally:
            self._inline.on = False
            with self.cache_lock:
                self.refreshing.discard(key)

    def _cached(self, key, request):
        """Pair the reply copy with the exact record it came from, even if a refresh replaces it."""
        now = time.time()
        with self.cache_lock:
            item = self.cache.get(key)
            if not item:
                return None
            fresh_until, stale_until, resp = item
            if now < fresh_until:
                ttl = max(1, int(fresh_until - now))
            elif now < stale_until:                    # optimistic: answer now, refresh in background
                ttl = 10
                if key not in self.refreshing:
                    self.refreshing.add(key)
                    try:
                        if len(self.refreshing) > self.refresh_max:
                            raise RuntimeError("too many refreshes")
                        self.refresh_pool.submit(self._refresh, key, request.pack())
                    except RuntimeError:
                        self.refreshing.discard(key)
            else:
                del self.cache[key]
                return None
            self.cache.move_to_end(key)
        return self._with_ttl(resp, ttl), resp

    # ---- resolver -------------------------------------------------------------------------
    def _blocked_reply(self, reply, q, qtype):
        mode = self.cfg.get("block_mode", "null_ip")
        if mode == "nxdomain":
            reply.header.rcode = RCODE.NXDOMAIN
        elif mode == "refused":
            reply.header.rcode = RCODE.REFUSED
        else:
            ttl = int(self.cfg.get("blocked_ttl", 10))
            if qtype == "A":
                reply.add_answer(RR(q.qname, QTYPE.A, rdata=A("0.0.0.0"), ttl=ttl))
            elif qtype == "AAAA":
                reply.add_answer(RR(q.qname, QTYPE.AAAA, rdata=AAAA("::"), ttl=ttl))
            # other types (HTTPS/SVCB, TXT, ...) -> NOERROR, no answer (NODATA)
        return reply

    def _safe_search(self, reply, q, qtype, target):
        """Answer for `q` with the addresses of the enforced-safe-search host (what a CNAME would do)."""
        if qtype in ("A", "AAAA"):
            resp = self._forward(DNSRecord.question(target, qtype))
            if resp is None:
                reply.header.rcode = RCODE.SERVFAIL
                return reply
            for rr in resp.rr:
                if rr.rtype == q.qtype:
                    reply.add_answer(RR(q.qname, rr.rtype, rdata=rr.rdata, ttl=min(rr.ttl, 300)))
        return reply                                   # other types: NODATA

    def _resolve_on_network(self, request, reply, client, done):
        """Local-network name without a configured forwarder: ask the network's own DNS. Never cached, because the next
        network has other devices under the same names."""
        ups = self._network_ups(client)
        if not ups:                                    # the router itself asks: only it could know
            reply.header.rcode = RCODE.NXDOMAIN
            done("allowed", "local")
            return reply
        resp = self._forward_inline(request, ups, heard := [])
        if resp is None:
            reply.header.rcode = RCODE.SERVFAIL
            done("allowed" if heard else "error", "local")
            return reply
        resp.header.id = request.header.id
        done("allowed", "local")
        return resp

    def _resolve_local(self, request, reply, name, qtype, done):
        """Local-network name: answer from the cache or from the router only; no filtering, no public upstream."""
        key = (name, request.q.qtype, request.q.qclass)
        cached = self._cached(key, request) if self.cfg.get("cache") else None
        if cached is not None:
            answer, _ = cached
            answer.header.id = request.header.id
            done("cached", "local")
            return answer
        try:
            resp = self._ask(self.local_up, request.pack())
        except Exception:  # noqa: BLE001
            resp = None
        if resp is None:
            reply.header.rcode = RCODE.SERVFAIL
            done("error", "local")
            return reply
        if self.cfg.get("cache"):
            self._store(key, resp)
        resp.header.id = request.header.id
        done("allowed", "local")
        return resp

    def resolve(self, request, handler):
        """Never let an unexpected error drop the packet: the client gets SERVFAIL immediately instead of
        retrying against a silent server for seconds."""
        try:
            if not request.questions:
                raise ValueError("request has no question")
            return self._resolve(request, handler)
        except Exception as e:  # noqa: BLE001
            log.debug("resolve failed (%s: %s)", type(e).__name__, e)
            try:
                reply = request.reply()
            except Exception:  # noqa: BLE001
                reply = DNSRecord(DNSHeader(id=getattr(request.header, "id", 0), qr=1, ra=1))
            reply.header.rcode = RCODE.SERVFAIL
            return reply

    def can_resolve(self):
        """False when neither the configured upstreams nor the network's own DNS servers answer."""
        return self.up_health.can_resolve

    def _health_reply(self, reply, q, qtype, client):
        ip = _norm_ip(client)
        if ip is None or not ipaddress.ip_address(ip).is_loopback:
            reply.header.rcode = RCODE.NXDOMAIN
        elif qtype == "A":
            reply.add_answer(RR(q.qname, q.qtype, rdata=A("127.0.0.1" if self.can_resolve() else "127.0.0.2"), ttl=0))
        return reply

    def _resolve(self, request, handler):
        t0 = time.monotonic()
        reply = request.reply()
        q = request.q
        name = str(q.qname).rstrip(".").lower()
        qtype = QTYPE[q.qtype]
        client = handler.client_address[0]
        ql = self.qlog if self.cfg.get("query_log", True) else None

        def done(verdict, category=""):
            if ql:
                ql.add(client, name, qtype, verdict, category, (time.monotonic() - t0) * 1000)
            if verdict == "blocked" and self.hooks is not None:       # threats / DoH bypass / nrd become events
                kinds = getattr(self.hooks, "block_kinds", None)      # filter HERE: ad blocks must not even queue
                if kinds is None or category in kinds:
                    self._emit(self.hooks.on_blocked, client, name, category)

        ckey = client_key(client)
        if name == HEALTH_NAME and self.client_allowed(client):     # before the rate limit: all local apps share 127.0.0.1
            return self._health_reply(reply, q, qtype, client)
        if ckey == "127.0.0.1" and self._is_upstream_name(name):
            return self._upstream_address(request, reply, name)
        if not self.client_allowed(client) or not self.limiter.allow(ckey):
            reply.header.rcode = RCODE.REFUSED
            done("refused")
            return reply

        if name in DOH_CANARY and self.cfg.get("block_doh_canary"):
            reply.header.rcode = RCODE.NXDOMAIN
            done("blocked", "doh_canary")
            return reply

        ips = self.rewrites.lookup(name)
        if ips is not None:
            for ip in ips:
                is6 = ":" in ip
                if (qtype == "A" and not is6) or (qtype == "AAAA" and is6):
                    reply.add_answer(RR(q.qname, q.qtype, rdata=(AAAA if is6 else A)(ip), ttl=60))
            done("rewritten")
            return reply

        if self.is_local(name):
            if self.local_up is None:
                return self._resolve_on_network(request, reply, ckey, done)
            return self._resolve_local(request, reply, name, qtype, done)

        policy = self.policies.for_client(client)
        if policy.schedules and policy.filtering:
            due = active_blocks(policy.schedules, datetime.datetime.now())
            if "*" in due and not unsafe_reason_os(name):
                done("blocked", "schedule")
                return self._blocked_reply(reply, q, qtype)
            if due:
                policy = policy._replace(services=policy.services | due)
        if policy.safe_search and policy.filtering:
            target = safe_search_target(name)
            if target:
                self._ctx.client = ckey
                try:
                    ans = self._safe_search(reply, q, qtype, target)
                finally:
                    self._ctx.client = None
                done("error" if ans.header.rcode == RCODE.SERVFAIL else "rewritten", "safe_search")
                return ans

        category = None
        active = policy.filtering and time.time() >= self.paused_until
        if active:
            category = self.matcher.check(name, policy)
        if category:
            log.debug("BLOCK %-16s %-5s %s [%s]", client, qtype, name, category)
            done("blocked", category)
            return self._blocked_reply(reply, q, qtype)
        if active:
            try:
                pre = self._pre_detect(client, name)
            except Exception:  # noqa: BLE001 - a detector bug must never take DNS down
                self.detect_stats["detect_errors"] += 1
                log.debug("pre-detection failed for %s", name, exc_info=True)
                pre = None
            if pre:
                log.debug("DETECT %-16s %-5s %s [%s]", client, qtype, name, pre)
                done("blocked", pre)
                return self._blocked_reply(reply, q, qtype)

        own = self._on_this_network(request, name, ckey)
        if own is not None:
            own.header.id = request.header.id
            done("allowed", "local")
            return own

        key = (name, q.qtype, q.qclass)
        cached = self._cached(key, request) if self.cfg.get("cache") else None
        if cached is not None:
            answer, holder = cached
            answer.header.id = request.header.id
            if active:
                bad = self._answer_checks(client, name, qtype, answer, policy, holder=holder)
                if bad:
                    done("blocked", bad)
                    return self._blocked_reply(reply, q, qtype)
            done("cached")
            return answer
        upstreams = self.upstreams
        self._ctx.client = ckey
        try:
            resp = self._forward(request)
        finally:
            self._ctx.client = None
        if resp is None:
            reply.header.rcode = RCODE.SERVFAIL
            done("error")
            return reply
        bad = self._answer_checks(client, name, qtype, resp, policy) if active else None
        if self.cfg.get("cache"):
            self._store(key, resp, upstreams)         # after the checks: they memoise their verdict on `resp`
        if bad:
            done("blocked", bad)
            return self._blocked_reply(reply, q, qtype)
        resp.header.id = request.header.id
        done("allowed")
        return resp


class _QuietLogger(DNSLogger):
    """dnslib's default logger is very chatty; we log ourselves."""

    def __init__(self):
        super().__init__(log="", prefix=False)

    def log_request(self, handler, request): pass
    def log_reply(self, handler, reply): pass
    def log_truncated(self, handler, reply): pass
    def log_error(self, handler, e): log.debug("dns error: %s", e)
    def log_data(self, dnsobj): pass


UDP_MIN_PAYLOAD, UDP_MAX_PAYLOAD = 512, 1232       # a client without EDNS gets 512 bytes; nobody gets more than 1232


def _udp_limit(request):
    """Largest UDP reply this client accepted: its EDNS payload size (clamped), else the classic 512."""
    for rr in request.ar:
        if rr.rtype == QTYPE.OPT:
            return max(UDP_MIN_PAYLOAD, min(int(rr.rclass), UDP_MAX_PAYLOAD))
    return UDP_MIN_PAYLOAD


class _NoReply(DNSError):
    """Raised from get_reply: send nothing (dnslib's handle() treats a DNSError as 'answer nothing')."""


def _error_reply(data, rcode, why):
    """A header-only reply (same id, RD echoed) for a query that could not be answered normally, or _NoReply when even
    that is impossible (too short)."""
    if len(data) < 12:
        _warn_limited("badpkt", "dropped an unusable DNS packet (%s)", why)
        raise _NoReply(why)
    _warn_limited("badq:" + str(rcode), "answered %s to a query that could not be processed (%s)",
                  RCODE[rcode], why)
    hdr = DNSHeader(id=struct.unpack("!H", data[:2])[0], qr=1, ra=1, rd=data[2] & 0x01, rcode=rcode)
    return DNSRecord(hdr).pack()


class _SafeReply:
    """get_reply that never raises: anything wrong with the query or the reply becomes FORMERR / SERVFAIL (or silence)."""

    def get_reply(self, data):
        if len(data) > 2 and data[2] & 0x80:                     # a response is never answered (reflection loops)
            raise _NoReply("not a query")
        try:
            request = DNSRecord.parse(data)
        except Exception as e:  # noqa: BLE001
            return _error_reply(data, RCODE.FORMERR, "unparsable: %s" % type(e).__name__)
        try:
            return self._answer(data, request)
        except _NoReply:
            raise
        except Exception as e:  # noqa: BLE001
            log.debug("building the reply failed", exc_info=True)
            return _error_reply(data, RCODE.FORMERR if isinstance(e, (DNSError, DNSLabelError)) else RCODE.SERVFAIL,
                                "%s: %s" % (type(e).__name__, str(e)[:80]))

    def _answer(self, data, request):
        self.server.logger.log_request(self, request)
        reply = self.server.resolver.resolve(request, self)
        self.server.logger.log_reply(self, reply)
        return reply.pack()


class NetblockUdpHandler(_SafeReply, DNSHandler):
    """dnslib's handler plus per-request truncation: a reply that does not fit what the client advertised is sent as
    an empty answer with TC=1 (the client retries over TCP). A source outside allowed_networks gets no reply at all
    and costs no parsing."""

    def get_reply(self, data):
        resolver, ip = self.server.resolver, self.client_address[0]
        allowed = getattr(resolver, "client_allowed", None)
        if allowed is not None and not allowed(ip):
            _note_denied(resolver, client_key(ip))
            raise _NoReply("client not allowed")
        pre = getattr(resolver, "pre_limiter", None)
        if pre is not None and not pre.allow(client_key(ip)):           # a flood is dropped before it is even parsed
            resolver.pre_dropped += 1
            _warn_limited("flood:" + client_key(ip), "dropping queries from %s: far above the rate limit", client_key(ip))
            raise _NoReply("flood")
        return super().get_reply(data)

    def _answer(self, data, request):
        self.server.logger.log_request(self, request)
        reply = self.server.resolver.resolve(request, self)
        self.server.logger.log_reply(self, reply)
        rdata = reply.pack()
        if len(rdata) > _udp_limit(request):
            reply = DNSRecord(DNSHeader(id=reply.header.id, bitmap=reply.header.bitmap, tc=1), q=reply.q)
            rdata = reply.pack()
            self.server.logger.log_truncated(self, reply)
        return rdata


class _DeadlineSocket:
    """Socket view for one TCP DNS connection: every recv waits at most `per` seconds and the whole connection
    at most `total`, so a client that connects and sends nothing (or a byte at a time) cannot hold a thread."""

    send_timeout = 5.0                     # a reply is sent with its own time allowance, whatever the read phase left

    def __init__(self, sock, per, total):
        self._s, self._per, self._end = sock, per, time.monotonic() + total

    def recv(self, n):
        left = self._end - time.monotonic()
        if left <= 0:
            raise socket.timeout("connection took too long")
        self._s.settimeout(min(self._per, left))
        return self._s.recv(n)

    def sendall(self, data, *a):
        self._s.settimeout(self.send_timeout)
        return self._s.sendall(data, *a)

    def __getattr__(self, name):
        return getattr(self._s, name)


class NetblockTcpHandler(_SafeReply, DNSHandler):
    timeout = 5.0                  # seconds without data
    total_timeout = 10.0           # seconds for the whole request

    def setup(self):
        self.request = _DeadlineSocket(self.request, self.timeout, self.total_timeout)

    def handle(self):
        allowed = getattr(self.server.resolver, "client_allowed", None)
        if allowed is not None and not allowed(self.client_address[0]):
            return                                           # outside allowed_networks: closed before anything is read
        try:
            super().handle()
        except OSError as e:                                 # timeout / reset: a client that went away is not an error
            log.debug("tcp client %s: %s", self.client_address[0], e)


def _reuse_address(socket_type, os_name=os.name):
    """SO_REUSEADDR only for TCP on POSIX (rebinding over TIME_WAIT). Never for UDP, where it would let a second
    process bind the same port; never on Windows, where it means 'another process may bind the same port too', so a
    second instance would listen silently next to the first instead of failing with 'port in use'."""
    return socket_type == socket.SOCK_STREAM and os_name != "nt"


class _OwnPort:
    def server_bind(self):
        self.allow_reuse_address = _reuse_address(self.socket_type)
        super().server_bind()


class _UDP4(_OwnPort, _DnsUDPServer):
    pass


class _UDP6(_OwnPort, _DnsUDPServer):
    """IPv6 UDP listener that is v6-only, so it can sit next to the IPv4 listener on the same port
    on every OS (Linux would otherwise make '::' dual-stack and clash with 0.0.0.0)."""

    def server_bind(self):
        try:
            self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        except (AttributeError, OSError):
            pass
        super().server_bind()


class _CappedTcp(_OwnPort):
    """One thread per connection (dnslib), so open connections are capped: `max_connections` in all and
    `max_per_client` for one source address; the surplus is closed at once. A client outside allowed_networks never
    takes a slot, so a flood from it cannot starve the real users."""
    max_connections = 64
    max_per_client = 8

    def __init__(self, *a, **k):
        self._open, self._open_by, self._open_lock = 0, Counter(), threading.Lock()
        super().__init__(*a, **k)

    def _release(self, ip):
        with self._open_lock:
            self._open -= 1
            self._open_by[ip] -= 1
            if self._open_by[ip] <= 0:
                del self._open_by[ip]

    def process_request(self, request, client_address):
        raw_ip, ip = client_address[0], client_key(client_address[0])
        resolver = getattr(self, "resolver", None)
        allowed = getattr(resolver, "client_allowed", None)
        if allowed is not None and not allowed(raw_ip):
            _note_denied(resolver, ip)
            self.shutdown_request(request)
            return
        with self._open_lock:
            full = self._open >= self.max_connections or self._open_by[ip] >= self.max_per_client
            if not full:
                self._open += 1
                self._open_by[ip] += 1
        if full:
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:                            # the thread never started: nobody else will give the slot back
            self._release(ip)
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._release(client_key(client_address[0]))


class _TCP4(_CappedTcp, _DnsTCPServer):
    pass


class _TCP6(_CappedTcp, _DnsTCPServer):
    def server_bind(self):
        try:
            self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        except (AttributeError, OSError):
            pass
        super().server_bind()


def _listen_items(dcfg):
    listen = dcfg.get("listen", "0.0.0.0")
    items = [listen] if isinstance(listen, str) else list(listen or [])
    return [str(a).strip() for a in items if a is not None]


def _extra6(dcfg):
    l6 = dcfg.get("listen6")
    return str(l6).strip() if l6 else ""


def listen_mode(dcfg):
    """How the DNS server picks its addresses, from `dns.listen`:
    "auto"     - the word "auto" (alone or in a list): 127.0.0.1 + this PC's own private addresses, followed live;
    "wildcard" - the default "0.0.0.0" (or ["0.0.0.0"]): the wildcard first, falling back to "auto" only when another
                 program already holds it (address in use);
    "static"   - anything else (a concrete address or a list): exactly those addresses, as written."""
    items = _listen_items(dcfg)
    if any(a.lower() == "auto" for a in items):
        return "auto"
    if items == ["0.0.0.0"]:
        return "wildcard"
    return "static"


def listen_extras(dcfg):
    """Fixed addresses that are always bound next to the followed ones in the fallback / "auto" mode: the optional
    `listen6` and any concrete address listed beside the word "auto" (the wildcard itself is never one)."""
    extras = [a for a in _listen_items(dcfg) if a and a.lower() != "auto" and a != "0.0.0.0"]
    l6 = _extra6(dcfg)
    if l6 and l6 not in extras:
        extras.append(l6)
    return extras


def listen_addresses(dcfg):
    """Addresses to listen on: `listen` (a string or a list) plus the optional extra `listen6`. In "auto" mode the
    word itself is never returned: it stands for 127.0.0.1 (always bound) plus the fixed extras."""
    if listen_mode(dcfg) == "auto":
        return ["127.0.0.1"] + [a for a in listen_extras(dcfg) if a != "127.0.0.1"]
    addrs = _listen_items(dcfg)
    l6 = _extra6(dcfg)
    if l6 and l6 not in addrs:
        addrs.append(l6)
    return addrs


def start_servers(resolver, addrs, port):
    """Start a UDP and a TCP DNS server per address. The first address must bind (error propagates);
    additional ones (e.g. IPv6 on a machine without it) only log a warning. Returns the DNSServer list."""
    servers = []
    for i, addr in enumerate(addrs):
        v6 = ":" in addr
        pair = []
        try:
            pair.append(DNSServer(resolver, port=port, address=addr, logger=_QuietLogger(),
                                  handler=NetblockUdpHandler, server=_UDP6 if v6 else _UDP4))
            pair.append(DNSServer(resolver, port=port, address=addr, tcp=True, logger=_QuietLogger(),
                                  handler=NetblockTcpHandler, server=_TCP6 if v6 else _TCP4))
        except OSError as e:
            for half in pair:                          # the UDP half bound but the TCP half did not: release it
                try:
                    half.server.server_close()
                except Exception:  # noqa: BLE001
                    pass
            if i == 0:
                raise
            log.warning("cannot listen on %s:%s (%s) - skipped", addr, port, e)
            continue
        for s in pair:
            s.start_thread()
        servers.extend(pair)
    return servers


def port_owner(port, run=None, windows=None):
    """Best-effort 'who has this port': e.g. 'PID 4321 (svchost.exe)', or '' when it cannot be found. Short timeouts,
    never raises. `run(cmd) -> str` and `windows` are injectable for tests."""
    def _run(cmd):
        return subprocess.run(cmd, capture_output=True, text=True, timeout=5, errors="replace").stdout
    run = run or _run
    try:
        if (os.name == "nt") if windows is None else windows:
            pids = set()
            for line in run(["netstat", "-ano"]).splitlines():
                cols = line.split()
                if len(cols) >= 4 and cols[0].upper() in ("UDP", "TCP") and cols[1].rsplit(":", 1)[-1] == str(port):
                    if cols[0].upper() == "TCP" and "LISTEN" not in line.upper():
                        continue
                    pids.add(cols[-1])
            if not pids:
                return ""
            names = []
            for pid in sorted(pids)[:3]:
                name = ""
                out = run(["tasklist", "/FI", "PID eq %s" % pid, "/FO", "CSV", "/NH"]).strip().splitlines()
                if out and out[0].startswith('"'):
                    name = out[0].split('","')[0].strip('"')
                names.append("PID %s%s" % (pid, " (%s)" % name if name else ""))
            return ", ".join(names)
        out = run(["ss", "-H", "-lnup", "sport", "= :%s" % port]) + run(["ss", "-H", "-lntp", "sport", "= :%s" % port])
        m = re.findall(r'users:\(\("([^"]+)",pid=(\d+)', out)
        return ", ".join("PID %s (%s)" % (pid, n) for n, pid in list(dict.fromkeys((n, pid) for n, pid in m))[:3])
    except Exception:  # noqa: BLE001
        return ""


BIND_RETRY_SECONDS = 60.0       # how long a busy / not-yet-available address is retried before giving up


def start_servers_with_retry(resolver, addrs, port, total=None, sleep=time.sleep, owner=port_owner):
    """start_servers(), but a bind failure on the FIRST address is retried with backoff for ~`total` seconds: at boot
    the interface may not be up yet, or Windows' Internet Connection Sharing / a previous instance may release port 53
    a few seconds later. Every failure is logged with who owns the port when that can be found. Raises the last
    OSError when the time is up."""
    total = BIND_RETRY_SECONDS if total is None else total
    start = time.monotonic()
    delay, attempt = 1.0, 0
    while True:
        attempt += 1
        try:
            return start_servers(resolver, addrs, port)
        except OSError as e:
            who = ""
            try:
                who = owner(port)
            except Exception:  # noqa: BLE001
                pass
            elapsed = time.monotonic() - start
            log.error("cannot listen on %s:%d (%s)%s - %s", addrs[0], port, e,
                      " - the port is used by " + who if who else "",
                      ("retrying (%d s of %d s used)" % (elapsed, total)) if elapsed + delay < total else "giving up")
            if elapsed + delay >= total:
                raise
            sleep(delay)
            delay = min(delay * 2, 15.0)


def is_address_in_use(e):
    """True for 'address already in use': EADDRINUSE on Linux (98) / macOS (48) / Windows (WinError 10048)."""
    return isinstance(e, OSError) and (e.errno in (errno.EADDRINUSE, 98, 48, 10048)
                                       or getattr(e, "winerror", None) == 10048)


REBIND_SECONDS = 15.0           # default for dns.rebind_seconds


def rebind_seconds(dcfg):
    """dns.rebind_seconds as a float; a missing / invalid value (config validation only logs it) falls back to 15."""
    v = dcfg.get("rebind_seconds", REBIND_SECONDS)
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not 5 <= v <= 3600:
        return REBIND_SECONDS
    return float(v)


def bind_guard(dcfg):
    """Predicate for the addresses that the followed ("auto") listeners may bind: netwatch's single rule
    (netwatch.is_listen_candidate) - 127.0.0.1, or an address inside dns.allowed_networks that is not unspecified,
    0.0.0.0/8, multicast, link-local, reserved or another loopback address. Defence in depth next to
    netwatch.bindable_addresses, which applies the same rule."""
    nets = netwatch.parse_networks(dcfg.get("allowed_networks", []))
    return lambda addr: netwatch.is_listen_candidate(addr, nets)


class ListenerSet:
    """The bound UDP+TCP server pairs, one pair per address, kept in step with the addresses this PC has.

    sync(desired) binds the new addresses (one at a time, with the same pair logic as start_servers) and closes the
    ones no longer wanted. 127.0.0.1 and the fixed `extras` (listen6 ...) are never closed. A failing address is logged
    ONCE until it disappears and comes back. start_watcher() runs detect() every `interval` seconds on a daemon thread
    (only used in the fallback / "auto" mode); stop() ends it and closes everything. `allow(addr)` filters what
    detect() may bring in. `start_pair(resolver, [addr], port)` -> DNSServer list, `detect() -> addresses`,
    `wait(seconds) -> True when stopping` and `on_change(listener_set)` are injectable for tests."""

    def __init__(self, resolver, port, detect=None, extras=(), interval=REBIND_SECONDS, start_pair=None,
                 wait=None, on_change=None, allow=None):
        self.resolver, self.port, self.detect = resolver, port, detect
        self.extras = [a for a in extras if a]
        self.interval = interval
        self.start_pair = start_pair or start_servers
        self.on_change, self.allow = on_change, allow
        self._servers = {}                 # address -> [DNSServer, ...] (insertion order = bind order)
        self._failed = set()               # addresses whose bind failure has been logged already
        self._absent = {}                  # address -> consecutive syncs in which it was not wanted
        self._missing = set()              # bound addresses that were unwanted at least once and not yet closed
        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._wait = wait or self._stop.wait
        self._thread = None
        self._loop_warned = False

    # -- state ---------------------------------------------------------------------------------------------
    def addresses(self):
        with self._lock:
            return list(self._servers)

    def servers(self):
        with self._lock:
            return [s for pair in self._servers.values() for s in pair]

    def adopt(self, servers):
        """Take over servers started elsewhere (start_servers' flat list), grouped by the address they are bound to."""
        with self._lock:
            for i, s in enumerate(servers):
                try:
                    addr = s.server.server_address[0]
                except Exception:  # noqa: BLE001
                    addr = "?%d" % i
                self._servers.setdefault(addr, []).append(s)

    # -- binding -------------------------------------------------------------------------------------------
    def sync(self, desired, confirm=1):
        """Make the bound addresses equal `desired` (+ 127.0.0.1 + extras). An address is closed once it has been
        unwanted in `confirm` consecutive calls (1 = at once). An address that was missing for a check and then returns
        is closed and bound again on a fresh socket (a Windows socket bound to a removed and re-added address can stay
        deaf). A bind failure of ANY kind is logged once per address and never aborts the others. Returns True when
        something was bound or closed."""
        with self._lock:
            if self._stop.is_set():
                return False
            keep = ["127.0.0.1"] + [a for a in self.extras if a != "127.0.0.1"]
            wanted = []
            for a in desired:
                try:
                    if isinstance(a, str) and (a == "127.0.0.1" or not self.allow or self.allow(a)):
                        wanted.append(a)
                except Exception:  # noqa: BLE001
                    continue
            want = list(dict.fromkeys(keep + wanted))
            changed = False
            for addr in want:
                self._absent.pop(addr, None)
                if addr in self._servers:
                    if addr not in self._missing:
                        continue
                    self._missing.discard(addr)
                    self._close(self._servers.pop(addr))
                    changed = True
                    log.info("address %s is back - listening on it again with a fresh socket", addr)
                try:
                    pair = self.start_pair(self.resolver, [addr], self.port)
                except Exception as e:  # noqa: BLE001
                    if addr not in self._failed:
                        self._failed.add(addr)
                        log.warning("cannot listen on %s:%s (%s: %s) - will try again while the address exists",
                                    addr, self.port, type(e).__name__, e)
                    continue
                self._failed.discard(addr)
                self._servers[addr] = list(pair)
                changed = True
                log.info("listening on %s", addr)
            self._failed.intersection_update(want)
            for addr in list(self._servers):
                if addr in want:
                    continue
                self._absent[addr] = self._absent.get(addr, 0) + 1
                if self._absent[addr] < confirm:
                    self._missing.add(addr)
                    continue
                self._absent.pop(addr, None)
                self._missing.discard(addr)
                self._close(self._servers.pop(addr))
                changed = True
                log.info("stopped listening on %s (address gone)", addr)
            if changed and self.on_change:
                try:
                    self.on_change(self)
                except Exception:  # noqa: BLE001
                    log.debug("listener change callback failed", exc_info=True)
            return changed

    @staticmethod
    def _close(servers):
        """stop() each server (ends its loop), then close its socket so the port is free again."""
        def one(s):
            try:
                s.stop()
            except Exception:  # noqa: BLE001
                pass
            try:
                s.server.server_close()
            except Exception:  # noqa: BLE001
                pass
        threads = [threading.Thread(target=one, args=(s,), daemon=True) for s in servers]
        for t in threads:
            t.start()
        for t in threads:
            t.join(5.0)

    # -- watcher -------------------------------------------------------------------------------------------
    def start_watcher(self):
        if self._thread is None and self.detect is not None:
            self._thread = threading.Thread(target=self._watch, daemon=True, name="addr-watch")
            self._thread.start()
        return self._thread

    def _watch(self):
        while not self._stop.is_set():
            if self._wait(self.interval) or self._stop.is_set():
                return
            try:
                # an address must be missing twice in a row before it is closed: one failed lookup must not drop the LAN
                self.sync(self.detect(), confirm=2)
                self._loop_warned = False
            except Exception as e:  # noqa: BLE001
                if not self._loop_warned:
                    self._loop_warned = True
                    log.warning("address watcher: %s: %s - will keep trying", type(e).__name__, e)
                else:
                    log.debug("address watcher failed again", exc_info=True)

    def stop(self):
        """End the watcher and close every listener. Safe to call more than once."""
        self._stop.set()
        t = self._thread
        if t is not None and t is not threading.current_thread():
            t.join(3.0)
        with self._lock:
            groups, self._servers = list(self._servers.values()), {}
        self._close([s for pair in groups for s in pair])


def _publish_listen(ls):
    runstate.update("dns", ok=True, error="", listen=ls.addresses(), port=ls.port)


def follow_addresses(dcfg):
    """dns.follow_addresses: OFF for False, 0 and the texts false / no / off / 0 (any case, trimmed); anything else is ON.
    (A value of the wrong type is reported by the config validation; here it must still do the obvious thing.)"""
    v = dcfg.get("follow_addresses", True)
    if isinstance(v, str):
        return v.strip().lower() not in ("false", "no", "off", "0")
    if isinstance(v, (bool, int, float)):
        return bool(v)
    return True


def holder_is_netblock(who):
    """True when the port owner text (e.g. 'PID 4321 (python.exe)') looks like a python / netblock process."""
    w = (who or "").lower()
    return "python" in w or "netblock" in w


def start_listeners(resolver, dcfg, port, detect=None, start=None, retry=None, owner=None, on_change=_publish_listen,
                    wait=None):
    """Bind the DNS listeners as `dns.listen` asks and return the ListenerSet that holds them (raises OSError when
    nothing could be bound). "static": the configured addresses, with the usual retry. "wildcard": 0.0.0.0 once
    WITHOUT retry - when something else holds it (on Windows usually Internet Connection Sharing) the server switches
    to "auto", otherwise (any other error) the usual retry applies; `dns.follow_addresses: false` turns the switch off
    (the usual retry, then exit). The switch is also refused when the holder is a python / netblock process: that is
    another netblock (an old version without the instance lock), so the usual retry applies and ends in a clear error.
    "auto": 127.0.0.1 (with retry; a foreign wildcard holder on Linux blocks it too, which then ends in the clear
    error) plus this PC's private addresses, re-checked every dns.rebind_seconds. `detect` defaults to
    netwatch.bindable_addresses(netwatch.local_ipv4_addresses(), allowed_networks)."""
    start = start or start_servers
    retry = retry or start_servers_with_retry
    owner = owner or port_owner
    mode = listen_mode(dcfg)
    if mode == "wildcard" and not follow_addresses(dcfg):
        mode = "static"
    if detect is None:
        def detect():
            return netwatch.bindable_addresses(netwatch.local_ipv4_addresses(), dcfg.get("allowed_networks", []))
    ls = ListenerSet(resolver, port, detect=detect, extras=listen_extras(dcfg), interval=rebind_seconds(dcfg),
                     start_pair=start, wait=wait, on_change=on_change, allow=bind_guard(dcfg))
    addrs = listen_addresses(dcfg)
    if mode == "static":
        ls.adopt(retry(resolver, addrs, port))
        return ls
    if mode == "wildcard":
        try:
            ls.adopt(start(resolver, addrs, port))
            return ls
        except OSError as e:
            busy = is_address_in_use(e)
            if not busy:
                try:
                    ls.adopt(retry(resolver, addrs, port))             # the old path: retry with back-off, then raise
                    return ls
                except OSError as e2:
                    if not is_address_in_use(e2):
                        raise
            who = ""
            try:
                who = owner(port)
            except Exception:  # noqa: BLE001
                pass
            if holder_is_netblock(who):
                msg = "UDP %d is held by %s - another netblock?" % (port, who)
                log.error(msg)
                try:
                    ls.adopt(retry(resolver, addrs, port))             # it may be a predecessor that is just exiting
                    return ls
                except OSError as e3:
                    if is_address_in_use(e3):
                        raise OSError(e3.errno, msg) from e3
                    raise
            if not who:
                log.info("cannot tell who holds 0.0.0.0:%d - assuming it is not another netblock", port)
            log.warning("0.0.0.0:%d is held by %s (on Windows usually Internet Connection Sharing) - listening on "
                        "this PC's own addresses instead and following address changes", port,
                        who or "another program")
    ls.adopt(retry(resolver, ["127.0.0.1"], port))
    try:
        found = detect()
    except Exception as e:  # noqa: BLE001
        log.warning("cannot list this PC's addresses (%s: %s) - 127.0.0.1 only for now", type(e).__name__, e)
        found = []
    ls.sync(found)
    ls.start_watcher()
    return ls


# ---- list loading: cached first, then download (retrying while offline) ---------------------------------------
LIST_RETRY_DELAYS = (60, 120, 300, 900, 1800, 3600)     # seconds between download attempts while nothing could be fetched


def _lists_in_background(matcher, cfg, skip_download, sleep=time.sleep, delays=LIST_RETRY_DELAYS):
    """Bring in the cached lists, then refresh them from the internet - all while DNS is already answering.
    Every step is guarded on its own: a failing first load must not skip the download, and a failing download
    must not skip the final reload."""
    log.info("cached lists loading... (built-in rules only until done)")
    try:
        try:
            matcher.reload()
        except Exception:  # noqa: BLE001
            log.exception("loading the cached lists failed - built-in rules only until the download succeeds")
        finally:
            matcher.loading = False                     # whatever happened, this window is over
        log.info("cached lists loaded (%d domains)", len(getattr(matcher, "block", ()) or ()))
        if not skip_download:
            _download_until_online(matcher, cfg, sleep, delays)
    except Exception:  # noqa: BLE001
        log.exception("background list load/update failed")


def _download_until_online(matcher, cfg, sleep, delays):
    """Download the lists; while NOTHING could be fetched (offline at boot, DNS of the list hosts not up yet) retry with
    the backoff in `delays` (the last delay repeats) until the first success, then return to the normal
    dns.update_hours schedule. A fresh install that starts offline would otherwise stay unfiltered for a day."""
    attempt = 0
    while True:
        offline = False
        try:
            res = download_sources(cfg)
            ok, fail = res
            if getattr(res, "busy", False):
                log.info("list update skipped: another download is already running")
            else:
                log.info("list update: %d ok, %d failed/rejected", ok, fail)
                offline = ok == 0 and fail > 0
        except Exception:  # noqa: BLE001
            log.exception("background list download failed")
        matcher.lists_offline = offline
        try:
            matcher.reload()
        except Exception:  # noqa: BLE001
            log.exception("reloading after the list download failed")
        if not offline:
            return
        wait = delays[min(attempt, len(delays) - 1)] if delays else 60
        attempt += 1
        log.warning("lists could not be downloaded; running on cached/built-in rules - trying again in %d s", wait)
        sleep(wait)


def warn_ipv6_acl(dcfg):
    """Warn (once, at startup) when an IPv6 listener is configured but `allowed_networks` has no global
    IPv6 prefix: clients with an ISP-delegated address would all be REFUSED, which looks like a dead server.
    Returns True when the warning was issued."""
    if not any(":" in a for a in listen_addresses(dcfg)):
        return False
    gua = ipaddress.ip_network("2000::/3")
    for n in dcfg.get("allowed_networks", []):
        try:
            net = ipaddress.ip_network(n, strict=False)
        except ValueError:
            continue
        if net.version == 6 and net.overlaps(gua):
            return False
    log.warning("IPv6 listening is on but dns.allowed_networks has no global IPv6 prefix: devices using an "
                "ISP-assigned (global) IPv6 address are REFUSED. Add your prefix (e.g. \"2001:db8:1234::/48\") "
                "to dns.allowed_networks if they should be served.")
    return True


def default_gateway(run=None, windows=None):
    """The IPv4 default gateway as text, or '' when it cannot be found. Best effort, short timeouts, never raises.
    `run(cmd) -> str` and `windows` are injectable for tests."""
    def _run(cmd):
        return subprocess.run(cmd, capture_output=True, text=True, timeout=5, errors="replace").stdout
    run = run or _run
    try:
        if (os.name == "nt") if windows is None else windows:
            best = None
            for line in run(["route", "print", "-4", "0.0.0.0"]).splitlines():
                cols = line.split()
                if len(cols) >= 5 and cols[0] == "0.0.0.0" and cols[1] == "0.0.0.0":
                    try:
                        ipaddress.ip_address(cols[2])
                        metric = int(cols[4])
                    except ValueError:
                        continue
                    if best is None or metric < best[0]:
                        best = (metric, cols[2])
            return best[1] if best else ""
        m = re.search(r"default via (\S+)", run(["ip", "-4", "route", "show", "default"]))
        return m.group(1) if m else ""
    except Exception:  # noqa: BLE001
        return ""


RELAY_MIN_QUERIES = 200      # queries (of the last 500) needed before the router-relay check says anything
RELAY_SHARE = 0.8


def router_relay_warning(qlog, gateway):
    """Text when (nearly) ALL recent queries come from the default gateway - the router relays DNS, so every device
    looks like the router and per-device rules, the device inventory and the tunnel detector cannot work. None when
    the picture is normal, the gateway is unknown, or there is too little data. Deliberately conservative."""
    if not gateway:
        return None
    try:
        lock = getattr(qlog, "lock", None)
        if lock is not None:
            with lock:
                events = list(qlog.events)[-500:]
        else:
            events = list(qlog.events)[-500:]
    except Exception:  # noqa: BLE001
        return None
    served = [e for e in events if e.get("verdict") != "refused"]
    if len(served) < RELAY_MIN_QUERIES:
        return None
    gw = _norm_ip(gateway)
    from_gw = sum(1 for e in served if _norm_ip(e.get("client", "")) == gw)
    if gw and from_gw / len(served) > RELAY_SHARE:
        return ("all clients appear as %s: your router relays DNS - per-device rules cannot work "
                "(set the router's DHCP DNS server to this PC instead of using its DNS relay)" % gateway)
    return None


def setup_logging(verbose=False):
    """Console + rotating logs/dns.log. A logs folder that cannot be created or written (read-only disk, wrong
    permissions, disk full) must never stop the DNS server from starting: log to the console only, with a warning."""
    root = logging.getLogger("netblock")
    root.setLevel(logging.DEBUG if verbose else logging.INFO)
    sh = logging.StreamHandler()
    sh.setFormatter(logging.Formatter("%(asctime)s %(message)s", "%H:%M:%S"))
    root.addHandler(sh)
    try:
        LOG_DIR.mkdir(parents=True, exist_ok=True)
        fh = logging.handlers.RotatingFileHandler(LOG_DIR / "dns.log", maxBytes=5_000_000,
                                                  backupCount=3, encoding="utf-8")
        fh.setFormatter(logging.Formatter("%(asctime)s %(message)s"))
        root.addHandler(fh)
    except OSError as e:
        log.warning("cannot write %s (%s) - logging to the console only", LOG_DIR / "dns.log", e)


# ---------------------------------------------------------------------------------------------
# device inventory + reports (started by main(); every function is also usable on its own)
# ---------------------------------------------------------------------------------------------
MAX_NEWDEVICE_EVENTS = 20          # per scan; the rest is summarised in ONE event (a flood must not evict threat events)


def device_scan_once(tracker, hooks, qlog, read=None):
    """One passive device scan: neighbour table (ARP / NDP) + DNS clients -> DeviceTracker. Returns the list of
    newly discovered devices. A 'newdevice' event is recorded for each of them EXCEPT during the very first scan
    on a fresh install (the existing devices would all look new) and except for virtual adapters.
    `read` is injectable (tests). Never raises."""
    try:
        from .devices import is_virtual_mac, read_neighbors
        first_ever = not tracker.devices()
        neighbors = (read or read_neighbors)()
        seen = qlog.client_ips() if qlog is not None else ()
        new = tracker.update(neighbors, seen_clients=seen) or []
        if hooks is not None and not first_ever:
            real = [d for d in new if not is_virtual_mac(d.get("mac"))]
            for d in real[:MAX_NEWDEVICE_EVENTS]:
                who = d.get("mac") or d.get("last_ip") or ""
                desc = " ".join(x for x in (d.get("vendor") or "", who) if x)
                hooks.on_detect("newdevice", d.get("last_ip") or "", who,
                                "new device%s joined the network" % ((" " + desc) if desc else ""))
            if len(real) > MAX_NEWDEVICE_EVENTS:
                hooks.on_detect("newdevice", "", "", "%d more new devices joined in this scan (only the first %d are "
                                "listed individually)" % (len(real) - MAX_NEWDEVICE_EVENTS, MAX_NEWDEVICE_EVENTS))
        return new
    except Exception:  # noqa: BLE001
        log.debug("device scan failed", exc_info=True)
        return []


def start_device_tracker(resolver, qlog, tracker, interval=60.0, read=None):
    """Daemon thread: device_scan_once() every `interval` seconds. Returns the thread."""
    resolver.devices = tracker
    resolver.rebuild_policies()                      # MAC-based client rules can resolve addresses from now on

    def loop():
        while True:
            device_scan_once(tracker, resolver.hooks, qlog, read)
            time.sleep(interval)

    t = threading.Thread(target=loop, daemon=True, name="devices")
    t.start()
    return t


def generate_report(resolver, matcher, qlog, history, days=7, now=None):
    """Markdown report for the last `days` days from everything the running server knows: daily history,
    this session's counters, security events, device inventory, per-device query counts and list health.
    `resolver` may be None / lack events or devices - every part is optional. Never writes a file."""
    from . import fetch
    from .report import build_report
    snap = qlog.snapshot(15) if qlog is not None else None
    clients = {ip: {"queries": c["total"], "blocked": c["blocked"], "top_category": c["top_category"]}
               for ip, c in ((snap or {}).get("clients") or {}).items()}
    devices = None
    tracker = getattr(resolver, "devices", None)
    if tracker is not None:
        try:
            devices = tracker.devices()
        except Exception:  # noqa: BLE001
            devices = None
    rows = None
    if history is not None:
        rows = (getattr(history, "last_detailed", None) or history.last)(max(14, days * 2))
    from . import ai
    cfg_for_priv = getattr(resolver, "full_cfg", None) or getattr(matcher, "cfg", None)
    priv = True if (isinstance(cfg_for_priv, dict) and ai.privacy_mode(cfg_for_priv)) else None
    return build_report(days=days, history=rows,
                        events=getattr(resolver, "events", None), qlog=snap, devices=devices, now=now,
                        manifest=fetch.load_manifest(), clients=clients, private=priv)


def events_file():
    """data/events.jsonl (override: NETBLOCK_EVENTS_FILE - tests and unusual layouts)."""
    return pathlib.Path(os.environ.get("NETBLOCK_EVENTS_FILE") or DATA_DIR / "events.jsonl")


def devices_file():
    """data/devices.json (override: NETBLOCK_DEVICES_FILE)."""
    return pathlib.Path(os.environ.get("NETBLOCK_DEVICES_FILE") or DATA_DIR / "devices.json")


def report_dir():
    """data/reports/ (override: NETBLOCK_REPORT_DIR)."""
    return pathlib.Path(os.environ.get("NETBLOCK_REPORT_DIR") or DATA_DIR / "reports")


REPORT_MIN_UPTIME = 3600.0         # a weekly report needs data: >= 1 h of uptime, or persisted history


def report_data_ready(qlog, history, min_uptime=REPORT_MIN_UPTIME):
    """True when a report would say something: the server has been up for `min_uptime` seconds, or at least two
    days of history are persisted (so a restart does not produce a nearly empty report 2 minutes after boot)."""
    try:
        if qlog is not None and time.time() - qlog.started >= min_uptime:
            return True
        return history is not None and len(history.last(14)) >= 2
    except Exception:  # noqa: BLE001
        return False


def write_weekly_report(resolver, matcher, qlog, history, keep=12, days=7, now=None, force=False, directory=None,
                        keep_days=90):
    """Write data/reports/netblock-YYYY-MM-DD.md when the newest report is older than `days` days (or `force`) and
    there is enough data (`report_data_ready`, unless `force`). Old reports beyond the newest `keep` - and any
    older than `keep_days` days - are deleted. Returns the new path, or None when nothing was written."""
    from .report import write_report
    d = directory or report_dir()
    now = time.time() if now is None else now
    try:
        if not force and not report_data_ready(qlog, history):
            return None
        existing = sorted(d.glob("netblock-????-??-??.md")) if d.is_dir() else []
        if existing and not force and now - existing[-1].stat().st_mtime < days * 86400:
            return None
        d.mkdir(parents=True, exist_ok=True)
        path = d / ("netblock-%s.md" % datetime.date.fromtimestamp(now).isoformat())
        write_report(path, generate_report(resolver, matcher, qlog, history, days, now))
        files = sorted(d.glob("netblock-????-??-??.md"))
        aged = [f for f in files if f != path and keep_days and now - f.stat().st_mtime > float(keep_days) * 86400]
        for old in set(files[:-max(1, int(keep))]) | set(aged):
            try:
                old.unlink()
            except OSError:
                pass
        log.info("weekly report written: %s", path.name)
        return path
    except Exception:  # noqa: BLE001
        log.exception("weekly report failed")
        return None


def start_report_thread(resolver, matcher, qlog, history, cfg, first_delay=120.0, every=86400.0):
    """Daemon thread: check shortly after start and then every day whether a weekly report is due."""
    rc = cfg.get("report") or {}
    if not rc.get("weekly", False):
        return None

    def loop():
        time.sleep(first_delay)
        while True:
            ready = report_data_ready(qlog, history)
            if ready:
                write_weekly_report(resolver, matcher, qlog, history, keep=rc.get("keep", 12),
                                    keep_days=rc.get("keep_days", 90))
            time.sleep(every if ready else 3600.0)           # not enough data yet: look again in an hour

    t = threading.Thread(target=loop, daemon=True, name="report")
    t.start()
    return t


def build_event_store(cfg):
    """EventStore from the `events` config section, or None when events are switched off."""
    from .events import EventStore
    ev = cfg.get("events") or {}
    if not ev.get("enabled", True):
        return None
    return EventStore(events_file(), max_events=ev.get("max_events", 5000),
                      keep_days=ev.get("keep_days", 30), store_domains=ev.get("store_domains", True))


def instance_lock_paths(port):
    """The two lock files of a DNS server on `port`: one per data folder (data/run/dns-<port>.lock) and one for the whole
    machine (<ProgramData, or the temp folder>/netblock/dns-<port>.lock; NETBLOCK_LOCK_DIR replaces the folder), so a
    second copy of netblock with another data folder cannot share the port either."""
    name = "dns-%d.lock" % int(port)
    base = os.environ.get("NETBLOCK_LOCK_DIR")
    if base:
        machine = pathlib.Path(base)
    else:
        root = (os.environ.get("ProgramData") if os.name == "nt" else "") or tempfile.gettempdir()
        machine = pathlib.Path(root) / "netblock"
    return [DATA_DIR / "run" / name, machine / name]


def take_instance_locks(port, wait=20, paths=None):
    """Only one netblock DNS server per port: take BOTH lock files of instance_lock_paths(port) (waiting up to `wait`
    seconds each for a predecessor that is still exiting). Another process holding either one -> log the error, print
    it, release what was taken and exit 1; nothing is written to the run status (that file may belong to the running
    first instance). A lock file that cannot be used for any other reason (e.g. the machine-wide folder is not writable
    for this user) means no protection from it, not no service: one warning, then carry on. Returns the locks (keep
    them referenced for the life of the process)."""
    paths = paths or instance_lock_paths(port)
    locks, unusable = [], []
    for path in paths:
        try:
            lock = netwatch.acquire_instance_lock(path, wait=wait)
        except Exception as e:  # noqa: BLE001
            log.debug("instance lock %s: %s: %s", path, type(e).__name__, e)
            unusable.append(path)
            continue
        if lock is None:
            for held in locks:
                held.release()
            msg = ("another netblock DNS server is already running on port %d (see %s) - not starting a second one"
                   % (port, "data/run/" + pathlib.Path(path).name if path == paths[0] else path))
            log.error(msg)
            print("netblock: " + msg, file=sys.stderr)
            sys.exit(1)
        if getattr(lock, "degraded", False) or not getattr(lock, "held", True):
            unusable.append(path)
        locks.append(lock)
    if unusable:
        log.warning("the instance lock file%s %s could not be used - running without protection against a second "
                    "netblock from there", "s" if len(unusable) > 1 else "", ", ".join(str(u) for u in unusable))
    return locks


def _release_locks(locks):
    for lock in locks:
        try:
            lock.release()
        except Exception:  # noqa: BLE001
            pass


def _log_counts(qlog):
    """Keep hostnames and client addresses out of the periodic on-disk summary."""
    s = qlog.snapshot(0)
    log.info("stats: %d queries, %d blocked (%.1f%%), %d cached",
             s["total"], s["blocked"], s["blocked_pct"], s["cached"])


def main():
    ap = argparse.ArgumentParser(description="netblock DNS ad-blocking server")
    ap.add_argument("--port", type=int, help="override dns.port")
    ap.add_argument("--listen", help="override dns.listen")
    ap.add_argument("--no-update", action="store_true", help="skip list download at startup")
    ap.add_argument("--no-dashboard", action="store_true")
    ap.add_argument("--dashboard-port", type=int)
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args()
    for flag, val in (("--port", args.port), ("--dashboard-port", args.dashboard_port)):
        if val is not None and not 1 <= val <= 65535:
            ap.error("%s must be between 1 and 65535 (got %d)" % (flag, val))
    if args.port is not None and args.port == args.dashboard_port and not args.no_dashboard:
        ap.error("--port and --dashboard-port must be different (both %d)" % args.port)

    setup_logging(args.verbose)
    cfg = load_config_or_exit(validate=True)                 # exit 2 only for configs that cannot work; bad upstreams are dropped
    if args.port:
        cfg["dns"]["port"] = args.port
    if args.listen:
        cfg["dns"]["listen"] = args.listen
    if args.dashboard_port:
        cfg["dashboard"]["port"] = args.dashboard_port
    if cfg["dashboard"]["enabled"] and not args.no_dashboard and cfg["dns"]["port"] == cfg["dashboard"]["port"]:
        ap.error("the DNS port and the dashboard port are both %d - each needs its own port" % cfg["dns"]["port"])

    locks = take_instance_locks(cfg["dns"]["port"])          # needs the real port; before runstate.reset(): a refused 2nd start must not wipe the 1st's state
    runstate.reset()                                         # a stale 'dashboard ok' must not survive a restart
    migrate_user_files()                                     # allowlist.txt & co. now live in data/user/
    saved = load_settings()
    if saved["upstream"]:                                   # chosen in the dashboard (or hand-edited: validate it)
        cfg["dns"]["upstream"] = config.sanitize_upstreams(saved["upstream"], "settings.json upstream",
                                                           default=cfg["dns"]["upstream"])
    try:
        pause_file().unlink()                                # a dashboard pause never survives a restart
    except OSError:
        pass

    # Start answering at once: built-in lists + your own rules only (milliseconds). The cached lists are
    # loaded, and then refreshed from the internet, in the background - a slow or missing network (or a
    # reboot where this PC is its own DNS server) must never keep the whole network without DNS.
    matcher = Matcher(cfg, quick=True)
    qlog = QueryLog()
    resolver = FilterResolver(cfg, matcher, qlog)
    store = build_event_store(cfg)                           # data/events.jsonl: threats, detections, new devices
    if store is not None:
        resolver.attach_events(store)
    from .devices import DeviceTracker, HostnameResolver
    from .history import History
    tracker = DeviceTracker(devices_file(), resolver=HostnameResolver())
    hist = History(qlog)
    hist.start()
    addrs, port = listen_addresses(cfg["dns"]), cfg["dns"]["port"]
    warn_ipv6_acl(cfg["dns"])
    try:
        listeners = start_listeners(resolver, cfg["dns"], port)
    except OSError as e:
        runstate.update("dns", ok=False, error="cannot listen on %s:%d: %s" % (addrs[0], port, e),
                        listen=addrs, port=port)
        log.error("netblock DNS could not start: %s", e)
        _release_locks(locks)
        sys.exit(1)
    addrs = listeners.addresses() or addrs                   # the real addresses (auto mode: this PC's own)
    runstate.update("dns", ok=True, error="", listen=addrs, port=port)
    log.info("netblock DNS listening on %s:%d (upstream %s, %s)", ", ".join(addrs), port,
             cfg["dns"]["upstream"], cfg["dns"]["upstream_mode"])
    threading.Thread(target=_lists_in_background, args=(matcher, cfg, args.no_update),
                     daemon=True, name="list-loader").start()
    start_auto_update(matcher, cfg["dns"].get("update_hours", 24))
    resolver.network_dns = netdns.NetworkDns()               # used when the upstreams are unreachable on this network
    resolver.network_domains = netdns.NetworkDns(netdns.network_domains, background=True)
    resolver.start_upstream_probe()

    if cfg.get("pac", {}).get("enabled"):
        from .pac import start_pac_server
        start_pac_server(cfg)

    start_device_tracker(resolver, qlog, tracker)            # passive: neighbour table + DNS clients, no scanning
    start_report_thread(resolver, matcher, qlog, hist, cfg)
    if os.name == "nt":
        from .selfcheck import LaptopCheck
        resolver.laptop = LaptopCheck(resolver, matcher, pac_port=(cfg.get("pac") or {}).get("port")).start()

    if cfg["dashboard"]["enabled"] and not args.no_dashboard:
        from .dashboard import start_dashboard
        start_dashboard(cfg, matcher, resolver, qlog, hist)

    gateway = None
    try:
        while True:
            time.sleep(300)
            if gateway is None:
                gateway = default_gateway()                  # '' when unknown; looked up once
            try:
                note = router_relay_warning(qlog, gateway)
                if note and "router_relay" not in resolver.warnings:
                    log.warning(note)
                if note:
                    resolver.warnings["router_relay"] = note
                else:
                    resolver.warnings.pop("router_relay", None)
            except Exception:  # noqa: BLE001
                log.debug("router relay check failed", exc_info=True)
            _log_counts(qlog)
    except KeyboardInterrupt:
        log.info("shutting down")
    finally:
        try:
            listeners.stop()                       # also ends the address watcher
        except Exception:  # noqa: BLE001
            pass
        DOT_POOL.close_all()
        try:
            hist.tick()
        except Exception:  # noqa: BLE001
            pass
        try:
            if store is not None:
                store.flush()                      # the throttled counts of merged events
        except Exception:  # noqa: BLE001
            pass
        _release_locks(locks)


if __name__ == "__main__":
    # run main() from the canonical module, so `netblock.dns_server` is not imported a second time
    # (by admin.py) as a separate copy with its own caches
    from netblock.dns_server import main as _main
    _main()
