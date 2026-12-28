"""Passive device inventory: who is on the network, by MAC address.

*Passive* means this module never probes the network: it only reads the operating system's neighbour
(ARP / NDP) table, which already lists every device this PC has talked to, plus the client addresses
the DNS server has seen. Devices are tracked by MAC so a device keeps its identity (and its label and
per-device rules, once wired up) when DHCP changes its IP address.

  read_neighbors()      -> [{"ip", "mac", "state"}]   (parsers are separate, pure functions)
  DeviceTracker         -> persistent inventory, new-device detection, ip <-> mac mapping

No import-time side effects; subprocess calls only happen inside ``read_neighbors`` and can be
replaced by an injected ``runner``.

Identity is best effort, NOT a security boundary: a MAC address can be spoofed by anyone on the LAN, and
phones that use "private" / randomised Wi-Fi addresses present a different MAC per network (some rotate it).
A per-device rule keyed on a MAC therefore follows a *cooperative* device across DHCP changes; it does not
stop a determined user from escaping it. Reverse-DNS names (``HostnameResolver``) go through this machine's
resolver and may therefore use LLMNR / NetBIOS on Windows, and the PTR queries for LAN addresses reach the
public upstream unless ``dns.local_forward`` points at the router.
"""
import concurrent.futures
import ipaddress
import json
import logging
import re
import socket
import subprocess
import sys
import threading
import time

from . import fsutil

log = logging.getLogger("netblock.devices")

_MAC_RE = re.compile(r"([0-9a-fA-F]{2})[:\-.]?([0-9a-fA-F]{2})[:\-.]?([0-9a-fA-F]{2})[:\-.]?"
                     r"([0-9a-fA-F]{2})[:\-.]?([0-9a-fA-F]{2})[:\-.]?([0-9a-fA-F]{2})$")
_MAC_SHORT_RE = re.compile(r"([0-9a-fA-F]{1,2}):([0-9a-fA-F]{1,2}):([0-9a-fA-F]{1,2}):"
                           r"([0-9a-fA-F]{1,2}):([0-9a-fA-F]{1,2}):([0-9a-fA-F]{1,2})$")
_NEIGH_STATES = {0: "unreachable", 1: "incomplete", 2: "probe", 3: "delay", 4: "stale", 5: "reachable",
                 6: "permanent"}
_BAD_STATES = frozenset(("unreachable", "incomplete", "failed", "noarp"))


# --------------------------------------------------------------------------------------------
# parsing (pure)
# --------------------------------------------------------------------------------------------
def normalize_mac(mac):
    """``"AA-BB-CC-DD-EE-FF"`` / ``"aabb.ccdd.eeff"`` / macOS ``"0:1:2:a:b:c"`` -> ``"aa:bb:cc:dd:ee:ff"``;
    ``None`` if not a MAC."""
    s = str(mac or "").strip()
    m = _MAC_RE.match(s) or _MAC_SHORT_RE.match(s)
    return ":".join(g.lower().zfill(2) for g in m.groups()) if m else None


def norm_ip(ip):
    """Canonical text of a unicast host address: zone id dropped, IPv4-mapped IPv6 unwrapped, IPv6 compressed.
    ``None`` for junk, loopback, unspecified and multicast addresses (never inventory)."""
    try:
        addr = ipaddress.ip_address(str(ip).strip().split("%")[0])
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    if addr.is_loopback or addr.is_unspecified or addr.is_multicast:
        return None
    return str(addr)


def _usable(ip, mac, state):
    """Entry dict for a unicast, resolved neighbour; ``None`` for broadcast/multicast/incomplete ones."""
    mac = normalize_mac(mac)
    if not mac or mac in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
        return None
    if int(mac[:2], 16) & 1:                       # group/multicast MAC (01:00:5e.., 33:33..)
        return None
    try:
        addr = ipaddress.ip_address(str(ip).split("%")[0])
    except ValueError:
        return None
    if addr.is_multicast or addr.is_unspecified or addr.is_loopback:
        return None
    if str(state or "").lower() in _BAD_STATES:
        return None
    return {"ip": str(addr), "mac": mac, "state": str(state or "unknown").lower()}


def _dedupe(entries):
    out, seen = [], set()
    for e in entries:
        if e and (e["ip"], e["mac"]) not in seen:
            seen.add((e["ip"], e["mac"]))
            out.append(e)
    return out


def parse_get_netneighbor(text):
    """Parse ``Get-NetNeighbor | Select IPAddress,LinkLayerAddress,State | ConvertTo-Json`` output
    (a JSON object or array; ``State`` as a name or as the numeric enum)."""
    try:
        data = json.loads(text)
    except (ValueError, TypeError):
        return []
    if isinstance(data, dict):
        data = [data]
    out = []
    for d in data if isinstance(data, list) else []:
        if not isinstance(d, dict):
            continue
        state = d.get("State")
        if isinstance(state, int):
            state = _NEIGH_STATES.get(state, "unknown")
        out.append(_usable(d.get("IPAddress") or d.get("ip"), d.get("LinkLayerAddress") or d.get("mac"), state))
    return _dedupe(out)


def parse_arp_a(text):
    """Parse Windows ``arp -a`` output (``  192.168.1.1   aa-bb-cc-dd-ee-ff   dynamic``)."""
    out = []
    for line in str(text).splitlines():
        parts = line.split()
        if len(parts) >= 3 and normalize_mac(parts[1]):
            out.append(_usable(parts[0], parts[1], parts[2]))
    return _dedupe(out)


def parse_ip_neigh(text):
    """Parse Linux ``ip neigh`` output (``192.168.1.1 dev eth0 lladdr aa:bb:.. REACHABLE``)."""
    out = []
    for line in str(text).splitlines():
        parts = line.split()
        if "lladdr" in parts and parts:
            i = parts.index("lladdr")
            if i + 1 < len(parts):
                state = parts[-1] if parts[-1] != parts[i + 1] else "unknown"
                out.append(_usable(parts[0], parts[i + 1], state))
    return _dedupe(out)


def parse_proc_net_arp(text):
    """Parse ``/proc/net/arp`` (header line, then ``IP  HWtype  Flags  HWaddr  Mask  Device``)."""
    out = []
    for line in str(text).splitlines()[1:]:
        p = line.split()
        if len(p) >= 4 and p[2] != "0x0":          # flags 0x0 = incomplete entry
            out.append(_usable(p[0], p[3], "reachable" if p[2] == "0x2" else "stale"))
    return _dedupe(out)


# --------------------------------------------------------------------------------------------
# reading the OS neighbour table
# --------------------------------------------------------------------------------------------
_PS_NEIGH = ("Get-NetNeighbor | Where-Object { $_.State -ne 'Unreachable' -and $_.State -ne 'Incomplete' } | "
             "Select-Object @{n='IPAddress';e={$_.IPAddress}},@{n='LinkLayerAddress';e={$_.LinkLayerAddress}},"
             "@{n='State';e={$_.State.ToString()}} | ConvertTo-Json -Compress")


def _run(argv, timeout=8):
    """Run a command and return its stdout ('' on any failure). Never raises, never opens a window."""
    try:
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        r = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, creationflags=flags,
                           errors="replace")
        return r.stdout or ""
    except (OSError, subprocess.SubprocessError, ValueError):
        return ""


_NEIGH_CACHE = {"at": 0.0, "value": []}
_NEIGH_LOCK = threading.Lock()
NEIGHBOR_REUSE_SECONDS = 30.0


def read_neighbors(runner=None, platform=None, max_age=NEIGHBOR_REUSE_SECONDS):
    """Entries ``{"ip", "mac", "state"}`` from the OS neighbour table (no packets are sent).

    ``runner(argv) -> stdout`` is injectable for tests. Windows: ``Get-NetNeighbor`` (IPv4 + IPv6),
    falling back to ``arp -a``. Linux/macOS: ``ip neigh``, then ``/proc/net/arp``, then ``arp -an``.
    With the default runner the result is reused for ``max_age`` seconds (starting PowerShell is the
    expensive part); an injected ``runner`` is always called."""
    if runner is None and max_age:
        with _NEIGH_LOCK:
            if time.monotonic() - _NEIGH_CACHE["at"] < max_age and _NEIGH_CACHE["value"]:
                return [dict(e) for e in _NEIGH_CACHE["value"]]
            value = _read_neighbors(None, platform)
            _NEIGH_CACHE.update(at=time.monotonic(), value=value)
            return [dict(e) for e in value]
    return _read_neighbors(runner, platform)


def _read_neighbors(runner=None, platform=None):
    runner = runner or _run
    plat = (platform or sys.platform).lower()
    if plat.startswith("win"):
        found = parse_get_netneighbor(runner(["powershell", "-NoProfile", "-NonInteractive", "-Command", _PS_NEIGH]))
        return found or parse_arp_a(runner(["arp", "-a"]))
    found = parse_ip_neigh(runner(["ip", "neigh"]))
    if not found:
        found = parse_proc_net_arp(runner(["cat", "/proc/net/arp"]))
    if not found:
        found = parse_arp_a(re.sub(r"[()]", "", re.sub(r"^\S+ \(([^)]+)\) at (\S+) .*$", r"\1 \2 dynamic",
                                                       runner(["arp", "-an"]), flags=re.M)))
    return found


# --------------------------------------------------------------------------------------------
# vendor lookup (small, best-effort - informational only, prefixes may be incomplete)
# --------------------------------------------------------------------------------------------
_OUI = {}
for _vendor, _prefixes in (
        ("Apple", "00:03:93 00:0A:27 00:0A:95 00:0D:93 00:11:24 00:14:51 00:16:CB 00:17:F2 00:19:E3 00:1B:63 "
                  "00:1C:B3 00:1D:4F 00:1E:52 00:1F:5B 00:1F:F3 00:21:E9 00:22:41 00:23:12 00:23:32 00:23:6C "
                  "00:23:DF 00:24:36 00:25:00 00:25:4B 00:25:BC 00:26:08 00:26:4A 00:26:B0 00:26:BB"),
        ("Samsung", "00:00:F0 00:07:AB 00:12:47 00:15:99 00:16:32 00:17:C9 00:17:D5 00:18:AF 00:1A:8A"),
        ("Raspberry Pi", "B8:27:EB DC:A6:32 E4:5F:01 D8:3A:DD 28:CD:C1"),
        ("Google", "3C:5A:B4 F4:F5:D8 54:60:09 A4:77:33"),
        ("Amazon", "74:C2:46 44:65:0D FC:65:DE 68:54:FD 50:DC:E7"),
        ("Microsoft", "00:03:FF 00:0D:3A 00:12:5A 00:15:5D 28:18:78 7C:1E:52"),
        ("Intel", "00:02:B3 00:03:47 00:07:E9 00:0C:F1 00:0E:0C 00:11:11 00:13:02 00:13:20 00:13:E8"),
        ("VMware", "00:05:69 00:0C:29 00:50:56"),
        ("VirtualBox", "08:00:27"),
        ("TP-Link", "00:27:19 14:CC:20 50:C7:BF F4:F2:6D 98:DA:C4"),
        ("Espressif", "24:0A:C4 30:AE:A4 84:CC:A8 A4:CF:12 24:6F:28"),
        ("Xiaomi", "28:6C:07 34:CE:00 64:09:80 78:11:DC"),
        ("Sony", "00:01:4A 00:13:A9 00:19:C5"),
        ("Netgear", "00:09:5B 00:0F:B5 00:14:6C"),
        ("Cisco", "00:00:0C 00:01:42"),
        ("Huawei", "00:E0:FC 00:18:82 00:1E:10"),
        ("Dell", "00:06:5B 00:08:74 00:0B:DB"),
        ("HP", "00:01:E6 00:02:A5"),
        ("Nintendo", "00:09:BF 00:16:56"),
        ("Sonos", "00:0E:58 5C:AA:FD"),
        ("Roku", "00:0D:4B B0:A7:37"),
        ("D-Link", "00:05:5D 00:0D:88"),
        ("ASUS", "00:0C:6E 00:11:2F"),
        ("Ubiquiti", "00:15:6D 24:A4:3C 44:D9:E7 74:83:C2"),
        ("LG", "00:1C:62 00:1E:75")):
    for _p in _prefixes.split():
        _OUI[_p.lower()] = _vendor
del _vendor, _prefixes, _p


def vendor_for(mac):
    """Vendor name for a MAC's first three bytes from a small built-in table, else ``""``."""
    mac = normalize_mac(mac)
    return _OUI.get(mac[:8], "") if mac else ""


def is_random_mac(mac):
    """True for a locally administered MAC (phones use these 'private addresses' and change them)."""
    mac = normalize_mac(mac)
    return bool(mac and int(mac[:2], 16) & 2)


def is_virtual_mac(mac):
    """True for a Hyper-V / WSL adapter: Windows makes these itself, they are not devices on the network."""
    return (normalize_mac(mac) or "").startswith("00:15:5d:")


# --------------------------------------------------------------------------------------------
# reverse-DNS names (never blocks the caller for long)
# --------------------------------------------------------------------------------------------
def _default_resolver(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except (OSError, UnicodeError):
        return None


class HostnameResolver:
    """Reverse lookups on a small worker pool with positive and negative caching.

    ``lookup(ip, budget)`` returns a cached name immediately, or waits at most ``budget`` seconds
    (default 1.5) for a fresh lookup; a slow lookup keeps running in the background and fills the
    cache for the next call."""

    def __init__(self, resolver=None, ttl=3600.0, negative_ttl=600.0, workers=2, now=time.time):
        self._resolver = resolver or _default_resolver
        self.ttl, self.negative_ttl, self._now = ttl, negative_ttl, now
        self._cache, self._pending = {}, {}
        self._lock = threading.Lock()
        self._pool = concurrent.futures.ThreadPoolExecutor(max_workers=workers, thread_name_prefix="rdns")

    def _done(self, ip, fut):
        try:
            name = fut.result()
        except Exception:  # noqa: BLE001 - a resolver bug must not break inventory updates
            name = None
        with self._lock:
            self._cache[ip] = (name or None, self._now() + (self.ttl if name else self.negative_ttl))
            self._pending.pop(ip, None)

    def lookup(self, ip, budget=1.5):
        """Hostname for ``ip`` or ``None`` (unknown / not resolved within ``budget`` seconds)."""
        created = False
        with self._lock:
            hit = self._cache.get(ip)
            if hit and hit[1] > self._now():
                return hit[0]
            fut = self._pending.get(ip)
            if fut is None:
                fut = self._pool.submit(self._resolver, ip)
                self._pending[ip] = fut
                created = True
        if created:                    # outside the lock: an already-finished future runs the callback inline
            fut.add_done_callback(lambda f, ip=ip: self._done(ip, f))
        try:
            return fut.result(timeout=max(0.0, budget))
        except concurrent.futures.TimeoutError:
            return None
        except Exception:  # noqa: BLE001
            return None

    def shutdown(self):
        """Stop the worker pool (pending lookups are abandoned)."""
        self._pool.shutdown(wait=False)


# --------------------------------------------------------------------------------------------
# inventory
# --------------------------------------------------------------------------------------------
def _clean_label(text):
    return "".join(c for c in str(text) if c >= " " and c != "\x7f").strip()[:40]


class DeviceTracker:
    """Persistent device inventory keyed by MAC (``ip:<addr>`` for devices only seen via DNS).

    Each device is a dict: ``id, mac, first_seen, last_seen, last_ip, last_ip4, last_ip6, ips, label
    (user-chosen name), hostname, vendor, random_mac``. ``now`` is injectable. ``path=None`` keeps it in
    memory. Thread-safe; at most ``max_devices`` are kept (least recently seen are dropped) and devices
    unseen for ``retention_days`` are forgotten.

    Locking: the lock only ever guards quick in-memory work. Reverse-DNS lookups and the file write run
    OUTSIDE it, so the resolver thread (``mac_for_ip`` ...) never waits for slow I/O.

    An address belongs to exactly one device: when the neighbour table shows it on another MAC (DHCP reuse)
    the previous owner loses it, so a per-device rule can never leak to its successor."""

    MAX_IPS = 16

    def __init__(self, path=None, now=time.time, resolver=None, max_devices=512, resolve_budget=1.5,
                 retention_days=180):
        self.path, self._now, self.max_devices = path, now, int(max_devices)
        self.resolver, self.resolve_budget = resolver, float(resolve_budget)
        self.retention_days = float(retention_days)
        self._lock = threading.RLock()
        self._save_lock = threading.Lock()
        self._save_failed = False
        self._dev = {}                  # id -> device dict
        self._ip = {}                   # ip -> (id, last_seen)
        self._load()

    # ---- persistence ------------------------------------------------------------------------
    @staticmethod
    def _fam(ip):
        return "last_ip6" if ":" in ip else "last_ip4"

    def _load(self):
        if self.path is None:
            return
        try:
            with open(self.path, "r", encoding="utf-8-sig") as f:
                data = json.load(f)
            entries = list((data.get("devices") or {}).items())
        except (OSError, ValueError, TypeError, AttributeError):
            return                                # corrupt/missing file: start fresh
        for key, d in entries:
            try:                                  # one malformed device is skipped, never the whole file (labels!)
                dev = {"id": str(key), "mac": d.get("mac") or "", "first_seen": float(d["first_seen"]),
                       "last_seen": float(d["last_seen"]), "last_ip": str(d.get("last_ip", "")),
                       "last_ip4": "", "last_ip6": "",
                       "ips": [str(i) for i in d.get("ips", [])][-self.MAX_IPS:],
                       "label": _clean_label(d.get("label", "")), "hostname": str(d.get("hostname", ""))[:253],
                       "vendor": str(d.get("vendor", "")), "random_mac": bool(d.get("random_mac"))}
            except (ValueError, KeyError, TypeError, AttributeError):
                log.warning("devices: skipping the unreadable entry %r", key)
                continue
            for ip in dev["ips"]:                              # oldest first: the newest of each family wins
                dev[self._fam(ip)] = ip
            if dev["last_ip"] and dev["last_ip"] not in dev["ips"]:
                dev["last_ip"] = dev["ips"][-1] if dev["ips"] else ""
            self._dev[dev["id"]] = dev
            for ip in dev["ips"]:
                old = self._ip.get(ip)
                if old is None or old[1] < dev["last_seen"]:
                    self._ip[ip] = (dev["id"], dev["last_seen"])

    def _snapshot(self):
        """A private copy of everything that is persisted (call under the lock)."""
        return {"version": 1, "devices": {k: dict(v, ips=list(v["ips"])) for k, v in self._dev.items()}}

    def _write(self, snap, strict=False):
        """Write a snapshot atomically (retrying replace, like every other data file). No tracker lock is held;
        writers are serialised among themselves. True when saved; a failure is logged (once per outage) and
        returns False, or re-raises the OSError with `strict`."""
        if self.path is None:
            return True
        with self._save_lock:
            try:
                fsutil.atomic_write_text(self.path, json.dumps(snap, indent=1, sort_keys=True))
            except OSError as e:
                (log.debug if self._save_failed else log.warning)("devices not saved: %s", e)
                self._save_failed = True
                if strict:
                    raise
                return False
            self._save_failed = False
            return True

    # ---- updates (all called under the lock) -------------------------------------------------
    def _release(self, dev, ip):
        """``dev`` no longer uses ``ip``: forget the address and repair its last_ip* fields."""
        if ip in dev["ips"]:
            dev["ips"].remove(ip)
        for field in ("last_ip4", "last_ip6"):
            if dev.get(field) == ip:
                same = [i for i in dev["ips"] if self._fam(i) == field]
                dev[field] = same[-1] if same else ""
        if dev.get("last_ip") == ip:
            dev["last_ip"] = dev["ips"][-1] if dev["ips"] else ""

    def _touch(self, key, mac, ip, now):
        """Create or refresh device ``key`` as the owner of ``ip``; returns (device, is_new)."""
        dev = self._dev.get(key)
        new = dev is None
        if new:
            dev = {"id": key, "mac": mac or "", "first_seen": now, "last_seen": now, "last_ip": ip,
                   "last_ip4": "", "last_ip6": "", "ips": [],
                   "label": "", "hostname": "", "vendor": vendor_for(mac) if mac else "",
                   "random_mac": is_random_mac(mac) if mac else False}
            self._dev[key] = dev
        prev = self._ip.get(ip)
        if prev is not None and prev[0] != key:                 # DHCP reuse: the previous owner loses the address
            old = self._dev.get(prev[0])
            if old is not None:
                self._release(old, ip)
        dev["last_seen"], dev["last_ip"] = now, ip
        dev[self._fam(ip)] = ip
        if ip in dev["ips"]:
            dev["ips"].remove(ip)
        dev["ips"].append(ip)
        for dropped in dev["ips"][:-self.MAX_IPS]:
            if self._ip.get(dropped, (None,))[0] == key:
                del self._ip[dropped]
        del dev["ips"][:-self.MAX_IPS]
        self._ip[ip] = (key, now)
        return dev, new

    def update(self, neighbors, seen_clients=()):
        """Merge a neighbour-table snapshot (``read_neighbors()``) and DNS client addresses.

        Returns the list of newly discovered devices. A device first seen only by IP is migrated
        to its MAC identity once the neighbour table reveals the MAC. ``seen_clients`` should only hold
        addresses that were actually served (the caller filters out refused / spoofed sources)."""
        now = self._now()
        new_devs = []
        with self._lock:
            for n in neighbors or ():
                ip, mac = norm_ip(n.get("ip")), normalize_mac(n.get("mac"))
                if not ip or not mac:
                    continue
                legacy = self._dev.pop("ip:" + ip, None)         # promote an IP-only device to its MAC
                if legacy is not None:
                    existing = self._dev.get(mac)
                    if existing is None:
                        legacy.update(id=mac, mac=mac, vendor=vendor_for(mac), random_mac=is_random_mac(mac))
                        self._dev[mac] = legacy
                    else:
                        existing["first_seen"] = min(existing["first_seen"], legacy["first_seen"])
                        existing["label"] = existing["label"] or legacy["label"]
                dev, is_new = self._touch(mac, mac, ip, now)
                if is_new:
                    new_devs.append(dev)
            for raw in seen_clients or ():
                ip = norm_ip(raw)
                if not ip:                                       # loopback / junk is never inventory
                    continue
                hit = self._ip.get(ip)
                owner = self._dev.get(hit[0]) if hit else None
                if owner is not None and ip in owner["ips"]:     # (dual-stack: ANY of its addresses counts)
                    owner["last_seen"] = now                     # DNS traffic proves it is alive
                    self._ip[ip] = (owner["id"], now)
                    continue
                dev, is_new = self._touch("ip:" + ip, "", ip, now)   # not in the neighbour table
                if is_new:
                    new_devs.append(dev)
            self._prune(now)
            result = [dict(d, ips=list(d["ips"])) for d in new_devs]
            want = [(d["id"], d["last_ip"]) for d in self._dev.values()
                    if self.resolver is not None and not d["hostname"] and d["last_ip"]]
        names = self._lookup_names(want)                         # slow: NO lock held
        with self._lock:
            for key, name in names:
                dev = self._dev.get(key)
                if dev is not None and not dev["hostname"]:
                    dev["hostname"] = name
            snap = self._snapshot()
        self._write(snap)
        return result

    def _lookup_names(self, want):
        """Reverse-DNS names for ``[(device id, ip)]``, spending at most ``resolve_budget`` seconds in total."""
        out = []
        if self.resolver is None or not want:
            return out
        deadline = time.monotonic() + self.resolve_budget
        for key, ip in want:
            left = deadline - time.monotonic()
            if left <= 0:
                break
            try:
                name = self.resolver.lookup(ip, left) if hasattr(self.resolver, "lookup") else self.resolver(ip)
            except Exception:  # noqa: BLE001
                name = None
            if name:
                out.append((key, str(name).strip(".")[:253]))
        return out

    def _prune(self, now=None):
        now = self._now() if now is None else now
        if self.retention_days > 0:
            cutoff = now - self.retention_days * 86400
            stale = [k for k, d in self._dev.items() if d["last_seen"] < cutoff]
            for k in stale:
                del self._dev[k]
        if len(self._dev) > self.max_devices:
            keep = sorted(self._dev.values(), key=lambda d: d["last_seen"], reverse=True)[:self.max_devices]
            self._dev = {d["id"]: d for d in keep}
        self._ip = {ip: v for ip, v in self._ip.items() if v[0] in self._dev}

    # ---- queries ----------------------------------------------------------------------------
    def devices(self):
        """All devices (copies), most recently seen first."""
        with self._lock:
            return [dict(d, ips=list(d["ips"])) for d in sorted(self._dev.values(),
                                                                key=lambda d: (-d["last_seen"], d["id"]))]

    def new_devices(self, since):
        """Devices first seen at or after ``since`` (epoch seconds), oldest first."""
        return sorted((d for d in self.devices() if d["first_seen"] >= since), key=lambda d: d["first_seen"])

    def _find(self, mac_or_ip):
        key = str(mac_or_ip).strip()
        mac = normalize_mac(key)
        if mac and mac in self._dev:
            return self._dev[mac]
        if key in self._dev:
            return self._dev[key]
        hit = self._ip.get(norm_ip(key) or key)
        return self._dev.get(hit[0]) if hit else None

    def set_label(self, mac_or_ip, label):
        """Give a device a user-chosen name. True when saved, False only for an unknown device; raises the OSError
        when the label could not be saved (it stays in memory)."""
        with self._lock:
            dev = self._find(mac_or_ip)
            if dev is None:
                return False
            dev["label"] = _clean_label(label)
            snap = self._snapshot()
        return self._write(snap, strict=True)

    def ip_for_mac(self, mac):
        """The device's most recent IP address, or ``None``."""
        with self._lock:
            dev = self._find(normalize_mac(mac) or mac)
            return dev["last_ip"] if dev and dev["last_ip"] else None

    def mac_for_ip(self, ip):
        """MAC of the device that most recently used ``ip``, or ``None``."""
        with self._lock:
            hit = self._ip.get(norm_ip(ip) or str(ip))
            dev = self._dev.get(hit[0]) if hit else None
            return dev["mac"] or None if dev else None

    def device_for_client(self, ip):
        """Stable identity for a DNS client address: the device dict (copy) that last used ``ip``,
        or ``None``. Use ``device["id"]`` (the MAC) as the key for per-device state so it survives
        DHCP address changes."""
        with self._lock:
            hit = self._ip.get(norm_ip(ip) or str(ip))
            dev = self._dev.get(hit[0]) if hit else None
            return dict(dev, ips=list(dev["ips"])) if dev else None
