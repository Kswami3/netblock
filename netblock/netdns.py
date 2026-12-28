"""The DNS servers the current network handed out, and when to use them instead of the configured upstreams.

A hotel or cafe Wi-Fi often blocks every DNS server but its own, and its login page only opens through that one. netblock
then asks the network's server (blocking stays on) until the configured upstreams answer again."""
import ipaddress
import logging
import threading
import time

from .safety import is_public_suffix

try:
    import winreg
except ImportError:                     # not Windows: the operating system's resolver setup is left alone
    winreg = None

log = logging.getLogger("netblock.dns")

_ADAPTERS = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces"
_VALUES = ("DhcpIPAddress", "IPAddress", "NameServer", "DhcpNameServer", "Domain", "DhcpDomain")
_PRIVATE_TLDS = frozenset(("localdomain", "internal", "intranet", "corp", "private", "lan", "home", "local"))
TAILSCALE_DNS = "100.100.100.100"       # Tailscale's own resolver on this machine, not a server of the network


def read_adapters():
    """One dict per network adapter with its registry values (`_VALUES`); [] on other systems."""
    if winreg is None:
        return []
    rows = []
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, _ADAPTERS) as root:
        for i in range(winreg.QueryInfoKey(root)[0]):
            row = {}
            try:
                with winreg.OpenKey(root, winreg.EnumKey(root, i)) as key:
                    for name in _VALUES:
                        try:
                            row[name] = winreg.QueryValueEx(key, name)[0]
                        except OSError:
                            pass
            except OSError:                             # the adapter went away while we were reading
                continue
            rows.append(row)
    return rows


def _addresses(value):
    """Valid IPv4 addresses in a registry value: a list, or text separated by commas or spaces."""
    parts = value if isinstance(value, (list, tuple)) else str(value or "").replace(",", " ").split()
    out = []
    for p in parts:
        try:
            out.append(str(ipaddress.IPv4Address(str(p).strip())))
        except ValueError:
            continue
    return out


def _connected(rows, local):
    """(rows of the adapters that are in use, this machine's addresses). A disconnected adapter keeps its old values in
    the registry, so only adapters whose address is in use count."""
    if rows is None:
        rows = read_adapters()
    if not rows:
        return [], ()
    if local is None:
        from .netwatch import local_ipv4_addresses
        local = local_ipv4_addresses()
    return [r for r in rows
            if any(ip in local for ip in _addresses(r.get("IPAddress")) + _addresses(r.get("DhcpIPAddress")))], local


def network_domains(rows=None, local=None):
    """Domains the connected networks call their own ("corp.example.com"): only their DNS server may know those names.
    A whole public ending ("com", "co.in") is not accepted."""
    out = []
    for row in _connected(rows, local)[0]:
        for value in (row.get("Domain"), row.get("DhcpDomain")):
            d = str(value or "").strip().strip(".").lower()
            if d and d not in out and (d in _PRIVATE_TLDS or ("." in d and not is_public_suffix(d))):
                out.append(d)
    return out


def network_dns_servers(rows=None, local=None):
    """DNS servers of the networks this machine is connected to right now, in adapter order."""
    rows, local = _connected(rows, local)
    out = []
    for row in rows:
        for ip in _addresses(row.get("NameServer")) or _addresses(row.get("DhcpNameServer")):
            addr = ipaddress.IPv4Address(ip)
            if addr.is_loopback or addr.is_unspecified or ip in local or ip == TAILSCALE_DNS or ip in out:
                continue
            out.append(ip)
    return out


class NetworkDns:
    """`find()` remembered for a few seconds. Only one caller looks again; the others get the last answer. `background`:
    nobody waits, not even the first caller (who gets [])."""

    def __init__(self, find=network_dns_servers, clock=time.monotonic, seconds=10.0, background=False):
        self._find, self._clock, self._seconds, self._background = find, clock, seconds, background
        self._lock = threading.Lock()
        self._servers, self._until = [], None

    def __call__(self):
        if self._until is None or self._clock() >= self._until:
            if not self._background:
                self._look()
            elif not self._lock.locked():
                threading.Thread(target=self._look, daemon=True, name="network-dns").start()
        return list(self._servers)

    def _look(self):
        if self._lock.acquire(blocking=self._until is None and not self._background):   # the first callers wait
            try:
                if self._until is None or self._clock() >= self._until:
                    try:
                        self._servers = list(self._find())
                    except Exception:  # noqa: BLE001 - never take a lookup down
                        log.debug("reading the network's DNS settings failed", exc_info=True)
                    self._until = self._clock() + self._seconds
            finally:
                self._lock.release()


class UpstreamHealth:
    """Counts lookups in a row that got no answer at all, for the configured upstreams and for the network's servers.

    An error answer (SERVFAIL, REFUSED) is usually one broken domain. Errors for several names in a row are a doubt that
    the probe settles: some networks answer for every outside DNS server, but only with an error."""

    def __init__(self, threshold=3):
        self.threshold = threshold
        self._lock = threading.Lock()
        self._primary = self._network = 0
        self._errors = set()                    # names in a row the configured upstreams answered with an error

    def primary_ok(self):
        with self._lock:
            self._primary = 0
            self._errors.clear()

    def primary_error(self, name):
        with self._lock:
            if len(self._errors) < self.threshold:
                self._errors.add(name)

    def down(self, primary=False, network=False):
        """Sure at once, without counting."""
        with self._lock:
            self._primary = self.threshold if primary else self._primary
            self._network = self.threshold if network else self._network

    def primary_fail(self):
        with self._lock:
            self._primary += 1

    def network_ok(self):
        with self._lock:
            self._network = 0

    def network_fail(self):
        with self._lock:
            self._network += 1

    def reset(self):
        with self._lock:
            self._primary = self._network = 0
            self._errors.clear()

    @property
    def doubtful(self):
        return len(self._errors) >= self.threshold

    @property
    def suspect(self):
        """True after any unanswered lookup or a row of errors, until the configured upstreams answer again."""
        return self._primary > 0 or self.doubtful

    @property
    def use_network(self):
        return self._primary >= self.threshold

    @property
    def can_resolve(self):
        return not (self._primary >= self.threshold and self._network >= self.threshold)
