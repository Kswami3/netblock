"""Read-only view of the dashboard's rules for the proxy process (layer 2).

The DNS process owns the dashboard and writes the files; the proxy is a separate process, so it
re-reads them when they change (mtime-cached, at most every `CHECK_EVERY` seconds):

  * allowlist.txt        a host under any listed domain gets no filtering at all (still proxied)
  * data/pause_until.txt epoch seconds; while now < value the proxy does nothing (dashboard "pause")
  * temp_allow.json      "site is broken" entries (domain -> expiry); handled exactly like the allowlist until they expire
  * config.json + data/settings.json   per-device rules; a client whose policy has filtering == False
                         is passed through untouched
  * data/devices.json    the DNS process's device inventory (read-only here): lets rules that name a device by MAC
                         address (no IP) match in the proxy exactly as they do in DNS, DHCP changes included

Everything here is best effort and never raises: a broken file simply means "no extra rules".
"""
import logging
import os
import pathlib
import threading
import time

from . import lists, tempallow
from .config import CONFIG_PATH, DATA_DIR, SETTINGS_PATH, load_config, load_settings, pause_file
from .devices import DeviceTracker
from .services import ClientPolicies

log = logging.getLogger("netblock.proxy_state")

CHECK_EVERY = 2.0


def devices_file():
    """data/devices.json (override: NETBLOCK_DEVICES_FILE) - the same file the DNS process writes."""
    return pathlib.Path(os.environ.get("NETBLOCK_DEVICES_FILE") or DATA_DIR / "devices.json")


def _mtime(p):
    """Change signature of a file: (mtime, size). The size matters because two quick rewrites can land in the same
    filesystem timestamp tick (e.g. pause "1700000000.0" then "0")."""
    try:
        st = p.stat()
        return (st.st_mtime_ns, st.st_size)
    except OSError:
        return (0, 0)


class ProxyState:
    def __init__(self, allowlist_path=None, pause_path=None, config_path=None, settings_path=None,
                 check_every=CHECK_EVERY, tempallow_path=None, devices_path=None):
        self._allow_path, self._pause_path = allowlist_path, pause_path
        self._temp_path = tempallow_path
        self._devices_path = devices_path
        self._devices = None                     # read-only DeviceTracker loaded from data/devices.json
        self._config_path, self._settings_path = config_path, settings_path
        self.check_every = check_every
        self._lock = threading.Lock()
        self._last_check = float("-inf")
        self._sigs = {}
        self._allow = frozenset()
        self._paused_until = 0.0
        self._policies = None

    # ---- paths (resolved late so tests / env overrides work) ----------------------------------
    def _paths(self):
        return (pathlib.Path(self._allow_path or lists.ALLOWLIST_FILE),
                pathlib.Path(self._pause_path or pause_file()),   # same file (and NETBLOCK_PAUSE_FILE override) the dashboard writes
                pathlib.Path(self._config_path or os.environ.get("NETBLOCK_CONFIG") or CONFIG_PATH),
                pathlib.Path(self._settings_path or os.environ.get("NETBLOCK_SETTINGS") or SETTINGS_PATH))

    # ---- refresh ------------------------------------------------------------------------------
    def refresh(self, force=False):
        now = time.monotonic()
        if not force and now - self._last_check < self.check_every:
            return
        with self._lock:
            if not force and now - self._last_check < self.check_every:
                return
            self._last_check = now
            try:
                allow_p, pause_p, cfg_p, set_p = self._paths()
            except Exception:  # noqa: BLE001
                log.debug("proxy_state paths failed", exc_info=True)
                return
            # Each file is refreshed on its own, and its change signature is remembered only AFTER a successful read:
            # a read that fails (Windows sharing violation, a file caught mid-replace ...) keeps the previous good
            # value in force and is simply retried at the next check - it never silently switches a rule off.
            self._refresh_one("allow", _mtime(allow_p), lambda: self._read_allow(allow_p), "_allow")
            self._refresh_one("pause", _mtime(pause_p), lambda: self._read_pause(pause_p), "_paused_until")
            self._refresh_one("policy", (_mtime(cfg_p), _mtime(set_p)),
                              lambda: self._build_policies(cfg_p, set_p, self._device_lookup), "_policies")
            dev_p = pathlib.Path(self._devices_path or devices_file())
            self._refresh_one("devices", _mtime(dev_p), lambda: self._read_devices(dev_p), "_devices")

    def _refresh_one(self, key, sig, read, attr):
        if self._sigs.get(key) == sig:
            return
        try:
            value = read()
        except Exception:  # noqa: BLE001
            log.debug("proxy_state: could not read %s - keeping the previous value", key, exc_info=True)
            return
        setattr(self, attr, value)
        self._sigs[key] = sig

    @staticmethod
    def _read_allow(path):
        """The allowlist's domains. A missing file is an empty list; any OTHER read error propagates (the caller
        keeps the previous list)."""
        try:
            text = path.read_text(encoding="utf-8-sig", errors="ignore")
        except FileNotFoundError:
            return frozenset()
        blocks, allows = lists.parse_rules(text)       # plain domains land in `blocks`, @@|| in `allows`
        return frozenset(blocks) | frozenset(allows)

    @staticmethod
    def _read_pause(path):
        """Epoch seconds the pause lasts until. Missing / empty / garbled file -> 0.0 (not paused); other read
        errors propagate (the caller keeps the previous value)."""
        try:
            return float(path.read_text(encoding="utf-8-sig").split()[0])
        except FileNotFoundError:
            return 0.0
        except (ValueError, IndexError):
            return 0.0

    @staticmethod
    def _read_devices(path):
        """The DNS process's device inventory, loaded read-only. A missing file means "no devices known"; the
        tracker itself tolerates corrupt content (it starts empty), and update()/set_label() are never called here,
        so this process can never write the file."""
        if not path.exists():
            return None
        return DeviceTracker(path=path)

    def _device_lookup(self, which):
        """ip_for_mac / mac_for_ip callables for ClientPolicies that follow whichever inventory is loaded NOW (the
        policies are not rebuilt when only devices.json changes)."""
        def look(value):
            dev = self._devices
            if dev is None:
                return None
            try:
                return getattr(dev, which)(value)
            except Exception:  # noqa: BLE001
                return None
        return look

    @staticmethod
    def _build_policies(cfg_p, set_p, device_lookup=None):
        cfg = load_config(cfg_p if cfg_p.exists() else None)
        st = load_settings(set_p)
        kw = {}
        if device_lookup is not None:
            kw = {"ip_for_mac": device_lookup("ip_for_mac"), "mac_for_ip": device_lookup("mac_for_ip")}
        return ClientPolicies(cfg, lambda: frozenset(), extra_clients=st.get("clients") or (),
                              global_safe=st.get("safe_search"), **kw)

    # ---- queries ------------------------------------------------------------------------------
    def paused(self):
        self.refresh()
        return time.time() < self._paused_until

    def is_allowlisted(self, host):
        self.refresh()
        allow = self._allow
        if not allow or not host:
            return False
        labels = host.lower().rstrip(".").split(".")
        return any(".".join(labels[i:]) in allow for i in range(len(labels)))

    def is_temp_allowed(self, host):
        """True while the dashboard's "site is broken" switch is on for this host (or a parent domain)."""
        if not host:
            return False
        try:
            return tempallow.is_allowed(host, path=self._temp_path)
        except Exception:  # noqa: BLE001
            return False

    def client_unfiltered(self, ip):
        """True if the dashboard / config.json says this device must not be filtered."""
        self.refresh()
        pol = self._policies
        if pol is None or not ip:
            return False
        try:
            return not pol.for_client(str(ip)).filtering
        except Exception:  # noqa: BLE001
            return False

    def passthrough_reason(self, host, client_ip=None):
        """Why the proxy must leave this request alone ('paused' | 'client' | 'allowlist' | 'tempallow'), else None."""
        try:
            if self.paused():
                return "paused"
            if client_ip and self.client_unfiltered(client_ip):
                return "client"
            if self.is_allowlisted(host):
                return "allowlist"
            if self.is_temp_allowed(host):
                return "tempallow"
        except Exception:  # noqa: BLE001
            log.debug("passthrough_reason failed", exc_info=True)
        return None
