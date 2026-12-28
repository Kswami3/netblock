"""Everything the dashboard can *change*: device rules, upstream DNS, list updates, allow/block rules.

Kept apart from the HTTP layer so it can be tested directly. All input is validated here; the
dashboard passes decoded JSON straight through. Persistent state goes to data/settings.json
(atomically) - config.json is never rewritten by the program.
"""
import concurrent.futures
import copy
import ipaddress
import logging
import os
import re
import socket
import threading
import time

from dnslib import DNSRecord, RCODE

from . import fetch, fsutil, pac
from .config import DATA_DIR, save_settings
from . import dns_server
from .dns_server import _parse_upstream, _tcp, _udp
from .lists import ALLOWLIST_FILE, CUSTOM_BLOCK_FILE, _valid, cache_path, download_sources
from .services import SERVICE_NAMES, normalize_client

log = logging.getLogger("netblock.admin")

UPSTREAM_PRESETS = {
    "default":    ("Cloudflare + Quad9 (default)", ["1.1.1.1", "9.9.9.9"]),
    "cloudflare": ("Cloudflare", ["1.1.1.1", "1.0.0.1"]),
    "google":     ("Google", ["8.8.8.8", "8.8.4.4"]),
    "quad9":      ("Quad9 (blocks malware)", ["9.9.9.9", "149.112.112.112"]),
    "adguard":    ("AdGuard DNS (unfiltered)", ["94.140.14.140", "94.140.14.141"]),
    "encrypted":  ("Quad9 + Google, encrypted (DNS-over-TLS)", ["tls://9.9.9.9", "tls://8.8.8.8"]),
}
_HOST_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9\-]{0,62}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9\-]{0,62}[A-Za-z0-9])?)*$")
MAX_CLIENTS = 50


def invalid_domain_message(raw):
    """'invalid domain', plus the way out for a name typed with non-ASCII letters (domains are kept in punycode)."""
    if any(ord(c) > 127 for c in str(raw)):
        return "invalid domain - international names must be written in punycode (xn--...), e.g. xn--bcher-kva.de"
    return "invalid domain"


class AdminError(ValueError):
    pass


def valid_upstream(u):
    """9.9.9.9 | 1.1.1.1:5353 | tls://dns.quad9.net | tls://9.9.9.9:853 | bare or [bracketed] IPv6."""
    if not isinstance(u, str) or len(u) > 253:
        return False
    rest = u[6:] if u.startswith("tls://") else u
    host, port = rest, None
    if rest.startswith("["):
        end = rest.find("]")
        if end < 0:
            return False
        host = rest[1:end]
        tail = rest[end + 1:]
        if tail.startswith(":"):
            port = tail[1:]
        elif tail:
            return False
    elif rest.count(":") == 1:
        host, port = rest.split(":")
    if port is not None and not (port.isdigit() and 0 < int(port) < 65536):
        return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return bool(host) and not host.replace(".", "").isdigit() and bool(_HOST_RE.match(host))


def own_ips():
    """Addresses that mean 'this machine' (used to refuse an upstream that would loop back into us)."""
    return dns_server.own_addresses()


def _resolve_host(host):
    """Addresses for a host name (bounded, failure-tolerant). Module-level so tests can replace it."""
    return dns_server.resolve_host(host)


def upstream_problem(u, dns_port=53):
    """Readable reason why `u` cannot be used as an upstream resolver, or None. Besides the syntax this
    rejects the unspecified address, odd IPv4 spellings (0x7f.1, 0177.1 ...), and loopback / this PC's own
    address - written as an IP or as a host name that resolves to one - on our own DNS port (a loop)."""
    if not valid_upstream(u):
        return "'%s' is not a valid resolver address" % u
    host, port, _tls = _parse_upstream(u)
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        try:
            socket.inet_aton(host)                     # the C resolver also reads 0x7f.1 / 0177.1 / 2130706433
        except OSError:
            pass
        else:
            return "'%s' is an unusual way to write an IPv4 address - use the plain a.b.c.d form" % u
    else:
        if ip.is_unspecified:
            return "'%s' is not a resolver address" % u
    why = dns_server.self_loop_reason(host, port, dns_port, own=own_ips(), resolve=_resolve_host)
    if why:
        return ("'%s' is this netblock DNS server itself (port %d; %s) - using it as upstream would loop"
                % (u, dns_port, why))
    return None


def probe_upstream(server, timeout=3.0):
    """None if `server` answered a real lookup (example.com A), else a short reason. Uses the same
    transports as the resolver (UDP with TCP fallback, or DNS-over-TLS with certificate checks)."""
    try:
        host, port, tls = _parse_upstream(server)
        raw = DNSRecord.question("example.com").pack()
        if tls:
            data = _tcp(raw, host, port, timeout, tls=True)
        else:
            data = _udp(raw, host, port, timeout)
            if len(data) >= 3 and data[2] & 0x02:
                data = _tcp(raw, host, port, timeout)
        if data[:2] != raw[:2]:
            return "answered with a mismatching reply"
        rc = DNSRecord.parse(data).header.rcode
        if rc not in (RCODE.NOERROR, RCODE.NXDOMAIN):
            return "refused the test lookup (%s)" % RCODE[rc]
        return None
    except Exception as e:  # noqa: BLE001
        return "no answer (%s)" % (str(e)[:80] or type(e).__name__)


def probe_upstreams(servers, timeout=3.0):
    """{server: None | reason} - probes run in parallel, so a dead server costs one timeout, not several."""
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, len(servers))) as ex:
        return dict(zip(servers, ex.map(lambda s: probe_upstream(s, timeout), servers)))


class Admin:
    def __init__(self, cfg, matcher, resolver, qlog, history=None):
        self.cfg, self.matcher, self.resolver, self.qlog, self.history = cfg, matcher, resolver, qlog, history
        self.probe = probe_upstreams                    # injectable (tests): servers -> {server: None | reason}
        self.lock = threading.Lock()
        self.updating = False
        self.last_update = {"ok": None, "when": 0}

    # ---- persistence --------------------------------------------------------------------------
    def _commit(self, new):
        """Persist `new` settings FIRST; only when that worked do they replace the live ones. A failing disk
        write (OSError propagates) leaves the running state untouched instead of half-applied."""
        save_settings(new)
        self.matcher.settings = new
        if hasattr(self.resolver, "rebuild_policies"):
            self.resolver.rebuild_policies()

    # ---- devices ------------------------------------------------------------------------------
    def clients(self):
        mine = [dict(c, source="dashboard") for c in self.matcher.settings.get("clients", [])]
        cfgc = []
        for c in self.cfg.get("clients", []):
            try:
                cfgc.append(dict(normalize_client(c), source="config.json"))
            except ValueError:
                continue
        return mine + cfgc

    def save_client(self, client, original=None):
        c = normalize_client(client)                       # raises ValueError with a readable message
        with self.lock:
            new = copy.deepcopy(self.matcher.settings)
            lst = new.setdefault("clients", [])
            names = {x["name"].lower() for x in lst if x["name"] != original}
            if c["name"].lower() in names:
                raise AdminError("a device named '%s' already exists" % c["name"])
            if original is None and len(lst) >= MAX_CLIENTS:
                raise AdminError("too many devices (max %d)" % MAX_CLIENTS)
            for i, x in enumerate(lst):
                if original is not None and x["name"] == original:
                    lst[i] = c
                    break
            else:
                lst.append(c)
            self._commit(new)
        log.info("device rule saved: %s %s", c["name"], c["ids"])
        return c

    def delete_client(self, name):
        with self.lock:
            new = copy.deepcopy(self.matcher.settings)
            lst = new.setdefault("clients", [])
            keep = [x for x in lst if x["name"] != name]
            if len(keep) == len(lst):
                raise AdminError("no such dashboard-made device rule (rules from config.json are edited there)")
            new["clients"] = keep
            self._commit(new)

    def set_safe_search(self, on):
        with self.lock:
            new = copy.deepcopy(self.matcher.settings)
            new["safe_search"] = bool(on)
            self._commit(new)

    # ---- upstream DNS -------------------------------------------------------------------------
    def upstream_info(self):
        return {"current": list(self.cfg["dns"]["upstream"]),
                "presets": [{"id": k, "label": v[0], "servers": v[1]} for k, v in UPSTREAM_PRESETS.items()],
                "status": self.qlog.snapshot(0)["upstream"]}

    def set_upstream(self, preset=None, servers=None):
        if preset:
            if preset not in UPSTREAM_PRESETS:
                raise AdminError("unknown preset")
            servers = list(UPSTREAM_PRESETS[preset][1])
        if not isinstance(servers, list) or not 1 <= len(servers) <= 6 or not all(
                isinstance(s, str) and valid_upstream(s) for s in servers):
            raise AdminError("give 1-6 resolvers: 9.9.9.9, 1.1.1.1:5353 or tls://dns.quad9.net")
        for s in servers:
            why = upstream_problem(s, self.cfg["dns"].get("port", 53))
            if why:
                raise AdminError(why)
        # Pre-flight: a typo here would take DNS down for the whole network, so ask the new servers a
        # real question first and refuse to switch if none of them answers.
        results = self.probe(servers)
        dead = {s: r for s, r in results.items() if r}
        if len(dead) == len(servers):
            raise AdminError("none of these resolvers answered a test lookup (%s) - nothing was changed"
                             % "; ".join("%s: %s" % kv for kv in dead.items()))
        if dead:
            log.warning("upstream resolvers that did not answer the test lookup: %s", dead)
        with self.lock:
            new = copy.deepcopy(self.matcher.settings)
            new["upstream"] = list(servers)
            save_settings(new)                             # persist first: a failed write changes nothing
            self.matcher.settings = new
            self.cfg["dns"]["upstream"] = servers          # shared with the resolver/matcher config
            self.resolver.set_upstreams(servers)
        threading.Thread(target=self.matcher.reload, daemon=True, name="reload").start()  # re-protect DoT hosts
        log.info("upstream resolvers set to %s", servers)
        return servers

    # ---- lists --------------------------------------------------------------------------------
    def lists(self):
        out = []
        man = fetch.load_manifest()
        for cat, c in self.cfg["categories"].items():
            urls = c.get("sources", [])
            fetched = [man[u]["fetched"] for u in urls if u in man and man[u].get("fetched")]
            if not fetched:                                  # no manifest entry: fall back to the file's mtime
                fetched = [cache_path(cat, u).stat().st_mtime for u in urls if cache_path(cat, u).exists()]
            checked = [man[u].get("checked") or man[u].get("fetched") or 0 for u in urls if u in man]
            updated = int(max(fetched)) if fetched else 0
            rej = [(int(man[u].get("rejected_count") or 0), str(man[u].get("rejected_reason") or ""))
                   for u in urls if u in man and int(man[u].get("rejected_count") or 0) > 0]
            top_rej = max(rej, key=lambda x: x[0]) if rej else (0, "")
            out.append({"id": cat, "enabled": self.matcher.category_enabled(cat),
                        "domains": self.matcher.counts.get(cat, 0), "sources": len(urls),
                        "updated": updated, "checked": int(max(checked + [updated])),
                        "client_only": bool(c.get("client_only")),
                        "rejected_count": top_rej[0], "rejected_reason": top_rej[1]})
        return {"categories": out, "updating": self.updating, "last_update": self.last_update,
                "total": len(self.matcher.block), "dropped": self.matcher.dropped,
                "proxy_lists": self.proxy_lists(man)}

    def proxy_lists(self, manifest=None):
        """Layer-2 filter lists (data/filters/<name>.txt, downloaded by the proxy process): when each one last
        changed and when it was last confirmed up to date. Read from the files; never imports the engine."""
        man = fetch.load_manifest() if manifest is None else manifest
        out = []
        for name, c in (self.cfg.get("filters", {}).get("lists", {}) or {}).items():
            if not isinstance(c, dict):
                continue
            path = DATA_DIR / "filters" / (name + ".txt")
            try:
                mtime = int(path.stat().st_mtime)
            except OSError:
                mtime = 0
            ent = man.get(c.get("url"), {}) if isinstance(man, dict) else {}
            updated = int(ent.get("fetched") or mtime or 0)
            out.append({"name": name, "enabled": bool(c.get("enabled")), "present": bool(mtime), "updated": updated,
                        "checked": int(max(ent.get("checked") or 0, updated)),
                        "rejected_count": int(ent.get("rejected_count") or 0),
                        "rejected_reason": str(ent.get("rejected_reason") or "")})
        return out

    def update_lists(self, include_proxy=False):
        with self.lock:
            if self.updating:
                return False
            self.updating = True

        def run():
            try:
                res = download_sources(self.cfg)
                ok, fail = res
                if getattr(res, "busy", False):            # another download (startup / auto-update) is running
                    self.last_update = {"ok": 0, "failed": 0, "when": int(time.time()), "busy": True}
                else:
                    self.matcher.reload()
                    info = {"ok": ok, "failed": fail, "when": int(time.time())}
                    if include_proxy and self.cfg.get("filters", {}).get("enabled", True):
                        try:
                            from . import engine
                            pok, pfail = engine.download_filters(self.cfg)
                            if pok:
                                engine.request_reload()
                            info["proxy_ok"], info["proxy_failed"] = pok, pfail
                        except Exception:  # noqa: BLE001
                            log.exception("proxy filter list update failed")
                            info["proxy_ok"], info["proxy_failed"] = 0, -1
                    self.last_update = info
            except Exception:  # noqa: BLE001
                log.exception("manual list update failed")
                self.last_update = {"ok": 0, "failed": -1, "when": int(time.time())}
            finally:
                self.updating = False
        threading.Thread(target=run, daemon=True, name="manual-update").start()
        return True

    # ---- allow / block rules ------------------------------------------------------------------
    @staticmethod
    def _read_rules(path):
        if not path.exists():
            return []
        out = []
        try:
            text = fsutil.read_text(path)
        except OSError:
            return []
        for line in text.splitlines():
            line = line.split("#", 1)[0].strip()
            if line:
                out.append(line)
        return out[:2000]

    def rules(self):
        return {"allow": self._read_rules(ALLOWLIST_FILE), "block": self._read_rules(CUSTOM_BLOCK_FILE)}

    @staticmethod
    def _line_matches_domain(line, d):
        raw = line.split("#", 1)[0].strip().lower()
        if not raw:
            return False
        if raw == d:
            return True
        from .lists import parse_rules
        b, a = parse_rules(raw)
        return d in b or d in a

    def remove_block(self, domain):
        """Remove a domain from custom_blocklist.txt and from memory. Returns True when the running matcher
        was updated in place (no full reload needed)."""
        d = _valid(domain)
        if not d:
            raise AdminError(invalid_domain_message(domain))
        fsutil.edit_lines(CUSTOM_BLOCK_FILE, lambda lines: [x for x in lines if not self._line_matches_domain(x, d)])
        unblock = getattr(self.matcher, "unblock_domain", None)
        if callable(unblock):
            unblock(d)
            return True
        return False

    # ---- setup information --------------------------------------------------------------------
    def info(self):
        cfg = self.cfg
        ip = pac.lan_ip()
        ca = DATA_DIR / "mitm" / "mitmproxy-ca-cert.cer"
        up = self.qlog.snapshot(0)["upstream"]
        listen = cfg["dns"].get("listen", "0.0.0.0")
        binds = [listen] if isinstance(listen, str) else list(listen or [])
        binds = [str(a).strip().lower() for a in binds]
        # Router DHCP only accepts a DNS address (port 53). Do not advertise a local trial.
        lan_dns = cfg["dns"]["port"] == 53 and any(a in ("auto", "0.0.0.0", ip) for a in binds)
        return {
            "lan_ip": ip, "dns_port": cfg["dns"]["port"], "lan_dns": lan_dns,
            "dns_loopback": "127.0.0.1" in binds or "0.0.0.0" in binds or "auto" in binds,
            **pac.setup_addresses(cfg, ip),
            "ca_path": str(ca) if ca.exists() else "", "ca_url": "http://mitm.it",
            "dashboard_token": bool(cfg["dashboard"].get("token")),
            "upstream_ok": all(v["ok"] > 0 or v["fail"] == 0 for v in up.values()) if up else True,
            "domains": len(self.matcher.block), "pid": os.getpid(),
            "loading": bool(getattr(self.matcher, "loading", False)),   # True = built-in rules only, lists loading
            "detect": dict(getattr(self.resolver, "detect_stats", None) or {}),
            "events_enabled": getattr(self.resolver, "events", None) is not None,
            "devices_enabled": getattr(self.resolver, "devices", None) is not None,
        }

    def services(self):
        return [{"id": i, "label": n} for i, n in SERVICE_NAMES.items()]
