"""Small local web dashboard: live stats, query log, one-click Allow / Block, pause blocking.

Security model (the page shows attacker-influenced data - any device can ask for any domain name):
  * bound to 127.0.0.1 by default; a non-loopback bind is refused unless a token is configured
  * Host header must match (DNS-rebinding protection); every /api call needs the custom header
    `X-Netblock: 1` (a cross-site page can't set it) and, if configured, `X-Netblock-Token`
  * strict Content-Security-Policy, scripts/styles served as separate files, and the UI only ever
    uses textContent (never innerHTML), so a malicious domain name can't inject markup
"""
import collections
import copy
import datetime
import hmac
import ipaddress
import json
import logging
import math
import os
import pathlib
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from . import ai as ai_mod, detect, fsutil, runstate, safety, tempallow
from .admin import Admin, AdminError
from .config import DATA_DIR, pause_file, save_settings
from .devices import is_virtual_mac
from .lists import ALLOWLIST_FILE, CUSTOM_BLOCK_FILE, _valid
from .services import SERVICE_NAMES, normalize_client

log = logging.getLogger("netblock.dashboard")

_CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
        "img-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")

from .ui import CSS, HTML, JS  # noqa: E402


def _append_line(path, domain):
    """Add `domain` as a line unless it is there already (locked + atomic: the proxy and the DNS server
    read these files too, and a crash must never leave one half-written)."""
    def add(lines):
        if domain not in [x.strip() for x in lines]:
            lines.append(domain)
        return lines
    fsutil.edit_lines(path, add)


def _remove_line(path, domain):
    if not pathlib.Path(path).exists():
        return
    fsutil.edit_lines(path, lambda lines: [x for x in lines if not Admin._line_matches_domain(x, domain)])


def _write_pause(until):
    """Share the pause state with other processes (the proxy): plain epoch seconds, atomic."""
    try:
        fsutil.atomic_write_text(pause_file(), "%d\n" % int(until))
    except OSError as e:
        log.debug("pause state not shared: %s", e)


def _clear_pause():
    try:
        pause_file().unlink()
    except OSError:
        pass


# ---- helpers for the security / devices / report / proxy endpoints -------------------------------------------
def reports_dir():
    """Where saved reports go (the file NAME is always generated here, never taken from the request). Same rule as
    dns_server.report_dir(): NETBLOCK_REPORT_DIR, else <data>/reports."""
    return pathlib.Path(os.environ.get("NETBLOCK_REPORT_DIR") or DATA_DIR / "reports")


def _stats_file():
    return pathlib.Path(os.environ.get("NETBLOCK_STATS_FILE") or (DATA_DIR / "run" / "proxy_stats.json"))


def _pins_file():
    return DATA_DIR / "auto_bypass.json"


def _qs_int(qs, key, default, lo, hi):
    try:
        return max(lo, min(hi, int(qs.get(key, [default])[0])))
    except (ValueError, TypeError):
        return default


def _qs_float(qs, key):
    try:
        v = float(qs.get(key, [""])[0])
        return v if v == v and abs(v) < 1e12 else None         # NaN / absurd values -> no filter
    except (ValueError, TypeError):
        return None


def _qs_str(qs, key, limit):
    return (qs.get(key, [""])[0] or "")[:limit]


# Blocks that exist to protect the user from something nasty: lifting one with a single click is a decision that
# needs an explicit confirmation (see /api/broken).
SECURITY_CATEGORIES = frozenset({"threats", "threat", "lookalike", "dga", "tunnel", "cname_cloak", "nrd", "typosquat",
                                 "mixed_script"})
SECURITY_EVENT_KINDS = frozenset({"threat", "lookalike", "dga", "tunnel", "cname_cloak", "nrd", "typosquat",
                                  "mixed_script"})
CONFIRMED_MAX_MINUTES = 60            # a confirmed override of a security block never lasts longer than this
SAVED_REPORTS_KEEP = 50               # reports saved from the dashboard (netblock-report-*.md): oldest pruned beyond this
EXPLAIN_CONCURRENCY = 2               # /api/explain scans list files on the request thread: at most this many at once
EXPLAIN_MAX_ROWS = 50
EVENT_SCAN_ROWS = 2000                # recent events scanned for a security event on a name being allowed
SOCKET_TIMEOUT = 10                   # idle / slow connections must not hold a handler thread forever


AUTH_FAILS_PER_MIN = 10               # wrong-token requests per client address per minute before 429
MIN_TOKEN_LENGTH = 16                 # shorter tokens are refused on a non-loopback bind (warned about on loopback)
AUTH_TRACKED_CLIENTS = 1024


class AuthLimiter:
    """Per-client-address brute-force limit for the dashboard token: only FAILED attempts count, and a client with
    `limit` failures inside `window` seconds gets 429 until the oldest one ages out (a right guess is refused too
    while locked out - otherwise the limit would not slow a guesser down)."""

    def __init__(self, limit=AUTH_FAILS_PER_MIN, window=60.0, max_clients=AUTH_TRACKED_CLIENTS):
        self.limit, self.window, self.max_clients = limit, window, max_clients
        self._hits = {}
        self._lock = threading.Lock()

    def _recent(self, ip, now):
        q = self._hits.get(ip)
        while q and now - q[0] >= self.window:
            q.popleft()
        if q is not None and not q:
            del self._hits[ip]
            return None
        return q

    def _wait(self, q, now):
        """Whole seconds until the oldest failure ages out: 1 .. window, also when no time has passed since it."""
        return max(1, math.ceil(self.window - (now - q[0])))

    def retry_after(self, ip, now=None):
        """Seconds the client must wait (0 = go ahead)."""
        now = time.monotonic() if now is None else now
        with self._lock:
            q = self._recent(ip, now)
            if q and len(q) >= self.limit:
                return self._wait(q, now)
        return 0

    def attempt(self, ip, valid, now=None):
        """(retry_after, ok): the lock-out check and the recording of a failed attempt happen in one critical section,
        so parallel requests cannot all pass the check before the first failure counts. `valid` is a callable."""
        now = time.monotonic() if now is None else now
        with self._lock:
            q = self._recent(ip, now)
            if q and len(q) >= self.limit:
                return self._wait(q, now), False
            if valid():
                return 0, True
            self._record(ip, q, now)
        return 0, False

    def _record(self, ip, q, now):
        if q is None:
            if len(self._hits) >= self.max_clients:
                del self._hits[next(iter(self._hits))]
            q = self._hits[ip] = collections.deque()
        q.append(now)

    def fail(self, ip, now=None):
        now = time.monotonic() if now is None else now
        with self._lock:
            self._record(ip, self._recent(ip, now), now)


class DashboardServer(ThreadingHTTPServer):
    allow_reuse_address = os.name != "nt"           # on Windows SO_REUSEADDR lets a second instance bind the same port


def _confirm_payload(domain, sec, blocked, limit_minutes=0):
    """The 400 body that asks for `confirm: true` before a security block is lifted. `blocked` is the security-blocked
    name that the allow covers (the domain itself, or one of its sub-domains when a parent is being allowed)."""
    what = domain if blocked == domain else "%s (it also unblocks %s)" % (domain, blocked)
    tail = "(for at most %d minutes)" % limit_minutes if limit_minutes else "(permanently)"
    out = {"error": "%s is blocked as a security risk (%s). Allowing it can expose every device on your network to "
                    "malware or phishing. Send confirm: true to allow it anyway %s." % (what, sec, tail),
           "requires_confirm": True, "category": sec, "blocked": blocked}
    if limit_minutes:
        out["max_minutes"] = limit_minutes
    return out


AI_RATE_PER_MIN = 10                # all /api/ai/* calls together; one request runs at a time
AI_DEADLINE_S = None                  # hard wall-clock limit per AI call; None = ai.timeout + 5 s (tests shorten it)
AI_TRANSPORT = None                   # tests: a fake transport used when start_dashboard() is not given one
AI_MAX_DOMAINS_IN = 200               # domains looked at in one /api/ai/explain request ...
AI_MAX_DOMAINS = 40                   # ... of which at most this many (verified as currently blocked) go to the model
AI_MAX_TEXT = 500                     # characters of a "describe a rule" sentence
AI_NOTICE = "AI suggestion - review before applying"


class AiService:
    """What the /api/ai/* endpoints share: the validated `ai` config, the transport, ONE Pseudonyms instance (stable
    Device-N aliases for as long as the server runs), a rate limit and a single in-flight slot.

    The model is advisory only: nothing in here changes a rule. Every call is validated before it starts, runs in
    its own daemon thread under a hard deadline, and is reported as 503 {error} when the model is unavailable -
    the error text never contains the key or the prompt (ai.py guarantees that and `scrub` enforces it)."""

    def __init__(self, cfg, transport=None, env=None):
        self.cfg, self.error, self.ask = None, "", None
        self.transport = transport
        self.pseudonyms = ai_mod.Pseudonyms()
        self._slot = threading.BoundedSemaphore(1)
        self._stamps = collections.deque()
        self._lock = threading.Lock()
        try:
            self.cfg = ai_mod.AiConfig.from_cfg(cfg, env=env)
        except ai_mod.AiConfigError as e:
            self.error = str(e)
            return
        if self.cfg.enabled:
            self.ask = ai_mod.make_ask(self.cfg, transport=transport)

    @property
    def enabled(self):
        return self.ask is not None

    @property
    def host(self):
        try:
            return (urlsplit(self.cfg.base_url).hostname or "") if self.cfg else ""
        except ValueError:
            return ""

    def status(self):
        """Dashboard-safe view: the key is never in it (only whether one is set), the URL is reduced to its host."""
        c = self.cfg
        if c is None:
            return {"enabled": False, "error": self.error, "provider": "", "host": "", "model": "", "is_remote": False,
                    "allow_remote": False, "key_set": False, "warnings": []}
        return {"enabled": self.enabled, "error": "", "provider": c.provider, "host": self.host, "model": c.model,
                "is_remote": c.is_remote, "allow_remote": c.allow_remote, "key_set": c.key_set,
                "warnings": list(c.warnings)}

    def scrub(self, text):
        """Defence in depth: the key must not appear in anything we send back, whatever a model or a transport did."""
        key = self.cfg.api_key if self.cfg else ""
        return text.replace(key, "***") if key and key in text else text

    def admit(self, now=None):
        """None when a request may start (and the slot is taken - run() frees it), else (status, message)."""
        now = time.monotonic() if now is None else now
        with self._lock:
            while self._stamps and now - self._stamps[0] > 60:
                self._stamps.popleft()
            if len(self._stamps) >= AI_RATE_PER_MIN:
                return 429, "too many AI requests - wait a minute"
            if not self._slot.acquire(blocking=False):
                return 429, "another AI request is still running - try again in a moment"
            self._stamps.append(now)
        return None

    def run(self, job):
        """Run job() in a daemon thread under the hard deadline; the slot is freed when the thread really ends (so a
        wedged endpoint can never pile up threads). Returns job()'s value; raises TimeoutError / the job's error."""
        out = {}

        def work():
            try:
                out["v"] = job()
            except Exception as e:  # noqa: BLE001
                out["e"] = e
            finally:
                self._slot.release()
        t = threading.Thread(target=work, daemon=True, name="ai-request")
        t.start()
        t.join(AI_DEADLINE_S if AI_DEADLINE_S is not None else (self.cfg.timeout + 5))
        if t.is_alive():
            raise TimeoutError("the AI request took too long")
        if "e" in out:
            raise out["e"]
        return out["v"]


class _ProbeAsk:
    """Wraps ask() so the endpoint can tell 'the model was unavailable' (-> 503) from 'nothing usable' (-> 200)."""

    def __init__(self, ask):
        self._ask, self.failed = ask, False
        self.max_chars = getattr(ask, "max_chars", 4000)

    def __call__(self, system, user):
        try:
            return self._ask(system, user)
        except Exception:
            self.failed = True
            raise


def _text_items(v):
    """A rule's ids/macs as a list: a lone string is one entry, anything that is not a list/string is nothing."""
    if isinstance(v, str):
        return [v] if v.strip() else []
    return list(v) if isinstance(v, (list, tuple)) else []


def ai_known_devices(device_rows, client_rules):
    """Devices the assistant may attach a rule to: the inventory plus devices that already have a rule. Only the LOCAL
    parser / validator ever sees the addresses; ai.py pseudonymises everything before it can reach a model."""
    out = {}

    def put_dev(name, ids, macs):
        name = str(name or "").strip()[:40]
        if not name:
            return
        cur = out.setdefault(name.lower(), {"name": name, "ids": [], "macs": []})
        cur["ids"] = list(dict.fromkeys(cur["ids"] + [str(i) for i in ids if i]))
        cur["macs"] = list(dict.fromkeys(cur["macs"] + [str(m) for m in macs if m]))
    for d in device_rows or ():
        put_dev(d.get("label") or d.get("hostname") or d.get("last_ip") or "", d.get("ips") or [d.get("last_ip")],
                [d.get("mac")] if d.get("mac") else [])
    for c in client_rules or ():
        put_dev(c.get("name"), _text_items(c.get("ids")), _text_items(c.get("macs")))
    return list(out.values())[:200]


def merge_client_rule(existing, proposal):
    """A rule proposal changes SOME settings of a device; saving it as a whole rule would silently drop the rest of an
    existing rule. Union what accumulates (addresses, services, categories, downtime windows). Proposal switches only
    win when they turn something ON (safe search) or filtering OFF: normalize_client fills defaults for everything
    the sentence did not mention, so 'unset' and 'explicitly off' cannot be told apart here."""
    out = copy.deepcopy(existing)
    out.pop("source", None)
    for key in ("ids", "macs", "blocked_services", "categories_on"):
        merged = list(dict.fromkeys(list(existing.get(key) or []) + list(proposal.get(key) or [])))
        if merged or key in out:
            out[key] = merged
    sched = list(existing.get("schedules") or [])
    for s in proposal.get("schedules") or []:
        if s not in sched:
            sched.append(s)
    out["schedules"] = sched[:8]
    if proposal.get("safe_search"):
        out["safe_search"] = True
    if proposal.get("filtering") is False:
        out["filtering"] = False
    return out


def _int_arg(body, key, default, lo, hi):
    """Integer request parameter clamped to lo..hi. Raises ValueError for anything that is not a finite number
    (strings, lists, NaN, +-inf - int(inf) is an OverflowError, which used to drop the connection)."""
    v = body.get(key, default)
    if isinstance(v, bool) or not isinstance(v, (int, float, str)):
        raise ValueError("'%s' must be a number (%d-%d)" % (key, lo, hi))
    try:
        return max(lo, min(hi, int(v)))
    except (TypeError, ValueError, OverflowError):
        raise ValueError("'%s' must be a number (%d-%d)" % (key, lo, hi)) from None


def _read_json_file(path):
    try:
        return json.loads(pathlib.Path(path).read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return None


def proxy_status(now=None, stats_path=None, pins_path=None, filters_dir=None):
    """Layer-2 status for the dashboard, read from the files the proxy process writes (the proxy is a separate
    process; importing it here would drag in mitmproxy). Never raises."""
    now = time.time() if now is None else now
    raw = _read_json_file(stats_path or _stats_file())
    raw = raw if isinstance(raw, dict) else {}
    updated = raw.get("updated") if isinstance(raw.get("updated"), (int, float)) else 0
    stats = raw.get("stats") if isinstance(raw.get("stats"), dict) else {}
    pins = []
    pin_data = _read_json_file(pins_path or _pins_file())
    for host, e in sorted((pin_data if isinstance(pin_data, dict) else {}).items())[:200]:
        if not isinstance(e, dict):
            continue
        confirmed = bool(e.get("confirmed")) if ("clients" in e or "confirmed" in e) else e.get("count", 0) >= 2
        if confirmed:
            pins.append({"host": str(host)[:253], "failures": int(e.get("count", 0) or 0),
                         "clients": len(e.get("clients") or {}), "last": e.get("ts", 0)})
    lists = []
    fdir = pathlib.Path(filters_dir or (DATA_DIR / "filters"))
    try:
        for f in sorted(fdir.glob("*.txt")):
            lists.append({"name": f.stem, "updated": int(f.stat().st_mtime)})
    except OSError:
        pass
    rules = raw.get("rules_loaded")
    return {"seen": bool(raw), "running": bool(raw) and raw.get("running", True) is True and 0 <= now - updated < 120,
            "age_s": int(now - updated) if updated else None, "engine": bool(raw.get("engine")),
            "rules_loaded": int(rules) if isinstance(rules, (int, float)) else 0,
            "stats": {str(k)[:60]: v for k, v in list(stats.items())[:200] if isinstance(v, (int, float))},
            "pins": pins, "filter_lists": lists}


def runtime_warnings(resolver, matcher):
    """Short texts for problems that keep going while the server runs: the router relays DNS, no list could be
    downloaded (offline start), a list update keeps being rejected by the shrink guard. Never raises."""
    out = []
    try:
        out.extend(str(v) for v in (getattr(resolver, "warnings", None) or {}).values())
        if getattr(matcher, "lists_offline", False):
            out.append("block lists could not be downloaded yet - running on cached / built-in rules (retrying)")
        from . import fetch
        for _url, name, count, reason in fetch.rejected_lists():
            out.append("list %s: %d updates in a row were rejected (%s) - the old copy is kept; check the "
                       "source or delete its cached file to accept it" % (name or "?", count, reason))
    except Exception:  # noqa: BLE001
        pass
    return out[:10]


def _host_literal(h):
    """A host as it appears in a Host header: IPv6 literals are bracketed."""
    h = str(h).strip().strip("[]").lower()
    return "[%s]" % h if ":" in h else h


def lan_host_names():
    """This machine's own LAN addresses and host names (lower case; no loopback), best effort and never raising.
    A dashboard that listens on the LAN must also answer to them: a browser on another device types the PC's address,
    and the Host check (DNS-rebinding protection) would otherwise reject it with 421."""
    names = set()
    try:
        from .pac import lan_ip
        names.add(lan_ip())
        host = socket.gethostname()
        names.update({host, socket.getfqdn()})
        for info in socket.getaddrinfo(host, None):
            names.add(info[4][0].split("%")[0])
    except (OSError, ValueError):
        pass
    out = set()
    for n in names:
        n = str(n).strip().lower()
        if not n or n in ("localhost",):
            continue
        try:
            if ipaddress.ip_address(n.strip("[]")).is_loopback:
                continue
        except ValueError:
            pass
        out.add(_host_literal(n))
    return out


def allowed_host_values(cfg, lan=None):
    """The Host header values the dashboard accepts: loopback names, the configured host, `dashboard.allowed_hosts`
    and - when it listens on a non-loopback address - this machine's own LAN addresses / names. (A token is still
    required for non-loopback hosts; this only decides which names a request may use.)"""
    d = cfg["dashboard"]
    port = d["port"]
    bare = {"localhost", "127.0.0.1", "[::1]", _host_literal(d["host"])}
    bare |= {_host_literal(h) for h in (d.get("allowed_hosts") or ()) if isinstance(h, str) and h.strip()}
    try:
        loopback = ipaddress.ip_address(str(d["host"]).strip("[]")).is_loopback
    except ValueError:
        loopback = str(d["host"]).lower() == "localhost"
    if not loopback:
        bare |= (lan_host_names() if lan is None else {_host_literal(h) for h in lan()})
    hosts = {"%s:%d" % (h, port) for h in bare}
    if port == 80:                                  # a browser does not send ":80" in the Host header
        hosts |= bare
    return hosts


def make_handler(cfg, matcher, resolver, qlog, history=None, ai_transport=None):
    admin = Admin(cfg, matcher, resolver, qlog, history)
    ai_service = AiService(cfg, ai_transport or AI_TRANSPORT)
    token = cfg["dashboard"].get("token", "")
    _host_cfg = str(cfg["dashboard"].get("host", ""))
    try:
        _is_loopback_bind = ipaddress.ip_address(_host_cfg.strip("[]")).is_loopback
    except ValueError:
        _is_loopback_bind = _host_cfg.lower() == "localhost"
    _hosts_cache = {"at": time.monotonic(), "val": allowed_host_values(cfg)}
    _hosts_lock = threading.Lock()

    def _current_hosts():
        if _is_loopback_bind:
            return _hosts_cache["val"]
        now = time.monotonic()
        with _hosts_lock:
            if now - _hosts_cache["at"] >= 30.0:
                _hosts_cache["val"] = allowed_host_values(cfg)
                _hosts_cache["at"] = now
            return _hosts_cache["val"]

    explain_slots = threading.BoundedSemaphore(EXPLAIN_CONCURRENCY)
    auth_limiter = AuthLimiter()

    def reload_async():
        threading.Thread(target=matcher.reload, daemon=True, name="reload").start()

    pause_lock = threading.Lock()            # pause / resume: the in-memory value and the shared file change together

    def _events():
        return getattr(resolver, "events", None)

    def _tracker():
        return getattr(resolver, "devices", None)

    def _audit(kind, domain, category, detail, severity):
        """One event for a change that weakens protection (when an event store exists; never raises)."""
        store = _events()
        if store is None:
            return
        try:
            store.add(kind, "dashboard", domain, category, detail, severity=severity)
        except Exception:  # noqa: BLE001
            log.debug("%s event failed", kind, exc_info=True)

    def _client_stats():
        """{ip: {queries, blocked, top_category}} from the query log (accepts 'total' or 'queries')."""
        try:
            raw = qlog.snapshot(0).get("clients") or {}
        except Exception:  # noqa: BLE001
            return {}
        out = {}
        for ip, c in raw.items():
            if isinstance(c, dict):
                out[str(ip)] = {"queries": int(c.get("queries", c.get("total", 0)) or 0),
                                "blocked": int(c.get("blocked", 0) or 0), "top_category": str(c.get("top_category") or "")}
        return out

    def _device_rows():
        tr = _tracker()
        if tr is None:
            return None
        now, stats = time.time(), _client_stats()
        rows = []
        for d in tr.devices():
            d = dict(d)
            d["new"] = now - float(d.get("first_seen") or 0) < 86400
            d["virtual"] = is_virtual_mac(d.get("mac"))
            d["stats"] = stats.get(str(d.get("last_ip")))
            rows.append(d)
        return rows

    def _explain(name):
        fn = getattr(matcher, "explain", None)
        res = None
        if callable(fn):
            try:
                res = fn(name)
            except Exception:  # noqa: BLE001
                log.exception("explain failed for %s", name)
        if not isinstance(res, dict):
            cat = matcher.check(name)
            res = {"name": name, "verdict": "blocked" if cat else "allowed", "category": cat or "", "matched": "",
                   "sources": [], "allowed_by": [],
                   "notes": ["no per-list detail is available from this matcher"]}
        act = tempallow.active()
        until = max([e for d, e in act.items() if name == d or name.endswith("." + d)] or [0])
        res = dict(res)
        allowed_by = list(res.get("allowed_by") or [])
        # Matcher.explain already reports a temp-allow row ("temp_allow"): add ours only when it did not.
        if until and not any(isinstance(a, dict) and a.get("type") in ("temp_allow", "temporary") for a in allowed_by):
            allowed_by.append({"type": "temporary", "name": "site is broken - temporary allow", "expires": int(until)})
        res["allowed_by"] = allowed_by[:EXPLAIN_MAX_ROWS]
        res["sources"] = list(res.get("sources") or [])[:EXPLAIN_MAX_ROWS]
        res["notes"] = list(res.get("notes") or [])[:20]
        return res

    def _detected_kind(name):
        """The detector (lookalike / dga / typosquat; mixed_script only when set to block) that flags `name` right now,
        or ''. Dynamic detections are not in matcher.block and privacy mode hashes event names, so this asks the same
        detect functions Matcher.explain uses; it has no side effects (no event, no counter)."""
        det = getattr(resolver, "det", None)
        if not isinstance(det, dict):
            det = cfg.get("detection") or {}
        try:
            if "xn--" in name:
                hit = detect.classify_homograph(name, det)
                if hit and hit[1] != "off" and (hit[0] != "mixed_script" or hit[1] == "block"):
                    return hit[0]
            for kind, fn in (("dga", detect.dga_reason), ("typosquat", detect.typosquat_reason)):
                if detect.detection_mode(det, kind) != "off" and fn(name):
                    return kind
        except Exception:  # noqa: BLE001
            log.debug("detection lookup failed for %s", name, exc_info=True)
        return ""

    def _stored_forms(store, name):
        """`name` and its parents as the store keeps them (hashed in privacy mode); '' is never a member."""
        fn = getattr(store, "stored_forms", None)
        forms = fn(name) if callable(fn) else set()
        if not forms:
            parts = name.split(".")
            forms = {".".join(parts[i:]) for i in range(len(parts))}
        return forms - {""}

    def _security_category(name, hint=""):
        """The security-relevant category that blocks `name` ('' when it is an ordinary ad / tracker / service block).
        Independent signals, any of which counts: what the matcher says now, what the detectors say now, a recent
        security event for the name in the event store, and the category the UI says the log row had (a hint can
        only ever make this STRICTER, never looser)."""
        try:
            cat = matcher.check(name) or ""
        except Exception:  # noqa: BLE001
            cat = ""
        if cat in SECURITY_CATEGORIES:
            return cat
        cat = _detected_kind(name)
        if cat:
            return cat
        store = _events()
        if store is not None:
            try:
                forms = _stored_forms(store, name)
                for e in store.recent(EVENT_SCAN_ROWS, since=time.time() - 86400):
                    if e.get("kind") in SECURITY_EVENT_KINDS and str(e.get("domain") or "") in forms:
                        return str(e.get("kind"))
            except Exception:  # noqa: BLE001
                log.debug("event lookup failed", exc_info=True)
        hint = str(hint or "").lower()[:40]
        return hint if hint in SECURITY_CATEGORIES else ""

    def _security_scope(name, hint=""):
        """(category, blocked_name) for ALLOWING `name`: an allow / temp-allow also covers every sub-domain, so a
        security block at or below `name` counts exactly like one on `name` ('' when there is none). O(blocked names),
        which is fine for a rare, deliberate action."""
        cat = _security_category(name, hint)
        if cat:
            return cat, name
        suffix = "." + name
        for _ in range(3):                         # the matcher edits its dict in place on block / unblock
            try:
                for dom, c in matcher.block.items():
                    if c in SECURITY_CATEGORIES and dom.endswith(suffix) and matcher.check(dom) in SECURITY_CATEGORIES:
                        return c, dom
                break
            except RuntimeError:
                continue
            except Exception:  # noqa: BLE001
                log.debug("security scan failed", exc_info=True)
                break
        store = _events()
        if store is not None:
            try:
                for e in store.recent(EVENT_SCAN_ROWS, since=time.time() - 86400):
                    dom = str(e.get("domain") or "")
                    if e.get("kind") in SECURITY_EVENT_KINDS and dom.endswith(suffix):
                        return str(e.get("kind")), dom
            except Exception:  # noqa: BLE001
                log.debug("event lookup failed", exc_info=True)
        return "", ""

    def _prune_saved_reports():
        """Keep only the newest SAVED_REPORTS_KEEP files of the dashboard's own netblock-report-*.md series."""
        try:
            files = sorted(reports_dir().glob("netblock-report-*.md"))
        except OSError:
            return
        for old in files[:-SAVED_REPORTS_KEEP]:
            try:
                old.unlink()
            except OSError:
                pass

    def _report_markdown(days):
        gen = None
        try:
            from . import dns_server
            gen = getattr(dns_server, "generate_report", None)
        except Exception:  # noqa: BLE001
            pass
        if callable(gen):
            return gen(resolver, matcher, qlog, history, days)
        from . import fetch, report as report_mod
        snap = qlog.snapshot()
        tr = _tracker()
        priv = True if ai_mod.privacy_mode(cfg) else None
        return report_mod.build_report(
            days=days, history=history.last(max(days, 1)) if history else None, events=_events(), qlog=snap,
            devices=tr.devices() if tr else None, manifest=fetch.load_manifest(), clients=_client_stats() or None,
            private=priv)

    # ---- optional AI assistant (advisory only) ---------------------------------------------------------------
    def _ai_known_devices():
        tr = _tracker()
        return ai_known_devices(tr.devices() if tr is not None else (), admin.clients())

    def _ai_register_devices():
        """Make sure every known device identifier has its alias BEFORE report text is masked."""
        for dev in _ai_known_devices():
            try:
                ai_service.pseudonyms.alias_device({"name": dev["name"], "ids": dev["ids"], "macs": dev["macs"]})
            except ValueError:
                pass

    def _ai_privacy_blocks_remote():
        """Privacy mode (events.store_domains = false) promises that domain names are not kept; they must not be sent
        to a remote service either."""
        store = _events()
        private = ai_mod.privacy_mode(cfg) or (store is not None and getattr(store, "store_domains", True) is not True)
        return ai_service.cfg is not None and ai_service.cfg.is_remote and private

    def _ai_explain_prepare(body):
        """("err", status, payload) or ("ok", site, verified, categories, rejected). Domains must be strings that are
        CURRENTLY blocked: the page cannot make the model look at (or the server send out) anything else, and the
        categories come from the matcher, never from the page."""
        site = _valid(body.get("site", "").lower()) if isinstance(body.get("site"), str) else None
        raw = body.get("domains")
        if not site:
            return "err", 400, {"error": "give the name of the site that is broken, e.g. shop.example.com"}
        if not isinstance(raw, list):
            return "err", 400, {"error": "'domains' must be a list of domain names"}
        verified, cats, rejected, seen = [], {}, 0, set()
        for item in raw[:AI_MAX_DOMAINS_IN]:
            d = _valid(item.lower()) if isinstance(item, str) else None
            if d in seen:
                continue
            try:
                cat = matcher.check(d) if d else None
            except Exception:  # noqa: BLE001
                cat = None
            if not cat or d == site:
                rejected += 1
                continue
            seen.add(d)
            verified.append(d)
            cats[d] = cat
            if len(verified) >= AI_MAX_DOMAINS:
                break
        if not verified:
            return "err", 200, {"ok": False, "source": "ai", "applied": False, "rejected": rejected,
                                "error": "none of the given domains is currently blocked - nothing to analyse"}
        return "ok", site, verified, cats, rejected

    class H(BaseHTTPRequestHandler):
        server_version = "netblock"
        timeout = SOCKET_TIMEOUT          # StreamRequestHandler applies it to the socket: no thread held by an idle peer

        def log_message(self, *a):
            pass

        def _send(self, code, body, ctype, extra=None):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Security-Policy", _CSP)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.end_headers()
            self.wfile.write(body)

        def _json(self, obj, code=200):
            self._send(code, json.dumps(obj).encode(), "application/json")

        def _ai_json(self, obj, code=200):
            self._send(code, ai_service.scrub(json.dumps(obj)).encode(), "application/json")

        def _ai_post(self, path, body):
            """/api/ai/explain | rule | summarize. Everything here is a PROPOSAL: nothing is saved, allowed or blocked."""
            svc = ai_service
            kind = path.rsplit("/", 1)[1]
            if kind not in ("explain", "rule", "summarize"):
                return self._json({"error": 404}, 404)
            if not svc.enabled:
                if svc.error:
                    return self._ai_json({"error": "AI is misconfigured: %s" % svc.error, "enabled": False}, 503)
                return self._json({"error": "AI assistance is disabled (ai.enabled is false)", "enabled": False}, 404)
            if _ai_privacy_blocks_remote():
                return self._json({"error": "privacy mode is on (events.store_domains is false): requests that can contain "
                                            "domain names are not sent to a remote AI service"}, 400)
            if svc.cfg.is_remote and body.get("confirm_remote") is not True:
                return self._json({"error": "this AI service is remote: the domain names and device structure of this "
                                            "request would be sent to %s. Send confirm_remote: true to proceed." % svc.host,
                                   "requires_confirm_remote": True, "host": svc.host}, 400)
            probe = _ProbeAsk(svc.ask)
            cats = {}
            if kind == "explain":
                prep = _ai_explain_prepare(body)
                if prep[0] == "err":
                    return self._json(prep[2], prep[1])
                _, site, verified, cats, rejected = prep

                def job():
                    return ai_mod.explain_breakage(site, verified, ask=probe, categories=cats)
            elif kind == "rule":
                text = body.get("text")
                if not isinstance(text, str) or not text.strip():
                    return self._json({"error": "describe the rule in a sentence"}, 400)
                if len(text) > AI_MAX_TEXT:
                    return self._json({"error": "keep the sentence under %d characters" % AI_MAX_TEXT}, 400)
                devices = _ai_known_devices()
                text = text.strip()

                def job():
                    return ai_mod.rule_from_text(text, devices, ask=probe)
            else:
                try:
                    days = _int_arg(body, "days", 7, 1, 90)
                except ValueError:
                    return self._json({"error": "'days' must be a number (1-90)"}, 400)
                try:
                    markdown = _report_markdown(days)
                except Exception:  # noqa: BLE001
                    log.exception("report failed")
                    return self._json({"error": "could not build the report"}, 500)

                def job():
                    _ai_register_devices()
                    return ai_mod.summarize_report(markdown, ask=probe, pseudonyms=svc.pseudonyms)
            busy = svc.admit()
            if busy:
                return self._json({"error": busy[1]}, busy[0])
            log.info("dashboard: AI %s requested (provider %s)", kind, svc.cfg.provider)     # never the prompt / reply
            try:
                res = svc.run(job)
            except TimeoutError:
                return self._json({"error": "the AI request timed out"}, 503)
            except Exception as e:  # noqa: BLE001
                log.info("dashboard: AI %s failed (%s)", kind, type(e).__name__)
                return self._json({"error": "the AI request failed"}, 503)
            res = dict(res) if isinstance(res, dict) else {"ok": False, "error": "unexpected AI result"}
            res["applied"] = False
            res.setdefault("source", "ai")
            res["notice"] = AI_NOTICE
            if not res.get("ok") and probe.failed:       # the model could not be used (not: it had nothing to say)
                return self._ai_json({"error": res.get("error") or "the AI service is unavailable",
                                      "source": res["source"], "applied": False}, 503)
            if kind == "explain":
                warnings, sug = list(res.get("warnings") or []), []
                for d in res.get("suggest_allow") or []:
                    if cats.get(d) in SECURITY_CATEGORIES:     # the assistant never nudges towards lifting a security block
                        warnings.append("%s is blocked as a security risk (%s) - not suggested" % (d, cats[d]))
                        continue
                    sug.append(d)
                res.update(warnings=warnings, suggest_allow=sug, categories={d: cats.get(d, "") for d in sug},
                           verified=len(verified), rejected=rejected)
            elif kind == "rule" and res.get("ok") and isinstance(res.get("client_rule"), dict):
                rule = res["client_rule"]
                existing = next((c for c in admin.clients() if str(c.get("name", "")).lower() == str(rule.get("name", "")).lower()), None)
                res["existing"], res["merged_rule"] = None, None
                if existing:
                    res["existing"] = {"name": existing["name"], "source": existing.get("source", "")}
                    if existing.get("source") == "dashboard":
                        try:
                            res["merged_rule"] = normalize_client(merge_client_rule(existing, rule))
                        except (ValueError, TypeError):
                            res["warnings"] = list(res.get("warnings") or []) + ["could not merge with the existing rule"]
                    else:
                        res["warnings"] = list(res.get("warnings") or []) + [
                            "a rule with this name is defined in config.json; saving creates a separate dashboard rule that "
                            "takes precedence"]
            return self._ai_json(res)

        def _authorized(self):
            """HTTP status to refuse with, or 200. The checks run on the PARSED path - the same one the
            routers use - so no spelling of the request target can reach an /api/ route unchecked."""
            if self.headers.get("Host", "").lower() not in _current_hosts():
                return 421
            if not self.path.startswith("/"):          # absolute-form ("POST http://host/api/x") and friends
                return 400
            if urlsplit(self.path).path.startswith("/api/"):
                if self.headers.get("X-Netblock") != "1":
                    return 403
                if token:
                    who = (getattr(self, "client_address", None) or ("?",))[0]
                    supplied = self.headers.get("X-Netblock-Token", "").encode("utf-8", "replace")
                    self.retry_after, ok = auth_limiter.attempt(
                        who, lambda: hmac.compare_digest(supplied, token.encode("utf-8")))   # bytes: non-ASCII is safe
                    if self.retry_after:
                        return 429
                    if not ok:
                        return 401
            return 200

        def _deny(self, code):
            extra = {"Retry-After": str(self.retry_after)} if code == 429 else None
            self._send(code, json.dumps({"error": code}).encode(), "application/json", extra)

        def do_GET(self):
            try:
                self._get()
            except (BrokenPipeError, ConnectionError):
                pass                                    # the client went away
            except (ArithmeticError, RecursionError, TypeError, ValueError) as e:
                log.debug("dashboard: bad GET %s: %r", self.path[:80], e)
                self._safe_json({"error": "invalid request"}, 400)
            except Exception:  # noqa: BLE001
                log.exception("dashboard: GET %s failed", self.path[:80])
                self._safe_json({"error": "internal error"}, 500)

        def _safe_json(self, obj, code):
            try:
                self._json(obj, code)
            except OSError:
                pass

        def _get(self):
            code = self._authorized()
            if code != 200:
                return self._deny(code)
            u = urlsplit(self.path)
            if u.path == "/":
                return self._send(200, HTML, "text/html; charset=utf-8")
            if u.path == "/app.js":
                return self._send(200, JS, "application/javascript; charset=utf-8")
            if u.path == "/app.css":
                return self._send(200, CSS, "text/css; charset=utf-8")
            if u.path == "/api/stats":
                s = qlog.snapshot()
                now_ts = time.time()
                paused = now_ts < resolver.paused_until
                s.update(domains=len(matcher.block), paused=paused,
                         paused_until=int(resolver.paused_until) if paused else 0,
                         loading=bool(getattr(matcher, "loading", False)),
                         detect=dict(getattr(resolver, "detect_stats", None) or {}),
                         warnings=runtime_warnings(resolver, matcher),
                         laptop=resolver.laptop.status() if getattr(resolver, "laptop", None) else None)
                return self._json(s)
            if u.path == "/api/status":
                now_ts = time.time()
                paused = now_ts < resolver.paused_until
                return self._json({"paused": paused, "paused_until": int(resolver.paused_until) if paused else 0})
            if u.path == "/api/settings":
                cats = [{"id": c, "label": c, "on": matcher.category_enabled(c),
                         "domains": matcher.counts.get(c, 0), "client_only": c in matcher.client_only,
                         "title": "%d domains" % matcher.counts.get(c, 0) + (" - applied per client" if c in matcher.client_only else "")}
                        for c in cfg["categories"]]
                active = matcher.active_services()
                svcs = [{"id": i, "label": n, "on": i in active} for i, n in SERVICE_NAMES.items()]
                return self._json({"categories": cats, "services": svcs,
                                   "safe_search": bool(matcher.settings.get("safe_search")
                                                       if matcher.settings.get("safe_search") is not None
                                                       else cfg.get("safe_search"))})
            if u.path == "/api/ca.cer":
                ca = DATA_DIR / "mitm" / "mitmproxy-ca-cert.cer"
                if not ca.is_file():
                    return self._json({"error": "CA certificate not created yet - start the proxy once first"}, 404)
                try:
                    raw_ca = ca.read_bytes()
                except OSError:
                    return self._json({"error": "could not read CA certificate"}, 500)
                return self._send(200, raw_ca, "application/pkix-cert",
                                  {"Content-Disposition": 'attachment; filename="netblock-ca.cer"'})
            if u.path == "/api/info":
                return self._json(admin.info())
            if u.path == "/api/clients":
                return self._json({"clients": admin.clients(), "services": admin.services()})
            if u.path == "/api/lists":
                return self._json(admin.lists())
            if u.path == "/api/rules":
                return self._json(admin.rules())
            if u.path == "/api/upstream":
                return self._json(admin.upstream_info())
            if u.path == "/api/history":
                return self._json(history.last(14) if history else [])
            if u.path == "/api/log":
                qs = parse_qs(u.query)
                try:
                    limit = max(1, min(500, int(qs.get("limit", ["150"])[0])))
                except ValueError:
                    limit = 150
                return self._json(qlog.recent(limit, qs.get("q", [""])[0][:100]))
            if u.path == "/api/events":
                store, qs = _events(), parse_qs(u.query)
                if store is None:
                    return self._json({"enabled": False, "events": []})
                return self._json({"enabled": True, "events": store.recent(
                    _qs_int(qs, "limit", 100, 1, 500), kind=_qs_str(qs, "kind", 40) or None,
                    min_severity=_qs_str(qs, "min_severity", 12) or None, since=_qs_float(qs, "since"),
                    client=_qs_str(qs, "client", 64) or None)})
            if u.path == "/api/events/summary":
                store = _events()
                if store is None:
                    return self._json({"enabled": False})
                return self._json(dict(store.summary(_qs_float(parse_qs(u.query), "since")), enabled=True))
            if u.path == "/api/devices":
                rows = _device_rows()
                return self._json({"enabled": rows is not None, "devices": rows or []})
            if u.path == "/api/explain":
                name = _valid(_qs_str(parse_qs(u.query), "name", 253).lower())
                if not name:
                    return self._json({"error": "give a valid domain name"}, 400)
                if not explain_slots.acquire(blocking=False):
                    return self._json({"error": "too many explain requests at once - try again in a moment"}, 429)
                try:
                    return self._json(_explain(name))
                finally:
                    explain_slots.release()
            if u.path == "/api/tempallow":
                return self._json({"entries": [{"domain": d, "expires": int(e)} for d, e in sorted(tempallow.active().items())]})
            if u.path == "/api/report":
                days = _qs_int(parse_qs(u.query), "days", 7, 1, 90)
                try:
                    return self._json({"days": days, "markdown": _report_markdown(days)})
                except Exception:  # noqa: BLE001
                    log.exception("report failed")
                    return self._json({"error": "could not build the report"}, 500)
            if u.path == "/api/proxy":
                return self._json(proxy_status())
            if u.path == "/api/ai/status":
                return self._json(ai_service.status())
            self._json({"error": 404}, 404)

        def do_POST(self):
            try:
                self._post()
            except (ArithmeticError, RecursionError, TypeError) as e:
                # malformed input that slipped past a validator (inf minutes, ids: 5, absurdly nested JSON ...)
                log.debug("dashboard: bad POST %s: %r", self.path[:80], e)
                self._safe_json({"error": "invalid request: %s" % type(e).__name__}, 400)
            except OSError as e:
                # a disk write failed (permissions, antivirus lock ...): nothing was applied in memory,
                # tell the client instead of dropping the connection
                log.error("dashboard: could not save the change: %s", e)
                self._safe_json({"error": "could not write the change to disk (%s)" % type(e).__name__}, 500)
            except Exception:  # noqa: BLE001
                log.exception("dashboard: POST %s failed", self.path[:80])
                self._safe_json({"error": "internal error"}, 500)

        def _post(self):
            code = self._authorized()
            if code != 200:
                return self._deny(code)
            try:
                n = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                return self._json({"error": "bad Content-Length"}, 400)
            if n < 0:                                    # rfile.read(-1) would block until the peer closes
                return self._json({"error": "bad Content-Length"}, 400)
            try:
                body = json.loads(self.rfile.read(min(n, 16384)) or b"{}")
            except (ValueError, RecursionError):         # includes bad UTF-8 and absurdly nested JSON
                return self._json({"error": "bad json"}, 400)
            if not isinstance(body, dict):
                return self._json({"error": "the JSON body must be an object"}, 400)
            path = urlsplit(self.path).path
            if path.startswith("/api/ai/"):
                return self._ai_post(path, body)
            if path in ("/api/allow", "/api/block", "/api/unallow"):
                d = _valid(str(body.get("domain", "")))
                if not d:
                    return self._json({"error": "invalid domain"}, 400)
                # Order matters: validate, PERSIST, then change memory. A failing disk write (OSError ->
                # do_POST answers 500) therefore never leaves memory ahead of the files, and a refusal
                # writes nothing. A matcher that can edit itself in place is updated directly (instant, no
                # multi-second reload of every list); anything else falls back to a full reload.
                inplace = hasattr(matcher, "allow_domain")
                if path == "/api/block":
                    why = safety.user_entry_unsafe_reason(d)
                    if why:
                        return self._json({"error": "refused (%s): too broad to block" % why}, 400)
                if path == "/api/allow":
                    why = tempallow.allow_refusal(d)
                    if why:
                        return self._json({"error": why}, 400)
                    sec, blocked = _security_scope(d, body.get("category"))
                    if sec and body.get("confirm") is not True:      # same gate as /api/broken, but this one is permanent
                        return self._json(_confirm_payload(d, sec, blocked), 400)
                    if sec:
                        log.info("dashboard: SECURITY block overridden permanently: %s (%s: %s)", d, sec, blocked)
                        _audit("broken_site", d, sec, "security block (%s) overridden permanently" % sec,
                               "high" if sec in ("threats", "threat") else "medium")
                if path == "/api/allow":
                    _append_line(ALLOWLIST_FILE, d)
                    _remove_line(CUSTOM_BLOCK_FILE, d)
                elif path == "/api/unallow":
                    _remove_line(ALLOWLIST_FILE, d)
                else:
                    _append_line(CUSTOM_BLOCK_FILE, d)
                    _remove_line(ALLOWLIST_FILE, d)
                if inplace:
                    try:
                        if path == "/api/allow":
                            unblk = getattr(matcher, "unblock_domain", None)
                            if callable(unblk):
                                unblk(d)
                            matcher.allow_domain(d)
                        elif path == "/api/unallow":
                            matcher.unallow_domain(d)
                        else:
                            matcher.block_domain(d)
                    except ValueError as e:
                        return self._json({"error": str(e)}, 400)
                log.info("dashboard: %s %s", path.rsplit("/", 1)[1], d)
                if not inplace:
                    reload_async()
                return self._json({"ok": True})
            if path == "/api/settings":
                on = body.get("on")
                if not isinstance(on, bool):
                    return self._json({"error": "'on' must be true/false"}, 400)
                if body.get("service") not in SERVICE_NAMES and body.get("category") not in cfg["categories"]:
                    return self._json({"error": "unknown service or category"}, 400)
                is_service = body.get("service") in SERVICE_NAMES
                with admin.lock:                            # same lock as every other settings writer: no lost update
                    st = matcher.settings
                    new = dict(st, services=dict(st.get("services", {})), categories=dict(st.get("categories", {})))
                    if is_service:
                        new["services"][body["service"]] = on
                    else:
                        new["categories"][body["category"]] = on
                    save_settings(new)                      # persist first; OSError -> 500, memory untouched
                    matcher.settings = new
                key = body.get("service") if is_service else body.get("category")
                log.info("dashboard: setting %s = %s", key, on)
                if key == "threats" and not on:
                    _audit("schedule_bypass", "", "settings", "category threats switched off", "medium")
                if is_service:
                    if hasattr(resolver, "rebuild_policies"):
                        resolver.rebuild_policies()
                    if isinstance(getattr(matcher, "generation", None), int):
                        matcher.generation += 1
                else:
                    reload_async()
                return self._json({"ok": True})
            if path == "/api/broken":
                d = _valid(str(body.get("domain", "")).lower())
                if not d:
                    return self._json({"error": "invalid domain"}, 400)
                try:
                    minutes = _int_arg(body, "minutes", 15, 1, 1440)
                except ValueError as e:
                    return self._json({"error": str(e)}, 400)
                why = tempallow.allow_refusal(d)
                if why:
                    return self._json({"error": why}, 400)
                # A block that protects you from malware / phishing / look-alikes is not "a broken site" the way
                # an ad block is: letting it through takes an explicit confirmation, lasts at most an hour, and
                # leaves a visible event.
                sec, blocked = _security_scope(d, body.get("category"))
                if sec:
                    if body.get("confirm") is not True:
                        return self._json(_confirm_payload(d, sec, blocked, CONFIRMED_MAX_MINUTES), 400)
                    minutes = min(minutes, CONFIRMED_MAX_MINUTES)
                try:
                    expiry = tempallow.add(d, minutes)
                except ValueError as e:
                    return self._json({"error": str(e)}, 400)
                log.info("dashboard: site reported broken, %s allowed for %d min%s", d, minutes,
                         " (SECURITY block overridden: %s)" % sec if sec else "")
                store = _events()
                if store is not None:
                    try:
                        store.add("broken_site", "dashboard", d, sec or "",
                                  ("security block (%s) overridden for %d min" % (sec, minutes)) if sec
                                  else "temporarily allowed for %d min" % minutes,
                                  severity=("high" if sec in ("threats", "threat") else "medium") if sec else "info")
                    except Exception:  # noqa: BLE001
                        log.debug("broken_site event failed", exc_info=True)
                out = {"ok": True, "domain": d, "expires": int(expiry), "minutes": minutes}
                if sec:
                    out.update(security_category=sec, warning="a security block was overridden for %d minutes" % minutes)
                return self._json(out)
            if path == "/api/tempallow/remove":
                d = _valid(str(body.get("domain", "")).lower())
                if not d:
                    return self._json({"error": "invalid domain"}, 400)
                return self._json({"ok": True, "removed": bool(tempallow.remove(d))})
            if path == "/api/events/clear":
                store = _events()
                if store is None:
                    return self._json({"error": "security events are not enabled"}, 400)
                store.clear()
                log.info("dashboard: security events cleared")
                return self._json({"ok": True})
            if path == "/api/devices/label":
                tr = _tracker()
                if tr is None:
                    return self._json({"error": "device tracking is not enabled"}, 400)
                dev_id, label = str(body.get("id", ""))[:64], str(body.get("label", ""))[:40]
                if not dev_id:
                    return self._json({"error": "missing device id"}, 400)
                try:
                    known = tr.set_label(dev_id, label)
                except OSError as e:
                    log.error("dashboard: could not save the device label: %s", e)
                    return self._json({"error": "could not save the label (is data/devices.json writable?)"}, 500)
                if not known:
                    return self._json({"error": "unknown device"}, 400)
                return self._json({"ok": True})
            if path == "/api/report/save":
                try:
                    days = _int_arg(body, "days", 7, 1, 90)
                except ValueError:
                    return self._json({"error": "'days' must be a number (1-90)"}, 400)
                from . import report as report_mod
                try:
                    text = _report_markdown(days)
                except Exception:  # noqa: BLE001
                    log.exception("report failed")
                    return self._json({"error": "could not build the report"}, 500)
                stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
                rdir = reports_dir()
                name = "netblock-report-%s.md" % stamp
                idx = 1
                while (rdir / name).exists() and idx < 100:
                    name = "netblock-report-%s-%d.md" % (stamp, idx)
                    idx += 1
                report_mod.write_report(rdir / name, text)       # OSError -> do_POST answers 500
                _prune_saved_reports()
                log.info("dashboard: report saved as %s", name)
                return self._json({"ok": True, "file": name})
            if path == "/api/proxy/unpin":
                host = _valid(str(body.get("host", "")).lower())
                if not host:
                    return self._json({"error": "invalid host"}, 400)
                pfile = _pins_file()
                removed = []
                with fsutil.file_lock(pfile):
                    cur = _read_json_file(pfile)
                    if isinstance(cur, dict):
                        suf = "." + host
                        removed = sorted(k for k in cur if k == host or k.endswith(suf))
                        if removed:
                            for k in removed:
                                cur.pop(k, None)
                            fsutil.atomic_write_text(pfile, json.dumps(cur, indent=1, sort_keys=True))
                log.info("dashboard: proxy unpin %s (%d removed)", host, len(removed))
                return self._json({"ok": True, "removed": removed})
            try:
                if path == "/api/clients":
                    admin.save_client(body.get("client"), body.get("original"))
                    return self._json({"ok": True})
                if path == "/api/clients/delete":
                    admin.delete_client(str(body.get("name", "")))
                    return self._json({"ok": True})
                if path == "/api/upstream":
                    admin.set_upstream(body.get("preset"), body.get("servers"))
                    return self._json({"ok": True})
                if path == "/api/safe_search":
                    if not isinstance(body.get("on"), bool):
                        raise ValueError("'on' must be true or false")
                    admin.set_safe_search(body["on"])
                    return self._json({"ok": True})
                if path == "/api/lists/update":
                    return self._json({"ok": admin.update_lists(include_proxy=bool(body.get("proxy")))})
                if path == "/api/unblock":
                    if not admin.remove_block(str(body.get("domain", ""))):
                        reload_async()
                    return self._json({"ok": True})
            except (AdminError, ValueError) as e:
                return self._json({"error": str(e)}, 400)
            except (TypeError, AttributeError, ArithmeticError, RecursionError):
                return self._json({"error": "invalid request: the fields have the wrong type"}, 400)
            if path == "/api/pause":
                try:
                    minutes = _int_arg(body, "minutes", 5, 1, 60)
                except ValueError as e:
                    return self._json({"error": str(e)}, 400)
                with pause_lock:
                    resolver.paused_until = time.time() + minutes * 60
                    _write_pause(resolver.paused_until)
                log.info("dashboard: filtering paused for %d min", minutes)
                _audit("schedule_bypass", "", "pause", "filtering paused for %d min" % minutes, "low")
                return self._json({"ok": True})
            if path == "/api/resume":
                with pause_lock:
                    resolver.paused_until = 0.0
                    _clear_pause()
                return self._json({"ok": True})
            if path == "/api/reload":
                reload_async()
                return self._json({"ok": True})
            self._json({"error": 404}, 404)

    return H


def start_dashboard(cfg, matcher, resolver, qlog, history=None, ai_transport=None):
    host, port = cfg["dashboard"]["host"], cfg["dashboard"]["port"]
    try:
        loopback = ipaddress.ip_address(host).is_loopback
    except ValueError:
        loopback = host == "localhost"
    if not loopback and not cfg["dashboard"].get("token"):
        msg = "host %s is not loopback and no dashboard.token is set" % host
        log.error("dashboard NOT started: %s", msg)
        runstate.update("dashboard", ok=False, error=msg, port=port)
        return None
    token = cfg["dashboard"].get("token") or ""
    if token and len(token) < MIN_TOKEN_LENGTH:
        msg = "dashboard.token is only %d characters long (use at least %d)" % (len(token), MIN_TOKEN_LENGTH)
        if not loopback:
            log.error("dashboard NOT started: %s - it is reachable from the network", msg)
            runstate.update("dashboard", ok=False, error=msg, port=port)
            return None
        log.warning("dashboard: %s", msg)
    _clear_pause()                                  # a pause never survives a restart
    try:
        srv = DashboardServer((host, port), make_handler(cfg, matcher, resolver, qlog, history, ai_transport))
    except OSError as e:
        msg = "cannot listen on %s:%d: %s" % (host, port, e)
        who = ""
        try:
            from .dns_server import port_owner
            who = port_owner(port)
        except Exception:  # noqa: BLE001
            pass
        if who:
            msg += " (the port is used by %s)" % who
        log.error("dashboard NOT started: %s - change dashboard.port in config.json", msg)
        runstate.update("dashboard", ok=False, error=msg, port=port)
        return None
    threading.Thread(target=srv.serve_forever, daemon=True, name="dashboard").start()
    runstate.update("dashboard", ok=True, error="", port=port, host=host)
    log.info("dashboard: http://%s:%d/", "localhost" if host in ("127.0.0.1", "::1") else host, port)
    return srv
