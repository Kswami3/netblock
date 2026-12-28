"""Blocklist parsing, download orchestration and domain matching for the DNS layer.

Accepted line formats (auto-detected per line):
  hosts file         0.0.0.0 ads.example.com [more.example.com ...]   (only null IPs count as blocks)
  plain domain       ads.example.com
  Adblock / AdGuard  ||ads.example.com^     and exceptions   @@||ok.example.com^
  Shadowrocket       DOMAIN-SUFFIX,ads.example.com,Reject             (Reject only; Proxy/Direct ignored)
Everything else is ignored. Lists can only ever cause names to be *blocked* - no list can make us
answer with an address of its choosing.
"""
import logging
import os
import re
import sys
import threading
import time

from . import fetch, fsutil, safety, services as svc, tempallow
from .builtin import BUILTIN
from .config import ALLOWLIST_FILE, CUSTOM_BLOCK_FILE, DATA_DIR, load_config, load_settings   # user files: data/user/
from .schedule import UpdateSchedule

log = logging.getLogger("netblock.lists")

_DOMAIN_RE = re.compile(r"^(?=.{4,253}\Z)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}\Z")
_IP_RE = re.compile(r"^(\d{1,3}(\.\d{1,3}){3}|[0-9a-f:]+:[0-9a-f:]*)$", re.I)
_NULL_IPS = {"0.0.0.0", "127.0.0.1", "::", "::1", "0", "255.255.255.255"}
_SKIP_HOSTS = {"localhost", "localhost.localdomain", "local", "broadcasthost", "ip6-localhost",
               "ip6-loopback", "ip6-allnodes", "ip6-allrouters", "ip6-mcastprefix"}
_OK_OPTIONS = ("$third-party", "$3p", "$all", "$important", "$document", "$doc")

class _NoLock:
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


_NO_LOCK = _NoLock()
# Categories a CNAME target may be blocked for (CNAME uncloaking): ordinary ad / tracker / threat data, never
# a client-only category (adult, nrd ...) and never a whole-service block.
# Categories that the popularity guard never second-guesses: DoH providers (dns.google, cloudflare-dns.com ...) and
# anything client-only (the adult list is MEANT to contain very popular sites). Built-in entries and the user's own
# blocks are exempt as well. The guard exists to stop a poisoned *ad/tracker/threat* list from blocking a bank.
POPULAR_EXEMPT_CATEGORIES = frozenset(("doh_bypass",))
CLOAK_CATEGORIES = frozenset(("ads", "regional_ads", "trackers", "threats", "social_tracking", "custom"))
# An @@ exception inside a downloaded (ads / tracker) list never lifts these: your own blocks, malware / phishing,
# and the parental-control / DoH-bypass categories whose lists are not ad lists at all.
SOFT_ALLOW_EXEMPT = frozenset(("threats", "custom", "doh_bypass", "adult", "nrd"))
_popular_from_file = False
# ALLOWLIST_FILE / CUSTOM_BLOCK_FILE (imported above from config) point into data/user/. Other modules and the
# tests import and patch them through this module, so the names stay here.


def _valid(dom):
    dom = dom.lower().strip(".")
    return dom if dom not in _SKIP_HOSTS and not _IP_RE.match(dom) and _DOMAIN_RE.match(dom) else None


def parse_rules(text):
    """Return (blocked_domains, allowed_domains) lists parsed from any supported format."""
    blocks, allows = [], []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line[0] in "#!;[/" :
            continue
        if line.startswith("@@||"):
            body = line[4:]
            dom, _, rest = body.partition("^")
            if "/" in dom or "*" in dom or ":" in dom or "$" in dom or (rest and rest not in _OK_OPTIONS):
                continue
            d = _valid(dom)
            if d:
                allows.append(d)
            continue
        if line.startswith("@@"):
            continue
        if line.startswith("||"):
            dom, _, rest = line[2:].partition("^")
            if "/" in dom or "*" in dom or ":" in dom or "$" in dom or (rest and rest not in _OK_OPTIONS):
                continue
            d = _valid(dom)
            if d:
                blocks.append(d)
            continue
        if "," in line and line.upper().startswith(("DOMAIN-SUFFIX,", "DOMAIN,")):
            p = [x.strip() for x in line.split(",")]
            if len(p) >= 3 and p[2].lower() == "reject":
                d = _valid(p[1])
                if d:
                    blocks.append(d)
            continue
        line = line.split("#", 1)[0].strip()
        parts = line.split()
        if len(parts) >= 2 and _IP_RE.match(parts[0]):
            if parts[0] in _NULL_IPS:                  # AdAway rule: only null-IP lines are blocks
                for h in parts[1:]:
                    d = _valid(h)
                    if d:
                        blocks.append(d)
            continue                                   # any other IP = a redirect entry: ignore
        if len(parts) == 1:
            d = _valid(parts[0])
            if d:
                blocks.append(d)
    return blocks, allows


def parse_list(text):
    """Blocked domains only (kept for tests / simple use)."""
    return iter(parse_rules(text)[0])


def count_entries(text):
    return len(parse_rules(text)[0])


def cache_path(category, url):
    import hashlib
    return DATA_DIR / ("%s_%s.txt" % (category, hashlib.sha1(url.encode()).hexdigest()[:10]))


class DownloadResult(tuple):
    """`(ok, fail)` - unpacks like the plain tuple it used to be - plus `.busy`: True when another download
    was already running and this call did nothing."""

    def __new__(cls, ok, fail, busy=False):
        self = super().__new__(cls, (ok, fail))
        self.busy = busy
        return self


_DOWNLOAD_LOCK = threading.Lock()        # one list download at a time (startup loader, dashboard, auto-updater)


def download_running():
    return _DOWNLOAD_LOCK.locked()


def download_sources(cfg=None):
    """Download every enabled category's remote lists (hardened, see fetch.py).

    Only one run at a time: a call that arrives while another is running returns at once with `.busy` set
    instead of racing it for the same files. One failing source never aborts the others."""
    if not _DOWNLOAD_LOCK.acquire(blocking=False):
        log.info("a list download is already running - skipping this request")
        return DownloadResult(0, 0, busy=True)
    try:
        cfg = cfg or load_config()
        saved_cats = load_settings().get("categories") or {}
        ok = fail = 0
        for cat, c in cfg["categories"].items():
            if not bool(saved_cats.get(cat, c.get("enabled"))):
                continue
            for url in c.get("sources", []):
                try:
                    status, detail = fetch.fetch(cat, url, cache_path(cat, url), count_entries, cfg.get("safety"))
                except Exception as e:  # noqa: BLE001
                    status, detail = "error", "%s: %s" % (type(e).__name__, str(e)[:100])
                if status in ("updated", "unchanged"):
                    ok += 1
                    log.info("list %-9s %-9s %s", cat, status, url if status == "updated" else "")
                else:
                    fail += 1
                    log.warning("list %s %s: %s (%s) - keeping previous copy", cat, status, url, detail)
        try:
            _prune_cache(cfg)
        except Exception:  # noqa: BLE001
            log.exception("pruning unused cached lists failed")
        try:
            fetch.prune_manifest(fetch.configured_urls(cfg))
        except Exception:  # noqa: BLE001
            log.exception("pruning the download manifest failed")
        if cfg.get("safety", {}).get("popular_url"):
            update_popular(cfg)
        return DownloadResult(ok, fail)
    finally:
        _DOWNLOAD_LOCK.release()


def popular_file():
    """Where the downloaded popularity ranking is kept (data/popular.txt)."""
    return DATA_DIR / "popular.txt"


def load_popular(cfg=None):
    """Apply data/popular.txt to the safety guard when `safety.popular_url` is configured (and clear a guard that
    this function installed earlier when it no longer is). Cheap: at most `popular_top` lines. Never raises."""
    global _popular_from_file
    cfg = cfg or load_config()
    sf = cfg.get("safety", {})
    try:
        if sf.get("popular_url"):
            p = popular_file()
            doms = safety.parse_popular(p.read_text(encoding="utf-8", errors="ignore"),
                                        sf.get("popular_top", 10000)) if p.exists() else []
            safety.set_popular_domains(doms)
            _popular_from_file = True
            return len(doms)
        if _popular_from_file:
            safety.set_popular_domains(())
            _popular_from_file = False
    except Exception:  # noqa: BLE001
        log.exception("could not apply the popularity guard")
    return 0


def update_popular(cfg=None, download=None, path=None):
    """Download the popularity ranking (https only, size cap, zip or plain CSV) into data/popular.txt and apply it.
    Returns the number of domains, or None when disabled / failed - a failure keeps the previous copy and the
    guard that is already active. `download(url, max_mb)` is injectable for tests."""
    cfg = cfg or load_config()
    sf = cfg.get("safety", {})
    url = sf.get("popular_url")
    if not url:
        return None
    top = int(sf.get("popular_top", 10000))
    try:
        data = (download or fetch.download_bytes)(url, sf.get("max_list_mb", 64))
        doms = safety.parse_popular(data, top)
        if len(doms) < min(100, top):
            raise ValueError("only %d usable domains in the ranking" % len(doms))
        p = path or popular_file()
        p.parent.mkdir(parents=True, exist_ok=True)
        fsutil.atomic_write_text(p, "\n".join(doms) + "\n")
        safety.set_popular_domains(doms)
        global _popular_from_file
        _popular_from_file = True
        log.info("popularity guard updated: %d domains", len(doms))
        return len(doms)
    except Exception as e:  # noqa: BLE001
        log.warning("popularity ranking not updated (%s: %s) - keeping the previous copy", type(e).__name__,
                    str(e)[:120])
        return None


PRUNE_MAX_FILES = 3              # never delete more than this many cached lists in one run
PRUNE_MIN_AGE_S = 86400          # a non-empty file must be this old before it counts as abandoned


def _prune_cache(cfg):
    """Delete cached list files whose source is no longer configured (keeps data/ tidy). Deliberately timid,
    because a wrong delete means a network without its block lists until the next download:

      * never runs in offline / test mode (NETBLOCK_ONLINE=0);
      * only touches files directly inside DATA_DIR named <configured category>_<10 hex digits>.txt;
      * a file is deleted only if no configured source maps to it AND (it is empty OR older than one day);
      * if more than PRUNE_MAX_FILES files qualify, something is off (config swapped / wrong folder): it deletes
        nothing and says so.
    Returns the list of deleted file names."""
    if os.environ.get("NETBLOCK_ONLINE") == "0":
        return []
    cats = list(cfg["categories"])
    if not cats:
        return []
    keep = {cache_path(cat, u).name for cat, c in cfg["categories"].items() for u in c.get("sources", [])}
    name_re = re.compile(r"^(?:%s)_[0-9a-f]{10}\.txt$" % "|".join(re.escape(c) for c in cats))
    try:
        found = [p for p in DATA_DIR.iterdir() if p.is_file() and name_re.match(p.name) and p.name not in keep]
    except OSError:
        return []
    if len(found) > PRUNE_MAX_FILES:
        log.warning("not pruning: %d cached list files look unused (limit %d) - is the configuration the one you "
                    "expect? Delete them by hand if they really are obsolete: %s", len(found), PRUNE_MAX_FILES,
                    ", ".join(sorted(p.name for p in found)))
        return []
    removed, now = [], time.time()
    for p in found:
        try:
            st = p.stat()
            if st.st_size > 0 and now - st.st_mtime < PRUNE_MIN_AGE_S:
                log.warning("keeping %s for now: its source is no longer configured but it is less than a day old",
                            p.name)
                continue
            p.unlink()
            removed.append(p.name)
            log.info("removed unused cached list %s", p.name)
        except OSError:
            pass
    return removed


def _read(path):
    if not path.exists():
        return [], []
    return parse_rules(fsutil.read_text(path))


class Matcher:
    """Block map + two allow tiers.

    hard_allow  - allowlist.txt and your own @@ rules: allows the domain and its subdomains, but a MORE SPECIFIC
                  block (ads.example.com) still beats an allow on a parent (example.com).
    soft_allow  - @@ exceptions found inside downloaded lists: win over ordinary ad / tracker blocks, but never
                  over SOFT_ALLOW_EXEMPT (threats, your custom blocks, doh_bypass, adult, nrd).
    """

    client_only = frozenset()
    lists_offline = False          # True while no list could be downloaded (offline start); see dns_server
    loading = False              # True from a quick start until the first full reload finished (built-ins only)
    generation = 0               # bumps on every rule change (class default: hand-built test matchers work too)

    def __init__(self, cfg=None, quick=False):
        """`quick=True` loads only the built-in lists, your custom block list and your allow-list (no
        downloaded files) - milliseconds instead of seconds, so the DNS server can start answering at once;
        call reload() afterwards to bring in the cached lists."""
        self.cfg = cfg or load_config()
        self.block, self.hard_allow, self.soft_allow = {}, set(), set()
        self.counts, self.dropped = {}, {}
        self.client_only = set()
        self._shadow = {}            # domain -> category a custom block entry replaced (restored on unblock)
        self.generation = 0          # bumps on every change of the rules; lets callers cache a verdict safely
        self.settings = load_settings()
        self._reload_lock = threading.RLock()
        self.loading = bool(quick)
        self.reload(quick=quick)

    def _extra_protected(self):
        """Exact hosts we depend on: list servers and named (non-IP) upstream resolvers."""
        hosts = set()
        for c in self.cfg["categories"].values():
            for u in c.get("sources", []):
                m = re.match(r"https?://([^/:]+)", u)
                if m:
                    hosts.add(m.group(1).lower())
        for u in self.cfg["dns"]["upstream"]:
            h = re.sub(r"^\w+://", "", u).split(":")[0].split("/")[0].lower()
            if h and not _IP_RE.match(h):
                hosts.add(h)
        return hosts

    def category_enabled(self, cat):
        c = self.cfg["categories"].get(cat, {})
        return bool(self.settings["categories"].get(cat, c.get("enabled")))

    def active_services(self):
        """Services blocked for everybody: config.json list, adjusted by dashboard toggles."""
        on = {s for s in self.cfg.get("blocked_services", []) if s in svc.SERVICE_DOMAINS}
        for sid, v in self.settings["services"].items():
            if sid in svc.SERVICE_DOMAINS:
                (on.add if v else on.discard)(sid)
        return frozenset(on)

    def reload(self, quick=False):
        with self._reload_lock:
            cfg = self.cfg
            self.settings = load_settings()
            extra = self._extra_protected()
            block, counts, dropped, soft = {}, {}, {}, set()
            client_only = {cat for cat, c in cfg["categories"].items() if c.get("client_only")}
            if not quick:
                load_popular(cfg)                       # data/popular.txt -> safety guard (no-op unless configured)
            popular = safety.popular_domains()
            cats = sorted(cfg["categories"].items(), key=lambda kv: bool(kv[1].get("client_only")))
            parsed, votes = {}, {}
            if popular and not quick:
                # popularity guard with consensus: a popular domain is only believed when several independent
                # lists agree (doubleclick.net is in all of them; a bank in ONE list is a poisoned list)
                for cat, c in cats:
                    if self.category_enabled(cat):
                        for url in c.get("sources", []):
                            b, a = _read(cache_path(cat, url))
                            parsed[(cat, url)] = (b, a)
                            for d in popular.intersection(b):
                                votes[d] = votes.get(d, 0) + 1
            min_votes = int(cfg.get("safety", {}).get("popular_min_lists", 2))
            # client-only categories go last, so a domain that is also a tracker/ad stays blocked for everyone
            for cat, c in cats:
                if not self.category_enabled(cat):
                    continue
                n = 0
                blocks = list(BUILTIN.get(cat, []))
                builtin_here = frozenset(blocks)
                exempt = cat in POPULAR_EXEMPT_CATEGORIES or cat in client_only
                for url in ([] if quick else c.get("sources", [])):
                    b, a = parsed.pop((cat, url), None) or _read(cache_path(cat, url))
                    blocks.extend(b)
                    soft.update(a)
                for d in blocks:
                    if d in block:
                        continue
                    why = safety.unsafe_reason(d, extra, allow_popular=(
                        exempt or d in builtin_here or votes.get(d, 0) >= min_votes))
                    if why:
                        dropped[why] = dropped.get(why, 0) + 1
                        continue
                    block[d] = cat
                    n += 1
                counts[cat] = n
            hard = set()
            shadow = {}
            cb, ca = _read(CUSTOM_BLOCK_FILE)
            n = 0
            for d in cb:
                if not safety.user_entry_unsafe_reason(d):
                    if d in block and block[d] != "custom":
                        shadow[d] = block[d]
                    block[d] = "custom"
                    n += 1
            if n:
                counts["custom"] = n
            hard.update(ca)
            ab, aa = _read(ALLOWLIST_FILE)          # allowlist.txt: plain domains (or ||d^ lines)
            hard.update(ab)
            hard.update(aa)
            self.block, self.hard_allow, self.soft_allow = block, hard, soft   # swap
            self._shadow = shadow
            self.client_only = client_only
            self.counts, self.dropped = counts, dropped
            self.generation += 1
            if not quick:
                self.loading = False
            log.info("blocklist loaded: %d domains %s | %d allow (+%d list exceptions) | dropped by safety: %s",
                     len(block), counts, len(hard), len(soft), dropped or "none")

    # ---- incremental edits (dashboard clicks): no full reload, no multi-second CPU spike ----------------
    # The callers persist the change to allowlist.txt / custom_blocklist.txt themselves; these methods only
    # bring the in-memory structures in line. They wait for a running reload() (which re-reads the files).
    def _lock(self):
        return getattr(self, "_reload_lock", None) or _NO_LOCK

    @staticmethod
    def _norm(domain):
        d = _valid(str(domain))
        if not d:
            raise ValueError("invalid domain")
        return d

    def allow_domain(self, domain):
        """Never block `domain` (or its subdomains). Returns the normalised domain."""
        d = self._norm(domain)
        with self._lock():
            self.hard_allow.add(d)
            self.generation += 1
        return d

    def unallow_domain(self, domain):
        d = self._norm(domain)
        with self._lock():
            self.hard_allow.discard(d)
            self.generation += 1
        return d

    def block_domain(self, domain):
        """Add `domain` to the custom blocks (and drop an allow-list entry for it, like the dashboard does).
        Refuses TLDs / public suffixes with ValueError - the same rule the loader applies."""
        d = self._norm(domain)
        why = safety.user_entry_unsafe_reason(d)
        if why:
            raise ValueError("refused (%s): too broad to block" % why)
        with self._lock():
            shadow = self.__dict__.setdefault("_shadow", {})
            counts = self.__dict__.setdefault("counts", {})
            old = self.block.get(d)
            if old and old != "custom":
                shadow[d] = old
            if old != "custom":
                counts["custom"] = counts.get("custom", 0) + 1
            self.block[d] = "custom"
            self.hard_allow.discard(d)
            self.generation += 1
        return d

    def unblock_domain(self, domain):
        """Remove a custom block, restoring the list category it replaced (if any)."""
        d = self._norm(domain)
        with self._lock():
            if self.block.get(d) == "custom":
                prev = self.__dict__.setdefault("_shadow", {}).pop(d, None)
                if prev:
                    self.block[d] = prev
                else:
                    del self.block[d]
                counts = self.__dict__.setdefault("counts", {})
                cur = counts.get("custom", 0) - 1
                if cur > 0:
                    counts["custom"] = cur
                else:
                    counts.pop("custom", None)
                self.generation += 1
        return d

    def check(self, name, policy=None):
        """Category that blocks `name`, or None. The most specific rule wins.

        `policy` (services.Policy) tailors the answer to one client: categories it skips, client-only
        categories it opted into, and whole services it blocks. The most specific rule wins, so an allow-list entry
        for a parent domain does not lift a block on one of its subdomains."""
        labels = name.lower().rstrip(".").split(".")
        if tempallow.is_allowed(name):            # "this site is broken": a temporary allow beats every block
            return None                           # (schedules / 'block all' are decided before this is called)
        soft = False
        skip = policy.skip if policy else ()
        extra = policy.extra if policy else ()
        services = policy.services if policy else ()
        for i in range(len(labels) - 1):          # never match a bare TLD
            s = ".".join(labels[i:])
            if s in self.hard_allow:
                return None
            if s in self.soft_allow:
                soft = True
            cat = self.block.get(s)
            if cat and cat not in skip and (cat not in self.client_only or cat in extra):
                if soft and cat not in SOFT_ALLOW_EXEMPT and cat not in self.client_only:
                    return None
                return cat
            if services:
                sid = svc.DOMAIN_TO_SERVICE.get(s)
                if sid and sid in services and not safety.unsafe_reason_os(s):
                    return "service:" + sid
        return None

    def is_allowed(self, name):
        """True if `name` (or a parent domain) is allow-listed - permanently or temporarily."""
        labels = str(name).lower().strip(".").split(".")
        hard = self.hard_allow
        if any(".".join(labels[i:]) in hard for i in range(len(labels))):
            return True
        return tempallow.is_allowed(name)

    def check_cname(self, target, policy=None):
        """Category that makes a CNAME *target* a cloaked tracker (ads / trackers / threats / social_tracking /
        your own blocks), or None. Same allow rules as check(); never a client-only category or a service."""
        cat = self.check(target, policy)
        return cat if cat in CLOAK_CATEGORIES else None

    # ---- "why is this blocked?" -----------------------------------------------------------------------
    def explain(self, name, policy=None, max_seconds=3.0):
        """Everything known about one name, for the dashboard / CLI. NOT for the query path: it streams the cached
        list files (bounded by `max_seconds`).

        {"name", "verdict": "blocked" | "allowed" | "allowed-by-rule" | "protected", "category", "matched",
         "sources": [{"type": "list|builtin|custom|service|detect", "name", "category", "matched", "enabled",
                      "url"?, "line"?, "rule"?, "dropped"?, "detail"?}],
         "allowed_by": [{"type": "allowlist|temp_allow|list_exception|device_policy", ...}], "notes": [...]}"""
        name = str(name or "").strip().lower().rstrip(".")
        res = {"name": name, "verdict": "allowed", "category": None, "matched": None, "sources": [],
               "allowed_by": [], "notes": []}
        labels = name.split(".")
        if not name or len(labels) < 2 or any(not x for x in labels):
            res["notes"].append("not a domain name with at least two labels")
            return res
        suffixes = [".".join(labels[i:]) for i in range(len(labels) - 1)]          # most specific first, no bare TLD
        sufset = set(suffixes)
        extra = self._extra_protected()

        # 1. what the matcher decides right now (this is the truth the resolver also uses)
        cat = self.check(name, policy)

        # 2. why something would NOT block: allow rules, device policy
        for s in suffixes:
            if s in self.hard_allow:
                res["allowed_by"].append({"type": "allowlist", "domain": s})
            if s in self.soft_allow:
                res["allowed_by"].append({"type": "list_exception", "domain": s,
                                          "detail": "an @@ exception rule in a downloaded list"})
        for dom, exp in sorted(tempallow.active().items()):
            if dom in sufset:
                res["allowed_by"].append({"type": "temp_allow", "domain": dom, "expires": int(exp)})

        # 3. raw matches in memory (ignoring allow rules)
        raw_suffix = raw_cat = None
        for s in suffixes:
            c = self.block.get(s)
            if c:
                raw_suffix, raw_cat = s, c
                break
        service_hit = next(((s, svc.DOMAIN_TO_SERVICE[s]) for s in suffixes if s in svc.DOMAIN_TO_SERVICE), None)
        if policy is not None and raw_cat in getattr(policy, "skip", ()):
            res["allowed_by"].append({"type": "device_policy",
                                      "detail": "category %s is switched off for this device" % raw_cat})
        if raw_cat in self.client_only and policy is not None and raw_cat not in getattr(policy, "extra", ()):
            res["notes"].append("category %s only applies to devices that switch it on" % raw_cat)
        if service_hit and not (cat or "").startswith("service:"):
            sid = service_hit[1]
            if policy is None or sid not in getattr(policy, "services", ()):
                res["notes"].append("%s is a catalogued service (%s) but it is not blocked for this device"
                                    % (service_hit[0], svc.SERVICE_NAMES.get(sid, sid)))

        # 4. scan the cached lists for every entry that covers this name (bounded)
        deadline = time.monotonic() + max(0.1, float(max_seconds))
        rx = re.compile("|".join(re.escape(x) for x in sorted(suffixes, key=len, reverse=True)))
        truncated = False
        for ccat, c in self.cfg["categories"].items():
            enabled = self.category_enabled(ccat)
            for d in BUILTIN.get(ccat, ()):
                if d in sufset:
                    res["sources"].append({"type": "builtin", "name": ccat, "category": ccat, "matched": d,
                                           "enabled": enabled})
            for url in c.get("sources", []):
                path = cache_path(ccat, url)
                if truncated or not path.exists():
                    continue
                try:
                    with open(path, "r", encoding="utf-8-sig", errors="ignore") as f:
                        for ln, line in enumerate(f, 1):
                            if ln % 20000 == 0 and time.monotonic() > deadline:
                                truncated = True
                                break
                            if not rx.search(line):
                                continue
                            b, a = parse_rules(line)
                            for d in dict.fromkeys(x for x in b if x in sufset):
                                hit = {"type": "list", "name": ccat, "category": ccat, "url": url, "line": ln,
                                       "matched": d, "enabled": enabled, "rule": line.strip()[:160]}
                                res["sources"].append(hit)
                            for d in dict.fromkeys(x for x in a if x in sufset):
                                res["allowed_by"].append({"type": "list_exception", "domain": d, "url": url,
                                                          "line": ln})
                except OSError:
                    res["notes"].append("could not read %s" % path.name)
        min_votes = int(self.cfg.get("safety", {}).get("popular_min_lists", 2))
        vote_sources = {}
        for src in res["sources"]:
            if src["type"] == "list" and src["enabled"]:
                vote_sources.setdefault(src["matched"], set()).add((src["category"], src["url"]))
        for src in res["sources"]:
            if src["type"] != "list":
                continue
            ccat = src["category"]
            c = self.cfg["categories"].get(ccat, {})
            d = src["matched"]
            allow_pop = (ccat in POPULAR_EXEMPT_CATEGORIES or bool(c.get("client_only"))
                         or d in BUILTIN.get(ccat, ()) or len(vote_sources.get(d, ())) >= min_votes)
            why = safety.unsafe_reason(d, extra, allow_popular=allow_pop)
            if why:
                src["dropped"] = why
        if truncated:
            res["notes"].append("scan stopped after %.1f s - later lines of large lists were not searched"
                                % max_seconds)
        cb, _ca = _read(CUSTOM_BLOCK_FILE)
        for d in dict.fromkeys(x for x in cb if x in sufset):
            res["sources"].append({"type": "custom", "name": "custom_blocklist.txt", "category": "custom",
                                   "matched": d, "enabled": True})
        if service_hit:
            on = policy.services if policy is not None else self.active_services()
            res["sources"].append({"type": "service", "name": service_hit[1], "category": "service:" + service_hit[1],
                                   "matched": service_hit[0], "enabled": service_hit[1] in on})

        # 5. detection heuristics (informational; a lookalike block is also a real verdict)
        lookalike = None
        try:
            from . import detect
            det = self.cfg.get("detection") or {}
            if det.get("enabled", True):
                findings = []
                hit = detect.classify_homograph(name, det) if "xn--" in name else None   # as the resolver does
                if hit:
                    findings.append(hit)
                for kind, fn in (("dga", detect.dga_reason), ("typosquat", detect.typosquat_reason)):
                    mode = detect.detection_mode(det, kind)
                    why = fn(name) if mode != "off" else None
                    if why:
                        findings.append((kind, mode, why))
                for kind, mode, why in findings:
                    if mode == "off":
                        continue
                    res["sources"].append({"type": "detect", "name": kind, "category": kind, "detail": why,
                                           "mode": mode, "matched": name, "enabled": True})
                    if kind in ("lookalike", "mixed_script", "typosquat") and mode == "block":
                        lookalike = (kind, why)
        except Exception:  # noqa: BLE001
            res["notes"].append("detection heuristics unavailable")

        # 6. verdict
        if cat:
            res["verdict"], res["category"] = "blocked", cat
            res["matched"] = service_hit[0] if cat.startswith("service:") and service_hit else raw_suffix
        elif lookalike and not self.is_allowed(name):
            res["verdict"], res["category"], res["matched"] = "blocked", lookalike[0], name
        elif raw_suffix or (service_hit and policy is not None and service_hit[1] in getattr(policy, "services", ())):
            res["verdict"], res["matched"] = "allowed-by-rule", raw_suffix or service_hit[0]
            res["category"] = raw_cat
        elif any(src.get("dropped") for src in res["sources"] if src["type"] == "list" and src["enabled"]):
            res["verdict"] = "protected"
            res["notes"].append("a list names this domain, but the safety rules dropped the entry: " + ", ".join(
                sorted({s["dropped"] for s in res["sources"] if s.get("dropped")})))
        elif res["allowed_by"] and any(src["type"] in ("list", "builtin", "custom") for src in res["sources"]):
            res["verdict"] = "allowed-by-rule"
        disabled = sorted({src["category"] for src in res["sources"]
                           if src["type"] in ("list", "builtin") and not src["enabled"]})
        if disabled and res["verdict"] in ("allowed", "allowed-by-rule"):
            res["notes"].append("listed in a switched-off category: " + ", ".join(disabled))
        return res


UPDATE_POLL_SECONDS = 60                 # how soon an overdue update is noticed after the laptop wakes


def _update_loop(matcher, sched, stop):
    while not stop.wait(UPDATE_POLL_SECONDS):
        if not sched.due():
            continue
        try:
            res = download_sources(matcher.cfg)
            if getattr(res, "busy", False):               # the run that is already going reloads at its end
                continue
            sched.done(res[1] == 0)
            matcher.reload()
        except Exception:  # noqa: BLE001
            sched.done(False)
            log.exception("auto-update failed")


def start_auto_update(matcher, hours):
    """Refresh the lists every `hours`. The first round counts from now: the start-up code has just downloaded them."""
    if not hours:
        return
    sched = UpdateSchedule(hours, last_ok=time.time())
    threading.Thread(target=_update_loop, args=(matcher, sched, threading.Event()), daemon=True, name="list-updater").start()


def main():
    """Download the lists and print a summary. Exit status 1 when sources are configured but none could be
    downloaded (setup scripts rely on it), else 0."""
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    ok, fail = download_sources()
    m = Matcher()
    print("downloads ok=%d failed=%d; %d domains blocked: %s" % (ok, fail, len(m.block), m.counts))
    return 1 if fail and not ok else 0


if __name__ == "__main__":
    sys.exit(main())
