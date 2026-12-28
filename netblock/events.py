"""Security-event store: a small, bounded, privacy-aware log of things worth a human's attention
(malware/phishing hits, DoH bypass attempts, look-alike or generated domains, DNS tunnelling, new
devices). Ordinary ad/tracker blocks are NOT events - see ``EventHooks``.

Storage is a JSON-lines file: one line per event (re-appended with a new ``count`` when an identical
event is coalesced; the last line for an ``id`` wins). The file is compacted with an atomic rewrite
when it grows past twice ``max_events`` and on load. A corrupt line is skipped, never fatal. With
``path=None`` the store is memory-only. Thread-safe; no import-time side effects.
"""
import hashlib
import json
import logging
import os
import re
import threading
import time
from dataclasses import asdict, dataclass

log = logging.getLogger("netblock.events")

SEVERITIES = ("info", "low", "medium", "high", "critical")
_RANK = {s: i for i, s in enumerate(SEVERITIES)}

# category / kind -> severity. Unknown names are "info".
_SEVERITY = {
    "threats": "high", "threat": "high", "malware": "high", "phishing": "high",
    "lookalike": "high", "tunnel": "high", "mixed_script": "medium",
    "typosquat": "medium", "dga": "medium", "schedule_bypass": "medium", "broken_site": "info",
    "doh_bypass": "low", "cname_cloak": "low", "nrd": "low",
    "newdevice": "info", "new_device": "info",
}
# kinds produced by the resolver hooks
KNOWN_KINDS = frozenset(("threat", "doh_bypass", "lookalike", "mixed_script", "typosquat", "dga", "tunnel",
                         "cname_cloak", "nrd", "newdevice"))
# blocked-list categories that become events (everything else, e.g. "ads", is just counted elsewhere)
BLOCK_CATEGORY_KINDS = {"threats": "threat", "doh_bypass": "doh_bypass", "nrd": "nrd"}
COALESCE_SECONDS = 60
EXPIRE_EVERY_SECONDS = 60          # retention is enforced at runtime, at most this often
FSYNC_EVERY_SECONDS = 1.0          # coalesced hits are flushed at once but fsynced at most this often
COALESCE_PERSIST_SECONDS = 5.0     # a merged event's new count is appended at most this often (after the early ones)


def severity_for(category):
    """Severity string for a blocked category or detection kind (``"info"`` when unknown)."""
    return _SEVERITY.get(str(category or "").lower(), "info")


def _norm_severity(sev):
    sev = str(sev or "info").lower()
    return sev if sev in _RANK else "info"


@dataclass
class Event:
    """One security event. ``count`` > 1 means identical events were merged; ``last`` is the latest time."""
    id: int
    ts: float
    kind: str
    severity: str
    client: str
    domain: str
    category: str
    detail: str
    count: int = 1
    last: float = 0.0


_INVISIBLE = frozenset("­؜᠎​‌‍‎‏  ⁠﻿"
                       + "".join(chr(c) for c in (*range(0x202A, 0x202F), *range(0x2066, 0x206A))))


def _clean(text, limit):
    """Attacker-influenced text: strip control, bidi-override / isolate and zero-width characters; cap the length."""
    return "".join(c for c in str(text) if c >= " " and c != "\x7f" and c not in _INVISIBLE)[:limit]


# anything that looks like a host name / IP / punycode label: removed from free text when domains are not stored
_DOMAIN_TOKEN = re.compile(r"(?:xn--[a-z0-9-]+|[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?(?:\.[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?)+)",
                           re.I)


def _hash_domain(domain, salt=b""):
    """Salted, truncated hash used instead of a domain when ``store_domains`` is off (groups identical names, but
    cannot be reversed with a dictionary of popular domains without the per-install salt)."""
    h = hashlib.sha256(bytes(salt) + str(domain).lower().encode("utf-8", "replace")).hexdigest()
    return "h:" + h[:16]


def scrub_domains(text):
    """``text`` with every domain-like token replaced by ``<domain>`` (privacy mode)."""
    return _DOMAIN_TOKEN.sub("<domain>", str(text))


class EventStore:
    """Bounded, thread-safe event log. ``now`` (a callable returning epoch seconds) is injectable."""

    def __init__(self, path=None, max_events=5000, keep_days=30, store_domains=True, now=time.time):
        self.path = path
        self.max_events, self.keep_days, self.store_domains = int(max_events), float(keep_days), store_domains is True
        self._now = now
        self._lock = threading.RLock()
        self._events = []                    # oldest first
        self._by_id = {}
        self._recent_key = {}                # (kind, client, domain) -> Event
        self._next_id = 1
        self._lines = 0
        self._last_expire = float("-inf")    # (self._now() units) of the last retention sweep
        self._last_sync = 0.0                # monotonic time of the last fsync
        self._persisted = {}                 # event id -> (monotonic time, count) of its latest appended state
        self._broken = False                 # a failed append may have left a partial line: start the next one fresh
        self._salt = self._load_salt() if not self.store_domains else b""
        if self.path is not None:
            self._load()

    def stored_forms(self, name):
        """How `name` and each of its parent domains (two labels or more) appear in an event's ``domain`` field: the
        name itself, or its salted hash in privacy mode. Lets a caller match events without knowing the mode."""
        labels = str(name).lower().strip(".").split(".")
        names = [".".join(labels[i:]) for i in range(max(1, len(labels) - 1))]
        return {_hash_domain(n, self._salt) if not self.store_domains else n for n in names}

    def _load_salt(self):
        """Per-install random salt for domain hashes (stored beside the events file; memory-only if it cannot be)."""
        salt_path = "%s.salt" % self.path if self.path is not None else None
        if salt_path:
            try:
                with open(salt_path, "r", encoding="ascii") as f:
                    value = f.read().strip()
                if len(value) >= 16:
                    return bytes.fromhex(value)
            except (OSError, ValueError):
                pass
        salt = os.urandom(16)
        if salt_path:
            try:
                from . import fsutil
                os.makedirs(os.path.dirname(os.path.abspath(salt_path)), exist_ok=True)
                fsutil.atomic_write_text(salt_path, salt.hex())
            except OSError as e:
                log.debug("event salt not persisted: %s", e)
        return salt

    # ---- persistence ----------------------------------------------------------------------
    def _load(self):
        try:
            with open(self.path, "r", encoding="utf-8", errors="replace") as f:
                content = f.read()
            raw = content.splitlines()
        except (OSError, ValueError):
            return
        torn = bool(content) and not content.endswith("\n")        # a crash left an unterminated last line
        by_id = {}
        for line in raw:
            try:
                d = json.loads(line)
                ev = Event(id=int(d["id"]), ts=float(d["ts"]), kind=str(d["kind"]),
                           severity=_norm_severity(d.get("severity")), client=str(d.get("client", "")),
                           domain=str(d.get("domain", "")), category=str(d.get("category", "")),
                           detail=str(d.get("detail", "")), count=max(1, int(d.get("count", 1))),
                           last=float(d.get("last", d["ts"])))
            except (ValueError, KeyError, TypeError, AttributeError):
                continue                      # corrupt line: skip
            by_id[ev.id] = ev
        self._events = sorted(by_id.values(), key=lambda e: (e.ts, e.id))
        self._by_id = {e.id: e for e in self._events}
        self._next_id = max(self._by_id, default=0) + 1
        for e in self._events:
            self._recent_key[(e.kind, e.client, e.domain)] = e
        self._lines = len(raw)
        self._last_expire = self._now()
        if self._expire() or len(self._events) > self.max_events or len(raw) != len(self._events) or torn:
            self._trim()
            self._rewrite()

    def _append(self, ev, sync=True):
        """Append one JSON line. New events are fsynced at once; ``sync=False`` (a merged hit) flushes but only
        fsyncs when ``FSYNC_EVERY_SECONDS`` have passed, so a beaconing device is not an fsync per query."""
        if self.path is None:
            return
        try:
            os.makedirs(os.path.dirname(os.path.abspath(self.path)), exist_ok=True)
            with open(self.path, "a", encoding="utf-8") as f:
                line = json.dumps(asdict(ev), separators=(",", ":")) + "\n"
                f.write(("\n" + line) if self._broken else line)      # never glue onto a torn line
                f.flush()
                mono = time.monotonic()
                if sync or mono - self._last_sync >= FSYNC_EVERY_SECONDS:
                    os.fsync(f.fileno())
                    self._last_sync = mono
            self._broken = False
            self._lines += 1
            self._persisted[ev.id] = (time.monotonic(), ev.count)
            if len(self._persisted) > 4 * self.max_events:
                self._persisted = {i: t for i, t in self._persisted.items() if i in self._by_id}
        except (OSError, ValueError) as e:
            self._broken = True
            log.debug("event not persisted: %s", e)
            return
        if self._lines > max(2 * self.max_events, 50):
            self._rewrite()

    def _rewrite(self):
        """Atomically replace the file with exactly the events held in memory."""
        if self.path is None:
            return
        from . import fsutil
        tmp = "%s.%d.%d.tmp" % (self.path, os.getpid(), threading.get_ident())
        try:
            os.makedirs(os.path.dirname(os.path.abspath(self.path)), exist_ok=True)
            with open(tmp, "w", encoding="utf-8") as f:
                for ev in self._events:
                    f.write(json.dumps(asdict(ev), separators=(",", ":")) + "\n")
                f.flush()
                os.fsync(f.fileno())
            fsutil.replace_file(tmp, self.path)
            self._lines = len(self._events)
            self._broken = False
        except (OSError, ValueError) as e:
            log.debug("event file not rewritten: %s", e)
            try:
                os.unlink(tmp)
            except (OSError, ValueError):
                pass

    def _expire(self):
        """Drop events older than ``keep_days``; True if anything was removed."""
        cutoff = self._now() - self.keep_days * 86400
        keep = [e for e in self._events if e.last >= cutoff]
        if len(keep) == len(self._events):
            return False
        self._events = keep
        self._by_id = {e.id: e for e in keep}
        self._recent_key = {k: e for k, e in self._recent_key.items() if e.id in self._by_id}
        return True

    def _maybe_expire(self):
        """Enforce ``keep_days`` while running (not only at load), at most every ``EXPIRE_EVERY_SECONDS``."""
        now = self._now()
        if now - self._last_expire < EXPIRE_EVERY_SECONDS:
            return
        self._last_expire = now
        if self._expire():
            self._rewrite()

    def _trim(self):
        extra = len(self._events) - self.max_events
        if extra > 0:
            for e in self._events[:extra]:
                self._by_id.pop(e.id, None)
            self._events = self._events[extra:]
            self._recent_key = {k: e for k, e in self._recent_key.items() if e.id in self._by_id}

    # ---- API -------------------------------------------------------------------------------
    def add(self, kind, client="", domain="", category="", detail="", severity=None, ts=None):
        """Record an event and return it. An identical (kind, client, domain) event within
        ``COALESCE_SECONDS`` of the previous one only raises that event's ``count``."""
        now = self._now() if ts is None else float(ts)
        kind, client = _clean(kind, 40), _clean(client, 64)
        domain = str(domain).lower().strip(".")
        if self.store_domains:
            domain = _clean(domain, 253)
            detail = _clean(detail, 300)
        else:                                  # privacy mode: no domain anywhere, not even inside the free text
            domain = _clean(_hash_domain(domain, self._salt) if domain else "", 253)
            detail = _clean(scrub_domains(_clean(detail, 600)), 300)
        category = _clean(category, 40)
        sev = _norm_severity(severity if severity is not None else severity_for(kind or category))
        key = (kind, client, domain)
        with self._lock:
            self._maybe_expire()
            prev = self._recent_key.get(key)
            if prev is not None and prev.id in self._by_id and 0 <= now - prev.last < COALESCE_SECONDS:
                prev.count += 1
                prev.last = now
                if _RANK[sev] > _RANK[prev.severity]:
                    prev.severity = sev
                early = prev.count <= 3 or prev.count & (prev.count - 1) == 0       # 2, 3, 4, 8, 16, 32 ...
                if early or time.monotonic() - self._persisted.get(prev.id, (0.0, 0))[0] >= COALESCE_PERSIST_SECONDS:
                    self._append(prev, sync=False)           # not on every hit: a beacon is not 86k appends a day
                return prev
            ev = Event(id=self._next_id, ts=now, kind=kind, severity=sev, client=client, domain=domain,
                       category=category, detail=detail, count=1, last=now)
            self._next_id += 1
            self._events.append(ev)
            self._by_id[ev.id] = ev
            self._recent_key[key] = ev
            if len(self._events) > self.max_events:
                self._trim()
            self._append(ev)
            return ev

    def recent(self, limit=100, kind=None, min_severity=None, since=None, client=None):
        """Newest-first list of event dicts, optionally filtered."""
        floor = _RANK.get(str(min_severity).lower(), 0) if min_severity else 0
        with self._lock:
            self._maybe_expire()
            items = [e for e in reversed(self._events)
                     if (kind is None or e.kind == kind) and _RANK[e.severity] >= floor
                     and (since is None or e.last >= since) and (client is None or e.client == client)]
            return [asdict(e) for e in items[:max(0, int(limit))]]

    def summary(self, since=None):
        """``{"events", "total", "by_kind", "by_severity", "by_client"}``; counts are weighted by ``count``."""
        by_kind, by_sev, by_client, n, total = {}, {s: 0 for s in SEVERITIES}, {}, 0, 0
        with self._lock:
            self._maybe_expire()
            for e in self._events:
                if since is not None and e.last < since:
                    continue
                n += 1
                total += e.count
                by_kind[e.kind] = by_kind.get(e.kind, 0) + e.count
                by_sev[e.severity] += e.count
                if e.client:
                    by_client[e.client] = by_client.get(e.client, 0) + e.count
        return {"events": n, "total": total, "by_kind": by_kind, "by_severity": by_sev, "by_client": by_client}

    def flush(self):
        """Write the latest count of every merged event that the throttle has not appended yet."""
        with self._lock:
            for ev in self._events:
                if ev.count > self._persisted.get(ev.id, (0.0, 0))[1] and ev.count > 1:
                    self._append(ev, sync=False)

    def clear(self):
        """Delete every event (memory and file)."""
        with self._lock:
            self._events, self._by_id, self._recent_key = [], {}, {}
            self._rewrite()

    def __len__(self):
        with self._lock:
            return len(self._events)


class EventHooks:
    """Glue for the resolver: decides which blocks/detections deserve an event.

    ``on_blocked`` is cheap enough to call for every blocked query: ordinary categories (ads,
    trackers ...) return ``None`` immediately. ``on_detect`` takes a kind from ``detect.py``
    (``lookalike`` | ``mixed_script`` | ``typosquat`` | ``dga`` | ``tunnel`` | ...)."""

    def __init__(self, store, block_kinds=None, enabled=True):
        self.store, self.enabled = store, enabled
        self.block_kinds = dict(BLOCK_CATEGORY_KINDS if block_kinds is None else block_kinds)

    def on_blocked(self, client, name, category):
        """Event for a block in a notable category (threats, doh_bypass, ...), else ``None``."""
        kind = self.block_kinds.get(category)
        if not self.enabled or kind is None:
            return None
        return self.store.add(kind, client, name, category, "blocked: %s list" % category)

    def on_detect(self, kind, client, name, reason, severity=None):
        """Event for a heuristic detection; unknown kinds are ignored (returns ``None``). ``severity`` overrides
        the default for the kind (e.g. a tunnel pattern that was only logged, not blocked, is "medium")."""
        if not self.enabled or kind not in KNOWN_KINDS:
            return None
        return self.store.add(kind, client, name, kind, reason, severity=severity)
