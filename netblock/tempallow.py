"""Temporary allow-list ("this site is broken, let it through for a while").

One tiny JSON file shared by the DNS server, the proxy and the dashboard:
    {"example.com": 1767225600.0, ...}      domain -> expiry (epoch seconds)

The dashboard writes it, the DNS matcher and the proxy only read it. Reads are cached by (mtime, size)
and re-checked at most every 2 s, so it is cheap on the per-query / per-request hot paths. Expired
entries are ignored immediately and pruned the next time something is written.

Failure handling (a transient Windows sharing violation or a half-written file must never cost the user
their other entries, nor silently switch the whole list off):
  * the READ path never raises; a read that FAILS is not cached - the previous good data stays in force and the
    read is retried at the next check; only a missing file or unparsable JSON counts as "empty";
  * the WRITE path re-reads the file with fsutil.read_text semantics (a real read error propagates as OSError
    instead of being mistaken for an empty list); a corrupt file is moved aside to *.corrupt first.
"""
import json
import os
import threading
import time

from . import config, fsutil

MAX_ENTRIES = 200
MAX_MINUTES = 24 * 60
BAD_CHARS = " /" + chr(92) + ":@"
_CHECK_EVERY = 2.0

_lock = threading.Lock()
_cache = {"sig": None, "data": {}, "checked": 0.0, "path": None}


def temp_allow_file():
    """Path of the shared file (honours NETBLOCK_USER_DIR / NETBLOCK_HOME)."""
    return config.USER_DIR / "temp_allow.json"


def allow_refusal(domain):
    """Why `domain` must NOT be allowed (temporarily or for good), or None.

    Allowing a TLD / public suffix ("com", "co.uk") would unblock a whole sector, and the OS-critical names are
    never blocked in the first place (so allowing them is meaningless and usually a mistake)."""
    from . import safety                       # lazy: keeps this module importable from the proxy cheaply
    d = (domain or "").lower().strip(".")
    why = safety.user_entry_unsafe_reason(d)
    if why:
        return "refused (%s): too broad to allow" % why
    if safety.unsafe_reason_os(d):
        return "refused (protected): operating-system / certificate names are never blocked, nothing to allow"
    return None


def _parse(text):
    raw = json.loads(text.lstrip("﻿") or "{}")
    if not isinstance(raw, dict):
        raise ValueError("not an object")
    return {str(k).lower().strip("."): float(v) for k, v in raw.items() if isinstance(v, (int, float)) and not isinstance(v, bool)}


def _read_strict(path, tries=5):
    """{domain: expiry}. Missing file -> {}; unparsable content -> ValueError; any other read error -> OSError.
    The hot read path passes tries=1: it must never sleep-and-retry while holding the cache lock."""
    return _parse(fsutil.read_text(path, default="{}", tries=tries))


def active(now=None, path=None):
    """{domain: expiry} of entries that have not expired. Cached; never raises."""
    now = time.time() if now is None else now
    path = path or temp_allow_file()
    mono = time.monotonic()
    with _lock:
        if _cache["path"] == str(path) and mono - _cache["checked"] < _CHECK_EVERY:
            data = _cache["data"]
        else:
            stat_err = False
            try:
                st = path.stat()
                sig = (st.st_mtime_ns, st.st_size)
            except FileNotFoundError:
                sig = None
            except OSError:
                sig, stat_err = None, True
            same = _cache["path"] == str(path)
            if stat_err:
                if not same:
                    _cache.update(sig=None, data={}, path=str(path))
            elif sig is None:
                _cache.update(sig=None, data={}, path=str(path))
            elif not same or sig != _cache["sig"]:
                try:
                    data = _read_strict(path, tries=1)
                except ValueError:
                    data = {}                                  # corrupt: deterministic, so cache it
                except OSError:
                    data = None                                # transient: keep what we had, retry next check
                if data is not None:
                    _cache.update(sig=sig, data=data, path=str(path))
                elif not same:
                    _cache.update(sig=None, data={}, path=str(path))
            _cache["checked"] = mono
            data = _cache["data"]
    return {d: e for d, e in data.items() if e > now}


def is_allowed(host, now=None, path=None):
    """True if `host` or one of its parent domains is temporarily allowed."""
    host = (host or "").lower().strip(".")
    if not host:
        return False
    cur = active(now, path)
    if not cur:
        return False
    labels = host.split(".")
    return any(".".join(labels[i:]) in cur for i in range(len(labels)))


def _load_for_write(path, now):
    """Current live entries for a read-modify-write. A read ERROR propagates (never treated as 'empty')."""
    try:
        return {k: v for k, v in _read_strict(path).items() if v > now}
    except ValueError:
        try:                                                   # corrupt: keep it for inspection, start fresh
            os.replace(str(path), str(path) + ".corrupt")
        except OSError:
            pass
        return {}


def add(domain, minutes=15, path=None, now=None):
    """Allow `domain` (and subdomains) for `minutes` (1..1440). Returns the expiry epoch.
    Raises ValueError for an invalid / too-broad / protected domain or a non-numeric duration."""
    d = (domain or "").lower().strip(".")
    if not d or "." not in d or any(c in d for c in BAD_CHARS):
        raise ValueError("invalid domain")
    why = allow_refusal(d)
    if why:
        raise ValueError(why)
    try:
        minutes = max(1, min(MAX_MINUTES, int(minutes)))
    except (TypeError, ValueError, OverflowError):
        raise ValueError("'minutes' must be a number (1-%d)" % MAX_MINUTES) from None
    now = time.time() if now is None else now
    path = path or temp_allow_file()
    expiry = now + minutes * 60
    with fsutil.file_lock(path):
        cur = _load_for_write(path, now)
        cur[d] = expiry
        if len(cur) > MAX_ENTRIES:
            for k in sorted(cur, key=cur.get)[:len(cur) - MAX_ENTRIES]:
                del cur[k]
        path.parent.mkdir(parents=True, exist_ok=True)
        fsutil.atomic_write_text(path, json.dumps(cur, indent=1, sort_keys=True))
    invalidate()
    return expiry


def remove(domain, path=None, now=None):
    """Drop an entry early. Returns True if it existed."""
    d = (domain or "").lower().strip(".")
    now = time.time() if now is None else now
    path = path or temp_allow_file()
    with fsutil.file_lock(path):
        cur = _load_for_write(path, now)
        had = d in cur
        cur.pop(d, None)
        if path.exists() or cur:
            fsutil.atomic_write_text(path, json.dumps(cur, indent=1, sort_keys=True))
    invalidate()
    return had


def invalidate():
    """Forget the cache (tests / after a write in this process)."""
    with _lock:
        _cache.update(sig=None, data={}, checked=0.0, path=None)
