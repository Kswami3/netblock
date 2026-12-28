"""Hardened list downloader (used for both DNS lists and proxy filter lists).

  * HTTPS only - also refuses redirects that downgrade to http
  * size cap, HTML-instead-of-list detection, minimum-entries check
  * "shrink guard": refuses an update that lost most of its entries (truncated / poisoned download)
  * conditional requests (ETag / Last-Modified) and a SHA-256 manifest in data/manifest.json
A rejected or failed download always leaves the previous good copy in place.
"""
import hashlib
import json
import logging
import os
import pathlib
import tempfile
import threading
import time
import urllib.error
import urllib.request

from . import fsutil
from .config import DATA_DIR

log = logging.getLogger("netblock.fetch")
MANIFEST = DATA_DIR / "manifest.json"
_lock = threading.Lock()


class _HttpsOnlyRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not newurl.lower().startswith("https://"):
            raise urllib.error.URLError("refusing redirect to non-https URL")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_opener = urllib.request.build_opener(_HttpsOnlyRedirect)


def load_manifest():
    try:
        return json.loads(MANIFEST.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def _save_manifest(m):
    fsutil.atomic_write_text(MANIFEST, json.dumps(m, indent=1, sort_keys=True))


def update_manifest(url, mutate):
    """Locked (cross-process) read-modify-write of one manifest entry, so the DNS server and the proxy -
    which both download lists - can never lose each other's updates. `mutate(entry_or_None)` returns the
    new entry dict, or None to leave the manifest alone."""
    with _lock, fsutil.file_lock(MANIFEST):
        manifest = load_manifest()
        new = mutate(manifest.get(url))
        if new is not None:
            manifest[url] = new
            _save_manifest(manifest)
        return new


def configured_urls(cfg):
    """Every list URL the configuration knows (DNS categories - enabled or not - proxy filter lists, engine
    resources), or None when `cfg` is not a full configuration (then nothing must be pruned)."""
    if not isinstance(cfg, dict) or not isinstance(cfg.get("categories"), dict)             or not isinstance((cfg.get("filters") or {}).get("lists"), dict):
        return None
    urls = {u for c in cfg["categories"].values() for u in (c.get("sources") or ())}
    urls.update(c.get("url") for c in cfg["filters"]["lists"].values() if c.get("url"))
    if cfg["filters"].get("resources_url"):
        urls.add(cfg["filters"]["resources_url"])
    return urls


def prune_manifest(keep):
    """Drop manifest entries whose URL is not in `keep` (a list that was removed from the configuration would show
    stale / rejected warnings forever). `keep=None` or an empty set prunes nothing. Returns the number removed."""
    if not keep:
        return 0
    with _lock, fsutil.file_lock(MANIFEST):
        manifest = load_manifest()
        gone = [u for u in manifest if u not in keep]
        if gone:
            for u in gone:
                del manifest[u]
            _save_manifest(manifest)
        return len(gone)


def _touch_checked(url):
    """Record that `url` was checked just now (content unchanged); `fetched` stays the last real change.
    A list that is served again unchanged is healthy again: the rejection counter starts over."""
    def mutate(e):
        if not e:
            return None
        e = dict(e, checked=int(time.time()))
        for k in ("rejected_count", "rejected_reason", "rejected_at"):
            e.pop(k, None)
        return e
    update_manifest(url, mutate)


def _read_some(r, n):
    """Up to `n` bytes, returning as soon as ANY data is available (read1). A plain read(n) blocks until n bytes or EOF,
    which would let a server that drips a byte at a time defeat the transfer deadline."""
    fn = getattr(r, "read1", None)
    return fn(n) if callable(fn) else r.read(n)


def _incomplete(r, got):
    """Why the body is short ("incomplete download: N of M bytes"), or None. A server that drops the connection early
    makes read1() return b"" without any error, so the announced Content-Length is compared with what arrived (only
    when no content-encoding sits between them)."""
    h = r.headers
    enc = (h.get("Content-Encoding") or "").strip().lower()
    cl = (h.get("Content-Length") or "").strip()
    if cl.isdigit() and enc in ("", "identity") and int(cl) != got:
        return "incomplete download: %d of %s bytes" % (got, cl)
    return None


def download_bytes(url, max_mb=64, timeout=90, total_timeout=120):
    """Plain hardened download of one https URL into memory: https only (also across redirects), size cap,
    never an HTML error page. Returns the raw bytes; raises ValueError / OSError on any problem. Used for
    data that is not a block list (e.g. the popularity ranking), so there is no shrink / entry-count logic.
    `timeout` bounds each socket operation, `total_timeout` the WHOLE transfer (a server that drips a byte
    every few seconds would otherwise hold the download lock for hours)."""
    if not str(url).lower().startswith("https://"):
        raise ValueError("not https")
    from . import __version__
    req = urllib.request.Request(url, headers={"User-Agent": "netblock/%s" % __version__, "Accept-Encoding": "identity"})
    cap = int(max_mb) * 1024 * 1024
    deadline = time.monotonic() + float(total_timeout)
    with _opener.open(req, timeout=timeout) as r:
        chunks, got = [], 0
        while got <= cap:
            chunk = _read_some(r, min(65536, cap + 1 - got))
            if not chunk:
                break
            chunks.append(chunk)
            got += len(chunk)
            if time.monotonic() > deadline:
                raise TimeoutError("download took longer than %d s" % int(total_timeout))
        data = b"".join(chunks)
        ctype = (r.headers.get("Content-Type") or "").lower()
        short = _incomplete(r, got) if got <= cap else None
    if len(data) > cap:
        raise ValueError("larger than %d MB" % max_mb)
    if short:
        raise ValueError(short)
    if "text/html" in ctype or data[:2048].lower().lstrip().startswith((b"<!doctype html", b"<html")):
        raise ValueError("looks like an HTML page, not data")
    return data


SHRINK_FLOOR = 100                 # lists with fewer entries than this are not size-checked at all
REJECT_WARN_AFTER = 3              # consecutive shrink rejections before the user is told (never auto-accepted)


def _note_rejection(url, name, reason):
    """Count a shrink rejection in the manifest. A list that is REALLY restructured keeps being rejected forever
    (we never auto-accept a smaller list); this counter is how that gets surfaced instead of a silent freeze."""
    now = int(time.time())

    def mutate(e):
        e = dict(e or {"name": name})
        e["rejected_count"] = int(e.get("rejected_count", 0)) + 1
        e["rejected_reason"] = reason
        e["rejected_at"] = now
        return e
    try:
        update_manifest(url, mutate)
    except OSError:
        pass


def rejected_lists(manifest=None, threshold=REJECT_WARN_AFTER):
    """[(url, name, count, reason)] of lists whose updates were rejected at least `threshold` times in a row."""
    m = load_manifest() if manifest is None else manifest
    out = []
    for url, e in (m.items() if isinstance(m, dict) else ()):
        try:
            n = int(e.get("rejected_count", 0))
        except (AttributeError, TypeError, ValueError):
            continue
        if n >= threshold:
            out.append((url, str(e.get("name", "")), n, str(e.get("rejected_reason", ""))))
    return out


def count_filter_lines(text):
    """Entries in an Adblock-syntax list: every rule line (blank, whitespace-only and comment lines do not count)."""
    return sum(1 for ln in text.splitlines() if ln.strip() and ln.lstrip()[0] not in "![")


def fetch(name, url, dest, count_entries, safety=None, min_entries=None):
    """Download `url` to `dest` if it passes all checks. Returns (status, detail).

    status: "updated" | "unchanged" | "rejected" | "error"
    """
    s = {"max_list_mb": 64, "min_entries": 50, "shrink_ratio": 0.5, "allow_http": False,
         "download_timeout_s": 120}
    s.update(safety or {})
    if min_entries is not None:
        s["min_entries"] = min_entries
    if not url.lower().startswith("https://") and not (s["allow_http"] and url.lower().startswith("http://")):
        return "rejected", "not https"

    with _lock:
        manifest = load_manifest()
    from . import __version__
    prev = manifest.get(url, {})
    headers = {"User-Agent": "netblock/%s" % __version__, "Accept-Encoding": "identity"}
    if dest.exists():
        if prev.get("etag"):
            headers["If-None-Match"] = prev["etag"]
        if prev.get("last_modified"):
            headers["If-Modified-Since"] = prev["last_modified"]
    try:
        total = max(1.0, float(s.get("download_timeout_s") or 120))
        deadline = time.monotonic() + total
        with _opener.open(urllib.request.Request(url, headers=headers), timeout=min(90.0, total)) as r:
            cap = int(s["max_list_mb"]) * 1024 * 1024
            chunks, got = [], 0
            while got <= cap:                    # chunked, so the WHOLE transfer has a deadline (slow-drip servers)
                chunk = _read_some(r, min(65536, cap + 1 - got))
                if not chunk:
                    break
                chunks.append(chunk)
                got += len(chunk)
                if time.monotonic() > deadline:
                    return "error", "download took longer than %d s" % int(total)
            data = b"".join(chunks)
            ctype = (r.headers.get("Content-Type") or "").lower()
            etag, lastmod = r.headers.get("ETag"), r.headers.get("Last-Modified")
            short = _incomplete(r, got) if got <= cap else None
    except urllib.error.HTTPError as e:
        e.close()   # the response body is unused, including for a conditional 304
        if e.code == 304 and dest.exists():
            _touch_checked(url)
            return "unchanged", "304"
        return "error", "HTTP %d" % e.code
    except Exception as e:  # noqa: BLE001
        return "error", str(e)[:120]

    if len(data) > cap:
        return "rejected", "larger than %d MB" % s["max_list_mb"]
    if short:
        return "rejected", short                 # never stored, and no ETag / Last-Modified is remembered for it
    text = data.decode("utf-8", errors="ignore")
    head = text[:2048].lower()
    if "text/html" in ctype or "<html" in head or "<!doctype html" in head:
        return "rejected", "looks like an HTML page, not a list"
    entries = count_entries(text)
    if entries < s["min_entries"]:
        return "rejected", "only %d entries" % entries
    old_entries = prev.get("entries", 0)
    if dest.exists() and old_entries >= SHRINK_FLOOR and entries < old_entries * s["shrink_ratio"]:
        why = "shrank from %d to %d entries" % (old_entries, entries)
        _note_rejection(url, name, why)
        return "rejected", why

    sha = hashlib.sha256(data).hexdigest()
    if dest.exists() and prev.get("sha256") == sha:
        _touch_checked(url)
        return "unchanged", "identical content"
    dest.parent.mkdir(parents=True, exist_ok=True)
    # A unique temp file per call (two downloads of the same list - startup loader, dashboard click, auto
    # updater - must never share one), then a replace that retries while a reader (a list reload, the proxy)
    # holds the destination open on Windows. A failure here is reported, never raised: it must not abort the
    # rest of an update run.
    tmp = None
    try:
        fd, tmp_name = tempfile.mkstemp(prefix=dest.name + ".", suffix=".tmp", dir=str(dest.parent))
        tmp = pathlib.Path(tmp_name)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        fsutil.replace_file(tmp, dest)
        tmp = None
    except OSError as e:
        return "error", "could not store the list: %s" % str(e)[:100]
    finally:
        if tmp is not None:
            try:
                tmp.unlink()
            except OSError:
                pass
    now = int(time.time())
    update_manifest(url, lambda _old: {"name": name, "sha256": sha, "bytes": len(data), "entries": entries,
                                       "etag": etag, "last_modified": lastmod, "fetched": now, "checked": now})
    return "updated", "%d entries, %d KB" % (entries, len(data) // 1024)
