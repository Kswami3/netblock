"""Small file helpers shared by the DNS server, the proxy and the dashboard.

  atomic_write_text(path, text)  - tmp file + os.replace: a crash never leaves a half-written file
  file_lock(path)                - cross-process advisory lock (msvcrt on Windows, fcntl elsewhere) so two
                                   processes doing read-modify-write on the same file cannot lose updates
  edit_lines(path, fn)           - locked, atomic read -> transform -> write of a text file

The lock is *advisory and best effort*: if it cannot be taken within the timeout (or the platform offers
no locking) the caller proceeds unlocked, because a stuck lock must never take DNS down.
"""
import codecs
import contextlib
import logging
import os
import pathlib
import threading
import time

try:                                   # Windows
    import msvcrt
except ImportError:                    # pragma: no cover - POSIX
    msvcrt = None
try:                                   # POSIX
    import fcntl
except ImportError:                    # pragma: no cover - Windows
    fcntl = None

log = logging.getLogger("netblock.fsutil")
_warned_encoding = set()               # paths already reported as "not UTF-8" (one warning per file and run)
_thread_locks = {}
_thread_locks_guard = threading.Lock()


def _thread_lock(key):
    with _thread_locks_guard:
        lk = _thread_locks.get(key)
        if lk is None:
            lk = _thread_locks[key] = threading.RLock()
        return lk


def _replace(src, dst, tries=20):
    """os.replace, retried briefly: on Windows it fails with PermissionError while another process (the
    proxy, a list reload) has the destination open for reading."""
    for i in range(tries):
        try:
            os.replace(src, dst)
            return
        except PermissionError:
            if i == tries - 1:
                raise
            time.sleep(0.05)


replace_file = _replace        # public name: callers that write their own temp file use the same retrying replace


def atomic_write_text(path, text, encoding="utf-8"):
    """Write `text` to `path` atomically (same-directory temp file, then os.replace)."""
    path = pathlib.Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name("%s.%d.%d.tmp" % (path.name, os.getpid(), threading.get_ident()))
    try:
        with open(tmp, "w", encoding=encoding, newline="") as f:
            f.write(text)
            f.flush()
            try:
                os.fsync(f.fileno())
            except OSError:
                pass
        _replace(tmp, path)
    finally:
        try:
            if tmp.exists():
                tmp.unlink()
        except OSError:
            pass


def lock_path(path):
    path = pathlib.Path(path)
    return path.with_name(path.name + ".lock")


_tls = threading.local()               # per-thread: {lock key: [depth, locked]}


@contextlib.contextmanager
def file_lock(path, timeout=10.0):
    """Exclusive lock for `path` (a sibling `<name>.lock` file is used). Re-entrant within a thread: a nested
    use of the same path never contends with the outer one (the OS lock is taken once, by the outermost
    `with`) and reports the outer lock's state."""
    key = str(pathlib.Path(path).resolve())
    held = _tls.__dict__.setdefault("held", {})
    if key in held:                                 # nested use in this thread
        held[key][0] += 1
        try:
            yield held[key][1]
        finally:
            held[key][0] -= 1
        return
    tl = _thread_lock(key)
    with tl:
        fh = None
        locked = False
        try:
            lp = lock_path(path)
            lp.parent.mkdir(parents=True, exist_ok=True)
            fh = open(lp, "a+b")
            deadline = time.monotonic() + timeout
            while True:
                try:
                    if msvcrt is not None:
                        fh.seek(0)
                        msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
                    elif fcntl is not None:
                        fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                    else:
                        break                       # no locking available: thread lock only
                    locked = True
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        break                       # give up quietly: better unlocked than stuck
                    time.sleep(0.02)
        except OSError:
            fh = None                               # cannot even create the lock file: thread lock only
        held[key] = [1, locked]
        try:
            yield locked
        finally:
            held.pop(key, None)
            if fh is not None:
                try:
                    if locked:
                        if msvcrt is not None:
                            fh.seek(0)
                            msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
                        elif fcntl is not None:
                            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
                except OSError:
                    pass
                fh.close()


def _warn_encoding_once(path, what):
    if str(path) not in _warned_encoding:
        _warned_encoding.add(str(path))
        log.warning("%s is %s - read as such (save it as UTF-8 to be safe)", path, what)


def _bomless_utf16(data):
    """'utf-16-le' / 'utf-16-be' when `data` looks like BOM-less UTF-16 of mostly ASCII text (one byte of every pair
    is NUL, the other practically never), else None. A stray NUL in a UTF-8 file, or a zero-filled file, is not it."""
    if len(data) < 2 or len(data) % 2:
        return None
    sample = data[:256]
    even, odd = sample[0::2], sample[1::2]
    n = len(even)
    if odd.count(0) >= 0.8 * n and even.count(0) <= 0.05 * n:
        return "utf-16-le"
    if even.count(0) >= 0.8 * n and odd.count(0) <= 0.05 * n:
        return "utf-16-be"
    return None


def _decode_bom(data):
    """Text for UTF-32 / UTF-16 data that starts with a BOM, else None."""
    if data.startswith((codecs.BOM_UTF32_LE, codecs.BOM_UTF32_BE)):     # before UTF-16: FF FE 00 00 starts with FF FE
        return data.decode("utf-32", errors="replace")
    if data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return data.decode("utf-16", errors="replace")
    return None


def decode_text(data, path=""):
    """Text of a small user file's bytes: UTF-8 (with or without BOM), UTF-16 / UTF-32 (with a BOM, or UTF-16 without
    one when it is unmistakable), otherwise Windows-1252 (ANSI). A non-UTF-8 encoding is warned about once per file.
    Never raises."""
    text = _decode_bom(data)
    if text is not None:
        return text
    enc = _bomless_utf16(data)
    if enc:
        _warn_encoding_once(path, "UTF-16 without a BOM")
        return data.decode(enc, errors="replace")
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        _warn_encoding_once(path, "not UTF-8 (Windows-1252)")
        return data.decode("cp1252", errors="replace")


def decode_list(data):
    """Text of a downloaded filter list: UTF-8, where one bad byte costs that byte only (never the whole list's
    non-ASCII rules); a UTF-16 / UTF-32 BOM is honoured."""
    text = _decode_bom(data)
    if text is not None:
        return text
    return data.decode("utf-8-sig", errors="replace")


def read_list_text(path, default=None, tries=5, delay=0.05):
    """Bytes of a filter list decoded by `decode_list`; `default` (None) when the file does not exist - the caller must
    treat that as "unreadable", not as an empty list. Other OSErrors are retried briefly, then propagate."""
    p = pathlib.Path(path)
    for i in range(max(1, tries)):
        try:
            return decode_list(p.read_bytes())
        except FileNotFoundError:
            return default
        except OSError:
            if i >= tries - 1:
                raise
            time.sleep(delay)


def read_text(path, default="", tries=5, delay=0.05):
    """File contents, or `default` when the file does not exist. Any other OSError (on Windows typically a
    transient sharing violation - antivirus, another process mid-replace) is retried briefly and then
    PROPAGATES: reporting it as "empty file" would let a read-modify-write wipe the user's list."""
    p = pathlib.Path(path)
    for i in range(max(1, tries)):
        try:
            try:
                text = p.read_text(encoding="utf-8-sig")
                if "\x00" not in text[:64]:
                    return text
                return decode_text(p.read_bytes(), p)          # BOM-less UTF-16 reads as UTF-8 full of NULs
            except UnicodeDecodeError:                      # UTF-16 / ANSI file (PowerShell 5.1 `>`, Notepad "Unicode")
                return decode_text(p.read_bytes(), p)
        except FileNotFoundError:
            return default
        except OSError:
            if i >= tries - 1:
                raise
            time.sleep(delay)


def edit_lines(path, fn):
    """Locked read-modify-write of a text file. `fn(lines) -> lines`; returns the new list of lines.
    The file is only rewritten when the result differs. If the file cannot be read (other than "does not
    exist") the OSError propagates and nothing is written."""
    path = pathlib.Path(path)
    with file_lock(path):
        old = read_text(path).splitlines()
        new = list(fn(list(old)))
        if new != old:
            atomic_write_text(path, "\n".join(new) + ("\n" if new else ""))
        return new
