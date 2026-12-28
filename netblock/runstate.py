"""Run status shared between the DNS server, the dashboard and `netblock status` (data/run/status.json).

    {"pid": 1234, "started": 1767225600,
     "dns":       {"ok": true,  "error": "", "listen": ["0.0.0.0"], "port": 53},
     "dashboard": {"ok": false, "error": "port 3000 is in use by ...", "port": 3000}}

The dashboard is a separate thread inside the DNS process: when it cannot start (port taken, refused config) DNS keeps
working and nothing visible tells you the page is dead - this file is where that is recorded, so the health check
can say so. Writes are atomic and serialised; reading never raises. Override the location with NETBLOCK_STATUS_FILE
(tests and unusual layouts)."""
import json
import os
import pathlib
import threading
import time

from . import fsutil
from .config import CODE_ROOT, DATA_DIR

_lock = threading.Lock()
_started = int(time.time())


def wrapper_owner():
    """Only the normal Windows launcher marks its child. Direct and side instances stay unmanaged."""
    value = os.environ.get("NETBLOCK_WRAPPER_PID", "")
    if not (value.isascii() and value.isdecimal() and len(value) <= 10 and int(value) > 0):
        return None
    return {"pid": int(value), "root": str(CODE_ROOT)}


def status_file():
    return pathlib.Path(os.environ.get("NETBLOCK_STATUS_FILE") or DATA_DIR / "run" / "status.json")


def read(path=None):
    """The status dict, {} when missing or unreadable."""
    try:
        d = json.loads(pathlib.Path(path or status_file()).read_text(encoding="utf-8-sig"))
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def update(section, path=None, **fields):
    """Merge `fields` into status[section] (and stamp pid / started once). Returns True when written; never raises."""
    p = pathlib.Path(path or status_file())
    try:
        with _lock:
            cur = read(p)
            if cur.get("pid") != os.getpid():
                cur = {}
            cur.setdefault("started", _started)
            cur["wrapper"] = wrapper_owner()
            cur["pid"] = os.getpid()
            sec = cur.get(section) if isinstance(cur.get(section), dict) else {}
            sec.update(fields)
            sec["updated"] = int(time.time())
            cur[section] = sec
            fsutil.atomic_write_text(p, json.dumps(cur, indent=1, sort_keys=True))
        return True
    except (OSError, ValueError, TypeError):
        return False


def reset(path=None):
    """Forget the previous run (called when the server starts) so a stale 'dashboard ok' never survives a restart."""
    try:
        pathlib.Path(path or status_file()).unlink()
    except OSError:
        pass
