"""Imported first by every test module: keeps the suite away from the developer's real data, logs and lists.

NETBLOCK_HOME (config.json, data/, logs/, .env) is pointed at a fresh temp folder when the caller has not set it, so no
test and no subprocess server (dns_server, mitmdump) can read or write the developer's real data/ or logs/ - and the suite
behaves the same in a clean checkout and on a machine with downloaded lists (it never sees those lists).

netblock keeps allowlist.txt, custom_blocklist.txt, rewrites.txt and custom_filters.txt in data/user. Pointing
NETBLOCK_USER_DIR at a throw-away folder for the whole test run means (a) no test, in-process or in a subprocess
that inherits the environment, can read, migrate or overwrite the real files, and (b) the migration code, which
only runs for the default location, can never move the user's real files during a test run.
Must run BEFORE netblock.config is imported (the paths are computed at import time)."""
import atexit
import os
import shutil
import tempfile

if not os.environ.get("NETBLOCK_HOME", "").strip():
    _home = tempfile.mkdtemp(prefix="nb-home-")
    os.environ["NETBLOCK_HOME"] = _home
    atexit.register(shutil.rmtree, _home, True)

if "NETBLOCK_USER_DIR" not in os.environ:
    _dir = tempfile.mkdtemp(prefix="nb-user-")
    os.environ["NETBLOCK_USER_DIR"] = _dir
    atexit.register(shutil.rmtree, _dir, True)

if "NETBLOCK_STATUS_FILE" not in os.environ:       # data/run/status.json: written by the dashboard / DNS server start-up
    _st = tempfile.mkdtemp(prefix="nb-status-")
    os.environ["NETBLOCK_STATUS_FILE"] = os.path.join(_st, "status.json")
    atexit.register(shutil.rmtree, _st, True)


def drop_mitm_log_handlers():
    """mitmproxy's `taddons.context()` installs a log handler on the ROOT logger that stays bound to its (now closed)
    event loop; any later INFO/WARNING/ERROR record from netblock then raises 'Event loop is closed' inside an unrelated
    test. Test modules that use taddons call this from tearDownModule."""
    import logging
    root = logging.getLogger()
    for h in list(root.handlers):
        if type(h).__module__.startswith("mitmproxy"):
            root.removeHandler(h)

if "NETBLOCK_LOCK_DIR" not in os.environ:       # the machine-wide DNS instance lock must never land in the real %ProgramData%
    _lock_dir = tempfile.mkdtemp(prefix="nb-lock-")
    os.environ["NETBLOCK_LOCK_DIR"] = _lock_dir
    atexit.register(shutil.rmtree, _lock_dir, True)
