"""Quick health check of a running netblock DNS server.

  python -m netblock.healthcheck [--host 127.0.0.1] [--port 53]
Exit code 0 = healthy, 1 = something is wrong (usable from a scheduled task / monitoring).
"""
import argparse
import socket
import sys

from dnslib import DNSRecord, RCODE

from .config import load_config_or_exit


def probe_host(listen):
    """The address to probe for a service bound to `listen` (a text value or a list): the first concrete address, or
    127.0.0.1 when it listens on every interface (0.0.0.0 / :: / unset) or follows the PC's addresses ("auto") -
    connecting to a wildcard does not work, and 127.0.0.1 is always one of the auto addresses."""
    items = [listen] if isinstance(listen, str) else list(listen or [])
    items = [str(x).strip() for x in items if x is not None]
    if not items or any(x.lower() in ("", "0.0.0.0", "::", "auto") for x in items):
        return "127.0.0.1"
    return items[0]


def can_write_dir(d):
    """os.access(W_OK) AND a real (tiny) write test: on Windows the first one ignores ACLs and read-only volumes."""
    import os
    import tempfile
    try:
        if not os.access(str(d), os.W_OK):
            return False
        with tempfile.TemporaryFile(dir=str(d)):
            pass
        return True
    except OSError:
        return False


def ask(host, port, name):
    try:
        r = DNSRecord.parse(DNSRecord.question(name).send(host, port, timeout=4, ipv6=":" in host))
        return r.header.rcode, [str(x.rdata) for x in r.rr]
    except Exception as e:  # noqa: BLE001
        return None, [str(e)]


FILTER_STALE_HOURS = 72          # proxy filter lists (data/filters/*.txt) older than this -> warning
PROXY_STATS_STALE_S = 600        # data/run/proxy_stats.json is rewritten by the proxy every minute or so
PROXY_STATS_IN_USE_S = 7 * 86400  # an older stats file is a leftover of a proxy nobody runs any more: stay silent


def stats_file():
    """data/run/proxy_stats.json, or $NETBLOCK_STATS_FILE (the same override the proxy and the dashboard honour)."""
    import os
    import pathlib
    from .config import DATA_DIR
    return pathlib.Path(os.environ.get("NETBLOCK_STATS_FILE") or DATA_DIR / "run" / "proxy_stats.json")


def public_network_names(runner=None):
    """Names of connected networks Windows classes as 'Public' (the firewall rules only cover 'Private').
    Windows only; returns [] anywhere else or on any failure - a warning must never break the check."""
    if sys.platform != "win32":
        return []
    import json
    import subprocess
    cmd = ["powershell", "-NoProfile", "-NonInteractive", "-Command",
           "Get-NetConnectionProfile | Where-Object { $_.NetworkCategory -eq 'Public' -and "
           "$_.IPv4Connectivity -ne 'Disconnected' } | Select-Object -ExpandProperty Name | ConvertTo-Json -Compress"]
    try:
        out = (runner or subprocess.run)(cmd, capture_output=True, text=True, timeout=15).stdout.strip()
        if not out:
            return []
        data = json.loads(out)
        return [data] if isinstance(data, str) else [str(x) for x in data]
    except Exception:  # noqa: BLE001
        return []


def filter_list_age_hours(directory=None, now=None):
    """Age in hours of the NEWEST proxy filter list, or None when there are none."""
    import time
    from .config import DATA_DIR
    files = list((directory or DATA_DIR / "filters").glob("*.txt"))
    if not files:
        return None
    return ((now or time.time()) - max(f.stat().st_mtime for f in files)) / 3600


def proxy_stats_age_s(path=None, now=None):
    """Seconds since the proxy last wrote its stats file, or None if the file does not exist."""
    import time
    p = path or stats_file()
    try:
        return (now or time.time()) - p.stat().st_mtime
    except OSError:
        return None


LIST_UNCONFIRMED_HOURS = 72      # a configured list nobody has confirmed as current for this long -> downloads keep failing


def proxy_engine_problem(cfg=None, path=None):
    """Message when the proxy says its filter engine is OFF (lists missing / adblock module failed to load), else None.
    The proxy keeps running with only its built-in rules in that case, so nothing else would tell you."""
    import json
    try:
        data = json.loads((path or stats_file()).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or data.get("engine", True):
        return None
    if cfg is not None and not cfg.get("filters", {}).get("enabled", True):
        return None                                  # switched off on purpose
    return ("the proxy's filter engine is not running (filter lists missing or the 'adblock' module failed to load) - "
            "only the built-in rules are active; run `netblock update` and restart the proxy")


def events_unwritable(path=None):
    """Message when the security-event log cannot be written (events would be silently lost), else None."""
    import os
    import pathlib
    from .config import DATA_DIR
    p = path or pathlib.Path(os.environ.get("NETBLOCK_EVENTS_FILE") or DATA_DIR / "events.jsonl")
    try:
        if p.exists():
            try:
                if not os.access(str(p), os.W_OK):
                    raise OSError
                with open(p, "ab"):
                    pass
                return None
            except OSError:
                return "%s is not writable - security events cannot be recorded" % p
        return None if not p.parent.exists() or can_write_dir(p.parent) else \
            "%s is not writable - security events cannot be recorded" % p.parent
    except OSError:
        return None


DISK_FREE_WARN_MB = 200


def storage_problems(log_dir=None, data_dir=None, min_free_mb=DISK_FREE_WARN_MB):
    """Messages about the places netblock writes to: a logs folder that cannot be written (the server then logs to the
    console only), a data folder that cannot be written (settings, events, lists would silently not be saved) and a
    nearly full disk. Cheap; every failure to even look is ignored."""
    import shutil
    from .config import DATA_DIR, LOG_DIR
    out = []
    for label, d in (("logs", log_dir or LOG_DIR), ("data", data_dir or DATA_DIR)):
        try:
            if d.exists() and not can_write_dir(d):
                out.append("the %s folder %s is not writable - %s" % (
                    label, d, "log files cannot be written" if label == "logs" else
                    "settings, lists and events cannot be saved"))
        except OSError:
            pass
    for d in (data_dir or DATA_DIR, log_dir or LOG_DIR):
        try:
            probe = d
            while not probe.exists() and probe != probe.parent:
                probe = probe.parent
            free = shutil.disk_usage(str(probe)).free / (1024 * 1024)
            if free < min_free_mb:
                out.append("only %.0f MB free on the disk holding %s - list downloads and logs may fail" % (free, d))
            break
        except OSError:
            continue
    return out


def dashboard_problem(cfg, status=None, probe=None):
    """Message when the dashboard is configured but not usable: the status file (written by the server) says it could
    not start, or - when it says nothing - nothing is listening on its port. The dashboard is a thread inside the DNS
    process, so a taken port leaves DNS working and the page silently dead."""
    if not cfg or not cfg.get("dashboard", {}).get("enabled", True):
        return None
    port = cfg["dashboard"].get("port")
    if status is None:
        from . import runstate
        status = runstate.read()
    dash = status.get("dashboard") if isinstance(status, dict) else None
    if isinstance(dash, dict) and dash.get("ok") is False:
        return "the dashboard is not running: %s" % (dash.get("error") or "it could not start")
    if not port:
        return None
    try:
        host = str(cfg["dashboard"].get("host") or "127.0.0.1")
        if host in ("0.0.0.0", "::", ""):
            host = "127.0.0.1"
        if probe:
            probe(host, port)
        else:
            with socket.create_connection((host, port), timeout=1.5):
                pass
    except OSError:
        return ("the dashboard is configured on port %s but nothing is listening there (port in use? see the log; "
                "change dashboard.port in config.json)" % port)
    return None


def dns_start_problem(status=None):
    """The server's own record of why DNS could not start (bind failure), if any."""
    if status is None:
        from . import runstate
        status = runstate.read()
    d = status.get("dns") if isinstance(status, dict) else None
    if isinstance(d, dict) and d.get("ok") is False:
        return "the DNS server could not start: %s" % (d.get("error") or "unknown error")
    return None


def rejected_list_problems(manifest=None):
    """['list X: updates rejected N times ...'] for lists the shrink guard keeps refusing (never auto-accepted)."""
    try:
        from . import fetch
        return ["list %s: the last %d updates were rejected (%s) - the old copy is kept; check the source, or delete "
                "its cached file in data/ to accept the new one" % (name or url, n, why)
                for url, name, n, why in fetch.rejected_lists(manifest)]
    except Exception:  # noqa: BLE001
        return []


def unconfirmed_lists(cfg, manifest=None, now=None, hours=LIST_UNCONFIRMED_HOURS):
    """[(name, hours)] of CONFIGURED lists whose newest 'checked' / 'fetched' stamp in the manifest is older than
    `hours`: every successful or 304 download refreshes one of them, so an old stamp means the downloads keep failing.
    Lists never downloaded (no manifest entry) are reported by the other checks, not here.

    Only lists that are meant to be kept fresh count: categories switched off (in config.json OR with the dashboard's
    toggles in data/settings.json) and filter lists that are disabled are skipped, and a section whose automatic update is
    switched off (`dns.update_hours` / `filters.update_hours` = 0) is silent - nothing is supposed to refresh it."""
    import time
    if manifest is None:
        from . import fetch
        manifest = fetch.load_manifest()
    if not isinstance(manifest, dict) or not cfg:
        return []
    now = time.time() if now is None else now
    toggles = {}
    try:
        from .config import load_settings
        toggles = load_settings().get("categories") or {}
    except Exception:  # noqa: BLE001
        pass
    wanted = {}
    if (cfg.get("dns") or {}).get("update_hours", 24):
        for cat, c in (cfg.get("categories") or {}).items():
            c = c if isinstance(c, dict) else {}
            if not toggles.get(cat, c.get("enabled", True)):
                continue
            for url in c.get("sources", []) or []:
                wanted[url] = "%s list %s" % (cat, url.rsplit("/", 2)[-2] if url.endswith("/") else url.rsplit("/", 1)[-1][:40])
    filt = cfg.get("filters") or {}
    if filt.get("update_hours", 24):
        for name, c in (filt.get("lists") or {}).items():
            if isinstance(c, dict) and c.get("enabled") and c.get("url"):
                wanted[c["url"]] = "filter list %s" % name
    out = []
    for url, label in wanted.items():
        e = manifest.get(url)
        if not isinstance(e, dict):
            continue
        ts = max(e.get("checked") or 0, e.get("fetched") or 0)
        if ts and (now - ts) / 3600.0 > hours:
            out.append((label, (now - ts) / 3600.0))
    return sorted(out, key=lambda x: -x[1])


AI_CONNECT_TIMEOUT = 1.5         # seconds: a TCP connect only - no request, no prompt, no data is sent


def ai_endpoint_problem(cfg=None, connect=None):
    """A warning when the optional AI assistant is ON but its endpoint cannot be reached, else None.

    Does NOTHING (not even reading the settings further) unless `ai.enabled` is true, so a default install never makes
    a network call here. Only a TCP connect is attempted (injectable for tests); the key is never involved."""
    try:
        from . import ai
        from .config import load_config
        cfg = cfg or load_config()
        raw = cfg.get("ai") if isinstance(cfg, dict) else None
        if not (isinstance(raw, dict) and raw.get("enabled") is True):
            return None
        try:
            c = ai.AiConfig.from_cfg(cfg)
        except ai.AiConfigError as e:
            return "the ai settings are not usable: %s" % e
        import urllib.parse
        p = urllib.parse.urlsplit(c.base_url)
        host, port = p.hostname, p.port or (443 if p.scheme == "https" else 80)
        if not host:
            return None
    except Exception:  # noqa: BLE001  (a warning must never break the check)
        return None
    try:
        with (connect or socket.create_connection)((host, port), timeout=AI_CONNECT_TIMEOUT):
            pass
    except OSError:
        return ("the AI assistant is enabled but %s:%d is not reachable - the AI buttons will report errors "
                "(local Ollama running? `ollama serve`)" % (host, port))
    except Exception:  # noqa: BLE001
        return None
    return None


def collect_warnings(cfg=None):
    """Non-fatal findings (never change the exit code)."""
    out = []
    for name in public_network_names():
        out.append("network '%s' is classed as Public: the firewall rules only cover Private networks, so other "
                   "devices may be unable to use this DNS server (Set-NetConnectionProfile ... -NetworkCategory Private)" % name)
    age = filter_list_age_hours()
    if age is not None and age > FILTER_STALE_HOURS:
        out.append("proxy filter lists are %.0f h old (STALE) - run `netblock update`" % age)
    st = proxy_stats_age_s()
    if st is not None and st > PROXY_STATS_IN_USE_S:
        pass                                         # a leftover of a proxy nobody runs (DNS-only setup): not a problem
    elif st is not None and st > PROXY_STATS_STALE_S:
        out.append("proxy stats file not updated for %.0f min - the proxy may be hung or stopped" % (st / 60))
    elif st is not None:                             # only trust the 'engine' flag of a fresh file
        msg = proxy_engine_problem(cfg)
        if msg:
            out.append(msg)
    msg = events_unwritable()
    if msg:
        out.append(msg)
    for fn in (dns_start_problem, lambda: dashboard_problem(cfg)):
        try:
            msg = fn()
        except Exception:  # noqa: BLE001
            msg = None
        if msg:
            out.append(msg)
    try:
        out.extend(storage_problems())
    except Exception:  # noqa: BLE001
        pass
    out.extend(rejected_list_problems())
    msg = ai_endpoint_problem(cfg)
    if msg:
        out.append(msg)
    try:
        for label, h in unconfirmed_lists(cfg)[:5]:
            out.append("%s has not been confirmed up to date for %.0f h - its downloads keep failing (internet? run `netblock update`)" % (label, h))
    except Exception:  # noqa: BLE001
        pass
    return out


def main():
    cfg = load_config_or_exit()
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default=None, help="address to probe (default: dns.listen, or 127.0.0.1)")
    ap.add_argument("--port", type=int, default=cfg["dns"]["port"])
    a = ap.parse_args()
    a.host = a.host or probe_host(cfg["dns"].get("listen"))
    problems = []

    rc, ans = ask(a.host, a.port, "doubleclick.net")
    if rc is None:
        print("blocking works   : NO (no answer from the DNS server at %s:%d - is it running?)" % (a.host, a.port))
        problems.append("the DNS server does not answer at %s:%d" % (a.host, a.port))
    else:
        print("blocking works   :", "yes" if ans == ["0.0.0.0"] else "NO  (%s %s)" % (rc, ans))
    if rc is not None and ans != ["0.0.0.0"] and not (rc in (RCODE.NXDOMAIN, RCODE.REFUSED)):
        problems.append("a known ad domain was not blocked")

    rc, ans = ask(a.host, a.port, "example.com")
    ok = rc == RCODE.NOERROR and bool(ans) and "0.0.0.0" not in ans
    print("normal lookups   :", "yes" if ok else (
        "NO (no answer from the DNS server)" if rc is None else "NO  (%s %s)" % (rc, ans)))
    if not ok:
        problems.append("normal domains do not resolve (upstream down?)")

    rc, ans = ask(a.host, a.port, "connectivitycheck.gstatic.com")
    ok = rc == RCODE.NOERROR and "0.0.0.0" not in ans
    print("OS connectivity  :", "yes" if ok else (
        "NO (no answer from the DNS server)" if rc is None else "NO  (%s %s)" % (rc, ans)))
    if not ok:
        problems.append("OS connectivity-check domain is blocked or failing")

    # Warnings (do not fail the check): stale lists, proxy / PAC not reachable.
    import socket
    import time
    from .config import DATA_DIR
    files = list(DATA_DIR.glob("*_*.txt"))
    if files:
        age_h = (time.time() - max(f.stat().st_mtime for f in files)) / 3600
        stale = age_h > 24 * 3
        print("lists updated    :", "%.0f h ago%s" % (age_h, "  (STALE - check internet / run python -m netblock.lists)" if stale else ""))
    else:
        print("lists updated    : NO LIST FILES - run setup.ps1")
        problems.append("no downloaded blocklists")
    for label, p, listen in (("proxy %s" % cfg["proxy"]["listen_port"], cfg["proxy"]["listen_port"], cfg["proxy"].get("listen_host")),
                             ("PAC server", cfg.get("pac", {}).get("port"), cfg.get("pac", {}).get("host"))):
        if not p:
            continue
        label = label.ljust(17) + ":"
        try:
            with socket.create_connection((probe_host(listen), p), timeout=1.5):
                pass
            print(label, "listening")
        except OSError:
            print(label, "not reachable (fine if you do not use layer 2)")

    if sys.platform == "win32":
        from . import selfcheck
        st = selfcheck.report(cfg) or {"title": "This laptop: unknown", "problems": []}
        print("This laptop      :", st["title"].partition(": ")[2])
        for p in st["problems"]:
            print("                 :", p)

    for w in collect_warnings(cfg):
        print("WARNING          :", w)

    print("RESULT           :", "healthy" if not problems else "UNHEALTHY - " + "; ".join(problems))
    sys.exit(1 if problems else 0)


if __name__ == "__main__":
    main()
