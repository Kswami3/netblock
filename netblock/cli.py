"""`netblock` command line - one cross-platform entry point (Windows, Linux, Raspberry Pi, Docker).

  netblock status                 health check of a running server (exit code 0 = healthy)
  netblock doctor                 check the installation: Python, dependencies, config, ports, permissions, lists
  netblock info                   the addresses to type into your router / devices
  netblock run dns [args]         run the DNS filter in the foreground   (args go to netblock.dns_server)
  netblock run proxy [--wireguard] [args]   run the filtering proxy in the foreground (mitmdump)
  netblock update                 download the newest DNS block lists and proxy filter lists now
  netblock config check           validate config.json (types, ports, upstreams, https list URLs, clients ...)
  netblock unpin <host>           stop tunnelling a host the proxy auto-bypassed (`unpin --list` shows them)
  netblock events [--limit N --kind K --min-severity S --json]   recent security events (read-only)
  netblock devices [--json]       devices seen on the network (read-only)
  netblock report [--days N] [--out FILE]   markdown report built from the data on disk (read-only)
  netblock explain <domain>       which list / rule blocks (or allows) a domain
  netblock allow <domain> | block <domain>      edit the permanent allow / block list
  netblock allow-temp <domain> [minutes]        "site is broken": let it through for a while (default 15 min)

Environment: NETBLOCK_HOME      base folder for config.json, data/ (CA key, lists, state) and logs/. Default: the source
                                checkout. Set it when netblock is pip-installed (`netblock doctor` tells you).
             NETBLOCK_USER_DIR  folder of the allow / block / rewrite / custom-filter text files (default data/user)

Standard library only. The Windows service wrapper (netblock.ps1 / install_tasks.ps1) keeps working and
simply starts the same two commands.
"""
import argparse
import datetime
import importlib.util
import json
import os
import pathlib
import shutil
import socket
import subprocess
import sys
import time

from . import __version__
from .config import CODE_ROOT, CONFIG_PATH, DATA_DIR, ROOT, USER_DIR, USER_FILE_NAMES, migrate_user_files

MIN_PYTHON = (3, 12)
REQUIRED_MODULES = {"dnslib": "dnslib", "mitmproxy": "mitmproxy", "adblock": "adblock"}
LIST_STALE_HOURS = 24 * 3

# Options passed to mitmdump (kept in sync with run_proxy.ps1).
PROXY_SETS = ("confdir=%s", "connection_strategy=lazy", "stream_large_bodies=5m", "flow_detail=0")


def _env_home(env=None):
    """$NETBLOCK_HOME with surrounding whitespace removed ('' when unset) - config.py strips it the same way."""
    return str((os.environ if env is None else env).get("NETBLOCK_HOME") or "").strip()


def home_dir(env=None):
    """Base folder for config / data: $NETBLOCK_HOME if set, else the source checkout (netblock.config.ROOT)."""
    v = _env_home(env)
    return pathlib.Path(v).expanduser() if v else ROOT


def data_dir(env=None):
    return home_dir(env) / "data" if _env_home(env) else DATA_DIR


def in_site_packages(path=None):
    parts = [x.lower() for x in pathlib.Path(path or __file__).resolve().parts]
    return "site-packages" in parts or "dist-packages" in parts


def find_mitmdump(exe_dir=None, which=shutil.which):
    """The mitmdump of the SAME environment as this interpreter (Scripts/ on Windows, bin/ elsewhere) - a stray
    mitmdump earlier on PATH (another version, another venv) is only a fallback."""
    d = pathlib.Path(exe_dir or os.path.dirname(sys.executable))
    for name in (("mitmdump.exe", "mitmdump") if os.name == "nt" else ("mitmdump", "mitmdump.exe")):
        if (d / name).exists():
            return str(d / name)
    return which("mitmdump") or str(d / ("mitmdump.exe" if os.name == "nt" else "mitmdump"))


# ---- small, individually testable checks -------------------------------------------------------
class Result:
    """One doctor line: level is ok | warn | fail."""

    def __init__(self, level, name, detail=""):
        self.level, self.name, self.detail = level, name, detail

    def __repr__(self):
        return "Result(%s, %s, %s)" % (self.level, self.name, self.detail)


def check_python(version=None):
    v = tuple(version or sys.version_info[:3])
    if v[:2] < MIN_PYTHON:
        return Result("fail", "python", "%s is too old, need %d.%d+" % (".".join(map(str, v)), *MIN_PYTHON))
    return Result("ok", "python", ".".join(map(str, v)))


def check_modules(find=importlib.util.find_spec):
    out = []
    for mod in REQUIRED_MODULES:
        try:
            found = find(mod) is not None
        except (ImportError, ValueError):
            found = False
        out.append(Result("ok" if found else "fail", "module " + mod,
                          "installed" if found else "missing - run: pip install -r requirements.txt"))
    return out


def load_config_problems(path=None):
    """(config or None, [problem strings]). Works with or without the validator another module may add."""
    from . import config as cfgmod
    try:
        cfg = cfgmod.load_config(path) if path else cfgmod.load_config()
    except Exception as e:  # noqa: BLE001  (JSON errors, ConfigError, OSError ...)
        return None, ["%s: %s" % (type(e).__name__, e)]
    validate = getattr(cfgmod, "validate_config", None)
    problems = []
    if callable(validate):
        try:
            res = validate(cfg)
            problems = [("[%s] %s" % x) if isinstance(x, tuple) and len(x) == 2 else str(x) for x in (res or [])]
            problems.sort(key=lambda t: t.startswith("[warning]"))          # errors first
        except Exception as e:  # noqa: BLE001
            problems = ["%s: %s" % (type(e).__name__, e)]
    return cfg, problems


def _bad_domain(raw):
    from .admin import invalid_domain_message
    return "not a valid domain name: %s%s" % (raw, invalid_domain_message(raw)[len("invalid domain"):])


def _config_or_none(out):
    """The loaded config, or None after printing the line `config check` prints for an unusable config.json."""
    cfg, problems = load_config_problems()
    if cfg is None:
        out("config.json is NOT valid: " + problems[0])
    return cfg


def check_config(path=None):
    cfg, problems = load_config_problems(path)
    if cfg is None:
        return Result("fail", "config", problems[0])
    if problems:
        return Result("warn", "config", "; ".join(problems[:5]))
    return Result("ok", "config", "valid")


def tcp_listening(host, port, timeout=0.5):
    """True when something accepts TCP connections on host:port (no bind, no side effects)."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def udp_bindable(port, host="127.0.0.1"):
    """False when the UDP port is taken (or not permitted) - a test bind that is released at once."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.bind((host, port))
        return True
    except OSError:
        return False


def check_ports(cfg, listening=tcp_listening, udp_free=udp_bindable):
    """Informational: a port that is 'in use' is normal while netblock runs, a problem when it does not."""
    out = []
    dns = cfg["dns"]["port"]
    items = [("dns tcp/%d" % dns, dns), ("dashboard", cfg["dashboard"]["port"]),
             ("proxy", cfg["proxy"]["listen_port"])]
    if cfg.get("pac", {}).get("enabled"):
        items.append(("pac", cfg["pac"]["port"]))
    for label, port in items:
        out.append(Result("ok", "port %s" % label, "%d in use (netblock running?)" % port if listening("127.0.0.1", port)
                          else "%d free" % port))
    out.append(Result("ok", "port dns udp/%d" % dns, "%d free" % dns if udp_free(dns) else "%d in use / not permitted" % dns))
    return out


# ---- what is in the way of this machine acting as the network's DNS server ------------------------------------
def _run_text(argv, run=subprocess.run, timeout=15):
    """stdout of a read-only helper command, '' on any failure (missing tool, timeout, not permitted)."""
    try:
        return run(argv, capture_output=True, text=True, timeout=timeout).stdout or ""
    except Exception:  # noqa: BLE001
        return ""


def parse_ps_endpoints(text):
    """Get-NetUDPEndpoint | ... | ConvertTo-Json output (one object or a list) -> [{"address", "pid", "name"}]."""
    try:
        data = json.loads(text) if text.strip() else []
    except ValueError:
        return []
    if isinstance(data, dict):
        data = [data]
    out = []
    for d in data if isinstance(data, list) else []:
        if isinstance(d, dict):
            out.append({"address": str(d.get("Addr") or ""), "pid": d.get("Pid"), "name": str(d.get("Name") or "")})
    return out


def parse_netstat_udp(text, port):
    """`netstat -ano -p UDP` lines ('  UDP    0.0.0.0:53    *:*    1234') -> [{"address", "pid", "name": ""}] for `port`."""
    out = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[0].upper() == "UDP":
            local = parts[1]
            if local.rsplit(":", 1)[-1] == str(port):
                pid = parts[-1]
                out.append({"address": local, "pid": int(pid) if pid.isdigit() else None, "name": ""})
    return out


def parse_tasklist_csv(text):
    """`tasklist /FO CSV /NH` ('"svchost.exe","1234",...') -> process name, '' when absent."""
    for line in text.splitlines():
        cells = [c.strip().strip('"') for c in line.split('","')]
        if cells and cells[0]:
            return cells[0].strip('"')
    return ""


def parse_ss_udp(text, port):
    """`ss -lunp` lines -> [{"address", "pid", "name"}] for `port` (Linux)."""
    import re
    out = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 5:
            continue
        local = parts[3]
        if local.rsplit(":", 1)[-1] != str(port):
            continue
        m = re.search(r'users:\(\("([^"]+)",pid=(\d+)', line)
        out.append({"address": local, "pid": int(m.group(2)) if m else None, "name": m.group(1) if m else ""})
    return out


def udp_port_owners(port, platform=None, run=subprocess.run):
    """Who has `port` bound over UDP on this machine, via read-only system tools: [{"address", "pid", "name"}]."""
    platform = platform or sys.platform
    if platform == "win32":
        script = ("Get-NetUDPEndpoint -LocalPort %d -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{"
                  "Addr=\"$($_.LocalAddress)\"; Pid=$_.OwningProcess; Name=(Get-Process -Id $_.OwningProcess "
                  "-ErrorAction SilentlyContinue).ProcessName} } | ConvertTo-Json -Compress" % int(port))
        found = parse_ps_endpoints(_run_text(["powershell", "-NoProfile", "-NonInteractive", "-Command", script], run))
        if found:
            return found
        found = parse_netstat_udp(_run_text(["netstat", "-ano", "-p", "UDP"], run), port)
        for f in found:
            if f["pid"] is not None:
                f["name"] = parse_tasklist_csv(_run_text(["tasklist", "/FI", "PID eq %d" % f["pid"], "/FO", "CSV", "/NH"], run))
        return found
    return parse_ss_udp(_run_text(["ss", "-lunp"], run), port)


def port_owner_hint(name):
    """What usually runs a DNS listener under this process name, and how to get it out of the way."""
    n = (name or "").lower().replace(".exe", "")
    if n in ("svchost", "system"):
        return ("a Windows service: usually Internet Connection Sharing (service 'SharedAccess': Mobile Hotspot / ICS - "
                "turn it off in the adapter's Sharing tab or `Stop-Service SharedAccess`) or Hyper-V / WSL's NAT "
                "(HNS - `wsl --shutdown` / remove the 'Default Switch')")
    if n in ("vmms", "vmcompute", "hns", "winnat", "vmwp"):
        return "Hyper-V / WSL2 virtual networking: shut WSL down (`wsl --shutdown`) or use another port for netblock"
    if "docker" in n or "vpnkit" in n or "wslrelay" in n or "wslhost" in n:
        return "Docker Desktop / WSL port forwarding: stop the container that publishes port 53"
    if n.startswith("systemd-resolve"):
        return "systemd-resolved's stub listener: set DNSStubListener=no in /etc/systemd/resolved.conf and restart it"
    if n in ("dnsmasq", "named", "unbound", "pihole-ftl", "adguardhome", "coredns", "dnscrypt-proxy"):
        return "another DNS server (%s) is running: stop it, or give netblock a different dns.port" % n
    if n in ("python", "pythonw", "py"):
        return "a Python process - most likely netblock itself (or a second copy: `netblock stop` first)"
    return "stop that program, or give netblock another port (dns.port) and point the router at it"


def _is_wildcard_address(addr):
    a = str(addr or "").strip()
    return a in ("", "*", "::", "[::]") or a.startswith(("0.0.0.0", "[::]", ":::"))


def _describe_owner(f):
    return "%s%s pid %s" % (f.get("name") or "unknown process", " on " + f["address"] if f.get("address") else "", f.get("pid"))


def check_dns_port_owner(cfg, listening=tcp_listening, owners=udp_port_owners, status=None):
    """Informational: when the DNS port is taken, say by whom. Quiet (ok) when netblock itself evidently runs - also when
    it listens on this PC's own addresses only because another program (Internet Connection Sharing) holds the wildcard."""
    port = cfg["dns"]["port"]
    found = owners(port)
    if not found:
        return Result("ok", "port %d owner" % port, "nothing is bound to udp/%d" % port)
    who = "; ".join(_describe_owner(f) for f in found[:4])
    try:
        from . import runstate
        st = (status or runstate.read)() or {}
        dns = st.get("dns") if isinstance(st.get("dns"), dict) else {}
        listen = [str(a) for a in dns.get("listen") or []]
        mine = [f for f in found if st.get("pid") is not None and str(f.get("pid")) == str(st.get("pid"))]
        if dns.get("ok") is True and listen and not any(_is_wildcard_address(a) for a in listen) and mine:
            wild = [f for f in found if f not in mine and _is_wildcard_address(f.get("address"))]
            tail = "; %s holds the wildcard" % "; ".join(_describe_owner(f) for f in wild[:2]) if wild else ""
            return Result("ok", "port %d owner" % port,
                          "netblock listens on specific addresses (%s)%s" % (", ".join(listen), tail))
    except Exception:  # noqa: BLE001
        pass
    running = listening("127.0.0.1", cfg["dashboard"]["port"])
    hint = port_owner_hint(found[0].get("name"))
    if running:
        return Result("ok", "port %d owner" % port, "%s (netblock's dashboard is up, so this is probably netblock)" % who)
    return Result("warn", "port %d owner" % port, "udp/%d is taken by %s - netblock cannot start on it. %s" % (port, who, hint))


def parse_network_profiles(text):
    """Get-NetConnectionProfile | Select Name,Index,Category,V4,V6 | ConvertTo-Json -> list of dicts (strings)."""
    try:
        data = json.loads(text) if text.strip() else []
    except ValueError:
        return []
    if isinstance(data, dict):
        data = [data]
    return [d for d in data if isinstance(d, dict)] if isinstance(data, list) else []


def network_profiles(platform=None, run=subprocess.run):
    if (platform or sys.platform) != "win32":
        return None
    script = ("Get-NetConnectionProfile | Select-Object Name,InterfaceIndex,@{n='Category';e={\"$($_.NetworkCategory)\"}},"
              "@{n='V4';e={\"$($_.IPv4Connectivity)\"}},@{n='V6';e={\"$($_.IPv6Connectivity)\"}} | ConvertTo-Json -Compress")
    return parse_network_profiles(_run_text(["powershell", "-NoProfile", "-NonInteractive", "-Command", script], run))


def check_network_profile(profiles=None, platform=None):
    """The firewall rules netblock adds apply to the 'Private' profile. On a Public network other devices cannot
    reach this DNS server at all - the whole LAN would silently lose DNS."""
    if profiles is None:
        profiles = network_profiles(platform)
    if profiles is None:
        return Result("ok", "network profile", "Windows firewall profiles: not applicable here")
    live = [p for p in profiles if str(p.get("V4", "")).lower() not in ("disconnected", "") or
            str(p.get("V6", "")).lower() not in ("disconnected", "")]
    pub = [p for p in live if str(p.get("Category", "")).lower() == "public"]
    if pub:
        p = pub[0]
        return Result("warn", "network profile", "'%s' is classed Public: the netblock firewall rules do NOT apply, other "
                      "devices cannot reach this DNS server. Fix (elevated): .\\setup_firewall.ps1 -SetNetworkPrivate  "
                      "(or Set-NetConnectionProfile -InterfaceIndex %s -NetworkCategory Private)" % (p.get("Name"), p.get("InterfaceIndex")))
    if not live:
        return Result("ok", "network profile", "no connected network found")
    return Result("ok", "network profile", ", ".join("%s: %s" % (p.get("Name"), p.get("Category")) for p in live[:3]))


def parse_powercfg_seconds(text):
    """(ac_seconds, dc_seconds) from `powercfg /query SCHEME_CURRENT SUB_SLEEP <setting>` output, locale-independent:
    the last two 0x........ values of the setting are the current AC and DC indexes. None when not parseable."""
    import re
    vals = re.findall(r"0x([0-9a-fA-F]{8})", text or "")
    if len(vals) < 2:
        return None
    return int(vals[-2], 16), int(vals[-1], 16)


def power_timeouts(platform=None, run=subprocess.run):
    """{'sleep': (ac_s, dc_s), 'hibernate': (...)} of the active power plan (Windows), None elsewhere/on failure."""
    if (platform or sys.platform) != "win32":
        return None
    out = {}
    for key, setting in (("sleep", "STANDBYIDLE"), ("hibernate", "HIBERNATEIDLE")):
        parsed = parse_powercfg_seconds(_run_text(["powercfg", "/query", "SCHEME_CURRENT", "SUB_SLEEP", setting], run))
        if parsed:
            out[key] = parsed
    return out or None


def check_power_plan(timeouts=None, platform=None):
    """A PC that sleeps stops answering DNS: every device on the network loses name resolution until it wakes."""
    if timeouts is None:
        timeouts = power_timeouts(platform)
    if timeouts is None:
        return Result("ok", "power plan", "sleep settings: not checked on this system")
    ac = [(k, v[0]) for k, v in timeouts.items() if v and v[0] > 0]
    if ac:
        what = ", ".join("%s after %d min" % (k, max(1, v // 60)) for k, v in ac)
        return Result("warn", "power plan", "this PC will %s on AC power - while it sleeps the whole network has no DNS. "
                      "Fix: .\\install_tasks.ps1 -PreventSleep (or Settings > Power: Sleep = Never)" % what)
    return Result("ok", "power plan", "never sleeps / hibernates on AC power")


def mitm_acl_problem(icacls_output):
    """Parse `icacls data\\mitm` output; return a message when broad groups can read the CA private key."""
    broad = ("Everyone", "BUILTIN\\Users", "Authenticated Users", "NT AUTHORITY\\Authenticated Users", "S-1-5-32-545", "S-1-1-0")
    for line in icacls_output.splitlines():
        if any(b.lower() in line.lower() for b in broad):
            return "CA key folder is readable by a broad group: %s" % line.strip()
    return None


def check_home(env=None, in_site=None):
    """Where data/ lives. Installed as a package (site-packages) without NETBLOCK_HOME, config and the CA key
    would be written inside the Python installation - say so."""
    home = _env_home(env)
    site = in_site_packages() if in_site is None else in_site
    if home:
        return Result("ok", "home folder", "NETBLOCK_HOME=%s (config.json, data/, logs/ live there)" % home)
    if site:
        return Result("warn", "home folder", "installed as a package: config and data would be written inside %s - "
                      "set NETBLOCK_HOME to a folder of your own" % ROOT)
    return Result("ok", "home folder", "%s (NETBLOCK_HOME not set: using the source folder)" % ROOT)


def check_user_files(user_dir=None, legacy_root=None, names=None):
    """The allow / block text files live in data/user. Warn about old copies still next to the code (they are
    migrated at the next start) and about a folder the service cannot write."""
    ud = pathlib.Path(user_dir or USER_DIR)
    old = [n for n in (names or USER_FILE_NAMES) if (pathlib.Path(legacy_root or ROOT) / n).is_file()
           and (pathlib.Path(legacy_root or ROOT) / n).resolve() != (ud / n).resolve()]
    if not ud.exists():
        return Result("ok", "user files", "%s (created at the next start)" % ud)
    if not os.access(str(ud), os.W_OK):
        return Result("warn", "user files", "%s is not writable - the dashboard cannot save allow/block entries" % ud)
    if old:
        return Result("warn", "user files", "%s still next to the code (moved into %s at the next start)"
                      % (", ".join(old), ud))
    return Result("ok", "user files", str(ud))


def check_mitm_permissions(run=subprocess.run, path=None):
    p = path or data_dir() / "mitm"
    if not p.exists():
        return Result("ok", "CA key folder", "not present")
    if sys.platform != "win32":
        if os.name == "posix":
            try:
                mode = p.stat().st_mode & 0o777
            except OSError as e:
                return Result("warn", "CA key folder", "could not stat %s: %s" % (p, e))
            if mode & 0o077:
                return Result("fail", "CA key folder",
                              "%s has mode %03o (group/other access) - run: chmod 700 %s" % (p, mode, p))
            return Result("ok", "CA key folder", "restricted (%03o)" % mode)
        return Result("ok", "CA key folder", "permission check is Windows-only")
    try:
        out = run(["icacls", str(p)], capture_output=True, text=True, timeout=15).stdout
    except Exception as e:  # noqa: BLE001
        return Result("warn", "CA key folder", "could not run icacls: %s" % e)
    msg = mitm_acl_problem(out)
    return Result("fail" if msg else "ok", "CA key folder", msg or "restricted")


def list_age_hours(glob_dir, pattern, now=None):
    files = list(glob_dir.glob(pattern)) if glob_dir.exists() else []
    if not files:
        return None
    return ((now or time.time()) - max(f.stat().st_mtime for f in files)) / 3600


def check_lists(now=None):
    out = []
    base = data_dir()
    now_ts = now or time.time()
    try:
        man = json.loads((base / "manifest.json").read_text(encoding="utf-8"))
        if not isinstance(man, dict):
            man = {}
    except (OSError, ValueError):
        man = {}
    for label, d, pat, is_proxy in (("DNS lists", base, "*_*.txt", False), ("proxy filter lists", base / "filters", "*.txt", True)):
        age = list_age_hours(d, pat, now_ts)
        if age is not None and man:
            checked = [float(v.get("checked") or v.get("fetched") or 0) for v in man.values()
                       if isinstance(v, dict) and (v.get("name", "").startswith("filter:") == is_proxy)]
            if not checked and not is_proxy:
                checked = [float(v.get("checked") or v.get("fetched") or 0) for v in man.values() if isinstance(v, dict)]
            if checked:
                man_age = max(0.0, (now_ts - max(checked)) / 3600.0)
                age = min(age, man_age)
        if age is None:
            out.append(Result("warn", label, "none downloaded yet - run: netblock update"))
        elif age > LIST_STALE_HOURS:
            out.append(Result("warn", label, "%.0f h old (stale) - run: netblock update" % age))
        else:
            out.append(Result("ok", label, "%.0f h old" % age))
    return out


def check_state_files(base=None):
    """Security-event log and device inventory (written by the running server). Missing = not started yet = fine."""
    base = pathlib.Path(base or data_dir())
    out = []
    for label, name in (("security events", "events.jsonl"), ("device inventory", "devices.json")):
        p = base / name
        if not p.exists():
            out.append(Result("ok", label, "not created yet (the server creates %s)" % name))
        elif not os.access(str(p), os.W_OK):
            out.append(Result("warn", label, "%s is not writable - the server cannot record new entries" % p))
        else:
            out.append(Result("ok", label, "%s (%.0f KB)" % (p, p.stat().st_size / 1024.0)))
    return out


def run_doctor(out=print):
    results = [check_python()] + check_modules() + [check_home(), check_user_files()]
    results += check_state_files()
    cfg_res = check_config()
    results.append(cfg_res)
    if cfg_res.level != "fail":
        cfg, _ = load_config_problems()
        results += check_ports(cfg)
        results.append(check_dns_port_owner(cfg))
    results.append(check_network_profile())
    results.append(check_power_plan())
    results.append(check_mitm_permissions())
    results += check_lists()
    marks = {"ok": "ok  ", "warn": "WARN", "fail": "FAIL"}
    for r in results:
        out("[%s] %-22s %s" % (marks[r.level], r.name, r.detail))
    fails = sum(r.level == "fail" for r in results)
    warns = sum(r.level == "warn" for r in results)
    out("doctor: %d problem(s), %d warning(s)" % (fails, warns))
    return 1 if fails else 0


# ---- commands ----------------------------------------------------------------------------------
def cmd_status(rest):
    from . import healthcheck
    old = sys.argv
    sys.argv = ["netblock status"] + list(rest)
    try:
        healthcheck.main()
    except SystemExit as e:
        return int(e.code or 0)
    finally:
        sys.argv = old
    return 0


def info_lines(cfg, ip):
    from .pac import setup_addresses
    addresses = setup_addresses(cfg, ip)
    lines = ["This PC's address     : %s   (reserve it in your router so it never changes)" % ip,
             "1) Router DNS server  : %s" % ip]
    if addresses["pac_url"]:
        lines.append("2) Auto proxy (PAC)   : " + addresses["pac_url"] + (" (this PC only)" if addresses["pac_local"] else ""))
    if addresses["proxy"]:
        lines.append("   HTTP proxy         : " + addresses["proxy"] + (" (this PC only)" if addresses["proxy_local"] else ""))
        lines.append("   HTTPS inspection requires trusting the proxy certificate. Only use devices you own.")
    lines.append("Dashboard (this PC)   : http://localhost:%d" % cfg["dashboard"]["port"])
    return lines


def cmd_info(_rest):
    from .pac import lan_ip
    cfg, problems = load_config_problems()
    if cfg is None:
        print("config.json is NOT valid: " + problems[0])
        return 1
    errors = [p for p in problems if not p.startswith("[warning]")]
    if errors:
        print("config.json has problems, so the values below may not be what the server uses "
              "(run `netblock config check`): " + "; ".join(errors[:3]))
    for line in info_lines(cfg, lan_ip()):
        print(line)
    return 0


def proxy_command(cfg, wireguard=False, wg_port=51820, extra=(), mitmdump=None, confdir=None):
    """The mitmdump command line (same options as run_proxy.ps1)."""
    exe = mitmdump or find_mitmdump()
    conf = str(confdir or data_dir() / "mitm")
    cmd = [exe, "-s", str(CODE_ROOT / "netblock" / "proxy_addon.py")]
    for s in PROXY_SETS:
        cmd += ["--set", s % conf if "%s" in s else s]
    if wireguard:
        cmd += ["--mode", "wireguard@%d" % wg_port]
    else:
        cmd += ["--listen-host", str(cfg["proxy"]["listen_host"]), "--listen-port", str(cfg["proxy"]["listen_port"])]
    return cmd + list(extra)


def cmd_run(target, rest):
    migrate_user_files()
    if target == "dns":
        return subprocess.call([sys.executable, "-m", "netblock.dns_server"] + list(rest), cwd=str(CODE_ROOT))
    from .config import load_config
    p = argparse.ArgumentParser(prog="netblock run proxy", add_help=False)
    p.add_argument("--wireguard", action="store_true")
    p.add_argument("--wg-port", type=int, default=51820)
    ns, extra = p.parse_known_args(rest)
    (data_dir() / "mitm").mkdir(parents=True, exist_ok=True)
    return subprocess.call(proxy_command(load_config(), ns.wireguard, ns.wg_port, extra), cwd=str(CODE_ROOT))


def cmd_unpin(rest):
    """`netblock unpin <host>` - undo an automatic TLS pin; `netblock unpin --list` shows them."""
    try:
        from . import proxy_addon
    except ImportError as e:
        print("cannot read the pin list (mitmproxy missing: %s)" % e)
        return 1
    path = data_dir() / "auto_bypass.json" if os.environ.get("NETBLOCK_HOME") else proxy_addon.AUTO_BYPASS_FILE
    if not rest or rest[0] in ("-h", "--help"):
        print("usage: netblock unpin <host> | netblock unpin --list")
        return 0 if rest else 2
    if rest[0] in ("--list", "-l", "list"):
        pins = proxy_addon.list_pins(path)
        if not pins:
            print("no hosts are being tunnelled automatically")
        for host, info in pins:
            print("%-40s %d rejection(s) from %d device(s)%s" % (
                host, info["failures"], info["clients"], "" if info["active"] else "  (expired)"))
        return 0
    gone = proxy_addon.unpin(rest[0], path)
    if not gone:
        print("%s is not pinned" % rest[0])
        return 1
    print("unpinned: " + ", ".join(gone) + "  (the running proxy picks this up within a few seconds)")
    return 0


# ---- read-only views of what the running server has recorded --------------------------------------
def events_path():
    return data_dir() / "events.jsonl"


def devices_path():
    return data_dir() / "devices.json"


def load_events_readonly(path=None):
    """An EventStore filled from the file WITHOUT ever writing it back (the server owns that file: the store's
    normal start-up compaction would race with the server's appends)."""
    from .events import EventStore
    store = EventStore(None)
    store.path = str(path or events_path())
    store._rewrite = lambda: None            # noqa: SLF001 - parse + expire in memory only
    store._load()                            # noqa: SLF001
    store.path = None
    return store


def load_devices_readonly(path=None):
    from .devices import DeviceTracker
    return DeviceTracker(path=str(path or devices_path()))   # no resolver: nothing is looked up on the network


def _utf8_stdout():
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):
        pass


def _safe_streams():
    """stdout / stderr keep the console's own encoding but can no longer RAISE on a character it cannot show.
    Device labels, host names and domains come from the LAN (any device can name itself "Kids \u2603"); on a
    Windows console (cp1252 / cp437) that used to end `netblock devices` with a UnicodeEncodeError traceback."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError, OSError):
            pass


def _when(ts):
    try:
        return datetime.datetime.fromtimestamp(float(ts)).strftime("%Y-%m-%d %H:%M")
    except (TypeError, ValueError, OverflowError, OSError):
        return "?"


def cmd_events(ns, out=print):
    if not events_path().exists():
        out("no security events recorded yet (%s does not exist - the server creates it)" % events_path())
        return 0
    rows = load_events_readonly().recent(ns.limit, kind=ns.kind, min_severity=ns.min_severity)
    if ns.json:
        out(json.dumps(rows, indent=1))
        return 0
    if not rows:
        out("no matching events")
    for e in rows:
        out("%s  %-8s %-12s %-15s %s%s  %s" % (_when(e["last"]), e["severity"], e["kind"], e["client"] or "-", e["domain"] or "-",
                                               "  x%d" % e["count"] if e["count"] > 1 else "", e["detail"]))
    return 0


def cmd_devices(ns, out=print):
    if not devices_path().exists():
        out("no devices recorded yet (%s does not exist - the server creates it)" % devices_path())
        return 0
    devs = load_devices_readonly().devices()
    if ns.json:
        out(json.dumps(devs, indent=1))
        return 0
    if not devs:
        out("no devices recorded yet")
    for d in devs:
        name = d.get("label") or d.get("hostname") or d.get("vendor") or "(unnamed)"
        flags = " [random MAC]" if d.get("random_mac") else ""
        out("%-28s %-15s %-17s last seen %s%s" % (name[:28], d.get("last_ip") or "-", d.get("mac") or "-", _when(d.get("last_seen")), flags))
    return 0


def report_text(days):
    """The markdown report built from the files on disk (read-only)."""
    from . import ai, report
    from .config import ConfigError, load_config
    from .history import History
    from .querylog import QueryLog
    base = data_dir()
    try:
        manifest = json.loads((base / "manifest.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        manifest = {}
    try:
        priv = True if ai.privacy_mode(load_config()) else None
    except ConfigError:
        priv = None
    store = load_events_readonly() if events_path().exists() else None
    devs = load_devices_readonly().devices() if devices_path().exists() else None
    hist_obj = History(QueryLog(), base / "history.json")
    hist = (getattr(hist_obj, "last_detailed", None) or hist_obj.last)(max(14, days * 2))
    return report.build_report(days=days, history=hist or None, events=store, devices=devs,
                               manifest=manifest or None, private=priv)


def cmd_report(ns, out=print):
    from . import report
    text = report_text(max(1, min(90, ns.days)))
    if ns.out:
        report.write_report(ns.out, text)
        out("report written to %s" % ns.out)
    else:
        _utf8_stdout()
        out(text)
    return 0


def cmd_explain(ns, out=print):
    from . import tempallow
    from .lists import Matcher, _valid
    name = _valid(ns.domain.lower())
    if not name:
        out(_bad_domain(ns.domain))
        return 2
    cfg = _config_or_none(out)
    if cfg is None:
        return 1
    out("loading the cached block lists ...")
    m = Matcher(cfg)
    fn = getattr(m, "explain", None)
    res = fn(name) if callable(fn) else None
    if not isinstance(res, dict):                      # older matcher: verdict only
        cat = m.check(name)
        res = {"name": name, "verdict": "blocked" if cat else "allowed", "category": cat or "", "sources": [],
               "allowed_by": [], "notes": ["no per-list detail available"]}
    out("%s: %s%s" % (res.get("name", name), res.get("verdict", "?"), " (%s)" % res["category"] if res.get("category") else ""))
    if res.get("matched"):
        out("  matched rule : %s" % res["matched"])
    for src in res.get("sources") or ():
        out("  found in     : %s" % " | ".join(str(src.get(k)) for k in ("type", "name", "url", "line", "matched", "rule", "detail") if src.get(k)))
    shown_temp = False
    for al in res.get("allowed_by") or ():
        if not isinstance(al, dict):
            continue
        extra = ["until %s" % _when(al["expires"])] if al.get("expires") else []
        if al.get("type") in ("temp_allow", "temporary"):
            shown_temp = True
        out("  allowed by   : %s" % " | ".join(str(v) for v in
                                               [al.get(k) for k in ("type", "domain", "name", "detail")] + extra if v))
    until = max([e for d, e in tempallow.active().items() if name == d or name.endswith("." + d)] or [0])
    if until and not shown_temp:
        out("  temporarily allowed until %s" % _when(until))
    for note in res.get("notes") or ():
        out("  note         : %s" % note)
    return 0


def _dashboard_host(d):
    if not d.get("enabled", True):
        return None
    host = d.get("host") or "127.0.0.1"
    host = {"0.0.0.0": "127.0.0.1", "::": "::1"}.get(host, host)
    return "[" + host + "]" if ":" in host and not host.startswith("[") else host


def notify_server(cfg=None, post=None):
    """Best effort: ask a running dashboard to re-read the allow / block files. Never raises."""
    try:
        from .config import load_config
        import urllib.request
        cfg = cfg or load_config()
        d = cfg["dashboard"]
        host = _dashboard_host(d)
        if not host:
            return False
        req = urllib.request.Request("http://%s:%d/api/reload" % (host, int(d["port"])), data=b"{}", method="POST",
                                     headers={"X-Netblock": "1", "Content-Type": "application/json",
                                              "X-Netblock-Token": d.get("token", "")})
        (post or urllib.request.urlopen)(req, timeout=2).close()
        return True
    except Exception:  # noqa: BLE001
        return False


def cmd_rule(kind, ns, out=print, notify=notify_server):
    """`netblock allow|block <domain>`: edit the permanent lists (locked + atomic, like the dashboard does)."""
    from . import fsutil, lists, safety
    d = lists._valid(ns.domain.lower())                # noqa: SLF001
    if not d:
        out(_bad_domain(ns.domain))
        return 2
    if kind == "block":
        why = safety.user_entry_unsafe_reason(d)
        if why:
            out("refused (%s): too broad to block" % why)
            return 2
    else:
        from . import tempallow
        why = tempallow.allow_refusal(d)
        if why:
            out(why)
            return 2
    target, other = (lists.ALLOWLIST_FILE, lists.CUSTOM_BLOCK_FILE) if kind == "allow" else (lists.CUSTOM_BLOCK_FILE, lists.ALLOWLIST_FILE)

    def add(lines):
        if d not in [x.strip() for x in lines]:
            lines.append(d)
        return lines
    target.parent.mkdir(parents=True, exist_ok=True)
    fsutil.edit_lines(target, add)
    fsutil.edit_lines(other, lambda lines: [x for x in lines if x.strip() != d])
    out("%s: %s  (%s)" % (kind, d, target))
    out("a running server picked the change up" if notify() else "no dashboard reachable - the DNS server reads the file at its next reload/start; the proxy within seconds")
    return 0


def cmd_allow_temp(ns, out=print):
    from . import tempallow
    from .lists import _valid
    d = _valid(ns.domain.lower())
    if not d:
        out(_bad_domain(ns.domain))
        return 2
    try:
        expiry = tempallow.add(d, ns.minutes)
    except ValueError as e:                            # too broad / protected / bad duration
        out(str(e))
        return 2
    out("%s is allowed until %s (%d min); DNS and the proxy pick it up within a couple of seconds" % (d, _when(expiry), max(1, min(1440, ns.minutes))))
    return 0


# ---- optional AI assistant (advisory only, off by default) -------------------------------------------------------
AI_DISABLED_EXIT = 3          # ai.enabled is false: nothing was sent anywhere
AI_CONFIRM_EXIT = 4           # a REMOTE endpoint needs --confirm-remote
AI_PRIVACY_EXIT = 5           # privacy mode (events.store_domains false) refuses a REMOTE endpoint


def post_dashboard(path, body, cfg=None, post=None):
    """POST to a running dashboard on this PC (same validation as the web page). (status, json) or None if nobody
    answers. Never raises."""
    import urllib.error
    import urllib.request
    try:
        from .config import load_config
        cfg = cfg or load_config()
        d = cfg["dashboard"]
        host = _dashboard_host(d)
        if not host:
            return None
        req = urllib.request.Request("http://%s:%d%s" % (host, int(d["port"]), path), data=json.dumps(body).encode(),
                                     method="POST", headers={"X-Netblock": "1", "Content-Type": "application/json",
                                                             "X-Netblock-Token": d.get("token", "")})
        try:
            with (post or urllib.request.urlopen)(req, timeout=5) as r:
                return r.status, json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:                  # 4xx: the dashboard answered, with a reason
            try:
                return e.code, json.loads(e.read() or b"{}")
            finally:
                e.close()
    except Exception:  # noqa: BLE001
        return None


def ai_local_devices():
    """The devices a rule sentence may refer to, from the files on disk (inventory + existing rules)."""
    from .config import load_config, load_settings
    from .dashboard import ai_known_devices
    rows = load_devices_readonly().devices() if devices_path().exists() else []
    rules = list(load_settings().get("clients") or []) + list(load_config().get("clients") or [])
    return ai_known_devices(rows, [c for c in rules if isinstance(c, dict)])


def _ai_label(source):
    return ("Suggestion (parsed on this PC, no AI model used) - review before applying" if source == "curated"
            else "AI suggestion - review before applying")


def ai_save_rule(rule, out=print, post=None, replace=False):
    """Store a proposed rule through the dashboard's own validated path: a running dashboard is asked first (the rule is
    live at once); with none running the same Admin.save_client writes data/settings.json (live at the next start)."""
    original = rule.get("name") if replace else None
    hit = post_dashboard("/api/clients", {"client": rule, "original": original}, post=post)
    if hit is not None:
        status, data = hit
        if status == 200:
            out("saved - the running server applies it immediately")
            return 0
        out("not saved: %s" % (data.get("error") if isinstance(data, dict) else status))
        return 1
    import types
    from . import admin
    from .config import load_config, load_settings
    holder = types.SimpleNamespace(settings=load_settings())
    try:
        admin.Admin(load_config(), holder, types.SimpleNamespace(), None).save_client(rule, original)
    except (admin.AdminError, ValueError) as e:
        out("not saved: %s" % e)
        return 1
    out("saved to settings.json - no server is running, so it applies at the next start")
    return 0


def cmd_ai(ns, out=print, input_fn=input, transport=None, post=None):
    """netblock ai status | rule "<sentence>" [--save [--yes]] | summarize [--days N]. Every answer is a PROPOSAL:
    nothing is saved unless --save is given AND confirmed (type yes, or --yes)."""
    from . import ai
    base = _config_or_none(out)
    if base is None:
        return 1
    try:
        cfg = ai.AiConfig.from_cfg(base)
    except ai.AiConfigError as e:
        out("the ai settings are not usable: %s" % e)
        return 2
    if ns.ai_cmd == "status":
        st = ai.status(cfg)
        host = (st.get("base_url") or "").split("//")[-1].split("/")[0].rsplit("@", 1)[-1]
        out("AI assistant: %s" % ("on" if st["enabled"] else "off (default - nothing is sent anywhere)"))
        if st["enabled"]:
            out("  provider : %s, model %s" % (st["provider"], st["model"]))
            where = "this PC"
            if st["remote"]:
                where = ("REMOTE - requests are refused (privacy mode: events.store_domains is not true)"
                         if ai.privacy_mode(base) else "REMOTE - domain names leave this PC")
            out("  endpoint : %s (%s)" % (host, where))
            out("  api key  : %s" % ("set" if st["key_set"] else "not set"))
        else:
            out('  turn it on with  {"ai": {"enabled": true}}  in config.json (local Ollama); see README "Optional AI assistant"')
        for w in st["warnings"]:
            out("  note     : %s" % w)
        return 0
    if not cfg.enabled:
        out("AI assistance is disabled (ai.enabled is false in config.json) - nothing was sent anywhere.")
        return AI_DISABLED_EXIT
    if cfg.is_remote and ai.privacy_mode(base):
        out("privacy mode is on (events.store_domains is false): requests that can contain domain names are not sent "
            "to a remote AI service - nothing was sent.")
        return AI_PRIVACY_EXIT
    if cfg.is_remote and not ns.confirm_remote:
        out("the AI service is REMOTE: the data of this request (domain names / device structure) would be sent to it.")
        out("run again with --confirm-remote to send it.")
        return AI_CONFIRM_EXIT
    ask = ai.make_ask(cfg, transport=transport)
    if ns.ai_cmd == "rule":
        res = ai.rule_from_text(ns.text, ai_local_devices(), ask=ask)
        out(json.dumps({k: res.get(k) for k in ("ok", "source", "client_rule", "warnings", "error", "applied")}, indent=1))
        if not res.get("ok") or not res.get("client_rule"):
            return 1
        out(_ai_label(res.get("source")))
        if not ns.save:
            out("nothing was saved (add --save to store this rule after confirming)")
            return 0
        if not ns.yes:
            try:
                answer = input_fn("Save this rule? Type 'yes' to confirm: ")
            except (EOFError, KeyboardInterrupt):
                answer = ""
            if answer.strip().lower() != "yes":
                out("not saved")
                return 1
        if getattr(ns, "replace", False):
            return ai_save_rule(res["client_rule"], out=out, post=post, replace=True)
        return ai_save_rule(res["client_rule"], out=out, post=post)
    ps = ai.Pseudonyms()
    for dev in ai_local_devices():
        try:
            ps.alias_device(dev)
        except ValueError:
            pass
    res = ai.summarize_report(report_text(max(1, min(90, ns.days))), ask=ask, pseudonyms=ps)
    out(_ai_label(res.get("source")))
    for b in res.get("bullets") or ():
        out("- %s" % b)
    for w in res.get("warnings") or ():
        out("note: %s" % w)
    if not res.get("ok"):
        out(res.get("error") or "no summary available")
        return 1
    return 0


def cmd_update(_rest):
    from . import lists
    migrate_user_files()
    if os.environ.get("NETBLOCK_UPDATE_PROGRESS") == "1":
        import logging
        logging.basicConfig(level=logging.INFO, format="%(message)s")
        print("Checking DNS lists...")
    result = lists.download_sources()
    ok, fail = result
    if getattr(result, "busy", False):
        print("DNS list update already in progress")
    else:
        print("DNS lists: %d ok, %d failed/rejected" % (ok, fail))
        if ok:
            print("DNS reload requested" if notify_server() else "Dashboard unavailable. DNS will reload at the next refresh or start.")
    try:
        from . import engine
    except ImportError as e:
        print("proxy filter lists skipped (adblock module missing: %s)" % e)
        return 1 if fail else 0
    if os.environ.get("NETBLOCK_UPDATE_PROGRESS") == "1":
        print("Checking proxy filters...")
    ok2, fail2 = engine.download_filters()
    print("proxy filter lists: %d ok, %d failed/rejected" % (ok2, fail2))
    if ok2:
        try:
            engine.request_reload()
            print("Proxy filter reload requested")
        except OSError as e:
            print("Could not request a proxy reload: %s" % e)
            return 1
    return 1 if (fail or fail2) else 0


def cmd_config(rest):
    if not rest or rest[0] != "check":
        print("usage: netblock config check")
        return 2
    cfg, problems = load_config_problems()
    where = os.environ.get("NETBLOCK_CONFIG") or CONFIG_PATH
    if cfg is None:
        print("config.json is NOT valid: " + problems[0])
        return 1
    errors = [p for p in problems if not p.startswith("[warning]")]
    if problems:
        print("%s loads, but:" % where)
        for p in problems:
            print("  - " + p)
    if errors:
        return 1                                   # warnings alone do not fail the check
    print("config is valid%s (%s)" % (" (with warnings)" if problems else "", where))
    return 0


def build_parser():
    ap = argparse.ArgumentParser(
        prog="netblock", description="netblock - network-wide ad blocker",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="environment:\n"
               "  NETBLOCK_HOME      base folder for config.json, data/ and logs/ (default: the source checkout)\n"
               "  NETBLOCK_USER_DIR  folder of allowlist.txt / custom_blocklist.txt / rewrites.txt / custom_filters.txt\n"
               "                     (default: <data>/user; old copies next to the code are moved there once)\n\n"
               "more: `netblock unpin --list` shows hosts the proxy tunnels automatically; `netblock config check`\n"
               "validates config.json; `netblock doctor` checks the whole installation; `netblock events`,\n"
               "`netblock devices`, `netblock report` and `netblock explain <domain>` read what the server recorded;\n"
               "`netblock doctor` also shows what holds port 53, the network profile and the sleep timers;\n"
               "`netblock allow-temp <domain>` is the quick fix for a broken site; `netblock ai status|rule|summarize` is the\n"
               "optional, advisory AI assistant (off by default).")
    ap.add_argument("--version", action="version", version="netblock %s" % __version__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status", help="health check of a running server", add_help=False)
    sub.add_parser("doctor", help="check the installation")
    sub.add_parser("info", help="addresses for your router / devices")
    r = sub.add_parser("run", help="run dns or proxy in the foreground", add_help=False)
    r.add_argument("target", choices=["dns", "proxy"])
    sub.add_parser("update", help="download the newest lists now")
    c = sub.add_parser("config", help="config tools: `config check` validates config.json", add_help=False)
    c.add_argument("action", nargs="?")
    u = sub.add_parser("unpin", help="unpin <host> | unpin --list: stop tunnelling a host the proxy bypassed on its own",
                       add_help=False)
    u.add_argument("host", nargs="?")
    e = sub.add_parser("events", help="recent security events (read-only)")
    e.add_argument("--limit", type=int, default=20)
    e.add_argument("--kind")
    e.add_argument("--min-severity", dest="min_severity", choices=["info", "low", "medium", "high", "critical"])
    e.add_argument("--json", action="store_true")
    dv = sub.add_parser("devices", help="devices seen on the network (read-only)")
    dv.add_argument("--json", action="store_true")
    rp = sub.add_parser("report", help="markdown report from the data on disk (read-only)")
    rp.add_argument("--days", type=int, default=7)
    rp.add_argument("--out", help="write to this file instead of printing")
    ex = sub.add_parser("explain", help="which list blocks (or allows) a domain")
    ex.add_argument("domain")
    for name, hlp in (("allow", "always allow a domain"), ("block", "always block a domain")):
        sp = sub.add_parser(name, help=hlp)
        sp.add_argument("domain")
    at = sub.add_parser("allow-temp", help="site is broken: allow a domain for a while")
    at.add_argument("domain")
    at.add_argument("minutes", nargs="?", type=int, default=15)
    ai = sub.add_parser("ai", help="optional AI assistant (advisory only, off by default): status | rule | summarize")
    aisub = ai.add_subparsers(dest="ai_cmd", required=True)
    aisub.add_parser("status", help="is it on, which model, local or remote")
    ar = aisub.add_parser("rule", help="turn a sentence into a device rule (prints a proposal; --save stores it)")
    ar.add_argument("text")
    ar.add_argument("--save", action="store_true", help="store the proposed rule after confirmation")
    ar.add_argument("--replace", action="store_true", help="with --save: replace an existing dashboard rule with the same name")
    ar.add_argument("--yes", action="store_true", help="with --save: skip the typed confirmation")
    ar.add_argument("--confirm-remote", action="store_true", help="allow sending data to a REMOTE AI service")
    asu = aisub.add_parser("summarize", help="short summary of the report")
    asu.add_argument("--days", type=int, default=7)
    asu.add_argument("--confirm-remote", action="store_true", help="allow sending data to a REMOTE AI service")
    return ap


# Commands that read or write the user's files (data/user, events, devices ...): the legacy copies next to the code
# must have been moved first, or `netblock allow x` run before the first server start creates a fresh data/user file and
# the old lists are silently orphaned.
MIGRATING_COMMANDS = ("doctor", "explain", "events", "devices", "report", "allow", "block", "allow-temp", "ai")


def main(argv=None):
    _safe_streams()
    argv = list(sys.argv[1:] if argv is None else argv)
    # `run` and `status` forward unknown options to the program they start, so split them off first.
    if argv and argv[0] in ("run", "status", "config", "unpin") and not (len(argv) > 1 and argv[1] in ("-h", "--help")):
        if argv[0] == "run":
            if len(argv) < 2 or argv[1] not in ("dns", "proxy"):
                print("usage: netblock run dns|proxy [options]")
                return 2
            return cmd_run(argv[1], argv[2:])
        if argv[0] == "status":
            return cmd_status(argv[1:])
        if argv[0] == "unpin":
            return cmd_unpin(argv[1:])
        return cmd_config(argv[1:])
    ns = build_parser().parse_args(argv)
    if ns.cmd in MIGRATING_COMMANDS:
        migrate_user_files()
    if ns.cmd == "doctor":
        return run_doctor()
    if ns.cmd == "info":
        return cmd_info([])
    if ns.cmd == "update":
        return cmd_update([])
    if ns.cmd == "events":
        return cmd_events(ns)
    if ns.cmd == "devices":
        return cmd_devices(ns)
    if ns.cmd == "report":
        return cmd_report(ns)
    if ns.cmd == "explain":
        return cmd_explain(ns)
    if ns.cmd in ("allow", "block"):
        return cmd_rule(ns.cmd, ns)
    if ns.cmd == "allow-temp":
        return cmd_allow_temp(ns)
    if ns.cmd == "ai":
        return cmd_ai(ns)
    return 2


if __name__ == "__main__":
    sys.exit(main())
