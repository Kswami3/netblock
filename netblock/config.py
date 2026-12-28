"""Configuration loading. Defaults live here; config.json overrides them (deep merge).

Environment overrides:
  NETBLOCK_CONFIG    use a different config file (used by the tests)
  NETBLOCK_SETTINGS  use a different runtime-settings file (dashboard toggles)
  NETBLOCK_HOME      base folder for config.json, data/, logs/ and .env. Default: the source checkout. Needed when
                     netblock is pip-installed (otherwise those would land inside site-packages).
  NETBLOCK_USER_DIR  folder for the user-edited text files (allowlist.txt, custom_blocklist.txt, rewrites.txt,
                     custom_filters.txt). Default: <data>/user. When set, legacy files are NOT migrated into it.
"""
import copy
import json
import logging
import os
import ipaddress
import pathlib
import re
import shutil
import sys
import threading

log = logging.getLogger("netblock.config")

CODE_ROOT = pathlib.Path(__file__).resolve().parent.parent       # where the program's code lives
_home = os.environ.get("NETBLOCK_HOME", "").strip()
ROOT = pathlib.Path(_home).expanduser().resolve() if _home else CODE_ROOT   # where config / data / logs live
CONFIG_PATH = ROOT / "config.json"
DATA_DIR = ROOT / "data"
SETTINGS_PATH = DATA_DIR / "settings.json"
LOG_DIR = ROOT / "logs"
ENV_FILE = ROOT / ".env"                # optional KEY=VALUE secrets file (never commit it)
TOKEN_ENV = "NETBLOCK_DASHBOARD_TOKEN"

# The text files the dashboard / the user edit. They live in data/user (inside the one folder the running
# service must be able to write - see install_tasks.ps1 and docker-compose.yml), not next to the code.
_ud = os.environ.get("NETBLOCK_USER_DIR", "").strip()
USER_DIR_OVERRIDDEN = bool(_ud)
USER_DIR = pathlib.Path(_ud).expanduser().resolve() if _ud else DATA_DIR / "user"
USER_FILE_NAMES = ("allowlist.txt", "custom_blocklist.txt", "rewrites.txt", "custom_filters.txt")
ALLOWLIST_FILE = USER_DIR / "allowlist.txt"
CUSTOM_BLOCK_FILE = USER_DIR / "custom_blocklist.txt"
REWRITES_FILE = USER_DIR / "rewrites.txt"
CUSTOM_FILTERS_FILE = USER_DIR / "custom_filters.txt"
_warned_legacy = set()


class ConfigError(Exception):
    """config.json (or another config file) cannot be used; the message is meant to be shown to the user."""


def pause_file():
    """File that carries the dashboard's 'pause blocking' state to other processes (the proxy):
    plain text, the epoch second until which blocking is paused. Absent / past = not paused."""
    return pathlib.Path(os.environ.get("NETBLOCK_PAUSE_FILE") or (DATA_DIR / "pause_until.txt"))

def _is_blank(path):
    """True when the file is empty / whitespace only (an unreadable file is NOT blank: never replace what we cannot see)."""
    try:
        return not path.read_text(encoding="utf-8-sig", errors="ignore").strip()
    except OSError:
        return False


def _copy_atomic(src, dst):
    """copy2 to a temp name next to `dst`, then os.replace: a failed copy never leaves a half-written `dst` behind
    (which would block every later migration, since a target that exists is never overwritten)."""
    tmp = dst.with_name(dst.name + ".migrating")
    try:
        shutil.copy2(str(src), str(tmp))
        os.replace(str(tmp), str(dst))
    except BaseException:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise


def migrate_user_files(legacy_root=None, user_dir=None):
    """Make sure the user text files exist in the user folder, moving them there from their old home next to the
    code (<root>/allowlist.txt ...) the first time. Rules:
      * a legacy file is MOVED when the target does not exist, or when the target is empty / whitespace only and
        the legacy file has content (e.g. a `netblock allow x` run before the first start created an empty target
        - the old lists must not be orphaned by that). A non-empty target is never overwritten, and a legacy file is
        never deleted while a different non-empty target exists (a warning is logged once instead);
      * idempotent; never raises (read-only folder, antivirus lock ... -> log and continue);
      * the copy fallback (another drive) is atomic;
      * when NETBLOCK_USER_DIR is set the user manages that folder: files are created, legacy ones are left alone
        (unless a folder is passed explicitly, as the tests do).
    Returns the list of file names that were moved."""
    explicit = user_dir is not None
    legacy_root = pathlib.Path(legacy_root) if legacy_root is not None else ROOT
    target_dir = pathlib.Path(user_dir) if explicit else USER_DIR
    moved = []
    try:
        target_dir.mkdir(parents=True, exist_ok=True)
    except OSError as e:
        log.warning("cannot create %s (%s) - the allow/block lists cannot be saved there", target_dir, e)
        return moved
    migrate = explicit or not USER_DIR_OVERRIDDEN
    for name in USER_FILE_NAMES:
        legacy, target = legacy_root / name, target_dir / name
        try:
            if migrate and legacy.is_file() and legacy.resolve() != target.resolve():
                replace_blank = target.exists() and _is_blank(target) and not _is_blank(legacy)
                if target.exists() and not replace_blank:
                    if legacy.stat().st_size and (str(legacy), str(target)) not in _warned_legacy:
                        _warned_legacy.add((str(legacy), str(target)))
                        log.warning("%s exists next to the code AND in %s - the one in %s is used; "
                                    "merge or delete the old one by hand", legacy, target_dir, target_dir)
                else:
                    try:
                        os.replace(str(legacy), str(target))     # also replaces an empty target (Windows too)
                    except OSError:                              # e.g. another drive: copy atomically, then remove
                        _copy_atomic(legacy, target)
                        try:
                            legacy.unlink()
                        except OSError:
                            log.warning("copied %s to %s but could not remove the original", legacy, target)
                    moved.append(name)
                    log.info("moved %s -> %s%s", legacy, target, " (replacing an empty file)" if replace_blank else "")
            if not target.exists():
                target.touch()
        except OSError as e:
            log.warning("user file %s: %s", name, e)
    return moved


_HG = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/"

DEFAULTS = {
    "dns": {
        # Where to listen. "0.0.0.0" (default) = every interface; if another program (on Windows usually Internet
        # Connection Sharing) already holds 0.0.0.0:53, netblock falls back to this PC's own addresses on its own.
        # "auto" = skip the wildcard and always listen on 127.0.0.1 + this PC's private addresses (inside
        # `allowed_networks`), following address changes. A concrete address or a list = exactly those, as written.
        "listen": "0.0.0.0",
        "port": 53,
        # In the fallback / "auto" mode: how often (seconds, 5-3600) the PC's addresses are re-checked, so a new
        # Wi-Fi / router / DHCP lease / VPN is followed without editing anything. Ignored for a fixed `listen`.
        "rebind_seconds": 15,
        # true (default): when another program holds 0.0.0.0:<port>, listen on this PC's own addresses instead of failing.
        # false: keep the old behaviour - retry for about a minute, then exit with an error.
        "follow_addresses": True,
        # Plain "1.1.1.1", "1.1.1.1:5353", or DNS-over-TLS "tls://1.1.1.1" / "tls://dns.quad9.net".
        "upstream": ["1.1.1.1", "9.9.9.9"],
        "upstream_mode": "parallel",     # "parallel" = fastest answer wins, "failover" = in order
        "cache": True,
        "optimistic_cache": True,        # serve an expired answer instantly, refresh in background
        "stale_seconds": 3600,
        "update_hours": 24,              # re-download lists this often (0 = never)
        "block_doh_canary": True,        # makes Firefox/Chrome fall back to our DNS instead of DoH
        "block_mode": "null_ip",         # "null_ip" (0.0.0.0 / ::), "nxdomain" or "refused"
        "blocked_ttl": 10,               # short, so an allow-list change takes effect quickly
        # Only these clients may use the server (stops it becoming an open resolver on the internet).
        "allowed_networks": ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
                             "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10"],
        "ratelimit_qps": 300,            # per client; 0 = unlimited
        "query_log": True,               # keep the last queries in memory for the dashboard
        # Extra IPv6 listen address (e.g. "::"); "" = IPv4 only. `listen` may also be a list of addresses.
        # NOTE: `allowed_networks` above only lists private/link-local IPv6 ranges. Devices that use an
        # ISP-delegated GLOBAL address (the usual home case) are REFUSED until you add your prefix (e.g.
        # "2001:db8:1234::/48") to `allowed_networks`; the server logs a warning at startup when it sees this.
        "listen6": "",
        # Names under these domains (e.g. ["lan", "home.arpa"]) and the private reverse zones are asked of
        # `server` (your router, e.g. "192.168.1.1") only - never of the public upstreams, never blocked.
        "local_forward": {"domains": [], "server": ""}
    },
    "dashboard": {
        "enabled": True,
        "host": "127.0.0.1",             # keep on loopback; for LAN access set a token below
        "port": 3000,
        "token": "",                     # required when host is not loopback
        # Extra Host-header values the dashboard answers to (e.g. ["nas.home", "192.168.1.5"]); the port is added.
        # When `host` is not loopback this machine's own LAN addresses and host name are allowed automatically.
        "allowed_hosts": []
    },
    # Whole services to block for everybody (ids: see netblock/services.py, e.g. "tiktok", "roblox").
    # Also toggleable from the dashboard (saved in data/settings.json).
    "blocked_services": [],
    "safe_search": False,            # force safe search on Google / Bing / DuckDuckGo / YouTube (moderate)
    # Per-device rules; first entry whose `ids` (IP or CIDR) match the client wins, e.g.
    #   {"name": "Kids tablet", "ids": ["192.168.1.50"], "blocked_services": ["tiktok", "roblox"],
    #    "categories_on": ["adult"], "safe_search": true}
    #   {"name": "Debug PC", "ids": ["192.168.1.9"], "filtering": false}   -> no blocking at all
    "clients": [],
    # Download hardening (see netblock/fetch.py). popular_url: OPTIONAL popularity guard - an https URL of a
    # top-sites ranking (a Tranco-style "top-1m.csv.zip" or a plain "rank,domain" CSV). Its top `popular_top`
    # domains are then refused as block entries coming from downloaded lists UNLESS at least
    # `popular_min_lists` independent lists agree (doubleclick.net is in every list; a popular bank in ONE list
    # is a poisoned list). "" = disabled (default; needs a one-off download, nothing is sent from your network
    # except that request).
    "safety": {"max_list_mb": 64, "min_entries": 50, "shrink_ratio": 0.5, "allow_http": False,
               "popular_url": "", "popular_top": 10000, "popular_min_lists": 2,
               # Whole-transfer limit for one list download (a server that drips bytes must not hold the update lock).
               "download_timeout_s": 120},
    # Defensive DNS heuristics (netblock/detect.py). Each mode is "block" (answer as blocked + event),
    # "log" (event only) or "off". An allow-list entry or a temporary "site is broken" allow always wins.
    #   lookalike    IDN names (xn--) whose look-alike form equals a well-known brand on someone else's domain
    #   mixed_script IDN names mixing scripts inside one label (Latin + Cyrillic ...)
    #   dga          algorithmically generated looking registrable names (only judged for names that resolve)
    #   tunnel       DNS tunnelling / exfiltration patterns per device and domain
    #   typosquat    one-letter-off versions of well-known brands (false-positive prone: off by default)
    #   cname_cloak  a name whose CNAME chain ends at a blocked tracker/ad/threat domain on ANOTHER registrable
    #                domain. Default "log": e-mail click-tracking and marketing vanity domains legitimately CNAME
    #                into tracker-listed hosts, and "block" would break those links. Set "block" to enforce it.
    # Values are case-insensitive; an unknown value falls back to the documented default (it never means "off").
    "detection": {"enabled": True, "lookalike": "block", "mixed_script": "log", "dga": "log",
                  "tunnel": "log", "typosquat": "off", "cname_cloak": "log"},
    # Security events (data/events.jsonl): threats, DoH-bypass attempts, detections, new devices.
    "events": {"enabled": True, "keep_days": 30, "max_events": 5000, "store_domains": True},
    # Opt in to weekly Markdown reports after one hour of uptime or two days of history.
    # Retain at most `keep` files, each at most `keep_days` old.
    "report": {"weekly": False, "keep": 12, "keep_days": 90},
    # OPTIONAL AI helpers (netblock/ai.py): off by default. Local Ollama on loopback by default; a remote endpoint
    # needs allow_remote true + https and sends domain names to that service. The API key is NEVER read from
    # this file: use the NETBLOCK_AI_KEY environment variable or a .env line.
    "ai": {"enabled": False, "provider": "ollama", "base_url": "", "model": "", "timeout": 30,
           "max_input_chars": 4000, "allow_remote": False},
    # Layer 1: domain blocking. Each category: enabled flag + remote list URLs
    # (hosts / domain-per-line / ||domain^ formats). Built-in lists are always added on top.
    "categories": {
        "ads": {
            "enabled": True,
            "sources": [
                "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
                "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt",
                "https://adaway.org/hosts.txt",                      # AdAway's curated list
                _HG + "popupads-onlydomains.txt"
            ]
        },
        # Regional/mobile-app ad hosts (Shadowrocket-ADBlock-Rules-Forever; only its "Reject" rules are used)
        "regional_ads": {
            "enabled": True,
            "sources": ["https://raw.githubusercontent.com/Johnshall/Shadowrocket-ADBlock-Rules-Forever/release/sr_ad_only.conf"]
        },
        "trackers": {
            "enabled": True,
            "sources": [
                _HG + "pro.plus-onlydomains.txt",
                "https://v.firebog.net/hosts/Easyprivacy.txt"
            ]
        },
        "threats": {"enabled": True, "sources": [_HG + "tif-onlydomains.txt"]},   # malware / phishing
        "doh_bypass": {"enabled": True, "sources": [_HG + "doh-onlydomains.txt"]},  # stops DNS-over-HTTPS bypass
        # Adult content: loaded, but ONLY applied to clients that list "adult" in `categories_on`
        # (set "client_only": false to apply it to the whole network).
        "adult": {"enabled": True, "client_only": True, "sources": [_HG + "nsfw-onlydomains.txt"]},
        # Newly registered domains (last 7 days): most phishing / scam sites are days old. OFF by default and
        # client-only (apply it to chosen devices with "categories_on": ["nrd"]). Large list: enable it first
        # in the dashboard's Blocking tab. NOTE: the exact file name below follows HaGeZi's naming scheme
        # (nrd7 / nrd14 / nrd30 ...) and was not verified against the live repository when it was added.
        "nrd": {"enabled": False, "client_only": True, "sources": [_HG + "nrd7-onlydomains.txt"]},
        "social_tracking": {"enabled": True, "sources": []},
        "push_notifications": {"enabled": True, "sources": []},
        "cookie_consent": {"enabled": True, "sources": []}
    },
    # Layer 2: the filtering proxy. A real filter-list engine (Brave's adblock-rust, the same
    # one behind uBlock-style blocking) blocks requests by URL and hides elements per site.
    "filters": {
        "enabled": True,
        "update_hours": 24,
        "custom_rules": [],          # your own ABP/uBO-syntax rules, e.g. "||ads.example.com^"
        # uBO-style scriptlets (##+js) run code inside pages. Off: the engine's injected_script is ignored.
        "allow_scriptlets": False,
        "lists": {
            "easylist":            {"enabled": True, "url": "https://easylist.to/easylist/easylist.txt"},
            "easyprivacy":         {"enabled": True, "url": "https://easylist.to/easylist/easyprivacy.txt"},
            "ublock-filters":      {"enabled": True, "url": "https://ublockorigin.github.io/uAssets/filters/filters.txt"},
            "ublock-privacy":      {"enabled": True, "url": "https://ublockorigin.github.io/uAssets/filters/privacy.txt"},
            "ublock-badware":      {"enabled": True, "url": "https://ublockorigin.github.io/uAssets/filters/badware.txt"},
            "ublock-quick-fixes":  {"enabled": True, "url": "https://ublockorigin.github.io/uAssets/filters/quick-fixes.txt"},
            "ublock-unbreak":      {"enabled": True, "url": "https://ublockorigin.github.io/uAssets/filters/unbreak.txt"},
            "ublock-annoyances-cookies": {"enabled": True, "url": "https://ublockorigin.github.io/uAssets/filters/annoyances-cookies.txt"},
            "ublock-annoyances-others":  {"enabled": True, "url": "https://ublockorigin.github.io/uAssets/filters/annoyances-others.txt"},
            "adguard-base":        {"enabled": True, "url": "https://filters.adtidy.org/extension/ublock/filters/2.txt"},
            "adguard-mobile":      {"enabled": True, "url": "https://filters.adtidy.org/extension/ublock/filters/11.txt"},
            "adguard-annoyances":  {"enabled": True, "url": "https://filters.adtidy.org/extension/ublock/filters/14.txt"},
            "fanboy-annoyance":    {"enabled": True, "url": "https://secure.fanboy.co.nz/fanboy-annoyance.txt"},
            "fanboy-cookiemonster": {"enabled": True, "url": "https://secure.fanboy.co.nz/fanboy-cookiemonster.txt"},
            "fanboy-social":       {"enabled": True, "url": "https://secure.fanboy.co.nz/fanboy-social.txt"},
            "peter-lowe":          {"enabled": True, "url": "https://pgl.yoyo.org/adservers/serverlist.php?hostformat=adblockplus&showintro=0&mimetype=plaintext"}
        },
        "resources_url": "https://raw.githubusercontent.com/brave/adblock-resources/master/dist/resources.json"
    },
    # PAC and the proxy serve this machine by default. Configure both addresses for trusted LAN clients.
    "pac": {"enabled": True, "host": "127.0.0.1", "port": 8081, "advertise_host": "", "fail_open": True},
    "proxy": {
        "listen_host": "127.0.0.1",
        "listen_port": 8080,
        # The page's Content-Security-Policy is KEPT: the injected blocks are allowed by nonce or sha256 hash.
        # Leave a policy intact when it cannot be rewritten safely.
        "strip_csp": False,
        "allow_local_destinations": False,   # tests only: let the proxy reach loopback / its own addresses
        "block_doh": True,       # refuse DNS-over-HTTPS requests that pass through the proxy
        "youtube_ads": True,     # best-effort: strip ad data from YouTube player/feed responses
        # Never touch these (banking, auth, OS updates). Suffix match on hostname.
        # ADD YOUR OWN BANK / WORK SITES HERE.
        "bypass_hosts": [
            "paypal.com", "stripe.com", "apple.com", "icloud.com", "microsoft.com",
            "live.com", "microsoftonline.com", "windowsupdate.com", "gov", "bank",
            "gov.uk", "gov.au", "gov.in", "nic.in", "gob.mx", "go.jp",
            # its service runs as LocalSystem, which does not trust a certificate installed for the user
            "tailscale.com", "tailscale.io",
            # Git for Windows trusts its own certificate list, not the Windows one
            "github.com"
        ]
    },
    "cosmetic": {
        "cookie_consent": True,         # hide cookie banners / consent walls
        "auto_reject_cookies": False,   # opt in to clicking "Reject all" on known consent platforms
        "basic_distraction": True,      # app-install bars, subscribe/pay nags, sticky video boxes
        "enhanced_distraction": True,   # heuristics: newsletter popups, floating videos, surveys
        "hide_ai_summaries": True,      # hide AI answer boxes on search engines
        "google_web_only": True,        # add udm=14 to Google searches (Web tab = no AI Overview)
        "block_push_prompts": True,     # deny Notification / Push API prompts
        "popup_guard": True,            # block pop-ups / pop-unders / "click anywhere" overlays (needs the proxy + CA)
        "popup_strict": False,          # True: never allow a script-opened cross-site window (may break odd sign-ins)
        "popup_allow_hosts": [],        # sites where the pop-up guard is off, e.g. ["bank.example"]
        "block_social_tracking": True,  # block Facebook/X/LinkedIn... pixels & widgets by URL
        "extra_css": "",                # your own selectors, e.g. ".annoying{display:none!important}"
        "extra_ai_selectors": [],       # extra CSS selectors for AI summary boxes
        "skip_hosts": [                 # sites where heuristics are never applied
            "youtube.com", "twitch.tv", "netflix.com", "vimeo.com", "tiktok.com",
            "primevideo.com", "disneyplus.com", "hulu.com", "spotify.com", "zoom.us",
            "meet.google.com", "teams.microsoft.com", "github.com", "figma.com"
        ],
        "push_allow_hosts": [           # sites allowed to ask for notifications
            "web.whatsapp.com", "mail.google.com", "calendar.google.com",
            "outlook.office.com", "outlook.live.com", "app.slack.com", "discord.com",
            "web.telegram.org", "messenger.com", "teams.microsoft.com"
        ]
    }
}


def _merge(base, over):
    for k, v in over.items():
        if isinstance(v, dict) and isinstance(base.get(k), dict):
            _merge(base[k], v)
        else:
            base[k] = v
    return base


# Sections whose keys are user-chosen names (not a fixed schema) - never reported as "unknown".
_FREE_SECTIONS = {"categories"}
# Keys the code reads with .get() that are deliberately not in DEFAULTS.
_TOLERATED = {"proxy": {"enabled", "pin_min_clients"}}
_reported = set()


def unknown_keys(user, defaults=None):
    """Dotted paths of keys in the user's config that the program does not know (top level + one level)."""
    defaults = DEFAULTS if defaults is None else defaults
    out = []
    for k, v in user.items():
        if k not in defaults:
            out.append(k)
        elif isinstance(v, dict) and isinstance(defaults[k], dict) and k not in _FREE_SECTIONS:
            known = set(defaults[k]) | _TOLERATED.get(k, set())
            out.extend("%s.%s" % (k, kk) for kk in v if kk not in known)
    return out


_IDNA_DIFFERS = "\u00df\u03c2\u03f2\u200c\u200d"     # sharp s, final / lunate sigma, ZWNJ, ZWJ: IDNA2003 (Python) != IDNA2008 (browsers)
_DOT_VARIANTS = "\u3002\uff0e\uff61"                  # ideographic / fullwidth full stops count as "."


def normalize_host_entry(h):
    """Canonical form of one host entry of a suffix list (proxy.bypass_hosts, cosmetic.*_hosts): trimmed, lower-case,
    without a leading "*." / "." / trailing "." / ":port", non-ASCII labels in punycode (what the proxy and the browser
    see). None for anything that is not text or cannot be one plain DNS name that the proxy, the PAC file and the
    page script all match the same way (IPv6 literals, underscores, spaces, characters whose punycode differs between
    IDNA versions ...)."""
    if not isinstance(h, str):
        return None
    s = h.strip().lower()
    for d in _DOT_VARIANTS:
        s = s.replace(d, ".")
    while s.startswith("*."):
        s = s[2:]
    head, sep, port = s.rpartition(":")
    if sep:
        if not port.isascii() or not port.isdigit() or ":" in head:
            return None
        s = head
    s = s.strip().strip(".")
    if not s or any(c.isspace() or not c.isprintable() or c in _IDNA_DIFFERS for c in s):
        return None
    if not s.isascii():
        try:
            s = s.encode("idna").decode("ascii")
        except UnicodeError:
            return None
    if len(s) > 253 or not _BYPASS_RE.fullmatch(s) or any(len(label) > 63 for label in s.split(".")):
        return None
    return s


def host_entry_issue(h):
    """None for a usable host-list entry, else ("error" | "warning", what is wrong) for the validation report."""
    n = normalize_host_entry(h)
    if n is not None:
        if re.search(r":\d+\Z", h.strip()):
            return "warning", "port restriction ignored; the whole host %s is matched" % n
        return None
    if not isinstance(h, str):
        return "error", "is not text"
    t = h.strip()
    if "/" in t:
        return "error", ("is not supported: CIDR ranges, URLs and paths cannot be used here - write the host name only "
                         "(bank.com, *.bank.com or .bank.com: each matches bank.com and its subdomains)")
    if any(c in _IDNA_DIFFERS for c in t.lower()):
        return "error", ("contains a character that browsers and Python encode differently - write it in punycode "
                         "(xn--...)")
    return "error", 'is not a plain host name (e.g. mybank.com; no spaces, "_" or IPv6)'


def host_list(v):
    """str_list() whose entries went through normalize_host_entry (unusable ones are dropped)."""
    return list(dict.fromkeys(n for n in map(normalize_host_entry, str_list(v)) if n))


def str_list(v):
    """A setting that should be a list of text values: one text value counts as a one-element list; anything that
    is not text (or blank) is dropped."""
    if isinstance(v, str):
        v = [v]
    if not isinstance(v, (list, tuple)):
        return []
    return [x.strip() for x in v if isinstance(x, str) and x.strip()]


def read_dotenv(path=None):
    """Minimal KEY=VALUE parser for the optional .env file ('#' comments, optional quotes, 'export ')."""
    out = {}
    try:
        text = pathlib.Path(path or ENV_FILE).read_text(encoding="utf-8-sig")
    except OSError:
        return out
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        if line.startswith("export "):
            line = line[7:].lstrip()
        k, _, v = line.partition("=")
        v = v.strip()
        if len(v) >= 2 and v[0] in "\"'" and v.find(v[0], 1) > 0:
            v = v[1:v.index(v[0], 1)]                       # quoted: everything up to the closing quote
        else:
            v = re.split(r"\s+#", v, maxsplit=1)[0].strip()  # unquoted: an inline "# comment" is not the value
        out[k.strip()] = v
    return out


def dashboard_token(cfg_token=""):
    """The dashboard token: environment variable, else the .env file, else config.json's value."""
    return os.environ.get(TOKEN_ENV) or read_dotenv().get(TOKEN_ENV) or cfg_token or ""


_LF_HOST_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9\-]{0,62}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9\-]{0,62}[A-Za-z0-9])?)*$")


def validate_local_forward(dns):
    """Check (and normalise, in place) `dns.local_forward`. Clearly wrong values raise ConfigError with a
    readable message instead of a traceback deep inside the resolver."""
    lf = dns.get("local_forward", {})
    if not isinstance(lf, dict):
        raise ConfigError('dns.local_forward must be an object like {"domains": ["lan"], "server": "192.168.1.1"}')
    doms = lf.get("domains", [])
    if not isinstance(doms, list):
        raise ConfigError('dns.local_forward.domains must be a list of domain names, e.g. ["lan", "home.arpa"]')
    clean = []
    for d in doms:
        if not isinstance(d, str):
            raise ConfigError("dns.local_forward.domains: %r is not a text value" % (d,))
        c = d.strip().lower()
        while c.startswith("*."):
            c = c[2:]
        c = c.strip(".")
        if not c or "*" in c or "/" in c or re.search(r"\s", c):
            raise ConfigError("dns.local_forward.domains: %r is not a usable domain name (examples: lan, home.arpa)" % d)
        if c not in clean:
            clean.append(c)
    server = lf.get("server", "")
    if not isinstance(server, str):
        raise ConfigError("dns.local_forward.server must be text such as 192.168.1.1 or 192.168.1.1:53")
    server = server.strip()
    if server:
        rest = server[6:] if server.startswith("tls://") else server
        host, port = rest, None
        if rest.startswith("["):
            end = rest.find("]")
            if end < 0:
                host, port = "", "bad"
            else:
                host = rest[1:end]
                tail = rest[end + 1:]
                if tail.startswith(":"):
                    port = tail[1:]
                elif tail:
                    port = "bad"
        elif rest.count(":") == 1:
            host, port = rest.split(":")
        bad = port is not None and not (port.isdigit() and 0 < int(port) < 65536)
        if not bad:
            try:
                ipaddress.ip_address(host)
            except ValueError:
                bad = not (host and not host.replace(".", "").isdigit() and _LF_HOST_RE.match(host))
        if bad:
            raise ConfigError("dns.local_forward.server %r is not a valid address (use e.g. 192.168.1.1 or "
                              "192.168.1.1:53)" % server)
    dns["local_forward"] = {"domains": clean, "server": server}

# ---- validation --------------------------------------------------------------------------------------
_SECTIONS = ("dns", "dashboard", "safety", "categories", "filters", "pac", "proxy", "cosmetic",
             "detection", "events", "report", "ai")
DETECTION_MODES = frozenset(("lookalike", "mixed_script", "dga", "tunnel", "typosquat", "cname_cloak"))
_UPSTREAM_RE = re.compile(r"^(tls://)?([A-Za-z0-9.\-]+|[0-9A-Fa-f:]+|\[[0-9A-Fa-f:]+\])(:\d{1,5})?$")
_BYPASS_RE = re.compile(r"[a-z0-9]([a-z0-9\-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9\-]*[a-z0-9])?)*")


def _normalize_mac(mac):
    """Canonical aa:bb:cc:dd:ee:ff, or None (lazy: config must stay importable without the devices module)."""
    try:
        from .devices import normalize_mac
        return normalize_mac(mac)
    except Exception:  # noqa: BLE001
        return mac if isinstance(mac, str) and len(mac) >= 12 else None


def _hard_shape_check(cfg):
    """Shapes the program cannot work around: raise ConfigError (the message names the setting)."""
    for sec in _SECTIONS:
        if not isinstance(cfg.get(sec), dict):
            raise ConfigError('"%s" in the configuration must be an object' % sec)
    for key in ("clients", "blocked_services"):
        if not isinstance(cfg.get(key), list):
            raise ConfigError('"%s" in the configuration must be a list' % key)
    for name, c in cfg["categories"].items():
        if not isinstance(c, dict):
            raise ConfigError('categories.%s must be an object like {"enabled": true, "sources": [...]}' % name)
        if not isinstance(c.get("sources", []), list):
            raise ConfigError("categories.%s.sources must be a list of https URLs" % name)
    up = cfg["dns"].get("upstream")
    if not isinstance(up, list) or not all(isinstance(u, str) for u in up):
        raise ConfigError('dns.upstream must be a list of text values, e.g. ["1.1.1.1", "9.9.9.9"]')
    for sec, key in (("dns", "port"), ("dashboard", "port"), ("pac", "port"), ("proxy", "listen_port")):
        v = cfg[sec].get(key)
        if isinstance(v, bool) or not isinstance(v, int):
            raise ConfigError("%s.%s must be a whole number (a port), found %r" % (sec, key, v))
    if not isinstance(cfg["proxy"].get("bypass_hosts", []), list):
        raise ConfigError("proxy.bypass_hosts must be a list of host names")
    if not isinstance(cfg["filters"].get("lists", {}), dict):
        raise ConfigError("filters.lists must be an object {name: {enabled, url}}")


def validate_config(cfg=None):
    """Problems with a loaded configuration: a list of (level, message), level "error" | "warning".
    Things that merely look wrong are RETURNED, not raised; load_config() already raised ConfigError for shapes
    the program cannot use at all."""
    if cfg is None:
        cfg = load_config()
    out = []

    def err(msg):
        out.append(("error", msg))

    def warn(msg):
        out.append(("warning", msg))

    try:
        _hard_shape_check(cfg)
    except ConfigError as e:
        return [("error", str(e))]

    for sec, key in (("dns", "port"), ("dashboard", "port"), ("pac", "port"), ("proxy", "listen_port")):
        if not 1 <= cfg[sec][key] <= 65535:
            err("%s.%s is %d - ports must be 1-65535" % (sec, key, cfg[sec][key]))
    ports = {}
    for sec, key in (("dns", "port"), ("dashboard", "port"), ("proxy", "listen_port")) + (
            (("pac", "port"),) if cfg["pac"].get("enabled") else ()):
        ports.setdefault(cfg[sec][key], []).append("%s.%s" % (sec, key))
    for port, names in ports.items():
        if len(names) > 1:
            err("%s all use port %d - each service needs its own port" % (", ".join(names), port))

    dns = cfg["dns"]
    if not dns["upstream"]:
        err("dns.upstream is empty - add at least one resolver such as 1.1.1.1 (the defaults are used meanwhile)")
    for u in dns["upstream"]:
        m = _UPSTREAM_RE.match(u.strip())
        port = m.group(3) if m else None
        if not m or (port and not 0 < int(port[1:]) < 65536):
            err('dns.upstream: "%s" is not a resolver address (use 9.9.9.9, 1.1.1.1:5353 or tls://dns.quad9.net)' % u)
    if dns.get("upstream_mode") not in ("parallel", "failover"):
        err('dns.upstream_mode must be "parallel" or "failover" (found %r)' % (dns.get("upstream_mode"),))
    if dns.get("block_mode") not in ("null_ip", "nxdomain", "refused"):
        err('dns.block_mode must be "null_ip", "nxdomain" or "refused" (found %r)' % (dns.get("block_mode"),))
    lis = dns.get("listen", "0.0.0.0")
    if not (isinstance(lis, str) and lis.strip()) and not (
            isinstance(lis, list) and lis and all(isinstance(a, str) and a.strip() for a in lis)):
        err('dns.listen must be an address such as "0.0.0.0", the word "auto", or a list of addresses (found %r)'
            % (lis,))
    if not isinstance(dns.get("follow_addresses", True), bool):
        err("dns.follow_addresses must be true or false (found %r)" % (dns.get("follow_addresses"),))
    rb = dns.get("rebind_seconds", 15)
    if isinstance(rb, bool) or not isinstance(rb, (int, float)) or not 5 <= rb <= 3600:
        err("dns.rebind_seconds must be a number between 5 and 3600 (found %r)" % (rb,))
    nets = dns.get("allowed_networks", [])
    if not isinstance(nets, list):
        err("dns.allowed_networks must be a list of networks such as 192.168.0.0/16")
    else:
        for n in nets:
            try:
                ipaddress.ip_network(str(n), strict=False)
            except ValueError:
                err('dns.allowed_networks: "%s" is not an IP network' % (n,))
    try:
        validate_local_forward(copy.deepcopy(dns))
    except ConfigError as e:
        err(str(e))

    allow_http = bool(cfg["safety"].get("allow_http"))
    if allow_http:
        warn("safety.allow_http is on: plain-http list downloads can be tampered with in transit")

    def check_url(where, url):
        if not isinstance(url, str) or not url.strip():
            err("%s: the URL is empty or not text" % where)
        elif url.lower().startswith("https://"):
            pass
        elif url.lower().startswith("http://") and allow_http:
            warn("%s uses plain http" % where)
        else:
            err("%s: %r must be an https:// URL (lists are only downloaded over HTTPS)" % (where, url))

    for name, c in cfg["categories"].items():
        for u in c.get("sources", []):
            check_url("categories.%s.sources" % name, u)
    for name, c in cfg["filters"].get("lists", {}).items():
        if not isinstance(c, dict):
            err("filters.lists.%s must be an object {enabled, url}" % name)
        elif c.get("enabled"):
            check_url("filters.lists.%s.url" % name, c.get("url"))
    if cfg["filters"].get("resources_url"):
        check_url("filters.resources_url", cfg["filters"]["resources_url"])

    try:
        from . import services as _svc
        known = set(_svc.SERVICE_DOMAINS)
    except Exception:  # noqa: BLE001
        known = None
    if known is not None:
        for sid in cfg["blocked_services"]:
            if sid not in known:
                warn('blocked_services: unknown service "%s" is ignored' % (sid,))
    for i, c in enumerate(cfg["clients"]):
        label = "clients[%d]" % i
        if not isinstance(c, dict):
            err("%s must be an object" % label)
            continue
        label = "clients[%d] (%s)" % (i, c.get("name", "unnamed"))
        ids, macs = c.get("ids"), c.get("macs")
        if isinstance(ids, str):
            ids = [x for x in re.split(r"[,\s]+", ids) if x]
            warn("%s: ids is text, not a list: it is used as %s (write it as a list)" % (label, json.dumps(ids)))
        elif ids is not None and not isinstance(ids, list):
            err("%s: ids must be a list of IP addresses or networks - it is ignored" % label)
            ids = None
        if isinstance(macs, str):
            macs = [x for x in re.split(r"[,\s;]+", macs) if x]
            warn("%s: macs is text, not a list: it is used as %s (write it as a list)" % (label, json.dumps(macs)))
        elif macs is not None and not isinstance(macs, list):
            err("%s: macs must be a list of MAC addresses - it is ignored" % label)
            macs = None
        if not ids and not macs:
            err("%s needs ids: a list of IP addresses or networks (or macs: a list of MAC addresses)" % label)
            continue
        usable = 0
        for x in ids or ():
            try:
                ipaddress.ip_network(str(x).strip(), strict=False)
                usable += 1
            except ValueError:
                err('%s: "%s" is not an IP address or network' % (label, x))
        for m in macs or ():
            if _normalize_mac(m) is None:
                err('%s: "%s" is not a MAC address (e.g. aa:bb:cc:dd:ee:ff)' % (label, m))
            else:
                usable += 1
        if not usable:
            err("%s: none of its ids / macs is usable - this rule is IGNORED (its devices are not restricted)" % label)
        listy = True
        for key in ("blocked_services", "categories_on", "disabled_categories", "schedules"):
            if key in c and not isinstance(c[key], list):
                err("%s: %s must be a list" % (label, key))
                listy = False
        if listy:
            for cat in list(c.get("categories_on", [])) + list(c.get("disabled_categories", [])):
                if cat not in cfg["categories"]:
                    warn('%s: category "%s" does not exist' % (label, cat))
            if known is not None:
                for j, sch in enumerate(c.get("schedules", [])):
                    try:
                        _svc.normalize_schedule(sch)
                    except ValueError as e:
                        err("%s: schedules[%d] is IGNORED (%s) - that downtime rule does not apply" % (label, j, e))

    bypass = cfg["proxy"].get("bypass_hosts", [])
    for h in bypass:
        issue = host_entry_issue(h)
        if issue and issue[0] == "error":
            err("proxy.bypass_hosts: %r %s - the entry is skipped" % (h, issue[1]))
        elif issue:
            warn("proxy.bypass_hosts: %r: %s" % (h, issue[1]))
    mine = {n for n in map(normalize_host_entry, bypass) if n}
    dropped = [d for d in DEFAULTS["proxy"]["bypass_hosts"] if d not in mine]
    if dropped:
        warn("proxy.bypass_hosts REPLACES the built-in list (it is not added to it): %d of %d built-in entries are no "
             "longer bypassed (%s%s) - banks / OS updates under them are decrypted and filtered. Copy the ones you "
             "still want from config.defaults.json into your list" % (
                 len(dropped), len(DEFAULTS["proxy"]["bypass_hosts"]), ", ".join(dropped[:8]),
                 ", ..." if len(dropped) > 8 else ""))
    pmc = cfg["proxy"].get("pin_min_clients")
    if pmc is not None and (isinstance(pmc, bool) or not isinstance(pmc, int) or not 1 <= pmc <= 10):
        err("proxy.pin_min_clients must be a whole number from 1 to 10, found %r (2 is used)" % (pmc,))
    for key in ("skip_hosts", "push_allow_hosts", "popup_allow_hosts", "extra_ai_selectors"):
        v = cfg["cosmetic"].get(key)
        if isinstance(v, str):
            warn("cosmetic.%s is text, not a list: it is used as the single entry %r (write [%s])" % (key, v, json.dumps(v)))
        elif v is not None and not isinstance(v, list):
            err("cosmetic.%s must be a list of text values, found %r - it is ignored" % (key, v))
        else:
            for x in v or ():
                if not isinstance(x, str) or not x.strip():
                    err("cosmetic.%s: %r is not text - the entry is ignored" % (key, x))
                elif key.endswith("_hosts") and host_entry_issue(x):
                    level, why = host_entry_issue(x)
                    (err if level == "error" else warn)("cosmetic.%s: %r %s%s" % (
                        key, x, why, " - the entry is ignored" if level == "error" else ""))

    for key, mode in cfg["detection"].items():
        if key == "enabled":
            if not isinstance(mode, bool):
                err("detection.enabled must be true or false")
        elif key not in DETECTION_MODES:
            warn("detection.%s is not a known detector (known: %s)" % (key, ", ".join(sorted(DETECTION_MODES))))
        elif not isinstance(mode, str) or mode.strip().lower() not in ("block", "log", "off"):
            err('detection.%s must be "block", "log" or "off", found %r' % (key, mode))
    ev = cfg["events"]
    if not isinstance(ev.get("enabled"), bool) or not isinstance(ev.get("store_domains"), bool):
        err("events.enabled and events.store_domains must be true or false")
    for key, lo in (("keep_days", 1), ("max_events", 100)):
        v = ev.get(key)
        if isinstance(v, bool) or not isinstance(v, (int, float)) or v < lo:
            err("events.%s must be a number >= %d, found %r" % (key, lo, v))
    rp = cfg["report"]
    if not isinstance(rp.get("weekly"), bool):
        err("report.weekly must be true or false")
    if isinstance(rp.get("keep"), bool) or not isinstance(rp.get("keep"), int) or rp.get("keep") < 1:
        err("report.keep must be a whole number >= 1, found %r" % (rp.get("keep"),))
    kd = rp.get("keep_days", 90)
    if isinstance(kd, bool) or not isinstance(kd, (int, float)) or kd < 1:
        err("report.keep_days must be a number >= 1, found %r" % (kd,))
    try:                                                    # the optional AI helpers validate their own section
        from . import ai as _ai
        out.extend(_ai.config_problems(cfg))
    except Exception:  # noqa: BLE001
        pass
    sf = cfg["safety"]
    if sf.get("popular_url"):
        check_url("safety.popular_url", sf["popular_url"])
    for key, lo in (("popular_top", 100), ("popular_min_lists", 1)):
        v = sf.get(key, lo)
        if isinstance(v, bool) or not isinstance(v, int) or v < lo:
            err("safety.%s must be a whole number >= %d, found %r" % (key, lo, v))

    dash = cfg["dashboard"]
    ah = dash.get("allowed_hosts", [])
    if not isinstance(ah, list) or not all(isinstance(h, str) and h.strip() for h in ah):
        err('dashboard.allowed_hosts must be a list of host names or addresses (e.g. ["nas.home"])')
    else:
        for h in ah:
            hh = h.strip().strip("[]")
            ok = _LF_HOST_RE.match(hh)
            if not ok:
                try:
                    ipaddress.ip_address(hh)
                    ok = True
                except ValueError:
                    pass
            if not ok:
                warn('dashboard.allowed_hosts: "%s" does not look like a host name or address' % h)
    dt = sf.get("download_timeout_s", 120)
    if isinstance(dt, bool) or not isinstance(dt, (int, float)) or dt < 10:
        err("safety.download_timeout_s must be a number >= 10 (seconds), found %r" % (dt,))
    host = str(dash.get("host", ""))
    try:
        loopback = ipaddress.ip_address(host).is_loopback
    except ValueError:
        loopback = host == "localhost"
    if dash.get("enabled") and not loopback and not dash.get("token"):
        warn("dashboard.host %s is not loopback and no token is set (NETBLOCK_DASHBOARD_TOKEN, .env or "
             "dashboard.token): the dashboard will refuse to start" % host)
    adv = cfg["pac"].get("advertise_host")
    if cfg["pac"].get("enabled") and adv and not _LF_HOST_RE.match(str(adv)):
        warn("pac.advertise_host %r is not a valid host name / address" % (adv,))
    return out


def format_problems(problems):
    """['[error] ...', '[warning] ...'] for humans."""
    return ["[%s] %s" % (lvl, msg) for lvl, msg in problems]


# Problems that make the server unable to run sensibly. Everything else (a typo in a detector mode, a bad list URL,
# an unknown service ...) is only logged: refusing to start would leave the whole network without DNS.
_FATAL_MARKERS = ("ports must be", "needs its own port", "dns.listen", "dns.allowed_networks",
                  "dns.upstream_mode", "dns.block_mode", "dns.local_forward")


def upstream_problem(u):
    """Why `u` cannot be used as an upstream resolver ('1.1.1.1', '1.1.1.1:5353', 'tls://dns.quad9.net', bare IPv6),
    or None when it is fine. Never raises."""
    try:
        if not isinstance(u, str) or not u.strip():
            return "empty"
        m = _UPSTREAM_RE.match(u.strip())
        if not m:
            return "not a resolver address"
        port = m.group(3)
        if port and not 0 < int(port[1:]) < 65536:
            return "port out of range"
        return None
    except Exception:  # noqa: BLE001
        return "unreadable"


def sanitize_upstreams(urls, where="dns.upstream", default=None):
    """The usable entries of `urls`. Bad ones are logged at ERROR and dropped; when none is left the defaults are
    used (and logged). The DNS server must never fail to start because of a typo in an upstream address."""
    default = list(DEFAULTS["dns"]["upstream"] if default is None else default)
    good = []
    for u in urls if isinstance(urls, (list, tuple)) else []:
        why = upstream_problem(u)
        if why:
            log.error("%s: ignoring resolver %r (%s)", where, u, why)
        else:
            good.append(u.strip())
    if not good:
        log.error("%s: no usable resolver left - using the defaults %s", where, default)
        return default
    return good


def startup_validate(cfg):
    """Run before the servers start. Sanitises the upstream list in `cfg` in place, and returns (fatal, other)
    message lists - `fatal` non-empty means the caller must refuse to start (exit 2); `other` is only logged."""
    cfg["dns"]["upstream"] = sanitize_upstreams(cfg["dns"].get("upstream"))
    fatal, other = [], []
    try:
        problems = validate_config(cfg)
    except Exception as e:  # noqa: BLE001
        problems = [("warning", "the configuration could not be fully checked (%s)" % e)]
    for lvl, msg in problems:
        if lvl == "error" and any(m in msg for m in _FATAL_MARKERS):
            fatal.append(msg)
        else:
            other.append("[%s] %s" % (lvl, msg))
    return fatal, other


def load_config(path=None):
    cfg = copy.deepcopy(DEFAULTS)
    p = pathlib.Path(path or os.environ.get("NETBLOCK_CONFIG") or CONFIG_PATH)
    if p.exists():
        try:
            with open(p, "r", encoding="utf-8-sig") as f:
                user = json.load(f)
        except json.JSONDecodeError as e:
            raise ConfigError("%s is not valid JSON: %s (line %d, column %d). Fix or empty the file (use {})."
                              % (p, e.msg, e.lineno, e.colno)) from None
        except (OSError, UnicodeDecodeError) as e:
            raise ConfigError("%s cannot be read: %s" % (p, e)) from None
        if not isinstance(user, dict):
            raise ConfigError("%s must contain a JSON object like {} (found %s)" % (p, type(user).__name__))
        for k in unknown_keys(user):
            if (str(p), k) not in _reported:
                _reported.add((str(p), k))
                log.warning("%s: unknown setting '%s' is ignored (typo? see config.defaults.json)", p.name, k)
        _merge(cfg, user)
    if not isinstance(cfg.get("dns"), dict):
        raise ConfigError('"dns" in the configuration must be an object')
    _hard_shape_check(cfg)
    validate_local_forward(cfg["dns"])
    cfg["dashboard"]["token"] = dashboard_token(cfg["dashboard"].get("token", ""))
    return cfg


def load_config_or_exit(path=None, validate=False):
    """load_config() for command-line entry points: a bad config prints one clear line and exits with 2.
    With validate=True (the servers) it also runs startup_validate(): unusable upstreams are dropped (the defaults
    take over), other problems are logged, and only the problems that make the server unable to run exit with 2."""
    try:
        cfg = load_config(path)
    except ConfigError as e:
        msg = "configuration error: %s" % e
        log.error(msg)
        print("netblock: " + msg, file=sys.stderr)
        sys.exit(2)
    if validate:
        fatal, other = startup_validate(cfg)
        for line in other:
            log.warning("config: %s", line)
        if fatal:
            msg = "configuration error: %s" % "; ".join(fatal)
            log.error(msg)
            print("netblock: " + msg, file=sys.stderr)
            sys.exit(2)
    return cfg


# ---- runtime settings (dashboard toggles) ---------------------------------------------------------
_corrupt_reported = set()


def _note_corrupt(p, why):
    """A settings file we cannot read: warn once per file state and keep a copy next to it (.corrupt), so a
    hand-edit typo is recoverable instead of being silently overwritten by the next dashboard click."""
    try:
        st = p.stat()
        sig = (str(p), st.st_mtime_ns, st.st_size)
    except OSError:
        return
    if sig in _corrupt_reported:
        return
    _corrupt_reported.add(sig)
    keep = p.with_name(p.name + ".corrupt")
    where = ""
    try:
        if not keep.exists():
            shutil.copy2(p, keep)
            where = " (a copy was kept as %s)" % keep.name
    except OSError:
        pass
    log.warning("%s is not usable (%s) - ignoring it%s. Dashboard settings in it are NOT applied.", p.name, why, where)


def load_settings(path=None):
    """Runtime settings written by the dashboard (never by hand): categories {name: bool},
    services {id: bool}, clients [rule...], upstream [..] or None, safe_search None|bool."""
    p = pathlib.Path(path or os.environ.get("NETBLOCK_SETTINGS") or SETTINGS_PATH)
    empty = {"categories": {}, "services": {}, "clients": [], "upstream": None, "safe_search": None}
    try:
        with open(p, "r", encoding="utf-8-sig") as f:
            d = json.load(f)
        if not isinstance(d, dict):
            raise ValueError("not a JSON object")
        out = dict(empty)
        out["categories"], out["services"] = dict(d.get("categories", {})), dict(d.get("services", {}))
        out["clients"] = [c for c in d.get("clients", []) if isinstance(c, dict)]
        up = d.get("upstream")
        out["upstream"] = [str(u) for u in up] if isinstance(up, list) and up else None
        out["safe_search"] = d["safe_search"] if isinstance(d.get("safe_search"), bool) else None
        return out
    except FileNotFoundError:
        return empty
    except (ValueError, AttributeError, TypeError) as e:        # JSON syntax error / wrong shape: keep a copy
        _note_corrupt(p, str(e)[:80])
        return empty
    except OSError:
        return empty


_settings_write_lock = threading.Lock()


def save_settings(settings, path=None):
    """Atomic write of the runtime settings. Each call uses its own temp file (two concurrent writers must not
    trample one fixed '.tmp'), writers in this process are serialised, and the replace retries while a reader on
    Windows still holds the file open (fsutil)."""
    p = pathlib.Path(path or os.environ.get("NETBLOCK_SETTINGS") or SETTINGS_PATH)
    text = json.dumps(settings, indent=2)
    with _settings_write_lock:
        p.parent.mkdir(parents=True, exist_ok=True)
        from . import fsutil
        fsutil.atomic_write_text(p, text)
