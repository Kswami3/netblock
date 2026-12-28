"""Catalogue of well-known services that can be blocked wholesale (globally or per client),
plus per-client policies and safe-search enforcement.

The catalogue is data we maintain ourselves: a service is just a list of domains (suffix match).
Operating-system-critical names (see safety.PROTECTED_SUFFIXES) are never blocked, even here.
"""
import ipaddress
import logging
import re
import threading
import time
from collections import namedtuple

from .devices import normalize_mac

log = logging.getLogger("netblock.services")

SERVICES = {
    "youtube":     ("YouTube", "youtube.com youtu.be ytimg.com googlevideo.com youtube-nocookie.com "
                               "youtubei.googleapis.com youtube.googleapis.com yt3.ggpht.com"),
    "tiktok":      ("TikTok", "tiktok.com tiktokv.com tiktokcdn.com tiktokcdn-us.com byteoversea.com "
                              "ibytedtos.com muscdn.com"),
    "facebook":    ("Facebook / Messenger", "facebook.com fbcdn.net fb.com facebook.net fbsbx.com messenger.com fb.me"),
    "instagram":   ("Instagram", "instagram.com cdninstagram.com ig.me"),
    "whatsapp":    ("WhatsApp", "whatsapp.com whatsapp.net wa.me"),
    "twitter":     ("X / Twitter", "twitter.com x.com t.co twimg.com"),
    "snapchat":    ("Snapchat", "snapchat.com sc-cdn.net snapkit.com"),
    "reddit":      ("Reddit", "reddit.com redd.it redditmedia.com redditstatic.com"),
    "pinterest":   ("Pinterest", "pinterest.com pinimg.com"),
    "linkedin":    ("LinkedIn", "linkedin.com licdn.com"),
    "discord":     ("Discord", "discord.com discordapp.com discordapp.net discord.gg discord.media"),
    "telegram":    ("Telegram", "telegram.org t.me telegram.me telesco.pe"),
    "twitch":      ("Twitch", "twitch.tv ttvnw.net jtvnw.net twitchcdn.net"),
    "netflix":     ("Netflix", "netflix.com nflxvideo.net nflximg.net nflxext.com nflxso.net"),
    "disneyplus":  ("Disney+", "disneyplus.com disney-plus.net bamgrid.com dssott.com"),
    "primevideo":  ("Prime Video", "primevideo.com aiv-cdn.net pv-cdn.net"),
    "spotify":     ("Spotify", "spotify.com scdn.co spotifycdn.com"),
    "steam":       ("Steam", "steampowered.com steamcommunity.com steamstatic.com steamcontent.com"),
    "roblox":      ("Roblox", "roblox.com rbxcdn.com robloxlabs.com"),
    "epicgames":   ("Epic Games / Fortnite", "epicgames.com unrealengine.com fortnite.com"),
    "minecraft":   ("Minecraft", "minecraft.net mojang.com"),
    "tinder":      ("Tinder", "tinder.com gotinder.com"),
}

SERVICE_DOMAINS = {sid: tuple(doms.split()) for sid, (_, doms) in SERVICES.items()}
SERVICE_NAMES = {sid: name for sid, (name, _) in SERVICES.items()}
# domain -> service id, built once
DOMAIN_TO_SERVICE = {d: sid for sid, doms in SERVICE_DOMAINS.items() for d in doms}

# What the resolver applies to one query. `skip` = categories to ignore, `extra` = client-only
# categories (e.g. "adult") switched on, `services` = blocked service ids, `filtering` = False -> no blocking.
Policy = namedtuple("Policy", "name skip extra services filtering safe_search schedules")
DEFAULT_POLICY = Policy("", frozenset(), frozenset(), frozenset(), True, False, ())

DAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
_TIME_RE = re.compile(r"^([01]?\d|2[0-3]):([0-5]\d)$")


def normalize_schedule(s):
    """Validate one schedule -> {"days": [...], "from": "HH:MM", "to": "HH:MM", "block": ["all"] | [ids]}.
    A schedule blocks everything ("all") or the listed services while its time window is active."""
    if not isinstance(s, dict):
        raise ValueError("schedule must be an object")
    days = [str(d).lower()[:3] for d in s.get("days") or DAYS]
    if not days or any(d not in DAYS for d in days):
        raise ValueError("schedule days must be from %s" % ", ".join(DAYS))
    t = {}
    for k in ("from", "to"):
        if k == "to" and str(s.get(k, "")) == "24:00":      # end of the day (the window then ends at midnight)
            t[k] = "24:00"
            continue
        m = _TIME_RE.match(str(s.get(k, "")))
        if not m:
            raise ValueError("schedule '%s' must look like 22:30" % k)
        t[k] = "%02d:%s" % (int(m.group(1)), m.group(2))
    block = s.get("block") or ["all"]
    if not isinstance(block, list) or any(b != "all" and b not in SERVICE_DOMAINS for b in block):
        raise ValueError("schedule block must be ['all'] or service ids")
    return {"days": [d for d in DAYS if d in days], "from": t["from"], "to": t["to"], "block": block}


def _compile_schedule(s):
    s = normalize_schedule(s)
    mins = lambda x: int(x[:2]) * 60 + int(x[3:])        # noqa: E731
    return (frozenset(DAYS.index(d) for d in s["days"]), mins(s["from"]), mins(s["to"]),
            frozenset("*" if b == "all" else b for b in s["block"]))


def active_blocks(schedules, now):
    """Union of what the compiled schedules block at datetime `now` ("*" = everything).
    Windows may cross midnight (22:00 -> 07:00); from == to means the whole day."""
    out, t, d = set(), now.hour * 60 + now.minute, now.weekday()
    for days, a, b, block in schedules:
        if a < b:
            hit = d in days and a <= t < b
        elif a > b:
            hit = (d in days and t >= a) or (((d - 1) % 7) in days and t < b)
        else:
            hit = d in days
        if hit:
            out |= block
    return frozenset(out)


def normalize_client(c):
    """Validate a client rule coming from the dashboard; returns a clean dict or raises ValueError."""
    if not isinstance(c, dict):
        raise ValueError("client must be an object")
    name = str(c.get("name", "")).strip()[:40]
    if not name or not re.match(r"^[\w .'\-()&/@+]+$", name):
        raise ValueError("give the device a name (letters, digits, space . - ' ( ) & /)")
    ids = _items(c.get("ids"), _ID_SEP)
    if ids is None:
        raise ValueError("ids must be a list of IP addresses or networks")
    nets = []
    for i in ids:
        try:
            nets.append(str(ipaddress.ip_network(str(i).strip(), strict=False)).replace("/32", ""))
        except ValueError:
            raise ValueError("'%s' is not an IP address or network (e.g. 192.168.1.50 or 192.168.1.0/28)" % i)
    macs = _items(c.get("macs"), _MAC_SEP)
    if macs is None:
        raise ValueError("macs must be a list of MAC addresses")
    mac_list = []
    for m in macs:
        nm = normalize_mac(m)
        if not nm:
            raise ValueError("'%s' is not a MAC address (e.g. aa:bb:cc:dd:ee:ff)" % m)
        if nm not in mac_list:
            mac_list.append(nm)
    if not nets and not mac_list:
        raise ValueError("at least one IP address (or MAC address) is required")
    cat = re.compile(r"^[a-z_]{1,30}$")
    out = {"name": name, "ids": nets,
            "blocked_services": [x for x in c.get("blocked_services", []) if x in SERVICE_DOMAINS],
            "categories_on": [x for x in c.get("categories_on", []) if cat.match(str(x))],
            "disabled_categories": [x for x in c.get("disabled_categories", []) if cat.match(str(x))],
            "safe_search": bool(c.get("safe_search")), "filtering": bool(c.get("filtering", True)),
            "schedules": [normalize_schedule(x) for x in (c.get("schedules") or [])][:8]}
    if mac_list:                      # only present when used, so rules without MACs keep their old shape
        out["macs"] = mac_list[:8]
    return out


_ID_SEP, _MAC_SEP = re.compile(r"[,\s]+"), re.compile(r"[,\s;]+")


def _items(v, sep):
    """The entries of an ids / macs setting: a list, or text split at `sep` ("192.168.1.50, 192.168.1.51");
    nothing for a missing / empty value; None for anything else (a number, an object ...)."""
    if v is None or v == "":
        return []
    if isinstance(v, str):
        return [x for x in sep.split(v) if x]
    return list(v) if isinstance(v, (list, tuple)) else None


def _nets(ids):
    out = []
    for i in _items(ids, _ID_SEP) or ():
        try:
            out.append(ipaddress.ip_network(str(i).strip(), strict=False))
        except ValueError:
            pass
    return out


class ClientPolicies:
    """config `clients`: [{name, ids:[ip|cidr], macs:[aa:bb:..], blocked_services, disabled_categories,
    categories_on, filtering, safe_search}] - the first entry whose `ids` (IP / network) or `macs` match the
    client wins. Global `blocked_services` / `safe_search` apply to everyone (a client can only add to them).

    A rule with `macs` follows the device when DHCP gives it a new address: `ip_for_mac(mac)` (and optionally
    `mac_for_ip(ip)`), normally the DeviceTracker's methods, say where a MAC is now. Answers are cached for
    `mac_ttl` seconds, because this runs for every DNS query.

    A MAC rule is a convenience for cooperative devices, NOT a security boundary: any device on the LAN can
    spoof a MAC address, and phones with "private" / randomised Wi-Fi addresses use a different MAC per
    network (some rotate it). Use a DHCP reservation plus an IP rule when a device must not escape."""

    def __init__(self, cfg, global_services=lambda: frozenset(), extra_clients=(), global_safe=None,
                 ip_for_mac=None, mac_for_ip=None, mac_ttl=30.0):
        self.global_services = global_services       # callable: runtime-toggled services too
        self.global_safe = bool(cfg.get("safe_search")) if global_safe is None else bool(global_safe)
        self.ip_for_mac, self.mac_for_ip, self.mac_ttl = ip_for_mac, mac_for_ip, float(mac_ttl)
        self._mac_lock = threading.Lock()
        self._mac_ip = {}                            # mac -> (ip or None, expires)
        self._ip_mac = {}                            # ip -> (mac or None, expires)
        self.entries = []
        for c in list(extra_clients) + list(cfg.get("clients", [])):    # dashboard-made rules first
            if not isinstance(c, dict):
                continue
            nets = _nets(c.get("ids"))
            macs = frozenset(m for m in (normalize_mac(x) for x in _items(c.get("macs"), _MAC_SEP) or ()) if m)
            if not nets and not macs:
                log.error("clients: rule %r has no usable ids / macs and is ignored", c.get("name", ""))
                continue
            sched = []
            for x in c.get("schedules") or ():
                try:
                    sched.append(_compile_schedule(x))
                except ValueError as e:               # one bad entry must not switch the other downtime rules off
                    log.error("clients: rule %r: schedule %r ignored (%s)", c.get("name", ""), x, e)
            self.entries.append((nets, c, tuple(sched), macs))

    # ---- MAC resolution (cached, never raises) ------------------------------------------------------
    def _cached(self, table, key, fn):
        now = time.monotonic()
        with self._mac_lock:
            hit = table.get(key)
            if hit and hit[1] > now:
                return hit[0]
        try:
            val = fn(key) if fn else None
        except Exception:  # noqa: BLE001
            val = None
        with self._mac_lock:
            if len(table) > 4096:
                table.clear()
            table[key] = (val, now + self.mac_ttl)
        return val

    def _mac_matches(self, ip, macs):
        """True if the device that owns one of `macs` currently uses address `ip`.

        When the inventory says WHICH device uses `ip` that answer is final: falling back to "where was the rule's
        device last seen" would hand a departed device's rule to whoever DHCP gives its old address next."""
        if self.mac_for_ip is not None:
            own = normalize_mac(self._cached(self._ip_mac, str(ip), self.mac_for_ip))
            if own:
                return own in macs
        if self.ip_for_mac is not None:
            for m in macs:
                cur = self._cached(self._mac_ip, m, self.ip_for_mac)
                try:
                    if cur and ipaddress.ip_address(str(cur).split("%")[0]) == ip:
                        return True
                except ValueError:
                    continue
        return False

    def for_client(self, client):
        try:
            ip = ipaddress.ip_address(client.split("%")[0])
        except ValueError:
            return DEFAULT_POLICY._replace(services=frozenset(self.global_services()),
                                           safe_search=self.global_safe)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        base = frozenset(self.global_services())
        for nets, c, sched, macs in self.entries:
            if any(ip in n for n in nets) or (macs and self._mac_matches(ip, macs)):
                return Policy(c.get("name", ""), frozenset(c.get("disabled_categories", [])),
                              frozenset(c.get("categories_on", [])),
                              base | frozenset(s for s in c.get("blocked_services", []) if s in SERVICE_DOMAINS),
                              c.get("filtering", True), self.global_safe or bool(c.get("safe_search")), sched)
        return DEFAULT_POLICY._replace(services=base, safe_search=self.global_safe)


# ---- safe search -----------------------------------------------------------------------------
_GOOGLE_RE = re.compile(r"^(www\.)?google\.(com|co\.[a-z]{2}|com\.[a-z]{2}|[a-z]{2,3})$")
_SAFE_EXACT = {
    "bing.com": "strict.bing.com",
    "www.bing.com": "strict.bing.com",
    "duckduckgo.com": "safe.duckduckgo.com",
    "www.duckduckgo.com": "safe.duckduckgo.com",
    "youtube.com": "restrictmoderate.youtube.com",
    "www.youtube.com": "restrictmoderate.youtube.com",
    "m.youtube.com": "restrictmoderate.youtube.com",
    "youtubei.googleapis.com": "restrictmoderate.youtube.com",
    "youtube.googleapis.com": "restrictmoderate.youtube.com",
    "www.youtube-nocookie.com": "restrictmoderate.youtube.com",
}


def safe_search_target(name):
    """The enforced-safe-search host for `name` (Google/Bing/DuckDuckGo/YouTube), else None."""
    if _GOOGLE_RE.match(name):
        return "forcesafesearch.google.com"
    return _SAFE_EXACT.get(name)
