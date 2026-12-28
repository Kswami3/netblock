"""mitmproxy addon: the in-page half of the ad blocker.

Run with:  mitmdump -s netblock/proxy_addon.py --listen-host 127.0.0.1 --listen-port 8080

What it does:
  * blocks requests by URL with a real filter-list engine (EasyList, EasyPrivacy, uBlock, AdGuard,
    annoyance lists + your custom_filters.txt) - including first-party-hosted ads DNS can't see
  * serves per-site and generic element-hiding rules from those lists (and injects our own CSS/JS:
    cookie banners, pop-ups, floating videos, AI summaries, push-prompt denial)
  * rewrites Google searches to the "Web" view so no AI Overview is generated
  * strips ad data from YouTube web API responses (best effort)
  * refuses DNS-over-HTTPS requests so devices can't route around the DNS filter
  * honours the dashboard: allow-listed sites, the pause switch and per-device "don't filter" rules
    (see proxy_state.py), and keeps the page's Content-Security-Policy intact by allow-listing the
    hashes of the few inline blocks it injects

Devices must trust the mitmproxy CA (see README) for HTTPS pages to be filtered.
"""
import asyncio
import base64
import collections
import hashlib
import html as html_lib
import ipaddress
import logging
import json
import os
import pathlib
import re
import socket
import sys
import threading
import time
import zlib
from urllib.parse import parse_qsl, urlencode, urlsplit

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from mitmproxy import http  # noqa: E402

from netblock import cosmetic, fsutil, pac, popupguard, runstate, youtube  # noqa: E402
from netblock.adclick import ad_click_reason  # noqa: E402
from netblock.builtin import DOH_PROVIDERS  # noqa: E402
from netblock.config import DATA_DIR, load_config, migrate_user_files, normalize_host_entry  # noqa: E402
from netblock.proxy_state import ProxyState  # noqa: E402

log = logging.getLogger("netblock.proxy")

INTERNAL_HOST = "netblock.internal"   # fake host the injected JS talks to; answered by us


class _AdClickRule:
    """Stands in for an engine result when the URL-signature ad-click rule blocks a page (block page 'rule:' line)."""
    __slots__ = ("filter",)

    def __init__(self, reason):
        self.filter = reason

# Fallback URL rules (used even if the engine is disabled): (host suffix, path regex | None)
SOCIAL_URL_RULES = [
    ("facebook.com", r"^/(tr(/|\?|$)|plugins/|impression\.php|platform/|common/referer_frame\.php|security/hsts-pixel\.gif)"),
    ("facebook.net", None),
    ("twitter.com", r"^/(i/jot|i/adsct|widgets/|oct\.js)"),
    ("x.com", r"^/i/(jot|adsct)"),
    ("linkedin.com", r"^/(px/|li/track|analytics/)"),
    ("pinterest.com", r"^/(ct/|ct\.html)"),
    ("youtube.com", r"^/(api/stats/ads|pagead/|ptracking)"),
    ("reddit.com", r"^/(api/v2/events|pixel/)"),
    ("instagram.com", r"^/(logging|ajax/bz)"),
]
TRACKING_URL_RULES = [
    ("google.com", r"^/pagead/"),
    ("googleadservices.com", None),
    ("doubleclick.net", None),
    ("google-analytics.com", None),
]

DEST_TO_TYPE = {
    "script": "script", "worker": "script", "sharedworker": "script", "serviceworker": "script",
    "style": "stylesheet", "image": "image", "font": "font", "document": "document",
    "iframe": "subdocument", "frame": "subdocument", "audio": "media", "video": "media",
    "track": "media", "object": "object", "embed": "object", "empty": "xmlhttprequest",
    "report": "ping", "manifest": "other",
}
_EXT_TO_TYPE = {
    ".js": "script", ".mjs": "script", ".css": "stylesheet", ".png": "image", ".jpg": "image",
    ".jpeg": "image", ".gif": "image", ".webp": "image", ".svg": "image", ".ico": "image",
    ".woff": "font", ".woff2": "font", ".ttf": "font", ".mp4": "media", ".webm": "media",
    ".mp3": "media", ".m3u8": "media",
}

# `<head>` / `<head ...>` but NOT `<header>`
_HEAD_RE = re.compile(rb"<head(?:\s[^>]*)?>", re.I)
_HTML_RE = re.compile(rb"<html(?:\s[^>]*)?>", re.I)
_DOCTYPE_RE = re.compile(rb"<!doctype[^>]*>", re.I)
_META_OPEN_RE = re.compile(r"<meta(?=[\s/>])", re.I)
# one attribute of a tag: name, optional value ("..." | '...' | unquoted); a '>' inside quotes is part of the value
_ATTR_RE = re.compile(r"""\s*([^\s"'<>/=]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'<>`=]+)))?""")
_CHARSET_RE = re.compile(rb"""<meta[^>]{0,200}?charset\s*=\s*["']?\s*([A-Za-z0-9_.:-]+)""", re.I)
_HDR_CHARSET_RE = re.compile(r"""charset\s*=\s*["']?([^\s;"']+)""", re.I)
_GOOGLE_HOST = re.compile(r"^(www\.)?google\.[a-z.]{2,6}$")
_CLASS_RE = re.compile(r"""\bclass\s*=\s*(?:"([^"]*)"|'([^']*)')""", re.I)
_ID_RE = re.compile(r"""\bid\s*=\s*(?:"([^"]*)"|'([^']*)')""", re.I)
_CORS = {"Access-Control-Allow-Origin": "*", "Access-Control-Allow-Methods": "POST, OPTIONS",
         "Access-Control-Allow-Headers": "*", "Cache-Control": "no-store"}
_NAV_DESTS = ("document", "iframe", "frame")
_CONNECT_HOSTS = ("https://" + INTERNAL_HOST, "http://" + INTERNAL_HOST)


def _host_match(host, suffix):
    return host == suffix or host.endswith("." + suffix)


# ---- Content-Security-Policy handling (pure functions) --------------------------------------------
_NONCE_TOKEN = re.compile(r"^'nonce-([A-Za-z0-9+/=_-]+)'$", re.I)
_HASH_PREFIXES = ("'nonce-", "'sha256-", "'sha384-", "'sha512-")


def csp_hash(text):
    """CSP source expression for an inline <script>/<style> whose text content is exactly `text`."""
    return "'sha256-%s'" % base64.b64encode(hashlib.sha256(text.encode("utf-8")).digest()).decode("ascii")


def _parse_policy(text):
    dirs = []
    for part in text.split(";"):
        toks = part.split()
        if toks:
            dirs.append([toks[0].lower(), toks[1:]])
    return dirs


def _find_directive(dirs, names):
    for name in names:                      # fallback chain: the first directive that exists governs
        for d in dirs:
            if d[0] == name:
                return d
    return None


def _discover_nonce(parsed):
    for dirs in parsed:
        d = _find_directive(dirs, ("script-src-elem", "script-src", "default-src"))
        for tok in (d[1] if d else ()):
            m = _NONCE_TOKEN.match(tok)
            if m:
                return m.group(1)
    return None


def _patch_inline(dirs, chain, hashes, nonce):
    """Make the directive that governs inline elements accept `hashes` (unless it already allows them)."""
    d = _find_directive(dirs, chain)
    if d is None or not hashes:
        return
    low = [t.lower() for t in d[1]]
    if nonce and ("'nonce-%s'" % nonce) in d[1]:
        return                                              # our elements carry this nonce
    # 'unsafe-inline' already allows inline blocks - unless a nonce/hash is present (then browsers ignore it, so
    # a hash we add changes nothing for the site) or 'strict-dynamic' is (CSP3: it makes browsers ignore
    # 'unsafe-inline' for scripts, so without our hash the injected <script> would be blocked).
    if ("'unsafe-inline'" in low and "'strict-dynamic'" not in low
            and not any(t.startswith(_HASH_PREFIXES) for t in low)):
        return                                              # inline already allowed; a hash would REVOKE that
    d[1] = [t for t in d[1] if t.lower() != "'none'"] + [h for h in hashes if h not in d[1]]


def _patch_connect(dirs, hosts):
    """Let the injected JS reach the proxy's internal endpoint without loosening anything else."""
    d = _find_directive(dirs, ("connect-src",))
    if d is not None:
        d[1] = [t for t in d[1] if t.lower() != "'none'"] + [h for h in hosts if h not in d[1]]
        return
    base = _find_directive(dirs, ("default-src",))
    if base is not None:                                    # connect-src falls back to default-src: copy it
        dirs.append(["connect-src", [t for t in base[1] if t.lower() != "'none'"] + list(hosts)])


def rewrite_csp(value, script_hashes=(), style_hashes=(), connect_hosts=(), nonce=None):
    """Adapt a Content-Security-Policy header / meta value so our injected inline <script>/<style> blocks
    still run, while keeping the site's protection.

    `nonce`: None = reuse the first script nonce found in the policy; "" = never use a nonce; a string =
    that nonce (chosen earlier from the enforcing header). Returns (new_value, nonce_to_put_on_elements)
    or None if the value holds no usable policy."""
    policies = [p for p in (value or "").split(",") if p.strip()]
    parsed = [d for d in (_parse_policy(p) for p in policies) if d]
    if not parsed:
        return None
    if nonce is None:
        nonce = _discover_nonce(parsed)
    for dirs in parsed:
        _patch_connect(dirs, list(connect_hosts))           # first: it copies default-src as it was
        _patch_inline(dirs, ("script-src-elem", "script-src", "default-src"), list(script_hashes), nonce)
        _patch_inline(dirs, ("style-src-elem", "style-src", "default-src"), list(style_hashes), nonce)
    out = ", ".join("; ".join(" ".join([name] + toks) for name, toks in dirs) for dirs in parsed)
    return out, (nonce or None)


def _parse_meta_tag(text, start):
    """Tolerant parse of the <meta ...> tag whose `<meta` begins at `start`.

    Returns (end, attrs) where attrs is [(lower-case name, value or None, span_start, span_end)] and `end` is
    the index just past the closing '>', or None for a tag that never closes / is malformed. Handles double-,
    single- and un-quoted values and a '>' inside a quoted value."""
    pos, attrs, n = start + len("<meta"), [], len(text)
    while pos < n:
        while pos < n and text[pos] in " \t\r\n\f":
            pos += 1
        if pos >= n:
            return None
        if text[pos] == ">":
            return pos + 1, attrs
        if text.startswith("/>", pos):
            return pos + 2, attrs
        if text[pos] == "/":
            pos += 1
            continue
        m = _ATTR_RE.match(text, pos)
        if not m or m.end() == pos:
            return None                                     # garbage we cannot interpret: leave the tag alone
        val = m.group(2) if m.group(2) is not None else m.group(3) if m.group(3) is not None else m.group(4)
        attrs.append((m.group(1).lower(), val, pos, m.end()))
        pos = m.end()
    return None


def _rewrite_meta_csp(body, script_hashes, style_hashes, nonce, strip_fallback):
    """Same treatment for <meta http-equiv=Content-Security-Policy> tags in the first 64 KB of a page.

    The head is scanned as latin-1 (1 byte = 1 char), so every byte outside a rewritten tag survives untouched."""
    head, tail = body[:65536].decode("latin-1"), body[65536:]
    out, pos = [], 0
    for m in _META_OPEN_RE.finditer(head):
        if m.start() < pos:
            continue                                        # inside a tag we already handled
        parsed = _parse_meta_tag(head, m.start())
        if parsed is None:
            continue
        end, attrs = parsed
        equiv = next((v for n, v, _a, _b in attrs if n == "http-equiv"), None)
        if (equiv or "").strip().lower() != "content-security-policy":
            continue
        content = next(((v, a, b) for n, v, a, b in attrs if n == "content"), None)
        res = None
        if content is not None and content[0] is not None:
            res = rewrite_csp(html_lib.unescape(content[0]), script_hashes, style_hashes, _CONNECT_HOSTS,
                              nonce if nonce else "")
        out.append(head[pos:m.start()])
        if res is None:                                     # unusable policy: last-resort fallback only
            out.append("" if strip_fallback else head[m.start():end])
        else:
            _v, a, b = content
            out.append(head[m.start():a] + 'content="%s"' % html_lib.escape(res[0], quote=True) + head[b:end])
        pos = end
    out.append(head[pos:])
    return "".join(out).encode("latin-1", "xmlcharrefreplace") + tail


# ---- what we inject: charset / newline / end-tag safety (pure functions) --------------------------------
def _page_charset(resp, body):
    """Declared or detected charset of an HTML response, lower-case ('' = unknown)."""
    m = _HDR_CHARSET_RE.search(resp.headers.get("Content-Type", ""))
    if m:
        return m.group(1).lower()
    if body[:3] == b"\xef\xbb\xbf":
        return "utf-8"
    if body[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return "utf-16"
    m = _CHARSET_RE.search(body[:2048])
    return m.group(1).decode("ascii", "ignore").lower() if m else ""


def _is_utf8(charset):
    return charset in ("utf-8", "utf8")


def _ascii_incompatible(charset):
    """UTF-16/32 pages cannot take an ASCII snippet byte-for-byte: they are left alone."""
    return charset.startswith(("utf-16", "utf-32", "ucs-2", "ucs-4", "utf16", "utf32"))


def _css_ascii(text):
    """Escape every non-ASCII character as a CSS escape (valid in selectors, strings and identifiers)."""
    if text.isascii():
        return text
    return "".join(c if ord(c) < 128 else "\\%x " % ord(c) for c in text)


def _js_ascii(text):
    """Escape every non-ASCII character as \\uXXXX (surrogate pairs above the BMP)."""
    if text.isascii():
        return text
    out = []
    for c in text:
        o = ord(c)
        if o < 128:
            out.append(c)
        elif o > 0xFFFF:
            o -= 0x10000
            out.append("\\u%04x\\u%04x" % (0xD800 + (o >> 10), 0xDC00 + (o & 0x3FF)))
        else:
            out.append("\\u%04x" % o)
    return "".join(out)


_KNOWN_ENCODINGS = ("", "identity", "gzip", "deflate", "br", "zstd")


def _body_rewritable(resp):
    """False when the body cannot be decoded faithfully (unknown Content-Encoding, or a gzip stream that ends early -
    mitmproxy then hands back a silently shortened body that we would re-compress as if it were complete)."""
    enc = resp.headers.get("Content-Encoding", "").strip().lower()
    if enc not in _KNOWN_ENCODINGS:
        return False
    if enc == "gzip":
        try:
            d = zlib.decompressobj(31)
            d.decompress(resp.raw_content)
            return d.eof
        except zlib.error:
            return False
    return True


def prepare_inline(text, kind, ascii_only=False):
    """Make `text` safe to put inside <script>/<style> AND hash-stable: browsers normalise CR / CRLF to LF while
    parsing, so we inject (and hash) the LF form; a literal `</script` / `</style` (any case) can't end the block;
    and for pages that are not (declared) UTF-8 every non-ASCII character is escaped, so the bytes we insert are
    valid in any ASCII-compatible encoding and the hash is the same whatever the page's charset."""
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    text = re.sub(r"</(%s)" % ("script" if kind == "script" else "style"), r"<\\/\1", text, flags=re.I)
    if ascii_only:
        text = _js_ascii(text) if kind == "script" else _css_ascii(text)
    return text


_SCAN_BYTES = 65536                # the insertion point is looked for in the first 64 KB only
_CHARSET_SCAN_BYTES = 2048         # a <meta charset> this close after it stays in front of our snippet
# Walks the markup: comments (also IE conditional comments) and the text of script / style / textarea / title are
# skipped as a whole; group 2 = <head>, 3 = <html>, 4 = <meta, 5 = a whole <link ...> tag. Attribute runs are bounded
# so a hostile body of unterminated tags cannot make the scan quadratic.
_SCAN_RE = re.compile(
    rb"<!--.*?(?:-->|\Z)|<(script|style|textarea|title)(?:\s[^>]{0,1000})?>.*?(?:</\1\s*>|\Z)"
    rb"|(<head(?:\s[^>]{0,1000})?>)|(<html(?:\s[^>]{0,1000})?>)|(<meta(?=[\s/>]))"
    rb"|(<link(?=[\s/])[^>]{0,1000}>)", re.I | re.S)


def _runs_code_early(m):
    """True for a <script> block or a <link> that makes the browser fetch / run a script (modulepreload,
    preload as=script) - code the pop-up guard has to precede. Stylesheets and <style> run no code."""
    if m.group(1):
        return m.group(1).lower() == b"script"
    if not m.group(5):
        return False
    parsed = _parse_meta_tag(m.group(5).decode("latin-1"), 0)          # "<link" is as long as "<meta"
    if parsed is None:
        return False
    attrs = {n: (v or "").strip().lower() for n, v, _a, _b in parsed[1]}
    rel = attrs.get("rel", "").split()
    return "modulepreload" in rel or ("preload" in rel and attrs.get("as") == "script")


def _after_charset_meta(body, at):
    """`at`, moved past a <meta charset> / <meta http-equiv=Content-Type> that starts within the next 2 KB: browsers
    only look for the encoding declaration in the first 1024 bytes, so our ~28 KB snippet must not push it out. Not
    when a <script> or a script preload <link> comes first: the pop-up guard must run before page code."""
    for m in _SCAN_RE.finditer(body, at, at + _CHARSET_SCAN_BYTES):
        if _runs_code_early(m):
            return at
        if m.group(4):
            parsed = _parse_meta_tag(body[m.start():m.start() + 1024].decode("latin-1"), 0)
            if parsed is None:
                continue
            end, attrs = parsed
            names = {n: (v or "") for n, v, _a, _b in attrs}
            if "charset" in names or names.get("http-equiv", "").strip().lower() == "content-type":
                return m.start() + end
    return at


def insert_snippet(body, data):
    """Put `data` (bytes) into the page: after <head>/<html> (the first real one in the first 64 KB - not one inside a
    comment or a script string) and after a <meta charset> right behind it, else after the doctype (never before it -
    text ahead of the doctype triggers quirks mode), else at the very start (after a BOM)."""
    head = html = None
    for m in _SCAN_RE.finditer(body, 0, _SCAN_BYTES):
        if m.group(2):
            head = m
            break
        if m.group(3) and html is None:
            html = m
    m = head or html
    if m:
        at = m.end()
    else:
        bom = 3 if body.startswith(b"\xef\xbb\xbf") else 0
        d = _DOCTYPE_RE.search(body, bom, bom + 2048)
        at = d.end() if d else bom
    at = _after_charset_meta(body, at)
    return body[:at] + data + body[at:]


# ---- TLS failure classification -----------------------------------------------------------------
# mitmproxy words a failed client handshake as "The client does not trust the proxy's certificate for
# host (... unknown ca / bad certificate / certificate unknown)" only when the client actively rejected
# OUR certificate; aborts, resets and time-outs get different texts and must not pin a host.
_CERT_REJECT_RE = re.compile(
    r"does not trust the proxy.s certificate for|\bunknown[ _]ca\b|\bbad[ _]certificate\b|\bcertificate[ _]unknown\b",
    re.I)


def _is_cert_rejection(err):
    if not err or not isinstance(err, str):
        return False
    low = err.strip().lower()
    if low.startswith(("the client disconnected", "connection closed")):
        return False
    return bool(_CERT_REJECT_RE.search(low))


AUTO_BYPASS_FILE = DATA_DIR / "auto_bypass.json"
PIN_FAILURES_NEEDED = 2          # legacy pin entries (no per-client record) count as confirmed at this many failures
PIN_DISTINCT_CLIENTS = 2         # a host is pinned once this many DIFFERENT devices rejected our certificate
                                 # (override: config proxy.pin_min_clients; 1 = a single device may pin, see below)
PIN_SAME_CLIENT_FAILURES = 3     # only used when pin_min_clients == 1: one device rejected it this many times ...
PIN_SAME_CLIENT_SPAN = 600.0     # ... spread over at least this many seconds
PIN_TRUST_HANDSHAKES = 3         # a device only counts once it completed this many handshakes for hosts we intercept ...
PIN_MAX_PER_CLIENT = 20          # per-device rejection counter cap (bookkeeping, not a threshold)
PIN_MAX_CLIENTS_PER_HOST = 20    # per-host bookkeeping cap
PIN_RELOAD_EVERY = 2.0           # re-check auto_bypass.json for edits (e.g. `netblock unpin`) at most this often
AUTO_BYPASS_DAYS = 14            # retry interception after this long (the app may have changed)
CLIENT_OK_WINDOW = 600           # ... within this many seconds (a device "trusts our CA" if that happened recently)
STATS_PINS_MAX = 50              # pins listed in proxy_stats.json
MAX_PINNED = 2000                # cap on remembered hosts (oldest unconfirmed entries go first)
PIN_SAVE_INTERVAL = 5.0          # coalesce disk writes of the pin list
STATS_INTERVAL = 30.0            # proxy_stats.json refresh
# Hosts whose filtering is the point of the proxy: never let a failed handshake switch them off.
NEVER_PIN_YOUTUBE = ("youtube.com", "youtu.be", "youtube-nocookie.com", "ytimg.com", "googlevideo.com")


def _stats_path():
    return pathlib.Path(os.environ.get("NETBLOCK_STATS_FILE") or (DATA_DIR / "run" / "proxy_stats.json"))


def _entry_confirmed(e):
    """A pin entry counts once `confirmed` (new format) - or, for entries written by older versions that had no
    per-client record, once it reached PIN_FAILURES_NEEDED failures."""
    if not isinstance(e, dict):
        return False
    if "clients" in e or "confirmed" in e:
        return bool(e.get("confirmed"))
    return e.get("count", 0) >= PIN_FAILURES_NEEDED


def _pin_criteria_met(e, min_clients=PIN_DISTINCT_CLIENTS):
    """`min_clients` (default 2) DIFFERENT devices rejected our certificate. Only recorded devices count and a device
    is only recorded after PIN_TRUST_HANDSHAKES real handshakes, so a faked ClientHello cannot add one.
    With min_clients == 1 (opt-in, single-device homes) one device must have done it 3 times over >= 10 minutes."""
    clients = e.get("clients") or {}
    if min_clients >= 2:
        return len(clients) >= min_clients
    return any(c.get("n", 0) >= PIN_SAME_CLIENT_FAILURES and c.get("last", 0) - c.get("first", 0) >= PIN_SAME_CLIENT_SPAN
               for c in clients.values())


def client_key(ip):
    """What counts as ONE device for pinning: an IPv4 address itself, an IPv6 address as its /64 (privacy-extension
    addresses rotate inside the prefix, so they must not look like new devices). v4-mapped IPv6 -> the IPv4 address."""
    try:
        a = ipaddress.ip_address(str(ip).split("%")[0])
    except ValueError:
        return str(ip)
    if isinstance(a, ipaddress.IPv6Address):
        if a.ipv4_mapped:
            return str(a.ipv4_mapped)
        return "%s/64" % ipaddress.ip_network("%s/64" % a, strict=False).network_address
    return str(a)


def _read_pin_file(path):
    try:
        data = json.loads(pathlib.Path(path).read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _write_pin_file(path, pins):
    from . import fsutil
    path = pathlib.Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    for attempt in range(5):                  # the proxy thread may add a host / device while the timer thread dumps
        try:
            text = json.dumps(pins, indent=1, sort_keys=True)
            break
        except RuntimeError:                  # "dictionary changed size during iteration"
            if attempt == 4:
                raise
    fsutil.atomic_write_text(path, text)


def list_pins(path=None, now=None):
    """[(host, info)] of the hosts the proxy tunnels untouched because an app rejected our certificate."""
    now = time.time() if now is None else now
    out = []
    for host, e in sorted(_read_pin_file(path or AUTO_BYPASS_FILE).items()):
        if _entry_confirmed(e):
            out.append((host, {"failures": int(e.get("count", 0)), "last": e.get("ts", 0),
                               "clients": len(e.get("clients") or {}),
                               "active": now - e.get("ts", 0) < AUTO_BYPASS_DAYS * 86400}))
    return out


def unpin(host, path=None):
    """Forget the pin for `host` and for everything under it (so `unpin example.org` also clears
    api.example.org). Atomic. Returns the list of removed keys. A running proxy picks the change up by itself."""
    path = path or AUTO_BYPASS_FILE
    host = (host or "").strip().lower().strip(".")
    if not host:
        return []
    pins = _read_pin_file(path)
    gone = [h for h in pins if h == host or h.endswith("." + host)]
    for h in gone:
        del pins[h]
    if gone:
        _write_pin_file(path, pins)
    return gone


# ---- where a request may go --------------------------------------------------------------------------
# The proxy sits on the LAN and makes its connections FROM this machine, so a device must not be able to use
# it to reach services that only trust this machine (loopback dashboard, cloud-metadata style link-local
# addresses, this host's own addresses).
_LOCAL_NAMES = ("localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback")
_NUMERIC_HOST_RE = re.compile(r"^[0-9a-fA-FxX.]+$")
RESOLVE_TTL = 60.0
RESOLVE_CACHE_MAX = 2000


def literal_ip(host):
    """The ipaddress object for a literal IP host (also odd forms like 127.1 / 0x7f.1 / 2130706433 /
    ::ffff:127.0.0.1 that sockets accept), else None. IPv4-mapped IPv6 is unwrapped."""
    h = (host or "").strip().strip("[]").split("%")[0]
    if not h:
        return None
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        ip = None
        if _NUMERIC_HOST_RE.match(h):
            try:
                ip = ipaddress.IPv4Address(socket.inet_aton(h))
            except (OSError, ValueError):
                ip = None
        if ip is None:
            return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return ip


def forbidden_ip(ip, own=()):
    """Loopback / unspecified / link-local / one of this machine's own addresses."""
    return bool(ip.is_loopback or ip.is_unspecified or ip.is_link_local or str(ip) in own)


def _collect_own_addresses():
    out = set()
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None):
            ip = literal_ip(info[4][0])
            if ip is not None:
                out.add(str(ip))
    except OSError:
        pass
    return out

class Netblock:
    def __init__(self):
        self.stats = collections.Counter()
        self.started = int(time.time())
        self.fe = None
        self.handshakes = {}                     # client_key -> [times of recent successful handshakes] (trust evidence)
        # host -> {"count": n, "ts": t, "clients": {ip: {"n", "first", "last"}}, "confirmed": bool}
        self.pinned = self._load_pinned()
        self.state = ProxyState()                # dashboard rules: allowlist / pause / per-device
        self._pin_lock = threading.Lock()
        self._pin_saved = float("-inf")
        self._pin_dirty = False
        self._pin_timer = None
        self._pin_target = None
        self._pins_sig = self._pin_file_sig()
        self._pins_checked = float("-inf")
        self._stats_stop = threading.Event()
        self._update_stop = None
        self._stats_thread = None
        self._own = {"127.0.0.1", "::1"}         # this machine's addresses (filled in the background)
        self._own_at = float("-inf")
        self._resolved = {}                      # host -> (monotonic time, [ip objects]) for the destination check
        try:
            self._own.add(pac.lan_ip())          # cheap (no packet is sent); the rest arrives from a thread
        except Exception:  # noqa: BLE001
            pass

    def load(self, loader):
        migrate_user_files()                     # allowlist.txt / custom_filters.txt now live in data/user/
        self._reload()

    def running(self):
        """The proxy is really up (not called when the addon is unit-tested): start the stats writer."""
        if self._stats_thread is None:
            self._stats_thread = threading.Thread(target=self._stats_loop, daemon=True, name="proxy-stats")
            self._stats_thread.start()

    # ---- TLS interception policy -------------------------------------------------------------
    @staticmethod
    def _load_pinned():
        return _read_pin_file(AUTO_BYPASS_FILE)

    @staticmethod
    def _pin_file_sig():
        try:
            return AUTO_BYPASS_FILE.stat().st_mtime_ns
        except OSError:
            return 0

    def _save_pinned(self, path=None):
        path = path or AUTO_BYPASS_FILE
        try:
            _write_pin_file(path, self.pinned)
            if path == AUTO_BYPASS_FILE:
                self._pins_sig = self._pin_file_sig()        # our own write is not an outside edit
        except Exception:  # noqa: BLE001
            log.warning("could not save %s", path, exc_info=True)

    def _refresh_pins(self):
        """Adopt outside edits of auto_bypass.json (`netblock unpin`): re-read it when its mtime changed, at most
        every PIN_RELOAD_EVERY seconds. Unsaved in-memory changes win; a missing file never wipes memory."""
        now = time.monotonic()
        if now - self._pins_checked < PIN_RELOAD_EVERY:
            return
        self._pins_checked = now
        if self._pin_dirty:
            return
        sig = self._pin_file_sig()
        if sig == self._pins_sig:
            return
        self._pins_sig = sig
        if sig:
            self.pinned = self._load_pinned()

    def _never_pin(self, host):
        """Hosts the proxy exists to filter: a failed handshake must never switch their filtering off."""
        cfg = getattr(self, "cfg", None) or {}
        if cfg.get("proxy", {}).get("youtube_ads", True) and any(_host_match(host, s) for s in NEVER_PIN_YOUTUBE):
            return True
        c = cfg.get("cosmetic", {})
        return bool(c.get("hide_ai_summaries", True) and c.get("google_web_only", True) and _GOOGLE_HOST.match(host))

    def _queue_pin_save(self):
        """Leading-edge write, then at most one write per PIN_SAVE_INTERVAL (a timer flushes the rest)."""
        with self._pin_lock:
            self._pin_target = AUTO_BYPASS_FILE              # a delayed flush must hit the file chosen NOW
            elapsed = time.monotonic() - self._pin_saved
            if elapsed >= PIN_SAVE_INTERVAL:
                self._pin_saved, self._pin_dirty = time.monotonic(), False
                self._save_pinned(self._pin_target)
                return
            self._pin_dirty = True
            if self._pin_timer is None:
                self._pin_timer = threading.Timer(PIN_SAVE_INTERVAL - elapsed + 0.1, self._flush_pins)
                self._pin_timer.daemon = True
                self._pin_timer.start()

    def _flush_pins(self):
        with self._pin_lock:
            self._pin_timer = None
            if self._pin_dirty:
                self._pin_dirty = False
                self._pin_saved = time.monotonic()
                self._save_pinned(self._pin_target)

    def _trim_pinned(self):
        """Keep at most MAX_PINNED hosts: unconfirmed (count < needed) and oldest entries go first."""
        extra = len(self.pinned) - MAX_PINNED
        if extra <= 0:
            return
        order = sorted(self.pinned, key=lambda h: (_entry_confirmed(self.pinned[h]),
                                                   self.pinned[h].get("ts", 0)))
        for h in order[:extra]:
            del self.pinned[h]

    def _is_pinned(self, host):
        self._refresh_pins()
        for h in (host, *[host.split(".", i)[-1] for i in range(1, host.count("."))]):
            e = self.pinned.get(h)
            if e and _entry_confirmed(e) and time.time() - e.get("ts", 0) < AUTO_BYPASS_DAYS * 86400:
                return True
        return False

    def _tunnel_only(self, host):
        """True if we must NOT decrypt this host: your bypass list, or an app that rejected our CA."""
        return self._bypassed(host) or self._is_pinned(host)

    def tls_clienthello(self, data):
        sni = (data.client_hello.sni or "").lower().rstrip(".")
        if not sni:
            return
        if self._tunnel_only(sni):
            data.ignore_connection = True      # raw TCP passthrough - never decrypted
            self.stats["tls_passthrough"] += 1
            return
        # Dashboard rules (allow-listed site, pause switch, unfiltered device): there is nothing to filter, so
        # do not decrypt either - an app that would fail on our certificate then keeps working.
        peer = getattr(getattr(getattr(data, "context", None), "client", None), "peername", None)
        reason = self.state.passthrough_reason(sni, peer[0] if peer else None)
        if reason:
            data.ignore_connection = True
            self.stats["tls_passthrough"] += 1
            self.stats["tls_passthrough:" + reason] += 1

    def tls_established_client(self, data):
        """A client completed a handshake with our certificate -> it trusts our CA (as far as we can tell).
        Only handshakes for hosts we actually intercept count; bypassed names prove nothing."""
        client = data.context.client
        peer = client.peername
        sni = (getattr(client, "sni", None) or "").lower().rstrip(".")
        if not peer or not sni or self._bypassed(sni):
            return
        self.trust_client(peer[0])

    # ---- evidence that a device really trusts our CA ----------------------------------------------
    def trust_client(self, ip, n=1, now=None):
        """Record `n` completed handshakes for the device behind `ip` (called for every intercepted handshake)."""
        now = time.time() if now is None else now
        key = client_key(ip)
        hs = [t for t in self.handshakes.get(key, ()) if now - t <= CLIENT_OK_WINDOW]
        hs.extend([now] * max(0, int(n)))
        self.handshakes[key] = hs[-PIN_TRUST_HANDSHAKES * 4:]
        if len(self.handshakes) > 2000:
            self.handshakes = {k: v for k, v in self.handshakes.items() if v and now - v[-1] <= CLIENT_OK_WINDOW}

    def client_trusted(self, ip, now=None):
        """True if this device completed >= PIN_TRUST_HANDSHAKES handshakes for intercepted hosts in the last 10 minutes."""
        now = time.time() if now is None else now
        recent = [t for t in self.handshakes.get(client_key(ip), ()) if now - t <= CLIENT_OK_WINDOW]
        return len(recent) >= PIN_TRUST_HANDSHAKES

    def _pin_min_clients(self):
        try:
            v = int(((getattr(self, "cfg", None) or {}).get("proxy") or {}).get("pin_min_clients", PIN_DISTINCT_CLIENTS))
        except (TypeError, ValueError):
            return PIN_DISTINCT_CLIENTS
        return v if 1 <= v <= 10 else PIN_DISTINCT_CLIENTS

    def tls_failed_client(self, data):
        """Handshake failed: if a client that does trust our CA REJECTS our certificate for this host (not merely
        resets / times out), remember WHO did. "Trusts our CA" means it completed >= 3 real handshakes for hosts we
        intercept in the last 10 minutes (a replayed or forged ClientHello has none). A host is only tunnelled once
        >= 2 different devices (IPv6: different /64) rejected it, so a single device or hostile LAN host can't switch
        filtering off for everybody. config proxy.pin_min_clients = 1 allows single-device homes (3 rejections
        over >= 10 minutes)."""
        client = data.context.client
        err = getattr(getattr(data, "conn", None), "error", None) or getattr(client, "error", None)
        if not _is_cert_rejection(err):
            self.stats["tls_failed_ignored"] += 1
            return
        sni = (client.sni or "").lower().rstrip(".")
        peer = client.peername[0] if client.peername else None
        if not sni or not peer or not self.client_trusted(peer):
            return          # client probably just lacks our CA (or never really talked to us): don't disable filtering
        if self._never_pin(sni):
            self.stats["tls_pin_refused"] += 1
            return
        now = time.time()
        e = self.pinned.setdefault(sni, {"count": 0, "ts": 0})
        if _entry_confirmed(e) and "confirmed" not in e:
            e["confirmed"] = True                           # an entry written by an older version stays pinned
        clients = e.setdefault("clients", {})
        who = client_key(peer)                              # IPv6 privacy addresses of one /64 are ONE device
        if who in clients or len(clients) < PIN_MAX_CLIENTS_PER_HOST:
            c = clients.setdefault(who, {"n": 0, "first": now, "last": now})
            c["n"] = min(c["n"] + 1, PIN_MAX_PER_CLIENT)
            c["last"] = now
        e["count"] = min(e.get("count", 0) + 1, PIN_MAX_PER_CLIENT * PIN_MAX_CLIENTS_PER_HOST)
        e["ts"] = now
        if not e.get("confirmed") and _pin_criteria_met(e, self._pin_min_clients()):
            e["confirmed"] = True
            log.info("netblock: %s rejects our certificate (pinned app) - will tunnel it untouched from now on "
                     "(undo with: netblock unpin %s)", sni, sni)
        self._trim_pinned()
        self._queue_pin_save()

    # ---- setup -------------------------------------------------------------------------------
    def _reload(self):
        self.cfg = cfg = load_config()
        self.css = cosmetic.build_css(cfg)
        self.js = cosmetic.build_js(cfg)
        self.popjs = popupguard.build_js(cfg)        # "" when cosmetic.popup_guard is off
        self.bypass = sorted({n for n in map(normalize_host_entry, cfg["proxy"]["bypass_hosts"]) if n})
        self.doh_hosts = set(DOH_PROVIDERS)
        self.rules = []
        if cfg["cosmetic"]["block_social_tracking"]:
            self.rules += SOCIAL_URL_RULES
        self.rules += TRACKING_URL_RULES
        self.rules = [(h, re.compile(p) if p else None) for h, p in self.rules]

        if self._update_stop is not None:
            self._update_stop.set()
            self._update_stop = None
        self.fe = None
        if cfg["filters"]["enabled"]:
            try:
                from netblock import engine
                if os.environ.get("NETBLOCK_ONLINE") != "0" and not any(
                        (engine.FILTER_DIR / (n + ".txt")).exists() for n in cfg["filters"]["lists"]):
                    log.info("netblock: first run, downloading filter lists (one-off, ~30 s) ...")
                    engine.download_filters(cfg)
                self.fe = engine.FilterEngine(cfg)
                self._update_stop = engine.start_auto_update(self.fe, cfg["filters"].get("update_hours", 24))
            except Exception as e:  # noqa: BLE001
                log.error("netblock: filter engine unavailable (%s); using built-in rules only" % e)
        log.info("netblock ready (engine=%s, css %d B, js %d B)" %
                     ("on" if self.fe else "off", len(self.css), len(self.js)))
        self._refresh_own_addresses()

    def done(self):
        self._stats_stop.set()
        if self._update_stop is not None:
            self._update_stop.set()
        self._flush_pins()
        self.write_stats()
        if self.stats:
            log.info("netblock stats: %s" % dict(self.stats))

    # ---- status for the dashboard --------------------------------------------------------------
    def snapshot_stats(self):
        fe = self.fe
        return {"updated": int(time.time()), "engine": bool(fe), "stats": dict(self.stats),
                "pid": os.getpid(), "started": self.started, "wrapper": runstate.wrapper_owner(),
                "running": not self._stats_stop.is_set(),
                "lists": fe.list_status() if fe else {}, "rules_loaded": int(getattr(fe, "rules_loaded", 0) or 0),
                "pins": self.pin_summary()}

    def pin_summary(self, now=None):
        """The hosts currently tunnelled because apps rejected our certificate (for the dashboard's proxy card):
        [{host, clients, failures, last, expires}] newest first, at most STATS_PINS_MAX. Never raises."""
        now = time.time() if now is None else now
        out = []
        try:
            for host, e in list(self.pinned.items()):
                if not _entry_confirmed(e):
                    continue
                ts = float(e.get("ts", 0) or 0)
                if now - ts >= AUTO_BYPASS_DAYS * 86400:
                    continue
                out.append({"host": host, "clients": len(e.get("clients") or {}), "failures": int(e.get("count", 0)),
                            "last": int(ts), "expires": int(ts + AUTO_BYPASS_DAYS * 86400)})
        except Exception:  # noqa: BLE001
            return []
        out.sort(key=lambda p: -p["last"])
        return out[:STATS_PINS_MAX]

    def write_stats(self, path=None):
        """Atomically write proxy_stats.json (read by the dashboard process). Never raises."""
        p = pathlib.Path(path) if path else _stats_path()
        try:
            fsutil.atomic_write_text(p, json.dumps(self.snapshot_stats()))
            return True
        except Exception:  # noqa: BLE001
            log.debug("could not write %s", p, exc_info=True)
            return False

    def _stats_loop(self):
        while not self._stats_stop.is_set():
            self.write_stats()
            self._stats_stop.wait(STATS_INTERVAL)

    # ---- where a request may go (loopback / link-local / this machine) ------------------------------
    def _refresh_own_addresses(self):
        """Collect this machine's addresses in the background (getaddrinfo(hostname) can be slow)."""
        if time.monotonic() - self._own_at < 300:
            return
        self._own_at = time.monotonic()

        def work():
            found = _collect_own_addresses()
            if found:
                self._own = set(self._own) | found

        threading.Thread(target=work, daemon=True, name="own-addrs").start()

    def _destinations_allowed(self):
        return bool(self.cfg["proxy"].get("allow_local_destinations", False))   # tests / unusual setups only

    def _destination_forbidden(self, host):
        """Why `host` (the REAL destination, not the Host header) must not be reached, else None. Cheap: literal
        addresses, 'localhost' names and already-resolved names only - the DNS lookup for other names happens in
        the (async) server_connect hook."""
        if not host or self._destinations_allowed():
            return None
        ip = literal_ip(host)
        if ip is not None:
            return "loopback / link-local / this machine" if forbidden_ip(ip, self._own) else None
        if host in _LOCAL_NAMES or host.endswith(".localhost"):
            return "localhost"
        hit = self._resolved.get(host)
        if hit and time.monotonic() - hit[0] < RESOLVE_TTL and any(forbidden_ip(i, self._own) for i in hit[1]):
            return "resolves to a loopback / link-local / local address"
        return None

    async def server_connect(self, data):
        """About to open the upstream connection: resolve the name without blocking the event loop and refuse
        names that point at this machine (also catches DNS-rebinding style names). Setting `error` aborts."""
        addr = getattr(data.server, "address", None)
        if not addr or self._destinations_allowed():
            return
        host, port = str(addr[0]).lower().rstrip("."), addr[1]
        if host == INTERNAL_HOST:
            return
        reason = self._destination_forbidden(host)
        if reason is None and literal_ip(host) is None:
            try:
                infos = await asyncio.wait_for(
                    asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM), 5)
                ips = [literal_ip(i[4][0]) for i in infos]
                ips = [i for i in ips if i is not None]
            except Exception:  # noqa: BLE001  (lookup failed: mitmproxy will report it itself)
                ips = []
            if len(self._resolved) >= RESOLVE_CACHE_MAX:
                self._resolved.clear()
            self._resolved[host] = (time.monotonic(), ips)
            reason = self._destination_forbidden(host)
        if reason:
            self.stats["destination_refused"] += 1
            data.server.error = "netblock refuses to connect to %s (%s)" % (host, reason)

    def _refuse_destination(self, flow, reason):
        self.stats["destination_refused"] += 1
        flow.response = http.Response.make(
            403, b"netblock: this destination is not reachable through the filtering proxy (%s)" % reason.encode(),
            {"Content-Type": "text/plain; charset=utf-8"})

    # ---- helpers -----------------------------------------------------------------------------
    def _bypassed(self, host):
        host = (host or "").lower().rstrip(".")
        return any(host == b or host.endswith("." + b) for b in self.bypass)

    @staticmethod
    def _client_ip(flow):
        try:
            peer = flow.client_conn.peername
            return peer[0] if peer else None
        except Exception:  # noqa: BLE001
            return None

    def _passthrough(self, flow, host):
        """Dashboard rules: paused / unfiltered device / allow-listed site -> leave the request alone."""
        reason = self.state.passthrough_reason(host, self._client_ip(flow))
        if reason:
            self.stats["passthrough:" + reason] += 1
        return reason

    @staticmethod
    def _request_type(req):
        if req.headers.get("Upgrade", "").lower() == "websocket":
            return "websocket"
        dest = req.headers.get("Sec-Fetch-Dest")
        if dest is not None:
            return DEST_TO_TYPE.get(dest, "other")
        path = req.path.split("?", 1)[0].lower()
        for ext, t in _EXT_TO_TYPE.items():
            if path.endswith(ext):
                return t
        accept = req.headers.get("Accept", "")
        if "text/html" in accept:
            return "document"
        return "xmlhttprequest" if req.headers.get("X-Requested-With") else "other"

    @staticmethod
    def _is_navigation(req):
        """A page load (document / frame), as opposed to a fetch()/XHR that merely returns HTML."""
        dest = req.headers.get("Sec-Fetch-Dest")
        if dest is not None:
            return dest in _NAV_DESTS
        if req.headers.get("X-Requested-With"):
            return False
        return "text/html" in req.headers.get("Accept", "").lower()    # no Accept: not a browser

    @staticmethod
    def _source_url(req, rtype):
        if rtype == "document":
            return req.url
        return req.headers.get("Referer") or req.headers.get("Origin") or req.url

    def _block(self, flow, rtype, result=None):
        flow.metadata["netblock_block"] = True        # our own placeholder: response() must not inject into it
        self.stats["blocked"] += 1
        self.stats["blocked:" + rtype] += 1
        redirect = self.fe.redirect_payload(result) if (self.fe and result is not None) else None
        if redirect:
            flow.response = http.Response.make(200, redirect[1], {"Content-Type": redirect[0],
                                                                   "Cache-Control": "max-age=3600"})
        elif rtype == "document":
            import html as _html
            rule = getattr(result, "filter", None) or "built-in rule"
            page = ("<!doctype html><meta charset=utf-8><title>Blocked</title>"
                    "<body style='font:16px system-ui;margin:12vh auto;max-width:34em;padding:0 1em'>"
                    "<h2>Blocked by netblock</h2><p style='word-break:break-all'>%s</p>"
                    "<p><small>rule: %s</small></p>" % (
                        _html.escape(flow.request.pretty_url, quote=True),
                        _html.escape(str(rule), quote=True)))
            flow.response = http.Response.make(403, page.encode(), {"Content-Type": "text/html; charset=utf-8"})
        elif rtype == "subdocument":
            flow.response = http.Response.make(200, b"<!doctype html><title></title>",
                                               {"Content-Type": "text/html; charset=utf-8"})
        else:
            flow.kill()   # browser sees a failed request, same as a blocked-by-extension request
        if self.stats["blocked"] % 200 == 0:
            log.info("netblock stats: %s" % dict(self.stats))

    # ---- internal endpoint (generic cosmetic rules for the page's classes/ids) ------------------
    def _internal(self, flow):
        req = flow.request
        if req.method == "OPTIONS":
            flow.response = http.Response.make(204, b"", _CORS)
            return
        sels = []
        if req.method == "POST" and req.path.startswith("/cosmetic") and self.fe:
            try:
                data = json.loads(req.get_text(strict=False))
                url = str(data.get("u", ""))
                res = self.fe.cosmetic(url)
                if res is not None and not res.generichide:
                    sels = self.fe.hidden_generic(
                        [str(x) for x in data.get("c", [])[:1500]],
                        [str(x) for x in data.get("i", [])[:1500]], res.exceptions)
            except Exception:  # noqa: BLE001
                sels = []
        flow.response = http.Response.make(200, json.dumps(list(sels)).encode(),
                                           dict(_CORS, **{"Content-Type": "application/json"}))

    # ---- request -----------------------------------------------------------------------------
    def request(self, flow: http.HTTPFlow):
        req = flow.request
        # `req.host` is where the connection really goes; `req.pretty_host` prefers the client-controlled Host
        # header, which a non-browser client can set to an allow-listed / bypassed name to pick its own policy.
        host = req.host.lower().rstrip(".")
        if host == INTERNAL_HOST:
            self._internal(flow)
            return
        why = self._destination_forbidden(host)
        if why:
            self._refuse_destination(flow, why)
            return
        if self._bypassed(host):
            return
        if self._passthrough(flow, host):
            return

        # 1. DNS-over-HTTPS would let a device skip the DNS filter
        if self.cfg["proxy"]["block_doh"] and (
                host in self.doh_hosts or "application/dns-message" in req.headers.get("Accept", "")
                or "application/dns-message" in req.headers.get("Content-Type", "")):
            self.stats["doh_blocked"] += 1
            flow.kill()
            return

        # 2. filter-list engine
        rtype = self._request_type(req)
        if self.fe:
            result = self.fe.check(req.url, self._source_url(req, rtype), rtype)
            if result is not None and result.matched:
                self._block(flow, rtype, result)
                return

        # 2b. pop-under / direct-link ad landing: a top-level page load the user did not type, whose URL carries
        # ad-network traffic markers. Runs after the passthrough/bypass checks above, so allow-listing wins.
        if rtype == "document" and self._is_navigation(req) and req.headers.get("Sec-Fetch-Site", "none") != "none":
            why = ad_click_reason(req.url)
            if why:
                self.stats["blocked:ad_click"] += 1
                self._block(flow, "document", _AdClickRule(why))
                return

        # 3. built-in fallback URL rules
        path_q = req.path
        for suffix, rx in self.rules:
            if _host_match(host, suffix) and (rx is None or rx.search(path_q)):
                self._block(flow, rtype if rtype != "document" else "other")
                return

        # 4. Google: Web view has no AI Overview
        c = self.cfg["cosmetic"]
        if (c["hide_ai_summaries"] and c["google_web_only"] and _GOOGLE_HOST.match(host)
                and req.path.startswith("/search") and req.method == "GET" and rtype == "document"):
            parts = urlsplit(req.path)
            q = parse_qsl(parts.query, keep_blank_values=True)
            keys = {k for k, _ in q}
            if "q" in keys and "udm" not in keys and "tbm" not in keys:
                q.append(("udm", "14"))
                flow.response = http.Response.make(
                    302, b"", {"Location": "https://%s%s?%s" % (req.host, parts.path, urlencode(q)),
                               "Cache-Control": "no-store"})

    # ---- response ----------------------------------------------------------------------------
    def _site_cosmetics(self, url, text):
        """(css, script) from the engine for this page, incl. generic rules for classes/ids in the HTML."""
        if not self.fe:
            return "", ""
        res = self.fe.cosmetic(url)
        if res is None:
            return "", ""
        rules = ["%s{display:none!important}" % s for s in sorted(res.hide_selectors)]
        for sel, styles in res.style_selectors.items():
            rules.append("%s{%s}" % (sel, ";".join(styles)))
        if not res.generichide:
            classes, ids = set(), set()
            for m in _CLASS_RE.finditer(text):
                classes.update((m.group(1) or m.group(2) or "").split())
                if len(classes) > 4000:
                    break
            for m in _ID_RE.finditer(text):
                ids.add((m.group(1) or m.group(2) or "").strip())
            for s in self.fe.hidden_generic(classes, ids, res.exceptions):
                rules.append("%s{display:none!important}" % s)
        # Scriptlets (`##+js(...)`) are only injected if the user opts in (filters.allow_scriptlets): the README
        # promises "cosmetic output is CSS only", and the shipped resources file holds no scriptlet library anyway.
        script = (res.injected_script or "") if self.cfg["filters"].get("allow_scriptlets", False) else ""
        return "\n".join(rules).replace("</", "<\\/"), script.replace("</script", "<\\/script")

    def _apply_csp(self, resp, script_texts, style_texts):
        """Keep the page's CSP but let our injected blocks through. Returns (nonce | None, meta_args)."""
        sh = [csp_hash(t) for t in script_texts]
        yh = [csp_hash(t) for t in style_texts]
        strip = bool(self.cfg["proxy"].get("strip_csp", False))
        nonce = None
        for hdr in ("Content-Security-Policy", "Content-Security-Policy-Report-Only"):
            val = resp.headers.get(hdr)
            if not val:
                continue
            res = rewrite_csp(val, sh, yh, _CONNECT_HOSTS, nonce=(nonce or "") if hdr.endswith("Only") else None)
            if res is None:                                # unusable policy: last-resort fallback
                if strip:
                    del resp.headers[hdr]
                continue
            resp.headers[hdr] = res[0]
            if hdr == "Content-Security-Policy":
                nonce = res[1]
        return nonce, (sh, yh, strip)

    def response(self, flow: http.HTTPFlow):
        resp = flow.response
        if resp is None or resp.status_code != 200 or flow.metadata.get("netblock_block"):
            return
        host = flow.request.host.lower().rstrip(".")                    # the real destination (see request())
        if self._bypassed(host):
            return
        if self._passthrough(flow, host):
            return
        ctype = resp.headers.get("Content-Type", "").lower()

        # YouTube: remove ad instructions from API responses (the youtubei API is called with POST)
        yt = self.cfg["proxy"]["youtube_ads"] and _host_match(host, "youtube.com")
        if yt and "json" in ctype and youtube.API_RE.match(flow.request.path):
            text = resp.get_text(strict=False)
            if text:
                new, n = youtube.prune_json_text(text)
                if n:
                    resp.set_text(new)
                    self.stats["youtube_ads_removed"] += n
            return

        # Everything below rewrites HTML pages: GET navigations only
        if flow.request.method != "GET":
            return
        if "text/html" not in ctype:
            return                                          # XHTML is parsed as XML: our HTML snippet would break it
        if "attachment" in resp.headers.get("Content-Disposition", "").lower():
            return
        if not self._is_navigation(flow.request):
            return
        try:
            if not _body_rewritable(resp):
                raise ValueError("undecodable")
            body = resp.get_content(strict=True)
        except ValueError:                                  # truncated / unknown Content-Encoding: leave it as it is
            self.stats["skipped_undecodable"] += 1
            return
        if not body or len(body) > 8_000_000:
            return

        charset = _page_charset(resp, body)
        if _ascii_incompatible(charset):
            self.stats["skipped_charset"] += 1              # UTF-16/32: an ASCII snippet would corrupt the page
            return
        ascii_only = not _is_utf8(charset)                  # unknown / legacy charset -> inject ASCII only

        if yt:
            text, n = youtube.prune_html(body.decode("utf-8", "replace"))
            if n:
                body = text.encode("utf-8")
                self.stats["youtube_ads_removed"] += n

        site_css, site_js = self._site_cosmetics(flow.request.url, body.decode("utf-8", "replace"))
        # The exact text we inject is the text we hash (LF newlines, no stray end tags, charset-safe).
        css = prepare_inline(self.css + "\n" + site_css, "style", ascii_only).strip()
        site_js = prepare_inline(site_js, "script", ascii_only) if site_js else ""
        js = prepare_inline(self.js, "script", ascii_only)
        pop_js = prepare_inline(self.popjs, "script", ascii_only) if self.popjs else ""
        script_texts = ([pop_js] if pop_js else []) + ([site_js] if site_js else []) + [js]
        style_texts = [css] if css else []

        nonce, (sh, yh, strip) = self._apply_csp(resp, script_texts, style_texts)
        body = _rewrite_meta_csp(body, sh, yh, nonce, strip)

        attr = (' nonce="%s"' % nonce) if nonce else ""
        snippet = ""
        if pop_js:                                           # first: it must run before any page script
            snippet += "<script%s data-netblock>%s</script>" % (attr, pop_js)
        if css:
            snippet += "<style%s data-netblock>%s</style>" % (attr, css)
        if site_js:
            snippet += "<script%s data-netblock>%s</script>" % (attr, site_js)
        snippet += "<script%s data-netblock>%s</script>" % (attr, js)
        resp.set_content(insert_snippet(body, snippet.encode("utf-8")))
        self.stats["pages_filtered"] += 1


addons = [Netblock()]
