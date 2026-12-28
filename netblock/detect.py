"""Defensive DNS heuristics: look-alike (IDN homograph / typosquat) domains, DGA-looking names and
DNS-tunnelling patterns.

Everything here is a *heuristic*. Each function is deliberately conservative (it prefers to miss
something over flagging a legitimate site) and returns a short human-readable reason string, or
``None`` when nothing looks wrong. The caller decides what to do with a hit (log an event, block,
...). No function here touches the network or the disk, and the module has no import-time effects.

Limits worth knowing:
  * dictionary-word DGAs (several words glued together) look like normal names and are not detected;
  * brand data is a small built-in list (``BRAND_DOMAINS``) - pass your own for more coverage;
  * the public-suffix handling is an approximation (``split_domain``), not the full PSL.
"""
import logging
import math
import threading
import time
import unicodedata
from collections import OrderedDict, deque

log = logging.getLogger("netblock.detect")

# --------------------------------------------------------------------------------------------
# domain helpers
# --------------------------------------------------------------------------------------------
# second-level labels that, under a two-letter ccTLD, form the registry suffix (co.uk, com.au ...)
_SECOND_LEVEL = frozenset("co com org net gov edu ac or ne go gob mil nom sch ltd plc".split())


# Hosting platforms where every customer gets a sub-domain of a shared suffix: the TENANT (``user`` in
# ``user.github.io``) is the "registrable" name there. Used by the tunnelling detector, so thousands of
# unrelated github.io / blogspot.com sites are not lumped together as one domain.
MULTI_TENANT_SUFFIXES = frozenset("""
github.io gitlab.io bitbucket.io blogspot.com blogspot.co.uk herokuapp.com vercel.app now.sh netlify.app
pages.dev workers.dev web.app firebaseapp.com azurewebsites.net azurestaticapps.net appspot.com glitch.me
repl.co replit.app onrender.com fly.dev wordpress.com tumblr.com weebly.com wixsite.com myshopify.com
ngrok.io ngrok-free.app trycloudflare.com surge.sh codepen.io notion.site carrd.co webflow.io
s3.amazonaws.com cloudfront.net elasticbeanstalk.com
""".split())


def split_domain(name, multi_tenant=False):
    """Return ``(sld, registrable_domain, suffix)`` for a host name (approximate public-suffix rules).

    ``split_domain("a.b.shop.example.co.uk") == ("example", "example.co.uk", "co.uk")``.
    A single-label name returns ``("", name, "")``. With ``multi_tenant=True`` a name under a shared hosting
    suffix (``MULTI_TENANT_SUFFIXES``) is split at the tenant: ``split_domain("a.user.github.io",
    multi_tenant=True) == ("user", "user.github.io", "github.io")``.
    """
    labels = [l for l in str(name).lower().strip(".").split(".") if l]
    if len(labels) < 2:
        return "", ".".join(labels), ""
    if multi_tenant and len(labels) >= 3:
        for k in range(2, min(4, len(labels))):              # suffixes of 2 or 3 labels (github.io, s3.amazonaws.com)
            suffix = ".".join(labels[-k:])
            if suffix in MULTI_TENANT_SUFFIXES:
                return labels[-k - 1], ".".join(labels[-k - 1:]), suffix
    n = 3 if len(labels) >= 3 and len(labels[-1]) == 2 and labels[-2] in _SECOND_LEVEL else 2
    return labels[-n], ".".join(labels[-n:]), ".".join(labels[-n + 1:])


def shannon_entropy(text):
    """Shannon entropy (bits per character) of ``text``; 0.0 for an empty string."""
    if not text:
        return 0.0
    counts = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    n = float(len(text))
    return -sum(c / n * math.log(c / n, 2) for c in counts.values())


def _suffix_match(name, suffixes):
    return any(name == s or name.endswith("." + s) for s in suffixes)


# --------------------------------------------------------------------------------------------
# brands (real registrable domains; the SLD is the first label)
# --------------------------------------------------------------------------------------------
BRAND_DOMAINS = tuple("""
google.com youtube.com gmail.com facebook.com instagram.com whatsapp.com messenger.com twitter.com
x.com linkedin.com pinterest.com snapchat.com reddit.com tiktok.com telegram.org discord.com
twitch.tv netflix.com spotify.com disneyplus.com hulu.com primevideo.com amazon.com amazon.co.uk
ebay.com aliexpress.com alibaba.com walmart.com target.com bestbuy.com etsy.com shopify.com
paypal.com stripe.com venmo.com wise.com revolut.com coinbase.com binance.com kraken.com
blockchain.com metamask.io
apple.com icloud.com microsoft.com office.com live.com outlook.com onedrive.com skype.com
windows.com xbox.com azure.com github.com gitlab.com bitbucket.com atlassian.com slack.com zoom.us
dropbox.com box.com adobe.com salesforce.com oracle.com ibm.com intel.com nvidia.com dell.com
hp.com lenovo.com samsung.com sony.com nintendo.com playstation.com steampowered.com epicgames.com
roblox.com minecraft.net riotgames.com blizzard.com ea.com
cloudflare.com akamai.com fastly.com godaddy.com namecheap.com wordpress.com wix.com squarespace.com
mozilla.org wikipedia.org yahoo.com bing.com duckduckgo.com baidu.com yandex.com protonmail.com
proton.me whatsapp.net dhl.com fedex.com ups.com usps.com royalmail.com
chase.com bankofamerica.com wellsfargo.com citibank.com capitalone.com americanexpress.com
discover.com usbank.com hsbc.com barclays.co.uk lloydsbank.com natwest.com santander.com
tdbank.com rbc.com bmo.com scotiabank.com ing.com paypal.me icicibank.com hdfcbank.com sbi.co.in
axisbank.com kotak.com statebankofindia.com
irs.gov usps.gov docusign.com intuit.com turbotax.com quickbooks.com
booking.com airbnb.com expedia.com uber.com lyft.com doordash.com ubereats.com
verizon.com att.com t-mobile.com comcast.com xfinity.com vodafone.com
nytimes.com cnn.com bbc.com bbc.co.uk foxnews.com theguardian.com
""".split())


def _brand_map(brands):
    """Normalise ``brands`` to ``{sld: frozenset(real_registrable_domains)}``.

    Accepts that mapping already, or any iterable of registrable domains (``"paypal.com"``)."""
    if isinstance(brands, dict):
        return brands
    out = {}
    for d in brands:
        sld = split_domain(d)[0]
        if sld:
            out.setdefault(sld, set()).add(d.lower())
    return {k: frozenset(v) for k, v in out.items()}


BRANDS = _brand_map(BRAND_DOMAINS)


# --------------------------------------------------------------------------------------------
# IDN homographs
# --------------------------------------------------------------------------------------------
# lookalike characters (mostly Cyrillic / Greek / a few Latin extensions) -> the Latin letter they imitate
_CONFUSABLES = {}
for _src, _dst in (
        ("аɑαạàáâãäå", "a"), ("вьɓ", "b"), ("сϲсçćĉċč", "c"), ("ԁԃɗ", "d"), ("еёєεеéèêë", "e"),
        ("ɡġğ", "g"), ("һհ", "h"), ("іїɩιíìîïıỉ", "i"), ("јϳ", "j"), ("кκ", "k"), ("ӏⅼǀ", "l"),
        ("мṃ", "m"), ("ոпηñ", "n"), ("оοօ0óòôõöø", "o"), ("рρ", "p"), ("ԛ", "q"), ("гʀ", "r"),
        ("ѕʂ", "s"), ("тτ", "t"), ("υսüúùûµ", "u"), ("νѵ", "v"), ("ԝѡω", "w"), ("хχ", "x"),
        ("уγýÿ", "y"), ("ᴢ", "z")):
    for _ch in _src:
        _CONFUSABLES[_ch] = _dst
del _src, _dst, _ch
# Script combinations that real domain names use inside ONE label (Chrome's "highly restrictive" idea): Japanese
# (Han + Hiragana + Katakana), Chinese (Han + Bopomofo), Korean (Han + Hangul), each optionally mixed with plain
# Latin letters/digits (tmall天猫, iphone手机, ラーメンshop). Latin mixed with Cyrillic or Greek is NOT in the list.
_ALLOWED_SCRIPT_COMBOS = (frozenset({"LATIN", "HAN", "HIRAGANA", "KATAKANA"}), frozenset({"LATIN", "HAN", "HANGUL"}),
                          frozenset({"LATIN", "HAN", "BOPOMOFO"}))
# Marks that belong to whatever script surrounds them (Unicode "Common"/"Inherited"), not to a script of their own:
# the prolonged sound mark in ラーメン, the katakana middle dot, (semi-)voiced sound marks.
_COMMON_MARKS = frozenset("\u30fc\u30fb\u309b\u309c\u3099\u309a\uff70\uff65\u3005\u3003")


MIXED_SCRIPTS_PREFIX = "mixed scripts"


def is_mixed_script_reason(reason):
    """True when a ``homograph_reason`` text describes a script mix (not a brand look-alike)."""
    return str(reason or "").startswith(MIXED_SCRIPTS_PREFIX)


def decode_label(label):
    """Unicode form of a ``xn--`` label, or ``None`` if it is not (valid) punycode."""
    label = label.lower()
    if not label.startswith("xn--"):
        return None
    try:
        return label[4:].encode("ascii").decode("punycode")
    except (UnicodeError, ValueError):
        return None


def _script_of(ch):
    if ch in _COMMON_MARKS:
        return None                                   # Common / Inherited: takes the script around it
    try:
        first = unicodedata.name(ch).split()[0]
    except ValueError:
        return None
    if first in ("MODIFIER", "COMBINING", "SMALL", "CAPITAL") or "-" in first:
        return None                                   # e.g. "KATAKANA-HIRAGANA PROLONGED SOUND MARK" is shared
    return {"CJK": "HAN", "IDEOGRAPHIC": "HAN"}.get(first, first)


def scripts_of(text):
    """Set of scripts (``LATIN``, ``CYRILLIC``, ``GREEK``, ``HAN`` ...) used by the letters of ``text``."""
    out = set()
    for ch in unicodedata.normalize("NFKC", text):
        if ch.isalpha():
            s = _script_of(ch)
            if s:
                out.add(s)
    return out


def skeleton(label):
    """Fold a label to the plain-Latin string it visually resembles (lowercase, no accents)."""
    s = unicodedata.normalize("NFKD", unicodedata.normalize("NFKC", label).lower())
    out = []
    for ch in s:
        if unicodedata.combining(ch):
            continue
        out.append(_CONFUSABLES.get(ch, ch))
    return "".join(out).replace("1", "l")


def homograph_reason(name, brands=BRANDS):
    """Why ``name`` looks like an IDN homograph attack, or ``None``.

    Only names with at least one ``xn--`` label are examined. Flags (a) letters from more than one
    script inside a single label (Japanese/Korean/Chinese combinations are allowed) and (b) a label
    whose confusable-folded Latin form equals a known brand name while the registrable domain is not
    that brand's real domain (``xn--`` + Cyrillic "раураl" -> "paypal").

    The reason text of a script mix starts with ``MIXED_SCRIPTS_PREFIX`` so callers can treat it separately
    from a brand look-alike (the former is a weak signal, the latter is almost always an attack)."""
    labels = str(name).lower().strip(".").split(".")
    if not any(l.startswith("xn--") for l in labels):
        return None
    bmap = _brand_map(brands)
    _sld, reg, _suffix = split_domain(name)
    for label in labels:
        uni = decode_label(label)
        if not uni:
            continue
        sk = skeleton(uni)
        for cand in (sk, sk.replace("-", "")):
            real = bmap.get(cand)
            if real is not None and reg not in real and cand != uni:
                return "look-alike of brand '%s' (%s)" % (cand, label)
        scripts = scripts_of(uni)
        if len(scripts) > 1 and not any(scripts <= combo for combo in _ALLOWED_SCRIPT_COMBOS):
            return "%s (%s) in label %s" % (MIXED_SCRIPTS_PREFIX, "+".join(sorted(scripts)), label)
    return None


# ---- detection modes (shared by the resolver and Matcher.explain, so they can never disagree) --------------
MODES = ("block", "log", "off")
_FALLBACK_MODES = {"lookalike": "block", "mixed_script": "log", "dga": "log", "tunnel": "log",
                   "typosquat": "off", "cname_cloak": "log"}
_warned_modes = set()


def default_mode(kind):
    """The documented default mode of a detector (from config.DEFAULTS, with a built-in fallback)."""
    try:
        from .config import DEFAULTS
        return str(DEFAULTS["detection"].get(kind, _FALLBACK_MODES.get(kind, "off")))
    except Exception:  # noqa: BLE001
        return _FALLBACK_MODES.get(kind, "off")


def detection_mode(det, kind):
    """``"block" | "log" | "off"`` for detector ``kind`` from a ``detection`` config dict.

    Case and surrounding spaces are ignored (``"Block"`` -> ``"block"``). A value that is not a mode at all
    (``"blok"``, ``True``) is reported once in the log and replaced by the documented DEFAULT for that detector -
    never silently by "off" (a typo must not switch protection off). Everything is "off" when
    ``detection.enabled`` is false."""
    det = det or {}
    if det.get("enabled", True) is False:
        return "off"
    if kind not in det:
        return default_mode(kind)
    value = det.get(kind)
    mode = value.strip().lower() if isinstance(value, str) else None
    if mode in MODES:
        return mode
    key = (kind, repr(value))
    if key not in _warned_modes:
        _warned_modes.add(key)
        log.warning('detection.%s = %r is not "block", "log" or "off" - using the default "%s"', kind, value,
                    default_mode(kind))
    return default_mode(kind)


def classify_homograph(name, det=None, brands=BRANDS):
    """``(kind, mode, reason)`` for an IDN look-alike finding, or ``None``.

    ``kind`` is ``"lookalike"`` (a brand look-alike) or ``"mixed_script"`` (a script mix inside one label, a much
    weaker signal) and ``mode`` is that detector's mode from ``det``. Used by the resolver AND by explain()."""
    reason = homograph_reason(name, brands)
    if not reason:
        return None
    kind = "mixed_script" if is_mixed_script_reason(reason) else "lookalike"
    return kind, detection_mode(det, kind), reason


def _edit_kind(a, b):
    """Kind of single edit turning ``a`` into ``b`` (both differ), or None."""
    la, lb = len(a), len(b)
    if abs(la - lb) > 1:
        return None
    if la == lb:
        diff = [i for i in range(la) if a[i] != b[i]]
        if len(diff) == 1:
            return "substitution"
        if len(diff) == 2 and diff[1] == diff[0] + 1 and a[diff[0]] == b[diff[1]] and a[diff[1]] == b[diff[0]]:
            return "transposition"
        return None
    short, long_ = (a, b) if la < lb else (b, a)
    for i in range(len(long_)):
        if long_[:i] + long_[i + 1:] == short:
            if (i > 0 and long_[i] == long_[i - 1]) or (i + 1 < len(long_) and long_[i] == long_[i + 1]):
                return "repeated letter"
            return "extra/missing letter"
    return None


def typosquat_reason(name, brands=BRANDS):
    """Opt-in: ``name``'s registrable label is one edit away from a brand name (>= 6 letters) on a
    domain the brand does not own (``paypall.com``, ``gooogle.com``, ``amaz0n.com``). Prone to false
    positives for unrelated companies with similar names - use it for reporting, not blocking."""
    sld, reg, _suffix = split_domain(name)
    if not sld or sld.startswith("xn--"):
        return None
    bmap = _brand_map(brands)
    if sld in bmap:
        return None                               # it IS some brand's name (maybe another country)
    for brand, real in bmap.items():
        if len(brand) < 6 or abs(len(brand) - len(sld)) > 1 or reg in real:
            continue
        kind = _edit_kind(sld, brand)
        if kind:
            return "looks like '%s' (%s: %s)" % (brand, kind, reg)
    return None


# --------------------------------------------------------------------------------------------
# DGA-looking names
# --------------------------------------------------------------------------------------------
# infrastructure that legitimately uses random-looking host names (we only look at the registrable
# name, but these registrable names themselves can be hash-like or the zones are machine-generated)
DEFAULT_IGNORE_SUFFIXES = frozenset("""
cloudfront.net amazonaws.com amazonaws.com.cn akamaiedge.net akamai.net akamaized.net akamaihd.net
azureedge.net azure.com windows.net trafficmanager.net googleusercontent.com googlevideo.com
gstatic.com ggpht.com fastly.net fastlylb.net edgekey.net edgesuite.net herokuapp.com
cloudflare.net cdn77.org b-cdn.net llnwd.net footprint.net nflxvideo.net nflxso.net
ytimg.com fbcdn.net cdninstagram.com twimg.com scdn.co apple-dns.net icloud-content.com
mzstatic.com aaplimg.com dropboxusercontent.com sharepoint.com office365.com
in-addr.arpa ip6.arpa home.arpa local localdomain
gvt1.com gvt2.com 1e100.net msedge.net a-msedge.net akadns.net akamaitechnologies.com edgecastcdn.net
stackpathdns.com tiktokcdn.com tiktokcdn-us.com fbsbx.com twimg.com licdn.com
""".split())

# ~130 of the most frequent English letter pairs; random strings contain far fewer of them
_COMMON_BIGRAMS = frozenset("""
th he in er an re on at en nd ti es or te of ed is it al ar st to nt ng se ha as ou io le ve co me
de hi ri ro ic ne ea ra ce li ch ll be ma si om ur ca el ta la ns di fo ho pe ec pr no ct us ac ot
il tr ly nc et ut ss so rs un lo wa ge ie wh ee wi em ad ol rt po we na ul ni ts mo ow pa im mi ai
sh ir su id os iv ia am fi ci vi pl ig tu ev ld ry mp fe bl ab gh ty op wo sa ay ex ke fr oo av ag
if ap gr od bo sp rd do uc bu ei ov by rm ep tt ia ck oc ga gl ud ub ok cl ew ft ke up ob ye ub
ag eb ou ew nk dd ff ze zo ix ax ux ex
""".split())
_VOWELS = frozenset("aeiouy")


def dga_features(sld):
    """Raw numbers behind ``dga_reason`` (handy for tuning and tests)."""
    s = sld.lower()
    core = s.replace("-", "")
    letters = [c for c in core if c.isalpha()]
    pairs = [core[i:i + 2] for i in range(len(core) - 1) if core[i].isalpha() and core[i + 1].isalpha()]
    run = best = 0
    for c in core:
        if c.isalpha() and c not in _VOWELS:
            run += 1
            best = max(best, run)
        else:
            run = 0
    digits = sum(c.isdigit() for c in core)
    return {
        "len": len(core), "entropy": shannon_entropy(core),
        "consonant_run": best,
        "digit_ratio": digits / float(len(core)) if core else 0.0,
        "vowel_ratio": (sum(c in _VOWELS for c in letters) / float(len(letters))) if letters else 0.0,
        "bigram_ratio": (sum(p in _COMMON_BIGRAMS for p in pairs) / float(len(pairs))) if pairs else 1.0,
        "pairs": len(pairs), "letters": len(letters), "digits": digits,
        "transitions": sum(core[i].isdigit() != core[i + 1].isdigit() for i in range(len(core) - 1)),
        "hex_like": bool(core) and all(c in "0123456789abcdef" for c in core) and digits > 0 and len(letters) > 0,
    }


def dga_score(sld):
    """``(points, reasons)`` for a registrable label; ``dga_reason`` flags at ``DGA_THRESHOLD`` points."""
    f = dga_features(sld)
    pts, why = 0, []
    if f["len"] < 9 or sld.startswith("xn--"):
        return 0, why
    if f["pairs"] >= 6:
        if f["bigram_ratio"] < 0.35:
            pts += 3
            why.append("few common letter pairs")
        elif f["bigram_ratio"] < 0.5:
            pts += 2
            why.append("unusual letter pairs")
    if f["consonant_run"] >= 6:
        pts += 2
        why.append("%d consonants in a row" % f["consonant_run"])
    elif f["consonant_run"] == 5:
        pts += 1
        why.append("5 consonants in a row")
    if f["digits"] and f["letters"] >= 4:
        if f["digit_ratio"] >= 0.3:
            pts += 2
            why.append("digits mixed through letters")
        elif f["digit_ratio"] >= 0.2:
            pts += 1
            why.append("many digits")
    if f["transitions"] >= 6 and f["letters"] >= 4:
        pts += 2
        why.append("letters and digits alternate")
    if f["len"] >= 12 and f["entropy"] >= 3.7:
        pts += 1
        why.append("high entropy")
    if f["len"] >= 16 and f["bigram_ratio"] < 0.6:
        pts += 1
        why.append("long random-looking name")
    if f["letters"] >= 6 and f["vowel_ratio"] < 0.18:
        pts += 1
        why.append("almost no vowels")
    if f["hex_like"] and f["len"] >= 12:
        pts += 3
        why.append("hex-like name")
    return pts, why


DGA_THRESHOLD = 4


def dga_reason(name, ignore_suffixes=DEFAULT_IGNORE_SUFFIXES, threshold=DGA_THRESHOLD):
    """Why the registrable name of ``name`` looks algorithmically generated, or ``None``.

    Only the registrable label is scored (``qkzjxmvbtlpd`` in ``a.qkzjxmvbtlpd.com``), names shorter
    than 9 characters are never flagged, and ``ignore_suffixes`` (CDN / cloud zones that use
    machine-made host names) are skipped."""
    name = str(name).lower().strip(".")
    if _suffix_match(name, ignore_suffixes):
        return None
    sld, reg, _ = split_domain(name)
    if not sld:
        return None
    pts, why = dga_score(sld)
    if pts >= threshold:
        return "DGA-like name '%s' (%s)" % (reg, ", ".join(why))
    return None


# --------------------------------------------------------------------------------------------
# DNS tunnelling / exfiltration
# --------------------------------------------------------------------------------------------
# zones whose clients legitimately send many unique, long, odd-looking queries (reverse zones,
# DNS block lists, anti-virus cloud look-ups) plus the CDN set above
TUNNEL_IGNORE_SUFFIXES = DEFAULT_IGNORE_SUFFIXES | frozenset("""
spamhaus.org sophosxl.net mcafee.com trendmicro.com symantec.com avast.com avg.com kaspersky.com
dnsbl.sorbs.net uribl.com surbl.org barracudacentral.org sophos.com bitdefender.net
""".split())
_QTYPE_NAMES = {16: "TXT", 10: "NULL", 5: "CNAME"}
_SUSPECT_QTYPES = frozenset(("TXT", "NULL", "CNAME"))
_HEX_CHARS = frozenset("0123456789abcdef")
_DIGITS = frozenset("0123456789")
_HEX_LETTERS = frozenset("abcdef")
HEX_MIN_ENTROPY = 3.4            # a hex alphabet tops out at 4.0 bits: 3.8 would never fire on hex labels


def _bigram_ratio(label):
    core = label.replace("-", "")
    pairs = [core[i:i + 2] for i in range(len(core) - 1) if core[i].isalpha() and core[i + 1].isalpha()]
    return (sum(p in _COMMON_BIGRAMS for p in pairs) / float(len(pairs))) if pairs else 1.0


def label_suspicion(label, min_entropy=3.8):
    """True when one DNS label looks like *encoded data* (what a tunnel carries) rather than words.

    Plain entropy is not enough: a long readable slug (``best-cheap-hotels-in-new-york-city``) has an entropy of
    ~3.9 bits per character too. So a label must have high entropy AND an extra "encoded" signal: it is hex
    (digits and a-f only, >= 16 chars), or digits are mixed through the letters, or its letter pairs are
    unlike any language (random base32/base64 text). The entropy bar is ``min_entropy`` (3.8) for labels of
    about 20+ characters and scales down for shorter ones (n characters carry at most log2(n) bits)."""
    label = str(label).lower()
    n = len(label)
    if n < 12:
        return False
    ent = shannon_entropy(label)
    # a string of n characters can never exceed log2(n) bits: scale the bar down for short labels
    bar = min(float(min_entropy), 0.9 * math.log2(n))
    chars = set(label)
    if n >= 16 and chars <= _HEX_CHARS and chars & _DIGITS and chars & _HEX_LETTERS:
        return ent >= min(bar, HEX_MIN_ENTROPY)
    if ent < bar:
        return False
    digits = sum(c.isdigit() for c in label)
    if digits and digits < n and digits / float(n) >= 0.2:
        return True
    return _bigram_ratio(label) < 0.4


class TunnelDetector:
    """Per-(client, registrable domain) sliding-window detector for DNS tunnelling / exfiltration.

    ``observe`` returns a reason string at most once per ``window`` seconds per (client, domain) and
    otherwise ``None``. It flags: a very long encoded-looking label, many unique encoded-looking
    sub-domains, or a burst of TXT / NULL / CNAME queries. "Encoded-looking" is ``label_suspicion`` (entropy
    >= ``min_entropy`` AND hex / digit-mixed / non-language letter pairs), so readable host names never count.
    Names under shared hosting suffixes (github.io, blogspot.com ...) are tracked per TENANT. Memory is bounded
    (LRU of ``max_entries`` keys, each holding at most ``max_unique`` * 4 names + a few hundred timestamps).
    Thread-safe; time is injectable.

    Cost: one entropy / bigram pass over the longest label the first time a name is seen in the window, then
    dictionary lookups. Measured on a laptop (Python 3.14): ~13 us per query for never-seen names, ~6 us for
    repeated ones (the reviewed version was ~340 us); tests/test_fix_w2.py keeps a generous regression bound."""

    def __init__(self, window=60, max_unique=40, max_label_len=48, max_txt=20, min_entropy=3.8,
                 max_entries=2000, ignore_suffixes=TUNNEL_IGNORE_SUFFIXES):
        self.window, self.max_unique, self.max_label_len = float(window), int(max_unique), int(max_label_len)
        self.max_txt, self.min_entropy, self.max_entries = int(max_txt), float(min_entropy), int(max_entries)
        self.ignore_suffixes = frozenset(ignore_suffixes)
        self._lock = threading.Lock()
        self._state = OrderedDict()                # (client, registrable) -> state dict

    def observe(self, client, name, qtype="A", now=None):
        """Feed one query; returns a reason string when it completes a tunnelling pattern."""
        now = time.time() if now is None else float(now)
        name = str(name).lower().strip(".")
        if not name or _suffix_match(name, self.ignore_suffixes):
            return None
        if isinstance(qtype, int):
            qtype = _QTYPE_NAMES.get(qtype, str(qtype))
        qtype = str(qtype).upper()
        sld, reg, suffix = split_domain(name, multi_tenant=True)
        if not sld:
            return None
        sub = name[:-len(reg)].strip(".").split(".") if name != reg else []
        sub = [l for l in sub if l]
        key = (str(client), reg)
        with self._lock:
            st = self._state.get(key)
            if st is None:
                st = {"names": {}, "sus": set(), "txt": deque(), "until": 0.0}
                self._state[key] = st
                while len(self._state) > self.max_entries:
                    self._state.popitem(last=False)
            else:
                self._state.move_to_end(key)
            cutoff = now - self.window
            names, sus = st["names"], st["sus"]
            if len(names) > self.max_unique * 2 or (names and min(names.values()) < cutoff):
                for n in [n for n, t in names.items() if t < cutoff]:
                    del names[n]
                    sus.discard(n)
                while len(names) > self.max_unique * 4:          # hard cap under a flood
                    old = next(iter(names))
                    del names[old]
                    sus.discard(old)
            txt = st["txt"]
            while txt and txt[0] < cutoff:
                txt.popleft()
            longest = max(sub, key=len) if sub else ""
            cur_bad = False
            if sub:
                if name not in names:
                    if label_suspicion(longest, self.min_entropy):
                        sus.add(name)
                names[name] = now
                cur_bad = name in sus
            if qtype in _SUSPECT_QTYPES:
                txt.append(now)
                while len(txt) > self.max_txt * 4:
                    txt.popleft()
            reason = None
            if cur_bad and len(longest) >= self.max_label_len:
                reason = "very long encoded-looking label (%d chars) under %s" % (len(longest), reg)
            elif len(sus) >= self.max_unique:
                reason = "%d unique high-entropy sub-domains of %s in %ds" % (len(sus), reg, self.window)
            if reason is None and len(txt) >= self.max_txt:
                reason = "%d TXT/NULL/CNAME queries to %s in %ds" % (len(txt), reg, self.window)
            if reason and now >= st["until"]:
                st["until"] = now + self.window
                return reason
            return None

    def reset(self):
        """Forget everything."""
        with self._lock:
            self._state.clear()

    def tracked(self):
        """Number of (client, domain) keys currently tracked."""
        with self._lock:
            return len(self._state)
