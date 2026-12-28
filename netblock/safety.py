"""Guards that keep a bad or over-eager blocklist from breaking (or weaponising) the network.

A blocklist can only ever make us *refuse* a name (we never answer with an address a list supplies),
so the realistic risks are: blocking something essential (OS updates, certificate checks, the list
servers themselves), blocking a whole shared-hosting / CDN / TLD by accident, or garbage content.
Entries that trip these checks are dropped when lists are loaded.
"""
import io
import re
import zipfile
import zlib

# Never blocked, including every subdomain (OS connectivity / update / revocation / time).
PROTECTED_SUFFIXES = frozenset("""
windowsupdate.com update.microsoft.com delivery.mp.microsoft.com msftconnecttest.com msftncsi.com
login.live.com login.microsoftonline.com time.windows.com crl.microsoft.com ocsp.msocsp.com
captive.apple.com mesu.apple.com swscan.apple.com gdmf.apple.com ocsp.apple.com time.apple.com
connectivitycheck.gstatic.com connectivitycheck.android.com clients3.google.com
ocsp.digicert.com ocsp.pki.goog crl.pki.goog ocsp.sectigo.com ocsp.globalsign.com lencr.org
amazontrust.com pool.ntp.org ntp.org
""".split())

# Protected as the *exact host only* (their other subdomains - e.g. collector.github.com telemetry -
# remain blockable). These are the hosts the blocker itself downloads its lists from.
PROTECTED_EXACT = frozenset("""
github.com api.github.com codeload.github.com raw.githubusercontent.com objects.githubusercontent.com
adtidy.org filters.adtidy.org easylist.to ublockorigin.github.io adguardteam.github.io
pgl.yoyo.org firebog.net v.firebog.net adaway.org secure.fanboy.co.nz
""".split())

# Apex domains whose *exact* entry is refused (a suffix match would take down the whole service).
# Specific subdomains such as ads.google.com or pagead2.googlesyndication.com are still blockable.
NEVER_BLOCK_APEX = frozenset("""
google.com gstatic.com googleapis.com googleusercontent.com googlevideo.com youtube.com ytimg.com
apple.com icloud.com microsoft.com live.com office.com office365.com windows.com bing.com
microsoftonline.com azure.com azureedge.net amazon.com amazonaws.com cloudfront.net cloudflare.com
akamai.net akamaihd.net fastly.net facebook.com fbcdn.net instagram.com whatsapp.com twitter.com
x.com linkedin.com wikipedia.org netflix.com spotify.com paypal.com stripe.com zoom.us slack.com
dropbox.com mozilla.org mozilla.net firefox.com adobe.com reddit.com
blogspot.com github.io herokuapp.com vercel.app netlify.app pages.dev workers.dev web.app
firebaseapp.com azurewebsites.net appspot.com wordpress.com wixsite.com weebly.com tumblr.com medium.com
""".split())

# Second-level registries of major country domains (co.uk, com.au, ac.jp ...): blocking one would
# block a whole country sector. Deliberately limited to big ccTLDs, so obscure abused free-subdomain
# services (co.cc, go.ly ...) can still be blocked.
_BIG_CC = "uk|au|jp|nz|za|br|cn|mx|ar|tr|sg|in|kr|hk|tw|il|id|my|ph|th|vn|pl|ru|ua|es|pt|it|fr|co|ng|ke|eg|pk|bd|sa|ae"
_PUBLIC_SUFFIX_RE = re.compile(r"^(com|net|org|gov|edu|ac|co|or|ne|go|mil|nom|gob|sch|ltd|plc)\.(%s)$" % _BIG_CC)


# Popularity guard: exact entries that are in this set (e.g. a top-sites ranking) are refused when they
# come from a downloaded list. Empty by default; a later wave supplies the data via set_popular_domains().
_POPULAR = frozenset()


def set_popular_domains(domains):
    """Replace the set of very popular domains that downloaded lists may not block (exact match)."""
    global _POPULAR
    _POPULAR = frozenset(str(d).strip().lower().strip(".") for d in (domains or ()) if str(d).strip())


def popular_domains():
    return _POPULAR


POPULAR_MAX_BYTES = 64 * 1024 * 1024        # decompressed size cap for a ranking file (zip-bomb guard)
_RANK_DOMAIN_RE = re.compile(r"^[a-z0-9]([a-z0-9_-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9_-]*[a-z0-9])?)+$")


def parse_popular(data, top=10000):
    """Domains of a popularity ranking: `data` is the raw bytes of a ZIP (its first file is read) or of a text
    file with `rank,domain` or one `domain` per line. Returns at most `top` valid domains in file order.
    Raises ValueError on a broken / oversized archive. Never executes or extracts anything."""
    if isinstance(data, str):
        data = data.encode("utf-8", "ignore")
    if data[:2] == b"PK":
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                infos = [i for i in z.infolist() if not i.is_dir()]
                if not infos:
                    raise ValueError("empty archive")
                info = infos[0]
                if info.file_size > POPULAR_MAX_BYTES:
                    raise ValueError("archive member too large")
                with z.open(info) as f:
                    data = f.read(POPULAR_MAX_BYTES + 1)
        except (zipfile.BadZipFile, NotImplementedError, RuntimeError, EOFError, zlib.error, OSError) as e:
            # unsupported compression (NotImplementedError), encrypted (RuntimeError), truncated stream (EOFError /
            # zlib.error): all just "this is not a usable ranking"
            raise ValueError("bad zip file: %s: %s" % (type(e).__name__, e))
        if len(data) > POPULAR_MAX_BYTES:
            raise ValueError("archive member too large")
    out, seen = [], set()
    for raw in data.decode("utf-8", "ignore").splitlines():
        line = raw.strip().lower()
        if not line or line[0] in "#!;":
            continue
        dom = line.split(",")[-1].strip().strip('"').strip(".") if "," in line else line.split()[0]
        if dom and dom not in seen and len(dom) <= 253 and _RANK_DOMAIN_RE.match(dom):
            seen.add(dom)
            out.append(dom)
            if len(out) >= max(1, int(top)):
                break
    return out


def unsafe_reason(domain, extra_protected=(), allow_popular=False):
    """Why a *list-sourced* block entry must be ignored, or None if it is fine.
    `allow_popular=True` waives only the popularity rule (the loader does that for entries that several
    independent lists agree on, e.g. doubleclick.net)."""
    labels = domain.split(".")
    if len(labels) < 2:
        return "tld"
    if _PUBLIC_SUFFIX_RE.match(domain):
        return "public-suffix"
    if domain in NEVER_BLOCK_APEX:
        return "protected-apex"
    if domain in PROTECTED_EXACT or domain in extra_protected:
        return "protected"
    for i in range(len(labels) - 1):
        if ".".join(labels[i:]) in PROTECTED_SUFFIXES:
            return "protected"
    if domain in _POPULAR and not allow_popular:
        return "popular"
    return None


def is_public_suffix(domain):
    """True for "com" or "co.uk": an ending under which anybody can register names."""
    return "." not in domain or bool(_PUBLIC_SUFFIX_RE.match(domain))


def user_entry_unsafe_reason(domain):
    """Looser check for entries the user typed themselves: only refuse TLDs and public suffixes."""
    labels = domain.split(".")
    if len(labels) < 2:
        return "tld"
    if _PUBLIC_SUFFIX_RE.match(domain):
        return "public-suffix"
    return None


def unsafe_reason_os(domain):
    """Only the OS-critical protection (used for user-chosen service blocks, which may block big
    apex domains such as facebook.com on purpose)."""
    labels = domain.split(".")
    for i in range(len(labels) - 1):
        if ".".join(labels[i:]) in PROTECTED_SUFFIXES:
            return "protected"
    return None
