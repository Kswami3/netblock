"""Recognise the landing URL of a pop-under / direct-link ad click by its query string alone.

Ad networks that sell pop traffic tag the click-through URL with their own markers (utm_source=adsterra,
adsterra_clid=..., utm_term=displayPopunderDesktop). A page the user did not type but that arrives
carrying those markers is an ad landing, whatever the site. The check is conservative: exact parameter
names and exact utm_source values, one word match for "popunder", and it never looks at the host or path.

Pure function: no I/O, never raises."""
from urllib.parse import parse_qsl, urlsplit

_MAX_QUERY = 4096          # only this much of the query string is examined

# Parameter names that only an ad network's click tracker adds.
CLICK_ID_PARAMS = frozenset({"adsterra_clid", "adsterra_placement_id", "popads_clid", "clickadu_clid"})

# utm_source values (exact, lower-case) of networks that sell pop-under / direct-link traffic.
POP_NETWORK_SOURCES = frozenset({
    "adsterra", "propellerads", "propeller_ads", "propeller-ads", "clickadu", "hilltopads", "hilltop_ads",
    "exoclick", "popcash", "popads", "monetag", "adcash", "trafficstars", "evadav", "richads", "admaven",
})

# Parameters whose value naming a pop-under placement gives the traffic away.
_POP_VALUE_PARAMS = ("utm_term", "utm_content", "utm_campaign", "utm_medium")
_POP_WORDS = ("popunder", "pop-under", "pop_under")


def ad_click_reason(url):
    """Short human reason when `url`'s query string carries pop / direct-link ad markers, else None."""
    try:
        if not isinstance(url, str) or not url:
            return None
        query = urlsplit(url[:8192]).query[:_MAX_QUERY]
        if not query:
            return None
        pairs = parse_qsl(query, keep_blank_values=True)
        for name, _ in pairs:
            if name.lower() in CLICK_ID_PARAMS:
                return "ad-network click URL (%s)" % name.lower()
        for name, value in pairs:
            n, v = name.lower(), value.strip().lower()
            if n == "utm_source" and v in POP_NETWORK_SOURCES:
                return "ad-network click URL (utm_source=%s)" % v
            if n in _POP_VALUE_PARAMS and any(w in v for w in _POP_WORDS):
                return "pop-under ad click URL (%s)" % n
    except Exception:  # noqa: BLE001  - a URL parser must never break request handling
        return None
    return None
