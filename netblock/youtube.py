"""Best-effort removal of ad data from YouTube web responses (done in the proxy, server side).

Filter lists can't stop YouTube ads (same host as the video), so instead we delete the ad
instructions from the JSON the page/player receives: `adPlacements`, `playerAds`, ad slots in
feeds. YouTube changes this regularly - treat as best effort (it only affects the web site, not
the YouTube mobile/TV apps).
"""
import json
import re

PLAYER_AD_KEYS = ("adPlacements", "playerAds", "adSlots", "adBreakHeartbeatParams")
AD_RENDERERS = {
    "adSlotRenderer", "promotedSparklesWebRenderer", "promotedSparklesTextSearchRenderer",
    "promotedVideoRenderer", "compactPromotedVideoRenderer", "displayAdRenderer",
    "bannerPromoRenderer", "adBreakServiceRenderer", "inFeedAdLayoutRenderer",
    "playerLegacyDesktopWatchAdsRenderer", "masthead_ad", "mastheadAdRenderer",
    "videoMastheadAdV3Renderer", "brandVideoSingletonRenderer", "actionCompanionAdRenderer",
}

API_RE = re.compile(r"^/youtubei/v1/(player|next|browse|search|get_watch|reel/reel_watch_sequence)(\?|$)")
_INLINE_RE = re.compile(r"(ytInitialPlayerResponse|ytInitialData)\s*=\s*(?=\{)")
_decoder = json.JSONDecoder()


def _has_ad_renderer(obj, depth=0):
    if depth > 4 or not isinstance(obj, dict):
        return False
    for k, v in obj.items():
        if k in AD_RENDERERS:
            return True
        if isinstance(v, dict) and _has_ad_renderer(v, depth + 1):
            return True
    return False


def prune(obj):
    """Remove ad data in place; returns number of things removed."""
    removed = 0
    if isinstance(obj, dict):
        for k in PLAYER_AD_KEYS:
            if k in obj:
                del obj[k]
                removed += 1
        for k in list(obj):
            if k in AD_RENDERERS:
                del obj[k]
                removed += 1
            else:
                removed += prune(obj[k])
    elif isinstance(obj, list):
        keep = []
        for item in obj:
            if isinstance(item, dict) and _has_ad_renderer(item):
                removed += 1
            else:
                removed += prune(item)
                keep.append(item)
        obj[:] = keep
    return removed


def prune_json_text(text):
    """Return (new_text, removed_count) for an API response body."""
    try:
        data = json.loads(text)
    except ValueError:
        return text, 0
    n = prune(data)
    return (json.dumps(data, separators=(",", ":"), ensure_ascii=False), n) if n else (text, 0)


def prune_html(text):
    """Prune the inline ytInitialPlayerResponse / ytInitialData blobs of a watch/home page."""
    out, pos, total = [], 0, 0
    for m in _INLINE_RE.finditer(text):
        if m.end() < pos:
            continue
        try:
            obj, end = _decoder.raw_decode(text, m.end())
        except ValueError:
            continue
        n = prune(obj)
        if n:
            out.append(text[pos:m.end()])
            # '<' can only occur inside JSON strings here; escape so "</script>" can't end the tag
            out.append(json.dumps(obj, separators=(",", ":")).replace("<", "\\u003c"))
            pos = end
            total += n
    out.append(text[pos:])
    return ("".join(out), total) if total else (text, 0)
