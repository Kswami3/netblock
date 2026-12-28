"""Deterministic markdown reports (no AI): what was blocked, which devices were noisy, which security
events happened, which devices are new, whether the block lists are healthy, and what to do about it.

Every input is optional and duck-typed, so the report can be built from whatever exists:
  history  - ``History.last(n)``: ``[{"day": "2026-11-29", "total": n, "blocked": n}, ...]``
  qlog     - ``QueryLog.snapshot()``: dict with ``top_blocked``, ``by_category``, ``top_clients`` ...
  events   - an ``EventStore`` (``summary()`` / ``recent()``), or ``{"summary": .., "recent": [..]}``,
             or just a list of event dicts
  devices  - ``DeviceTracker.devices()``
  clients  - optional ``{ip: {"queries": n, "blocked": n, "top_category": "ads"}}`` for the device table
  manifest - ``fetch.load_manifest()`` dict (``url -> {name, fetched, checked, entries}``)

Domain names, labels and addresses are attacker-influenced (any device can ask for any name), so they
are only ever emitted inside code spans or backslash-escaped, with control characters removed: a
hostile name cannot become a link, an image or HTML in the rendered report.

Privacy mode (``private=True``, or automatically when the events store was created with
``store_domains=False``): no domain names and no device addresses are written - the top-blocked table is
replaced by category counts and devices appear as their label or ``Device-N``.

Scope honesty: the daily history (counters, plus per-category counters) covers the whole period; the top
blocked domains and the per-device table come from the running server's counters and therefore cover the
CURRENT SESSION only (the report says so, with the uptime).
"""
import datetime
import os
import re
import time

from .devices import is_virtual_mac

STALE_LIST_DAYS = 3
_SEV_ORDER = ("critical", "high", "medium", "low", "info")
_CTRL = re.compile(r"[\x00-\x1f\x7f]")
_MD_SPECIAL = re.compile(r"([\\`*_{}\[\]<>()#+\-.!|~$:/@=&\"'^%])")


def code(text, limit=100):
    """``text`` as a markdown code span (control characters and backticks removed, ``|`` escaped)."""
    s = _CTRL.sub(" ", str(text)).replace("`", "'").replace("|", "\\|")[:limit]
    return "`%s`" % s if s.strip() else "`-`"


def esc(text, limit=100):
    """Free text with every markdown/HTML-significant character backslash-escaped."""
    return _MD_SPECIAL.sub(r"\\\1", _CTRL.sub(" ", str(text))[:limit])


def _ts(now):
    if now is None:
        return time.time()
    if isinstance(now, datetime.datetime):
        return now.timestamp()
    if isinstance(now, datetime.date):
        return datetime.datetime.combine(now, datetime.time(12)).timestamp()
    return float(now)


def _int(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return 0


def _pct(part, whole):
    return 100.0 * part / whole if whole else 0.0


def _split_history(history, days, today):
    """(current, previous) lists of day dicts: the last ``days`` days ending today and the ``days`` before."""
    rows = []
    for r in history or ():
        try:
            d = datetime.date.fromisoformat(str(r["day"]))
        except (KeyError, ValueError, TypeError):
            continue
        rows.append((d, _int(r.get("total")), _int(r.get("blocked")),
                     r.get("cats") if isinstance(r.get("cats"), dict) else {}))
    start = today - datetime.timedelta(days=days - 1)
    prev_start = start - datetime.timedelta(days=days)
    cur = [r for r in rows if start <= r[0] <= today]
    prev = [r for r in rows if prev_start <= r[0] < start]
    return cur, prev, start


def _events_data(events, since):
    if events is None:
        return {}, []
    summary, recent = {}, []
    if hasattr(events, "summary") and hasattr(events, "recent"):
        summary, recent = events.summary(since), events.recent(1000, since=since)
    elif isinstance(events, dict):
        summary, recent = events.get("summary") or {}, events.get("recent") or []
    elif isinstance(events, (list, tuple)):
        recent = list(events)
    recent = [e for e in recent if isinstance(e, dict)]
    if not summary:
        by_kind, by_sev, by_client, total = {}, {}, {}, 0
        for e in recent:
            c = max(1, _int(e.get("count", 1)))
            total += c
            by_kind[e.get("kind", "?")] = by_kind.get(e.get("kind", "?"), 0) + c
            by_sev[e.get("severity", "info")] = by_sev.get(e.get("severity", "info"), 0) + c
            if e.get("client"):
                by_client[e["client"]] = by_client.get(e["client"], 0) + c
        summary = {"events": len(recent), "total": total, "by_kind": by_kind, "by_severity": by_sev,
                   "by_client": by_client}
    return summary, recent


def _uptime(seconds):
    s = max(0, _int(seconds))
    d, rem = divmod(s, 86400)
    h, rem = divmod(rem, 3600)
    m = rem // 60
    return "%dd %dh" % (d, h) if d else ("%dh %dm" % (h, m) if h else "%dm" % m)


class _Masker:
    """Stable ``Device-N`` names for addresses in privacy mode."""

    def __init__(self):
        self.table = {}

    def __call__(self, ip):
        ip = str(ip)
        if ip not in self.table:
            self.table[ip] = "Device-%d" % (len(self.table) + 1)
        return self.table[ip]


def _history_categories(cur):
    """{category: count} summed over the history days of the period (empty when none recorded)."""
    out = {}
    for _d, _t, _b, cats in cur:
        for c, n in (cats or {}).items():
            out[c] = out.get(c, 0) + _int(n)
    return out


def _device_names(devices):
    """ip -> display name (label, else hostname, else vendor) for every address of every device."""
    out = {}
    for d in devices or ():
        name = d.get("label") or d.get("hostname") or d.get("vendor") or ""
        for ip in list(d.get("ips") or ()) + [d.get("last_ip")]:
            if ip and name:
                out[str(ip)] = name
    return out


def build_report(days=7, history=None, events=None, qlog=None, devices=None, now=None, manifest=None,
                 clients=None, title="netblock report", private=None):
    """Return the report as a markdown string for the last ``days`` days (see module docstring)."""
    days = max(1, int(days))
    if private is None:
        private = events is not None and getattr(events, "store_domains", True) is False
    mask = _Masker()
    now_ts = _ts(now)
    today = datetime.date.fromtimestamp(now_ts)
    cur, prev, start = _split_history(history, days, today)
    since = now_ts - days * 86400
    ev_summary, ev_recent = _events_data(events, since)
    names = _device_names(devices)
    out = ["# %s" % esc(title, 80), "",
           "Period: %s to %s (%d days)" % (start.isoformat(), today.isoformat(), days), ""]
    recs = []

    # ---- summary ---------------------------------------------------------------------------
    out.append("## Summary")
    total, blocked = sum(r[1] for r in cur), sum(r[2] for r in cur)
    if not cur and qlog:                                   # no history yet: use this session's counters
        total, blocked = _int(qlog.get("total")), _int(qlog.get("blocked"))
        out.append("_No daily history yet - figures are for the current session._")
    if total:
        out.append("- Queries: **%d**" % total)
        out.append("- Blocked: **%d** (%.1f%%)" % (blocked, _pct(blocked, total)))
        if prev:
            ptotal, pblocked = sum(r[1] for r in prev), sum(r[2] for r in prev)
            if pblocked:
                out.append("- Blocked vs previous %d days: %+.0f%% (%d before)" % (
                    days, 100.0 * (blocked - pblocked) / pblocked, pblocked))
            if ptotal:
                out.append("- Queries vs previous %d days: %+.0f%%" % (days, 100.0 * (total - ptotal) / ptotal))
        if total >= 1000 and _pct(blocked, total) < 2.0:
            recs.append("Under 2% of queries were blocked: check that devices really use this DNS server.")
    else:
        out.append("No query data for this period.")
    out.append("")

    # ---- top blocked -----------------------------------------------------------------------
    out.append("## Top blocked")
    session = ("_Top domains and per-device counts come from this session only (server up %s), not the whole "
               "period._" % _uptime((qlog or {}).get("uptime_s"))) if qlog else ""
    top = [t for t in (qlog or {}).get("top_blocked") or () if len(t) >= 2]
    hist_cats = _history_categories(cur)
    cats = hist_cats or (qlog or {}).get("by_category") or {}
    if private:
        out.append("Domain names are not shown (privacy mode: events.store_domains is off).")
    elif top:
        out += [session, "", "| Domain | Blocks |", "|---|---:|"] + ["| %s | %d |" % (code(t[0]), _int(t[1]))
                                                                  for t in top[:15]]
    else:
        out.append("Nothing recorded.")
    if cats:
        out += ["", "By category (%s): " % ("whole period" if hist_cats else "this session") + ", ".join(
            "%s %d" % (esc(k, 40), _int(v)) for k, v in sorted(cats.items(), key=lambda kv: (-_int(kv[1]), kv[0])))]
    out.append("")

    # ---- devices ---------------------------------------------------------------------------
    out.append("## Devices")
    rows = []
    if clients:
        for ip, c in clients.items():
            rows.append((str(ip), _int(c.get("queries")), _int(c.get("blocked")), c.get("top_category") or ""))
    else:
        for t in (qlog or {}).get("top_clients") or ():
            if len(t) >= 2:
                rows.append((str(t[0]), _int(t[1]), None, ""))
    if rows:
        out += [session, "", "| Device | Address | Queries | Blocked | Top category |", "|---|---|---:|---:|---|"] \
            if session else ["| Device | Address | Queries | Blocked | Top category |", "|---|---|---:|---:|---|"]
        for ip, q, b, cat in sorted(rows, key=lambda r: (-r[1], r[0]))[:20]:
            shown_name = names.get(ip) or (mask(ip) if private else "-")
            out.append("| %s | %s | %d | %s | %s |" % (esc(shown_name, 40), "-" if private else code(ip, 45), q,
                                                      "-" if b is None else "%d" % b, esc(cat, 30) or "-"))
    else:
        out.append("No per-device data.")
    out.append("")

    # ---- security events -------------------------------------------------------------------
    out.append("## Security events")
    by_sev = ev_summary.get("by_severity") or {}
    if _int(ev_summary.get("total")):
        out.append("Total: **%d**. " % _int(ev_summary.get("total")) + ", ".join(
            "%s %d" % (s, _int(by_sev.get(s))) for s in _SEV_ORDER if _int(by_sev.get(s))))
        notable = sorted((e for e in ev_recent if e.get("severity") in ("critical", "high", "medium")),
                         key=lambda e: (_SEV_ORDER.index(e["severity"]), -float(e.get("last", e.get("ts", 0)) or 0)))
        if notable:
            out += ["", "| Severity | Kind | Device | Domain | Count | Detail |", "|---|---|---|---|---:|---|"]
            for e in notable[:15]:
                dev = names.get(str(e.get("client")), "")
                who_cell = (esc(dev or mask(e.get("client", "")), 30) if private else
                            (esc(dev, 30) + " " if dev else "") + code(e.get("client", ""), 45))
                out.append("| %s | %s | %s | %s | %d | %s |" % (
                    esc(e.get("severity"), 10), esc(e.get("kind"), 20), who_cell,
                    code(e.get("domain", ""), 80), max(1, _int(e.get("count", 1))), esc(e.get("detail", ""), 80)))
        per_client = {}
        for e in ev_recent:
            per_client.setdefault((str(e.get("client")), e.get("kind")), 0)
            per_client[(str(e.get("client")), e.get("kind"))] += max(1, _int(e.get("count", 1)))
        for (client, kind), n in sorted(per_client.items(), key=lambda kv: (-kv[1], kv[0])):
            who = names.get(client) or (mask(client) if private else client)
            if kind == "threat" and n >= 5:
                recs.append("%s hit %d malware/phishing domains - scan it for infection." % (esc(who, 40), n))
            elif kind == "doh_bypass":
                recs.append("%s tried DNS-over-HTTPS/own DNS (%d times) and may bypass the filter - turn off "
                            "its private/secure DNS setting." % (esc(who, 40), n))
            elif kind == "tunnel":
                recs.append("%s showed a DNS-tunnelling pattern (%d) - investigate the device." % (esc(who, 40), n))
            elif kind in ("lookalike", "typosquat") and n >= 1:
                recs.append("%s requested %d look-alike (phishing-style) domain(s)." % (esc(who, 40), n))
            elif kind == "mixed_script" and n >= 1:
                recs.append("%s requested %d domain(s) mixing writing systems (usually harmless, e.g. mixed "
                            "Latin/CJK names - check if you do not recognise them)." % (esc(who, 40), n))
    else:
        out.append("No security events in this period.")
    out.append("")

    # ---- new devices -----------------------------------------------------------------------
    out.append("## New devices")
    new = sorted((d for d in devices or () if float(d.get("first_seen") or 0) >= since and not is_virtual_mac(d.get("mac"))),
                 key=lambda d: d.get("first_seen"))
    if new:
        out += ["| First seen | Address | Name | Vendor | Private MAC |", "|---|---|---|---|---|"]
        for d in new[:20]:
            when = datetime.datetime.fromtimestamp(float(d["first_seen"])).strftime("%Y-%m-%d %H:%M")
            out.append("| %s | %s | %s | %s | %s |" % (when, "-" if private else code(d.get("last_ip", ""), 45),
                                                      esc(d.get("label") or d.get("hostname") or "-", 40),
                                                      esc(d.get("vendor") or "-", 30),
                                                      "yes" if d.get("random_mac") else "no"))
        recs.append("%d new device(s) joined - confirm you recognise them and label them." % len(new))
    else:
        out.append("No new devices.")
    out.append("")

    # ---- list health -----------------------------------------------------------------------
    out.append("## Block list health")
    problems, ok = [], 0
    for url, m in sorted((manifest or {}).items()):
        if not isinstance(m, dict):
            continue
        last = max(float(m.get("checked") or 0), float(m.get("fetched") or 0))
        age = (now_ts - last) / 86400.0 if last else None
        bad = []
        if age is None:
            bad.append("never fetched")
        elif age > STALE_LIST_DAYS:
            bad.append("stale (%.0f days)" % age)
        if m.get("error") or str(m.get("status", "")).lower() in ("error", "rejected"):
            bad.append("last update failed")
        elif _int(m.get("rejected_count")) > 0:
            why = code(m.get("rejected_reason") or "", 40)
            bad.append("update rejected x%d%s" % (_int(m.get("rejected_count")), (" (%s)" % why) if why else ""))
        if "entries" in m and _int(m.get("entries")) == 0:
            bad.append("empty")
        if bad:
            problems.append("- %s: %s" % (code(m.get("name") or url, 60), ", ".join(bad)))
        else:
            ok += 1
    if manifest:
        out.append("%d list(s) healthy." % ok)
        out += problems
        if problems:
            recs.append("%d block list(s) are stale or failing - run `netblock update` and check the network." %
                        len(problems))
    else:
        out.append("No list information.")
    out.append("")

    # ---- recommendations -------------------------------------------------------------------
    out.append("## Recommendations")
    seen = []
    for r in recs:
        if r not in seen:
            seen.append(r)
    out += ["- " + r for r in seen] if seen else ["Nothing needs attention."]
    out.append("")
    return "\n".join(out)


def write_report(path, text):
    """Write ``text`` to ``path`` atomically (temp file + replace); creates parent folders."""
    from . import fsutil
    path = os.fspath(path)
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    fsutil.atomic_write_text(path, text)
    return path
