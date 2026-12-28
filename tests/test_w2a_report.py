"""Tests for netblock.report (deterministic markdown report)."""
import datetime
import os
import re
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from netblock import events, report  # noqa: E402

NOW = datetime.datetime(2026, 11, 29, 12, 0, 0).timestamp()
TODAY = datetime.date(2026, 11, 29)


def hist(days, total=1000, blocked=200, end=TODAY):
    return [{"day": (end - datetime.timedelta(days=i)).isoformat(), "total": total, "blocked": blocked}
            for i in range(days)][::-1]


HOSTILE = [
    "[click me](http://evil.example/steal)",
    "<script>alert(1)</script>.evil.com",
    "![x](http://evil.example/p.png)",
    "evil.com\n## Injected heading\n- [x](javascript:alert(1))",
    "a|b|c.com",
    "`code` ** bold ** __b__ ~~s~~ <img src=x onerror=alert(1)>",
    "https://phish.example/login www.phish.example mail@phish.example",
    "\x1b[31mred\x00.com",
]


class EscapeTests(unittest.TestCase):
    def test_code_span(self):
        self.assertEqual(report.code("example.com"), "`example.com`")
        self.assertEqual(report.code("a`b"), "`a'b`")
        self.assertEqual(report.code("a|b"), "`a\\|b`")
        self.assertEqual(report.code(""), "`-`")
        self.assertEqual(report.code("a\nb\r\x00c"), "`a b  c`")
        self.assertLessEqual(len(report.code("x" * 500)), 102)

    def test_esc_escapes_every_markdown_character(self):
        out = report.esc("[a](b) <i> `c` *d* _e_ #f |g| ~h~ ![i](j) a@b.c http://x")
        for ch in "[]()<>`*_#|~!@":
            for m in re.finditer(re.escape(ch), out):
                self.assertEqual(out[m.start() - 1], "\\", "%r unescaped in %r" % (ch, out))
        self.assertNotIn("\n", report.esc("a\nb"))


class BuildReportTests(unittest.TestCase):
    def build(self, **kw):
        kw.setdefault("now", NOW)
        return report.build_report(**kw)

    def test_everything_optional(self):
        text = self.build()
        for heading in ("Summary", "Top blocked", "Devices", "Security events", "New devices",
                        "Block list health", "Recommendations"):
            self.assertIn("## " + heading, text)
        self.assertIn("No query data", text)
        self.assertIn("Nothing needs attention.", text)

    def test_summary_numbers_and_trend(self):
        h = hist(7, 1000, 300) + hist(7, 1000, 200, end=TODAY - datetime.timedelta(days=7))
        text = self.build(days=7, history=h)
        self.assertIn("Queries: **7000**", text)
        self.assertIn("Blocked: **2100** (30.0%)", text)
        self.assertIn("+50%", text)                                    # 2100 vs 1400 blocked before
        self.assertIn("2026-11-23 to 2026-11-29", text)

    def test_history_outside_period_is_ignored_and_bad_rows_tolerated(self):
        h = hist(30, 100, 10) + [{"day": "garbage"}, {"total": 5}, {"day": "2026-13-45", "total": 1}, {}]
        text = self.build(days=3, history=h)
        self.assertIn("Queries: **300**", text)

    def test_session_fallback_without_history(self):
        text = self.build(qlog={"total": 500, "blocked": 100, "top_blocked": [], "top_clients": []})
        self.assertIn("current session", text)
        self.assertIn("Queries: **500**", text)

    def test_low_block_rate_recommendation(self):
        text = self.build(history=hist(7, 1000, 5))
        self.assertIn("Under 2% of queries were blocked", text)

    def test_top_blocked_and_categories(self):
        q = {"top_blocked": [["ads.example.com", 50], ("tracker.example.net", 7)],
             "by_category": {"ads": 50, "trackers": 7}, "top_clients": [["192.168.1.5", 900]]}
        text = self.build(qlog=q)
        self.assertIn("| `ads.example.com` | 50 |", text)
        self.assertIn("ads 50, trackers 7", text)
        self.assertIn("`192.168.1.5`", text)

    def test_device_table_uses_labels_and_clients_param(self):
        devs = [{"label": "Kids tablet", "ips": ["192.168.1.50"], "last_ip": "192.168.1.50", "first_seen": 1.0}]
        text = self.build(devices=devs, clients={"192.168.1.50": {"queries": 120, "blocked": 30,
                                                                   "top_category": "ads"},
                                                  "192.168.1.9": {"queries": 500, "blocked": 1}})
        self.assertIn("Kids tablet", text)
        rows = [l for l in text.splitlines() if "192.168.1.50" in l and l.startswith("|")]
        self.assertTrue(rows and "120" in rows[0] and "30" in rows[0])
        self.assertLess(text.index("192.168.1.9"), text.index("192.168.1.50"))      # sorted by queries

    def test_security_events_from_a_store(self):
        s = events.EventStore(None, now=lambda: NOW)
        for i in range(6):
            s.add("threat", "192.168.1.7", "bad%d.example" % i, "threats", "blocked: threats list", ts=NOW - 60)
        s.add("doh_bypass", "192.168.1.8", "dns.google", "doh_bypass", ts=NOW - 30)
        s.add("tunnel", "192.168.1.9", "t.evil.org", "tunnel", "20 TXT queries", ts=NOW - 20)
        s.add("lookalike", "192.168.1.9", "xn--p.com", "lookalike", "look-alike of brand paypal", ts=NOW - 10)
        devs = [{"label": "Laptop", "ips": ["192.168.1.7"], "last_ip": "192.168.1.7", "first_seen": 1.0}]
        text = self.build(events=s, devices=devs)
        self.assertIn("Total: **9**", text)
        self.assertIn("high 8", text)
        self.assertIn("Laptop hit 6 malware/phishing domains", text)
        self.assertIn("DNS-over-HTTPS", text)
        self.assertIn("DNS-tunnelling", text)
        self.assertIn("look-alike", text)
        self.assertNotIn("Nothing needs attention", text)

    def test_security_events_from_dict_and_list(self):
        evs = [{"kind": "dga", "severity": "medium", "client": "10.0.0.2", "domain": "qzxk.com", "count": 3,
                "detail": "DGA-like", "ts": NOW - 5, "last": NOW - 5}]
        for ev in (evs, {"recent": evs}, {"summary": {"total": 3, "by_severity": {"medium": 3}}, "recent": evs}):
            text = self.build(events=ev)
            self.assertIn("Total: **3**", text)
            self.assertIn("`qzxk.com`", text)

    def test_events_outside_the_period_are_excluded(self):
        s = events.EventStore(None, now=lambda: NOW)
        s.add("threat", "c", "old.example", "threats", ts=NOW - 40 * 86400)
        self.assertIn("No security events", self.build(days=7, events=s))

    def test_new_devices_section(self):
        devs = [{"label": "", "hostname": "newphone", "vendor": "Apple", "last_ip": "192.168.1.60", "ips": [],
                 "first_seen": NOW - 3600, "random_mac": True},
                {"label": "Old", "last_ip": "192.168.1.2", "first_seen": NOW - 90 * 86400}]
        text = self.build(devices=devs)
        self.assertIn("newphone", text)
        self.assertIn("1 new device(s) joined", text)
        self.assertNotIn("192.168.1.2`", text.split("## New devices")[1].split("## Block")[0])

    def test_virtual_adapters_are_not_reported_as_new_devices(self):
        virtual = {"mac": "00:15:5d:00:00:01", "hostname": "wsl", "last_ip": "172.20.0.2", "first_seen": NOW - 60}
        real = {"mac": "00:00:5e:00:53:01", "hostname": "newphone", "last_ip": "192.168.1.60", "first_seen": NOW - 60}
        section = self.build(devices=[virtual, real]).split("## New devices")[1].split("## Block")[0]
        self.assertIn("newphone", section)
        self.assertNotIn("wsl", section)
        self.assertIn("1 new device(s) joined", self.build(devices=[virtual, real]))
        self.assertIn("No new devices.", self.build(devices=[virtual]))

    def test_list_health(self):
        old = NOW - 10 * 86400
        man = {"https://good.example/list": {"name": "good", "fetched": NOW - 100, "entries": 1000},
               "https://stale.example/list": {"name": "stale", "fetched": old, "checked": old, "entries": 5},
               "https://bad.example/list": {"name": "bad", "fetched": NOW, "entries": 0, "error": "HTTP 500"},
               "https://never.example/list": {"name": "never"}, "junk": 5}
        text = self.build(manifest=man)
        self.assertIn("1 list(s) healthy", text)
        self.assertIn("`stale`: stale (10 days)", text)
        self.assertIn("`bad`: last update failed, empty", text)
        self.assertIn("never fetched", text)
        self.assertIn("3 block list(s) are stale or failing", text)

    def test_checked_timestamp_keeps_a_list_fresh(self):
        man = {"u": {"name": "n", "fetched": NOW - 20 * 86400, "checked": NOW - 60, "entries": 10}}
        self.assertIn("1 list(s) healthy", self.build(manifest=man))

    def test_deterministic(self):
        kw = dict(history=hist(7), qlog={"top_blocked": [["a.com", 1], ["b.com", 1]], "by_category": {"x": 1, "y": 1},
                                         "top_clients": [["1.1.1.1", 5], ["2.2.2.2", 5]]})
        self.assertEqual(self.build(**kw), self.build(**kw))

    def test_accepts_datetime_date_and_float_now(self):
        for n in (NOW, datetime.datetime(2026, 11, 29, 12), datetime.date(2026, 11, 29)):
            self.assertIn("2026-11-29", report.build_report(now=n))
        self.assertIn("(1 days)", report.build_report(days=0, now=NOW))


class HostileInputTests(unittest.TestCase):
    """A hostile domain / label must not become a link, image, heading or HTML in the rendered report."""

    def render(self, bad):
        s = events.EventStore(None, now=lambda: NOW)
        s.add("threat", "10.0.0.2", bad, "threats", bad, ts=NOW - 5)
        s.add("tunnel", "10.0.0.2", bad, "tunnel", bad, ts=NOW - 4)
        devs = [{"label": bad, "hostname": bad, "vendor": bad, "ips": ["10.0.0.2"], "last_ip": "10.0.0.2",
                 "first_seen": NOW - 10, "random_mac": False}]
        man = {bad: {"name": bad, "fetched": 1, "entries": 0}}
        q = {"top_blocked": [[bad, 3]], "by_category": {bad: 3}, "top_clients": [[bad, 4]]}
        return report.build_report(history=hist(7), events=s, qlog=q, devices=devs, manifest=man, now=NOW,
                                   clients={bad: {"queries": 1, "blocked": 1, "top_category": bad}}, title=bad)

    def strip_code_spans(self, text):
        """Text outside code spans; a backslash escapes the next character (kept, so tests can see it)."""
        out, i = [], 0
        while i < len(text):
            c = text[i]
            if c == "\\":
                out.append(text[i:i + 2])
                i += 2
            elif c == "`":
                j = text.find("`", i + 1)
                if j < 0:
                    out.append(text[i:])
                    break
                i = j + 1
            else:
                out.append(c)
                i += 1
        return "".join(out)

    def test_no_active_markdown_or_html_survives(self):
        for bad in HOSTILE:
            text = self.render(bad)
            outside = self.strip_code_spans(text)
            # no raw HTML / links / images / injected headings outside of code spans
            self.assertNotRegex(outside, r"(?<!\\)<", bad)
            self.assertNotRegex(outside, r"(?<!\\)\]\(", bad)
            self.assertNotRegex(outside, r"(?<!\\)!\[", bad)
            self.assertNotRegex(outside, r"(?<![\\\w])https?:/", bad)
            self.assertNotRegex(outside, r"(?<!\\)@", bad)
            self.assertFalse(any(l.startswith("## Injected") for l in text.splitlines()), bad)
            self.assertFalse(any(l.startswith("- [x]") for l in text.splitlines()), bad)
            self.assertNotIn("\x00", text)
            self.assertNotIn("\x1b", text)

    def test_table_rows_keep_their_shape(self):
        text = self.render("a|b|c.com")
        for line in text.splitlines():
            if line.startswith("| `a"):
                cells = re.split(r"(?<!\\)\|", line.strip())
                self.assertIn(len(cells), (4, 7, 8), line)      # separators escaped inside cells: shape intact

    def test_newlines_in_names_cannot_start_new_lines(self):
        text = self.render("evil.com\n## Injected heading")
        self.assertNotIn("\n## Injected heading", text)


class WriteReportTests(unittest.TestCase):
    def test_atomic_write_and_overwrite(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "sub", "report.md")
            self.assertEqual(report.write_report(p, "one\n"), p)
            report.write_report(p, "two\n")
            with open(p, encoding="utf-8") as f:
                self.assertEqual(f.read(), "two\n")
            self.assertEqual(os.listdir(os.path.dirname(p)), ["report.md"])           # no temp files left behind

    def test_accepts_pathlike(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "r.md"
            report.write_report(p, "x")
            self.assertEqual(p.read_text(encoding="utf-8"), "x")

    def test_unicode_survives(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "r.md")
            report.write_report(p, "café 日本\n")
            with open(p, encoding="utf-8") as f:
                self.assertEqual(f.read(), "café 日本\n")


if __name__ == "__main__":
    unittest.main()
