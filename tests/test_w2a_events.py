"""Tests for netblock.events (security-event store + resolver hooks)."""
import json
import os
import sys
import tempfile
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from netblock import events  # noqa: E402


class Clock:
    def __init__(self, t=1_000_000.0):
        self.t = t

    def __call__(self):
        return self.t


class SeverityTests(unittest.TestCase):
    def test_mapping(self):
        for cat, sev in (("threats", "high"), ("doh_bypass", "low"), ("lookalike", "high"), ("dga", "medium"),
                         ("tunnel", "high"), ("newdevice", "info"), ("ads", "info"), ("", "info"), (None, "info"),
                         ("THREATS", "high")):
            self.assertEqual(events.severity_for(cat), sev, cat)


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "sub", "events.jsonl")
        self.clock = Clock()

    def tearDown(self):
        self.tmp.cleanup()

    def store(self, **kw):
        kw.setdefault("now", self.clock)
        return events.EventStore(self.path, **kw)

    def test_add_and_recent(self):
        s = self.store()
        e = s.add("threat", "192.168.1.5", "Evil.Example.", "threats", "blocked", ts=self.clock.t)
        self.assertEqual((e.kind, e.severity, e.domain, e.count), ("threat", "high", "evil.example", 1))
        self.assertEqual(s.recent()[0]["client"], "192.168.1.5")
        self.assertEqual(len(s), 1)

    def test_identical_events_are_coalesced_within_a_minute(self):
        s = self.store()
        a = s.add("dga", "c", "x.com", ts=1000)
        b = s.add("dga", "c", "x.com", ts=1030)
        self.assertIs(a, b)
        self.assertEqual((b.count, b.ts, b.last), (2, 1000, 1030))
        c = s.add("dga", "c", "x.com", ts=1100)               # > 60 s after the last hit: a new event
        self.assertIsNot(c, a)
        self.assertEqual(len(s), 2)

    def test_different_client_or_domain_is_not_coalesced(self):
        s = self.store()
        s.add("dga", "c1", "x.com", ts=1)
        s.add("dga", "c2", "x.com", ts=2)
        s.add("dga", "c1", "y.com", ts=3)
        s.add("tunnel", "c1", "x.com", ts=4)
        self.assertEqual(len(s), 4)

    def test_severity_is_raised_when_coalescing(self):
        s = self.store()
        s.add("x", "c", "d", severity="low", ts=1)
        e = s.add("x", "c", "d", severity="high", ts=2)
        self.assertEqual(e.severity, "high")

    def test_invalid_severity_becomes_info(self):
        self.assertEqual(self.store().add("x", severity="catastrophic").severity, "info")

    def test_filters(self):
        s = self.store()
        s.add("threat", "a", "1.com", ts=100)
        s.add("dga", "b", "2.com", ts=200)
        s.add("newdevice", "a", "", ts=300)
        self.assertEqual([e["kind"] for e in s.recent()], ["newdevice", "dga", "threat"])
        self.assertEqual([e["kind"] for e in s.recent(kind="dga")], ["dga"])
        self.assertEqual({e["kind"] for e in s.recent(min_severity="medium")}, {"threat", "dga"})
        self.assertEqual([e["kind"] for e in s.recent(since=250)], ["newdevice"])
        self.assertEqual({e["kind"] for e in s.recent(client="a")}, {"threat", "newdevice"})
        self.assertEqual(len(s.recent(limit=1)), 1)
        self.assertEqual(s.recent(limit=0), [])

    def test_summary_is_weighted_by_count(self):
        s = self.store()
        for i in range(3):
            s.add("threat", "a", "1.com", ts=100 + i)
        s.add("dga", "b", "2.com", ts=200)
        sm = s.summary()
        self.assertEqual(sm["events"], 2)
        self.assertEqual(sm["total"], 4)
        self.assertEqual(sm["by_kind"], {"threat": 3, "dga": 1})
        self.assertEqual(sm["by_severity"]["high"], 3)
        self.assertEqual(sm["by_severity"]["medium"], 1)
        self.assertEqual(sm["by_client"], {"a": 3, "b": 1})
        self.assertEqual(s.summary(since=150)["total"], 1)

    def test_persistence_roundtrip_keeps_counts_and_ids(self):
        s = self.store()
        s.add("threat", "a", "1.com", ts=100)
        s.add("threat", "a", "1.com", ts=110)
        s.add("dga", "b", "2.com", ts=300)
        s2 = self.store()
        self.assertEqual(len(s2), 2)
        by_kind = {e["kind"]: e for e in s2.recent()}
        self.assertEqual(by_kind["threat"]["count"], 2)
        n = s2.add("tunnel", "c", "t.com", ts=500)
        self.assertGreater(n.id, max(e["id"] for e in s2.recent()[1:]))        # ids keep increasing

    def test_corrupt_lines_are_skipped(self):
        s = self.store()
        s.add("threat", "a", "1.com", ts=100)
        with open(self.path, "a", encoding="utf-8") as f:
            f.write("not json\n{\"id\": 5}\n\x00\x00garbage\n[1,2]\n")
        s2 = self.store()
        self.assertEqual(len(s2), 1)
        self.assertTrue(s2.recent())
        with open(self.path, encoding="utf-8") as f:                           # the file was cleaned on load
            self.assertTrue(all(json.loads(l) for l in f.read().splitlines()))

    def test_missing_or_unreadable_file_is_fine(self):
        self.assertEqual(len(self.store()), 0)

    def test_max_events_bounds_memory_and_file(self):
        s = self.store(max_events=20)
        for i in range(200):
            s.add("threat", "c", "d%d.com" % i, ts=1000 + i)
        self.assertEqual(len(s), 20)
        self.assertEqual(s.recent(1)[0]["domain"], "d199.com")
        with open(self.path, encoding="utf-8") as f:
            self.assertLessEqual(len(f.read().splitlines()), max(2 * 20, 50) + 1)   # compaction kept the file small
        self.assertEqual(len(self.store(max_events=20)), 20)

    def test_keep_days_expiry_on_load(self):
        s = self.store(keep_days=30)
        s.add("threat", "a", "old.com", ts=self.clock.t - 40 * 86400)
        s.add("threat", "a", "new.com", ts=self.clock.t - 1 * 86400)
        s2 = self.store(keep_days=30)
        self.assertEqual([e["domain"] for e in s2.recent()], ["new.com"])

    def test_store_domains_false_hashes_the_name(self):
        s = self.store(store_domains=False)
        e = s.add("threat", "a", "secret-site.example", ts=1)
        self.assertTrue(e.domain.startswith("h:"))
        with open(self.path, encoding="utf-8") as f:
            self.assertNotIn("secret-site", f.read())
        self.assertEqual(s.add("threat", "a", "secret-site.example", ts=2).count, 2)       # still coalesces
        self.assertNotEqual(s.add("threat", "a", "other.example", ts=3).domain, e.domain)

    def test_control_characters_and_length_are_cleaned(self):
        s = self.store()
        e = s.add("threat\n", "a\r\nb", "evil\x00.com", "cat\x1b", "x" * 1000 + "\nline2", ts=1)
        for field in (e.kind, e.client, e.domain, e.category, e.detail):
            self.assertFalse(any(ord(c) < 32 for c in field), repr(field))
        self.assertLessEqual(len(e.detail), 300)
        with open(self.path, encoding="utf-8") as f:
            self.assertEqual(len(f.read().splitlines()), 1)                               # one JSON line

    def test_clear(self):
        s = self.store()
        s.add("threat", "a", "1.com")
        s.clear()
        self.assertEqual(len(s), 0)
        self.assertEqual(len(self.store()), 0)

    def test_memory_only_store(self):
        s = events.EventStore(None, now=self.clock)
        s.add("threat", "a", "1.com")
        self.assertEqual(len(s), 1)
        s.clear()

    def test_unwritable_path_never_raises(self):
        s = events.EventStore(os.path.join(self.tmp.name, "nul\x00bad", "e.jsonl"), now=self.clock)
        s.add("threat", "a", "1.com")
        self.assertEqual(len(s), 1)

    def test_thread_safety_smoke(self):
        s = self.store(max_events=500)
        errs = []

        def work(k):
            try:
                for i in range(100):
                    s.add("threat", "c%d" % (k % 3), "d%d.com" % (i % 10), ts=1000 + i * 0.01)
                    s.recent(5)
                    s.summary()
            except Exception as e:  # pragma: no cover
                errs.append(e)
        ts = [threading.Thread(target=work, args=(k,)) for k in range(8)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        self.assertEqual(errs, [])
        self.assertEqual(s.summary()["total"], 800)                  # nothing lost to races
        self.assertEqual(len(self.store(max_events=500)), len(s))    # and the file agrees


class HooksTests(unittest.TestCase):
    def setUp(self):
        self.store = events.EventStore(None, now=Clock())
        self.hooks = events.EventHooks(self.store)

    def test_only_notable_categories_become_events(self):
        for cat in ("ads", "trackers", "adult", "social_tracking", "service:tiktok", "schedule", "custom", ""):
            self.assertIsNone(self.hooks.on_blocked("c", "x.com", cat), cat)
        self.assertEqual(len(self.store), 0)
        e = self.hooks.on_blocked("c", "bad.example", "threats")
        self.assertEqual((e.kind, e.severity), ("threat", "high"))
        e = self.hooks.on_blocked("c", "dns.google", "doh_bypass")
        self.assertEqual((e.kind, e.severity), ("doh_bypass", "low"))

    def test_on_detect(self):
        e = self.hooks.on_detect("lookalike", "c", "xn--x.com", "look-alike of brand 'paypal'")
        self.assertEqual((e.kind, e.severity), ("lookalike", "high"))
        self.assertIn("paypal", e.detail)
        self.assertEqual(self.hooks.on_detect("dga", "c", "q.com", "r").severity, "medium")
        self.assertIsNone(self.hooks.on_detect("made-up", "c", "q.com", "r"))

    def test_disabled_hooks_do_nothing(self):
        h = events.EventHooks(self.store, enabled=False)
        self.assertIsNone(h.on_blocked("c", "x.com", "threats"))
        self.assertIsNone(h.on_detect("dga", "c", "x.com", "r"))
        self.assertEqual(len(self.store), 0)

    def test_repeated_blocks_do_not_flood(self):
        for i in range(500):
            self.hooks.on_blocked("c", "bad.example", "threats")
        self.assertEqual(len(self.store), 1)
        self.assertEqual(self.store.recent()[0]["count"], 500)


if __name__ == "__main__":
    unittest.main()
