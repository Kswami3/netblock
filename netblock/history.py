"""Daily totals that survive restarts (data/history.json). Only counters - no domains, no client
addresses, so nothing sensitive is stored. Keeps 90 days."""
import datetime
import json
import logging
import threading
import time

from . import fsutil
from .config import DATA_DIR

log = logging.getLogger("netblock.history")
PATH = DATA_DIR / "history.json"


MAX_CATS = 40                    # blocked categories remembered per day (counters only - no domains, no clients)


class History:
    def __init__(self, qlog, path=PATH, keep_days=90):
        self.qlog, self.path, self.keep = qlog, path, keep_days
        self.lock = threading.Lock()
        self.days = {}
        self._last = (0, 0)
        self._last_cats = {}
        self._save_failed = False
        try:
            d = json.loads(path.read_text(encoding="utf-8-sig"))
            items = list(d.items())
        except (OSError, ValueError, AttributeError):
            items = []
        for k, v in items:                       # one bad day is skipped, never the whole file
            try:
                self.days[str(k)] = {"total": int(v["total"]), "blocked": int(v["blocked"]),
                                     "cats": {str(c): int(n) for c, n in list((v.get("cats") or {}).items())[:MAX_CATS]}}
            except (ValueError, KeyError, TypeError, AttributeError):
                log.warning("history: skipping the unreadable entry for %r", k)

    def tick(self, today=None):
        """Add what happened since the last tick to today's bucket."""
        today = today or datetime.date.today().isoformat()
        with self.lock:
            total, blocked = self.qlog.total, self.qlog.blocked
            dt, db = total - self._last[0], blocked - self._last[1]
            self._last = (total, blocked)
            if dt < 0 or db < 0:
                dt = db = 0
            day = self.days.setdefault(today, {"total": 0, "blocked": 0, "cats": {}})
            day["total"] += dt
            day["blocked"] += db
            counts = getattr(self.qlog, "category_counts", None)
            if counts is not None:
                now_cats = counts()
                cats = day.setdefault("cats", {})
                for c, n in now_cats.items():
                    delta = n - self._last_cats.get(c, 0)
                    if delta > 0 and (c in cats or len(cats) < MAX_CATS):
                        cats[c] = cats.get(c, 0) + delta
                self._last_cats = now_cats
            for k in sorted(self.days)[:-self.keep]:
                del self.days[k]
            self._save()

    def _save(self):
        try:
            fsutil.atomic_write_text(self.path, json.dumps(self.days))
            self._save_failed = False
        except OSError as e:
            (log.debug if self._save_failed else log.warning)("history not saved: %s", e)   # once per outage
            self._save_failed = True

    def last(self, n=14):
        """[{"day", "total", "blocked"}] for the last n days (the dashboard's chart shape)."""
        with self.lock:
            return [{"day": k, "total": self.days[k]["total"], "blocked": self.days[k]["blocked"]}
                    for k in sorted(self.days)[-n:]]

    def last_detailed(self, n=14):
        """Like last(), plus "cats": {category: blocked count} for that day (counters only - no domains)."""
        with self.lock:
            return [{"day": k, "total": self.days[k]["total"], "blocked": self.days[k]["blocked"],
                     "cats": dict(self.days[k].get("cats") or {})} for k in sorted(self.days)[-n:]]

    def start(self, every=60):
        def loop():
            while True:
                time.sleep(every)
                try:
                    self.tick()
                except Exception:  # noqa: BLE001
                    log.exception("history tick failed")
        threading.Thread(target=loop, daemon=True, name="history").start()
