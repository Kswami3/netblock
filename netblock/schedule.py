"""When the next list update is due. Uses the wall clock: timers do not count the time a laptop spends asleep."""
import time

CLOCK_SLACK = 300                       # a clock correction this small does not mean the clock was set back


class UpdateSchedule:
    """Due `hours` after the last success; after a failure in 10 minutes, then 20, 40 ... but at most `hours`."""

    def __init__(self, hours, last_ok=0.0, clock=time.time, retry=600):
        self.interval, self.last_ok = (hours or 0) * 3600, last_ok
        self.clock, self.retry = clock, retry
        self.failures, self.failed_at = 0, 0.0

    def due(self):
        if not self.interval:
            return False
        since, wait = self.last_ok, self.interval
        if self.failures:
            since, wait = self.failed_at, min(self.retry * 2 ** min(self.failures - 1, 20), self.interval)
        now = self.clock()
        return now - since >= wait or now < since - CLOCK_SLACK

    def done(self, ok):
        """Report a finished update; `ok` is False when any list could not be refreshed."""
        if ok:
            self.failures, self.last_ok = 0, self.clock()
        else:
            self.failures, self.failed_at = self.failures + 1, self.clock()


def last_checked(urls, manifest):
    """When the most out-of-date of these lists was last refreshed (epoch seconds); 0 when one never was."""
    return min(((manifest.get(u) or {}).get("checked") or 0 for u in urls), default=0)
