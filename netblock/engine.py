"""Filter-list engine (Brave's adblock-rust via the `adblock` package) used by the proxy.

Gives uBlock-style behaviour: request blocking by URL (EasyList, EasyPrivacy, uBlock, AdGuard ...),
per-site and generic element hiding, redirect-resources for blocked scripts, user rules.
Not supported (engine limitation): scriptlets (`##+js`), `$removeparam`, `$csp`, HTML filtering.
"""
import base64
import json
import logging
import threading
import time

import adblock

from . import fetch, fsutil
from .config import CUSTOM_FILTERS_FILE, DATA_DIR, load_config
from .schedule import UpdateSchedule, last_checked

log = logging.getLogger("netblock.engine")

FILTER_DIR = DATA_DIR / "filters"
RESOURCES_FILE = FILTER_DIR / "brave-resources.json"
CUSTOM_FILE = CUSTOM_FILTERS_FILE            # data/user/custom_filters.txt


def _count_resources(text):
    try:
        return len(json.loads(text))
    except ValueError:
        return 0


def download_filters(cfg=None):
    """Download all enabled filter lists + engine resources (hardened; see fetch.py).
    A failed or rejected download keeps the previous good copy."""
    cfg = cfg or load_config()
    FILTER_DIR.mkdir(parents=True, exist_ok=True)
    ok = fail = 0
    jobs = [(n, c["url"], FILTER_DIR / (n + ".txt"), fetch.count_filter_lines, 100)
            for n, c in cfg["filters"]["lists"].items() if c.get("enabled")]
    jobs.append(("resources", cfg["filters"]["resources_url"], RESOURCES_FILE, _count_resources, 5))
    for name, url, dest, counter, min_entries in jobs:
        try:
            status, detail = fetch.fetch(name, url, dest, counter, cfg.get("safety"), min_entries=min_entries)
        except Exception as e:  # noqa: BLE001
            status, detail = "error", "%s: %s" % (type(e).__name__, str(e)[:100])
        if status in ("updated", "unchanged"):
            ok += 1
            log.info("filter list %-26s %-9s %s", name, status, detail if status == "updated" else "")
        else:
            fail += 1
            log.warning("filter list %s %s: %s - keeping previous copy", name, status, detail)
    try:
        fetch.prune_manifest(fetch.configured_urls(cfg))
    except Exception:  # noqa: BLE001
        log.exception("pruning the download manifest failed")
    return ok, fail


class FilterEngine:
    def __init__(self, cfg=None):
        self.cfg = cfg or load_config()
        self.engine = None
        self.rule_files = 0
        self.rules_loaded = 0
        self._reload_failures = 0
        self.reload_token = _reload_token()
        self.reload()

    def list_status(self):
        """{list name: {"updated": file mtime (epoch)}} for the enabled filter lists present on disk."""
        out = {}
        for name, c in self.cfg["filters"]["lists"].items():
            p = FILTER_DIR / (name + ".txt")
            if c.get("enabled") and p.exists():
                try:
                    out[name] = {"updated": int(p.stat().st_mtime)}
                except OSError:
                    pass
        return out

    def reload(self):
        """Rebuild the engine from the files on disk. False (previous engine kept) when a file could not be read
        during a RE-load: replacing the engine would silently drop that list. At first start it is skipped."""
        t = time.time()
        fs = adblock.FilterSet()
        files = 0
        rules = 0
        unreadable = []
        for name, c in self.cfg["filters"]["lists"].items():
            p = FILTER_DIR / (name + ".txt")
            if c.get("enabled") and p.exists():
                try:
                    text = fsutil.read_list_text(p)
                    if text is None:
                        raise FileNotFoundError("the file vanished")
                except OSError as e:
                    log.warning("could not read filter list %s (%s)", p.name, e)
                    unreadable.append(p.name)
                    continue
                fs.add_filter_list(text)
                rules += fetch.count_filter_lines(text)
                files += 1
        custom = list(self.cfg["filters"].get("custom_rules", []))
        try:
            custom += fsutil.read_text(CUSTOM_FILE).splitlines()
        except OSError as e:
            log.warning("could not read %s (%s)", CUSTOM_FILE.name, e)
            unreadable.append(CUSTOM_FILE.name)
        if unreadable and self.engine is not None:
            self._reload_failures += 1
            if self._reload_failures < RELOAD_GIVE_UP:
                log.warning("keeping the previous filter engine: %s unreadable (will retry)", ", ".join(unreadable))
                return False
            log.warning("%s still unreadable after %d tries - loading the rest without it", ", ".join(unreadable),
                        self._reload_failures)
        self._reload_failures = 0
        custom = [x for x in custom if x.strip() and not x.lstrip().startswith("!")]
        if custom:
            fs.add_filters(custom)
            rules += len(custom)
        engine = adblock.Engine(fs, optimize=True)
        n_res = 0
        if RESOURCES_FILE.exists():
            try:
                for r in json.loads(RESOURCES_FILE.read_text(encoding="utf-8")):
                    engine.add_resource(r["name"], r["kind"]["mime"], r["content"], r.get("aliases", []))
                    n_res += 1
            except Exception as e:  # noqa: BLE001
                log.warning("could not load engine resources: %s", e)
        self.engine, self.rule_files, self.rules_loaded = engine, files, rules
        log.info("filter engine ready: %d lists, %d custom rules, %d resources (%.1fs)",
                 files, len(custom), n_res, time.time() - t)
        return True

    # ---- queries ---------------------------------------------------------------------------
    def check(self, url, source_url, request_type):
        """BlockerResult or None. `result.matched` is True when the request should be blocked."""
        try:
            return self.engine.check_network_urls(url, source_url, request_type)
        except Exception:  # noqa: BLE001  (unparsable URL etc.: fail open, but never silently)
            self._warn_once("check")
            return None

    def cosmetic(self, url):
        try:
            return self.engine.url_cosmetic_resources(url)
        except Exception:  # noqa: BLE001
            self._warn_once("cosmetic")
            return None

    def _warn_once(self, what):
        seen, now = self.__dict__.setdefault("_warned", {}), time.monotonic()
        if now - seen.get(what, -1e9) > 600:
            seen[what] = now
            log.warning("filter engine %s() raised - answering 'no match' (logged at most every 10 minutes)",
                        what, exc_info=True)

    def hidden_generic(self, classes, ids, exceptions):
        try:
            return self.engine.hidden_class_id_selectors(list(classes), list(ids), set(exceptions or ()))
        except Exception:  # noqa: BLE001
            log.exception("hidden_class_id_selectors failed")
            return []

    @staticmethod
    def redirect_payload(result):
        """(mime, bytes) for a `$redirect` rule hit, or None. `result.redirect` is a data: URL."""
        r = getattr(result, "redirect", None)
        if not r or not r.startswith("data:"):
            return None
        try:
            head, b64 = r[5:].split(",", 1)
            mime = head.split(";")[0] or "text/plain"
            return mime, base64.b64decode(b64)
        except Exception:  # noqa: BLE001
            return None


RELOAD_GIVE_UP = 3              # consecutive reloads that found a file unreadable before the rest is loaded without it
RELOAD_RETRY_SECONDS = 300      # a list that could not be read during an auto-update is tried again after this long


def last_update(cfg):
    """When the enabled filter lists were last refreshed (epoch seconds), 0 when one never was."""
    filt = cfg["filters"]
    urls = [c["url"] for c in filt["lists"].values() if c.get("enabled")] + [filt["resources_url"]]
    return last_checked(urls, fetch.load_manifest())


def auto_update_step(fe, download=True, report=None):
    """One update cycle; True when the engine still has to be reloaded (a file was unreadable). `report(ok)` is told
    whether every list could be refreshed."""
    report = report or (lambda ok: None)
    try:
        if download:
            try:
                res = download_filters(fe.cfg)
            except Exception:
                report(False)
                raise
            report(isinstance(res, tuple) and res[1] == 0)
        return fe.reload() is False
    except Exception:  # noqa: BLE001
        log.exception("filter auto-update failed")
        return False


def request_reload():
    """Tell the separate proxy process to use the filters just downloaded by the CLI."""
    fsutil.atomic_write_text(FILTER_DIR / ".reload", str(time.time_ns()))


def _reload_token():
    try:
        with (FILTER_DIR / ".reload").open(encoding="ascii") as f:
            return f.read(32)
    except (OSError, ValueError):
        return None


UPDATE_SETTLE_SECONDS = 60      # no download before the proxy has run this long (at boot the network is not up yet)


def _update_loop(fe, hours, stop, schedule=None, settle=UPDATE_SETTLE_SECONDS):
    # The same worker handles manual reloads and timed downloads, so rebuilds never overlap.
    if schedule is None:
        schedule = UpdateSchedule(hours, last_ok=last_update(fe.cfg) if hours else 0)
    settled_at = time.monotonic() + settle
    retry_at = float("inf")
    while not stop.wait(5):
        now = time.monotonic()
        download = now >= settled_at and schedule.due()
        token = _reload_token()
        if not download and now < retry_at and (token is None or token == fe.reload_token):
            continue
        retry = auto_update_step(fe, download, schedule.done)
        fe.reload_token = token
        retry_at = time.monotonic() + RELOAD_RETRY_SECONDS if retry else float("inf")


def start_auto_update(fe, hours):
    """Return a stop event so reloading the proxy add-on also retires its old worker."""
    stop = threading.Event()
    threading.Thread(target=_update_loop, args=(fe, hours, stop), daemon=True, name="filter-updater").start()
    return stop


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    ok, fail = download_filters()
    FilterEngine()
    print("filter downloads ok=%d failed=%d" % (ok, fail))
