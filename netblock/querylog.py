"""In-memory query log + counters for the dashboard (nothing is written to disk).

Per-client statistics (`snapshot()["clients"]`) are bounded: at most MAX_CLIENTS addresses and MAX_CATEGORIES
blocked categories per address are kept, so a flood of spoofed or random source addresses cannot grow memory."""
import collections
import threading
import time


MAX_CLIENTS = 1000               # per-client stats kept (least busy are dropped beyond this)
MAX_CATEGORIES = 40              # blocked categories remembered per client


class QueryLog:
    def __init__(self, maxlen=3000):
        self.lock = threading.Lock()
        self.events = collections.deque(maxlen=maxlen)
        self.started = time.time()
        self.total = self.blocked = self.cached = self.refused = self.rewritten = 0
        self.by_category = collections.Counter()
        self.top_blocked = collections.Counter()
        self.top_domains = collections.Counter()
        self.top_clients = collections.Counter()
        self.clients = {}            # ip -> {"total": n, "blocked": n, "cats": Counter}
        self.upstream = collections.defaultdict(lambda: {"ok": 0, "fail": 0, "ms": 0.0})

    @staticmethod
    def _trim(counter, limit=20000):
        if len(counter) > limit:
            keep = counter.most_common(limit // 2)
            counter.clear()
            counter.update(dict(keep))

    def _client_stats(self, client):
        c = self.clients.get(client)
        if c is None:
            if len(self.clients) >= MAX_CLIENTS:        # drop the quietest half: bounded memory under address floods
                keep = sorted(self.clients.items(), key=lambda kv: kv[1]["total"], reverse=True)[:MAX_CLIENTS // 2]
                self.clients = dict(keep)
            c = self.clients[client] = {"total": 0, "blocked": 0, "cats": collections.Counter()}
        return c

    def add(self, client, name, qtype, verdict, category="", ms=0.0):
        """verdict: allowed | blocked | cached | rewritten | refused | error"""
        with self.lock:
            self.total += 1
            if verdict != "refused":
                self.top_clients[client] += 1
                cs = self._client_stats(client)
                cs["total"] += 1
                if verdict == "blocked":
                    cs["blocked"] += 1
                    if category in cs["cats"] or len(cs["cats"]) < MAX_CATEGORIES:
                        cs["cats"][category] = cs["cats"].get(category, 0) + 1
            if verdict == "blocked":
                self.blocked += 1
                self.by_category[category] += 1
                self.top_blocked[name] += 1
            elif verdict == "cached":
                self.cached += 1
                self.top_domains[name] += 1
            elif verdict == "refused":
                self.refused += 1
            elif verdict == "rewritten":
                self.rewritten += 1
            else:
                self.top_domains[name] += 1
            self.events.append({"t": int(time.time()), "client": client, "name": name, "type": qtype,
                                "verdict": verdict, "category": category, "ms": round(ms, 1)})
            if self.total % 2000 == 0:
                for c in (self.top_blocked, self.top_domains, self.top_clients):
                    self._trim(c)

    def upstream_result(self, up, ok, ms):
        with self.lock:
            u = self.upstream[up]
            if ok:
                u["ok"] += 1
                u["ms"] = u["ms"] * 0.9 + ms * 0.1 if u["ms"] else ms
            else:
                u["fail"] += 1

    def category_counts(self):
        """{category: blocked count} since start (a copy; cheap) - what History persists per day."""
        with self.lock:
            return dict(self.by_category)

    def client_ips(self):
        """Addresses that were actually SERVED since start (a copy; cheap). Sources that were only ever refused
        (outside the allowed networks, spoofed) are not clients and never reach the device inventory."""
        with self.lock:
            return list(self.clients)

    def client_stats(self):
        """{ip: {"total", "blocked", "top_category"}} - top_category is the most blocked category ('' if none)."""
        with self.lock:
            return {ip: {"total": c["total"], "blocked": c["blocked"],
                         "top_category": c["cats"].most_common(1)[0][0] if c["cats"] else ""}
                    for ip, c in self.clients.items()}

    def snapshot(self, top=15):
        with self.lock:
            clients = {ip: {"total": c["total"], "blocked": c["blocked"],
                            "top_category": c["cats"].most_common(1)[0][0] if c["cats"] else ""}
                       for ip, c in self.clients.items()}
            return {
                "clients": clients,
                "uptime_s": int(time.time() - self.started), "total": self.total, "blocked": self.blocked,
                "cached": self.cached, "refused": self.refused, "rewritten": self.rewritten,
                "blocked_pct": round(100.0 * self.blocked / self.total, 1) if self.total else 0.0,
                "by_category": dict(self.by_category.most_common()),
                "top_blocked": self.top_blocked.most_common(top),
                "top_domains": self.top_domains.most_common(top),
                "top_clients": self.top_clients.most_common(top),
                "upstream": {k: dict(v, ms=round(v["ms"], 1)) for k, v in self.upstream.items()},
            }

    def recent(self, limit=200, query=""):
        q = query.lower().strip()
        with self.lock:
            items = list(self.events)
        if q:
            items = [e for e in items if q in e["name"] or q in e["client"] or q in e["verdict"]
                     or q in e["category"]]
        return items[-limit:][::-1]
