"""DNS behaviour the laptop depends on: the health name its guard asks for, and the fallback to the network's own DNS.

No real network and no real ports: every server binds 127.0.0.1 on a free port."""
import pathlib
import socket
import sys
import threading
import time
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import _isolate  # noqa: E402,F401  (temp NETBLOCK_HOME: tests never touch the real data)
from dnslib import DNSRecord, RCODE  # noqa: E402

from netblock import dns_server  # noqa: E402
from netblock.dns_server import HEALTH_NAME  # noqa: E402
from test_hardening import ask, make_resolver  # noqa: E402
from test_r1_dns import FakeDns, answer_for, up_of  # noqa: E402


def addresses(reply):
    return [str(rr.rdata) for rr in reply.rr]


class HealthName(unittest.TestCase):
    """The guard keeps Windows pointed at netblock only while this name answers 127.0.0.1."""

    def setUp(self):
        self.r = make_resolver(upstream=["127.0.0.1:9"])        # nothing answers there: a forwarded query would fail

    def ask(self, qtype="A", client="127.0.0.1"):
        return ask(self.r, HEALTH_NAME, qtype, client)[0]

    def test_loopback_client_gets_127_0_0_1_with_ttl_0(self):
        self.assertEqual(HEALTH_NAME, "health.netblock.internal")
        a = self.ask()
        self.assertEqual((a.header.rcode, addresses(a), a.rr[0].ttl), (RCODE.NOERROR, ["127.0.0.1"], 0))

    def test_answer_is_127_0_0_2_when_lookups_fail(self):
        with mock.patch.object(self.r, "can_resolve", return_value=False):
            self.assertEqual(addresses(self.ask()), ["127.0.0.2"])

    def test_still_healthy_while_paused_and_while_lists_load(self):
        self.r.paused_until = time.time() + 60
        self.r.matcher.loading = True
        self.assertEqual(addresses(self.ask()), ["127.0.0.1"])

    def test_other_devices_get_nxdomain(self):
        a = self.ask(client="192.168.1.50")
        self.assertEqual((a.header.rcode, addresses(a)), (RCODE.NXDOMAIN, []))

    def test_not_counted_in_the_query_log(self):
        self.ask()
        self.ask(client="192.168.1.50")
        self.assertEqual(self.r.qlog.total, 0)

    def test_aaaa_is_empty_noerror(self):
        a = self.ask("AAAA")
        self.assertEqual((a.header.rcode, addresses(a)), (RCODE.NOERROR, []))

    def test_a_busy_laptop_does_not_look_unhealthy(self):
        """Every app shares the loopback address, so a burst may use up its rate limit; the guard must still get through."""
        r = make_resolver(upstream=["127.0.0.1:9"], ratelimit_qps=1)
        for _ in range(20):
            r.limiter.allow("127.0.0.1")
        self.assertEqual(addresses(ask(r, HEALTH_NAME, client="127.0.0.1")[0]), ["127.0.0.1"])


def closed_port():
    """A port nobody listens on: asking it fails at once (refused), like an upstream the network blocks."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Server(FakeDns):
    """Answers every A query with `ip`; remembers the names it was asked for."""

    def __init__(self, ip="1.2.3.4", rcode=None, good=()):
        """`rcode`: answer with this error instead, except for the names in `good`."""
        self.names, self.ip, self.rcode, self.good = [], ip, rcode, good
        super().__init__(udp=self.reply)

    def reply(self, data):
        req = DNSRecord.parse(data)
        self.names.append(str(req.q.qname).rstrip(".").lower())
        if self.rcode is not None and self.names[-1] not in self.good:
            rep = req.reply()
            rep.header.rcode = self.rcode
            return [rep.pack()]
        return [answer_for(data, ip=self.ip)]


class NetworkFallback(unittest.TestCase):
    """The configured upstreams are unreachable on this Wi-Fi, but the network's own DNS server works."""

    def setUp(self):
        self.net = self.server(ip="5.6.7.8")
        self.r = make_resolver(upstream=["127.0.0.1:9"], cache=True)
        self.set_primary(closed_port())
        self.r.network_dns = lambda: ["127.0.0.1:%d" % self.net.port]

    def server(self, **kw):
        s = Server(**kw)
        self.addCleanup(s.close)
        return s

    def set_primary(self, port):
        self.r.upstreams = [up_of(port)]

    def look(self, name, client="127.0.0.9"):            # not 127.0.0.1: the fake servers live there
        a = ask(self.r, name, client=client)[0]
        return a.header.rcode, addresses(a)

    def break_primary(self):
        for i in range(3):
            self.look("n%d.example.com" % i)
        self.assertTrue(self.r.up_health.use_network)

    def test_unanswered_lookup_is_answered_by_the_network_server(self):
        self.assertEqual(self.look("example.com"), (RCODE.NOERROR, ["5.6.7.8"]))

    def test_after_three_failures_the_primary_is_not_waited_for(self):
        self.break_primary()
        asked = []
        real = self.r._ask
        self.r._ask = lambda up, raw: asked.append(up[2]) or real(up, raw)
        self.look("later.example.com")
        self.assertEqual(asked, [self.net.port])

    def test_fallback_answers_are_not_cached(self):
        """A Wi-Fi login page answers every name with its own address; after the login the real address must be used."""
        self.net.ip = "10.0.0.1"
        self.assertEqual(self.look("example.com")[1], ["10.0.0.1"])
        self.set_primary(self.server(ip="1.2.3.4").port)
        self.assertEqual(self.look("example.com")[1], ["1.2.3.4"])

    def test_fallback_answers_tell_the_client_to_forget_them_soon(self):
        a = ask(self.r, "example.com", client="127.0.0.9")[0]
        self.assertLessEqual(a.rr[0].ttl, 10)

    def test_a_login_page_that_hijacks_the_normal_servers_is_not_cached_either(self):
        portal = self.server(ip="10.0.0.1")
        self.set_primary(portal.port)
        self.assertEqual(self.look("example.com")[1], ["10.0.0.1"])
        portal.ip = "1.2.3.4"
        self.assertEqual(self.look("example.com")[1], ["1.2.3.4"])

    def test_blocked_names_stay_blocked_in_fallback(self):
        self.break_primary()
        self.assertEqual(self.look("ads.example.com")[1], ["0.0.0.0"])
        self.assertNotIn("ads.example.com", self.net.names)

    def test_broken_domains_do_not_trigger_fallback(self):
        """The upstream works; only these names fail. The probe settles it."""
        self.set_primary(self.server(rcode=RCODE.SERVFAIL, good=("example.com",)).port)
        for mode in ("parallel", "failover"):
            self.r.cfg["upstream_mode"] = mode
            for i in range(4):
                self.assertEqual(self.look("%s%d.broken.example" % (mode, i))[0], RCODE.SERVFAIL)
            self.r.probe_upstreams()
            self.assertEqual((self.net.names, self.r.up_health.suspect), ([], False))

    def test_an_upstream_that_refuses_everything_is_replaced(self):
        """Some networks answer for every outside DNS server, but only with an error. Their own server works."""
        for mode in ("parallel", "failover"):
            self.r.up_health.reset()
            self.r.cfg["upstream_mode"] = mode
            self.set_primary(self.server(rcode=RCODE.REFUSED).port)
            for i in range(3):
                self.look("%s%d.example.org" % (mode, i))
            self.r.probe_upstreams()
            self.assertEqual(self.look(mode + ".example.net"), (RCODE.NOERROR, ["5.6.7.8"]))
            self.r.probe_upstreams()
            self.assertTrue(self.r.up_health.use_network)                 # an error is no reason to go back

    def test_the_probe_runs_at_once_when_everything_is_refused(self):
        self.set_primary(self.server(rcode=RCODE.REFUSED).port)
        self.r.start_upstream_probe(interval=600)
        for i in range(3):
            self.look("n%d.example.org" % i)
        end = time.monotonic() + 5
        while not self.r.up_health.use_network and time.monotonic() < end:
            time.sleep(0.02)
        self.assertEqual(self.look("example.net"), (RCODE.NOERROR, ["5.6.7.8"]))

    def test_unhealthy_when_every_server_only_refuses(self):
        self.set_primary(self.server(rcode=RCODE.REFUSED).port)
        self.net.rcode = RCODE.REFUSED
        for i in range(3):
            self.look("n%d.example.org" % i)
        self.r.probe_upstreams()
        self.assertEqual(self.look(HEALTH_NAME)[1], ["127.0.0.2"])

    def test_names_of_the_current_network_are_asked_there(self):
        public = self.server()
        self.set_primary(public.port)
        self.r.network_domains = lambda: ["corp.example"]
        for name in ("intranet.corp.example", "corp.example", "fritz.box", "router.asus.com"):
            self.assertEqual(self.look(name), (RCODE.NOERROR, ["5.6.7.8"]), name)
        self.assertEqual(public.names, [])
        self.assertEqual(self.look("notcorp.example")[1], ["1.2.3.4"])

    def test_a_network_name_the_network_does_not_know_is_looked_up_normally(self):
        self.set_primary(self.server().port)
        self.r.network_domains = lambda: ["corp.example"]
        for rcode in (RCODE.NXDOMAIN, RCODE.SERVFAIL):
            self.net.rcode = rcode
            self.assertEqual(self.look("%d.corp.example" % rcode)[1], ["1.2.3.4"])

    def test_a_network_cannot_unblock_a_name_by_claiming_its_domain(self):
        self.r.network_domains = lambda: ["ads.example.com"]
        self.assertEqual(self.look("ads.example.com")[1], ["0.0.0.0"])
        self.assertEqual(self.net.names, [])

    def test_one_dead_name_asked_again_and_again_is_not_a_dead_upstream(self):
        for _ in range(5):
            self.look("broken.example.com")
        self.assertFalse(self.r.up_health.use_network)

    def test_shed_queries_do_not_count_as_upstream_failures(self):
        self.r.up_max_pending = 0
        for i in range(4):
            self.assertEqual(self.look("n%d.example.com" % i)[0], RCODE.SERVFAIL)
        self.assertEqual((self.net.names, self.r.up_health.suspect), ([], False))

    def test_an_overloaded_pool_does_not_count_as_an_upstream_failure(self):
        """Lookups that never got a worker say nothing about the upstreams."""
        gate = threading.Event()
        self.addCleanup(gate.set)
        self.r.FORWARD_TIMEOUT = 0.1
        for _ in range(self.r.up_workers):
            self.r.pool.submit(gate.wait, 10)
        for i in range(4):
            self.assertEqual(self.look("n%d.example.com" % i)[0], RCODE.SERVFAIL)
        self.assertFalse(self.r.up_health.suspect)

    def test_probe_returns_to_the_primary(self):
        self.break_primary()
        self.assertIn("upstream_fallback", self.r.warnings)
        self.r.probe_upstreams()
        self.assertTrue(self.r.up_health.use_network)
        good = self.server()
        self.set_primary(good.port)
        self.r.probe_upstreams()
        self.assertFalse(self.r.up_health.use_network)
        self.assertNotIn("upstream_fallback", self.r.warnings)
        self.r.probe_upstreams()
        self.assertEqual(good.names, ["example.com"])           # nothing is asked while all is well

    def test_the_warning_text(self):
        self.break_primary()
        self.assertEqual(self.r.warnings["upstream_fallback"],
                         "The configured DNS servers are not reachable on this network - using the network's own DNS. "
                         "Blocking still works.")

    def test_health_answer_becomes_127_0_0_2_when_everything_fails(self):
        for servers in (["127.0.0.1:%d" % closed_port()], []):
            self.r.up_health.reset()
            self.r.network_dns = lambda s=servers: s
            self.assertEqual(self.look(HEALTH_NAME)[1], ["127.0.0.1"])
            for i in range(3):
                self.assertEqual(self.look("n%d.example.com" % i)[0], RCODE.SERVFAIL)
            self.assertEqual(self.look(HEALTH_NAME)[1], ["127.0.0.2"])
            self.assertNotIn("upstream_fallback", self.r.warnings)

    def test_new_upstreams_start_with_a_clean_record(self):
        self.break_primary()
        self.r.set_upstreams(["127.0.0.1:%d" % self.server().port])
        self.assertFalse(self.r.up_health.use_network)
        self.assertNotIn("upstream_fallback", self.r.warnings)

    def test_a_router_that_forwards_to_us_is_never_asked_back(self):
        """Router -> netblock -> router -> netblock ... would go round until every lookup times out."""
        self.r.network_dns = lambda: ["192.168.1.1"]
        with mock.patch.object(self.r, "_ask", side_effect=OSError("dead")) as asked:
            self.assertEqual(self.look("other.example.com", client="192.168.1.1")[0], RCODE.SERVFAIL)
            self.assertEqual(self.look("router.lan", client="192.168.1.1")[0], RCODE.NXDOMAIN)
        self.assertEqual({c.args[0][1] for c in asked.call_args_list}, {"127.0.0.1"})

    def test_without_network_servers_nothing_changes(self):
        self.r.network_dns = lambda: []
        self.assertEqual(self.look("example.com")[0], RCODE.SERVFAIL)
        self.assertFalse(self.r.is_local("printer"))

    def test_local_names_go_to_the_network_server(self):
        public = self.server()
        self.set_primary(public.port)
        names = ["router.lan", "printer", "nas.local", "tv.home.arpa", "pc.home", "1.1.168.192.in-addr.arpa"]
        for name in names:
            self.assertEqual(self.look(name), (RCODE.NOERROR, ["5.6.7.8"]), name)
        self.net.ip = "5.6.7.9"
        self.assertEqual(self.look("printer")[1], ["5.6.7.9"])      # not cached: another network has another printer
        self.assertEqual((self.net.names, public.names), (names + ["printer"], []))
        self.look("example.com")
        self.assertEqual(public.names, ["example.com"])

    def test_configured_local_forward_still_wins(self):
        mine = self.server(ip="7.7.7.7")
        self.r.local_domains, self.r.local_up = ("lan",), up_of(mine.port)
        self.assertEqual(self.look("router.lan")[1], ["7.7.7.7"])
        self.assertEqual(self.net.names, [])


class NamedUpstream(unittest.TestCase):
    """`tls://dns.quad9.net`: once Windows asks netblock for everything, it also asks netblock where that server is."""
    NAME = "dns.quad9.net"

    def setUp(self):
        self.net = Server(ip="9.9.9.9")
        self.addCleanup(self.net.close)
        self.r = make_resolver(upstream=["127.0.0.1:9"], cache=True)
        self.r.upstreams = [("tls://" + self.NAME, self.NAME, 853, True)]
        self.r.network_dns = lambda: ["127.0.0.2:%d" % self.net.port]
        self.asked = []
        real = self.r._ask

        def spy(up, raw):
            self.asked.append(up[1])
            return real(("net", "127.0.0.1", self.net.port, False) if up[1] == "127.0.0.2" else up, raw)
        self.r._ask = spy

    def look(self, name=NAME, qtype="A", client="127.0.0.1"):
        a = ask(self.r, name, qtype, client)[0]
        return a.header.rcode, addresses(a)

    def test_its_address_never_comes_from_the_server_itself(self):
        self.assertEqual(self.look(), (RCODE.NOERROR, ["9.9.9.9"]))
        self.assertEqual(self.asked, ["127.0.0.2"])

    def test_an_upstream_given_by_address_can_tell_too(self):
        self.r.network_dns = lambda: []
        self.r.upstreams.append(("127.0.0.2", "127.0.0.2", 53, False))
        self.assertEqual(self.look()[1], ["9.9.9.9"])

    def test_it_works_although_the_name_is_on_the_block_list(self):
        with mock.patch.object(self.r.matcher, "check", return_value="doh"):
            self.assertEqual(self.look()[1], ["9.9.9.9"])
            self.assertEqual(self.look(client="192.168.1.50")[1], ["0.0.0.0"])       # other devices: blocked as before

    def test_the_last_address_is_kept_when_nobody_answers(self):
        self.look()
        self.r.network_dns = lambda: []
        self.assertEqual(self.look()[1], ["9.9.9.9"])

    def test_nobody_to_ask_fails_at_once_and_does_not_count_as_a_failure(self):
        self.r.network_dns = lambda: []
        self.assertEqual(self.look()[0], RCODE.SERVFAIL)
        self.assertEqual((self.asked, self.r.up_health.suspect), ([], False))


class SleepingConnections(unittest.TestCase):
    def test_dead_pooled_dot_connection_after_sleep_is_replaced_in_the_same_lookup(self):
        """After a sleep the pooled encrypted connections are dead but look fresh: nothing answers on them."""
        def pair():
            a, b = socket.socketpair()
            self.addCleanup(a.close)
            self.addCleanup(b.close)
            return a, b
        dead, _silent = pair()
        fresh, server = pair()

        def serve():
            data = server.recv(4096)[2:]
            out = answer_for(data)
            server.sendall(len(out).to_bytes(2, "big") + out)
        threading.Thread(target=serve, daemon=True).start()
        pool = dns_server.DotPool()
        pool.reuse_timeout = 0.2
        pool._give(("9.9.9.9", 853), dead)
        with mock.patch.object(pool, "_open", return_value=fresh):
            data = pool.query("9.9.9.9", 853, DNSRecord.question("example.com").pack(), 4)
        self.assertEqual(addresses(DNSRecord.parse(data)), ["1.2.3.4"])


if __name__ == "__main__":
    unittest.main()
