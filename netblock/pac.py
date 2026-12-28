"""Proxy auto-config (PAC) server - the fail-open way to deliver layer 2 to devices.

Use http://127.0.0.1:8081/proxy.pac on this computer. To serve other devices, configure
the PAC and proxy listeners for a trusted LAN. The PAC says `PROXY pc:8080; DIRECT`, so when the
filtering proxy or this PC is down the browser silently goes DIRECT instead of losing internet -
a manual proxy setting can't do that. Local addresses and the bypass_hosts (banks ...) never use
the proxy at all.

The server serves exactly two static paths and nothing else; the PAC text only contains values
from our own config (JSON-encoded), never anything taken from the request.
"""
import ipaddress
import json
import logging
import re
import socket
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .config import normalize_host_entry

log = logging.getLogger("netblock.pac")
_HOST_RE = re.compile(r"^[A-Za-z0-9.\-]{1,253}\Z")


def lan_ip():
    """This machine's primary LAN address (no packet is sent; the OS just picks the route)."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("192.0.2.1", 9))
            return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"


def _loopback(host):
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return str(host).strip().lower() == "localhost"


def setup_addresses(cfg, ip):
    """Report the two listeners separately. advertise_host names the proxy inside the PAC file."""
    pc, proxy = cfg.get("pac", {}), cfg["proxy"]
    wildcard = ("", "0.0.0.0", "::")
    proxy_host = proxy.get("listen_host", "127.0.0.1")
    if proxy_host in wildcard:
        proxy_host = ip
    pac_host = pc.get("host", "127.0.0.1")
    target_local = _loopback(pc.get("advertise_host") or proxy_host)
    if pac_host in wildcard:
        pac_host = "127.0.0.1" if target_local else ip
    enabled = proxy.get("enabled", True)
    # A LAN-only PAC listener cannot direct another device to this machine's loopback proxy.
    show_pac = enabled and pc.get("enabled") and (_loopback(pac_host) or not target_local)
    return {
        "pac_url": "http://%s:%d/proxy.pac" % (pac_host, pc["port"]) if show_pac else "",
        "pac_local": _loopback(pac_host),
        "proxy": "%s:%d" % (proxy_host, proxy["listen_port"]) if enabled else "",
        "proxy_local": _loopback(proxy_host),
    }


def build_pac(proxy_host, proxy_port, bypass_hosts=(), fail_open=True, local_domains=()):
    if not _HOST_RE.match(proxy_host):
        raise ValueError("bad proxy host %r" % proxy_host)
    route = "PROXY %s:%d" % (proxy_host, int(proxy_port)) + ("; DIRECT" if fail_open else "")
    bypass = sorted({n for n in map(normalize_host_entry, bypass_hosts) if n and _HOST_RE.match(n)})
    locals_ = sorted({"local", "home", "lan", "home.arpa"} | {
        n for n in map(normalize_host_entry, local_domains or ()) if n and _HOST_RE.match(n)})
    return """function FindProxyForURL(url, host) {
  host = host.toLowerCase().replace(/\\.$/, "");
  var bypass = %s;
  var locals = %s;
  if (isPlainHostName(host) || host === "localhost" || host === %s) return "DIRECT";
  if (/^[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+$/.test(host) &&
      (isInNet(host, "10.0.0.0", "255.0.0.0") || isInNet(host, "172.16.0.0", "255.240.0.0") ||
       isInNet(host, "192.168.0.0", "255.255.0.0") || isInNet(host, "127.0.0.0", "255.0.0.0") ||
       isInNet(host, "169.254.0.0", "255.255.0.0"))) return "DIRECT";
  for (var j = 0; j < locals.length; j++) {
    var ld = locals[j];
    if (host === ld || host.slice(-(ld.length + 1)) === "." + ld) return "DIRECT";
  }
  for (var i = 0; i < bypass.length; i++) {
    var d = bypass[i];
    if (host === d || host.slice(-(d.length + 1)) === "." + d) return "DIRECT";
  }
  return %s;
}
""" % (json.dumps(bypass), json.dumps(locals_), json.dumps(proxy_host), json.dumps(route))


PAC_CACHE_SECONDS = 30
PAC_REQUEST_TIMEOUT = 10         # an idle / slow LAN connection is dropped after this many seconds
PAC_MAX_CONNECTIONS = 32         # more simultaneous connections than this are closed at once (one thread each)
PAC_MAX_PER_IP = 8               # ... and one source address may hold this many of them (it cannot starve the rest)
PAC_HEADER_DEADLINE = 10         # the whole request line + headers must arrive within this (a trickle is cut off)


class PacHTTPServer(ThreadingHTTPServer):
    # Windows: SO_REUSEADDR lets a second process bind (and share) a port that is already listening.
    allow_reuse_address = os.name != "nt"

    def __init__(self, *a, **kw):
        self._slots = threading.BoundedSemaphore(PAC_MAX_CONNECTIONS)
        self._per_ip, self._max_per_ip = {}, PAC_MAX_PER_IP
        self._per_ip_lock = threading.Lock()
        super().__init__(*a, **kw)

    def _take(self, ip):
        if not self._slots.acquire(blocking=False):
            return False
        with self._per_ip_lock:
            if self._per_ip.get(ip, 0) >= self._max_per_ip:
                self._slots.release()
                return False
            self._per_ip[ip] = self._per_ip.get(ip, 0) + 1
        return True

    def _give(self, ip):
        with self._per_ip_lock:
            n = self._per_ip.get(ip, 0) - 1
            if n > 0:
                self._per_ip[ip] = n
            else:
                self._per_ip.pop(ip, None)
        self._slots.release()

    def process_request(self, request, client_address):
        if not self._take(client_address[0]):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._give(client_address[0])
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._give(client_address[0])

    def handle_error(self, request, client_address):
        log.debug("PAC request from %s failed", client_address[0], exc_info=True)   # LAN clients vanish mid-reply


class PacSource:
    """The PAC text, rebuilt when the LAN address changes. Computed per request (cached for ~30 s) instead of once at
    start: a boot task that runs before the network is up would otherwise freeze 127.0.0.1 into the PAC and send every
    device to a proxy that is not there, and a DHCP change would leave the old address in it until a restart.
    `get()` returns (status, text): 200 + the PAC, or 503 + a plain-text explanation while no usable address exists
    (a PAC pointing at a loopback address would be worse than none: browsers cache it)."""

    def __init__(self, cfg, lan=None, clock=time.monotonic):
        pc = cfg.get("pac", {})
        self.advertise = pc.get("advertise_host") or ""
        self.fail_open = pc.get("fail_open", True)
        self.port = cfg["proxy"]["listen_port"]
        self.bypass = list(cfg["proxy"].get("bypass_hosts", []))
        self.local_domains = list((cfg.get("dns") or {}).get("local_forward", {}).get("domains") or ())
        self.lan, self.clock = lan or lan_ip, clock
        # This machine reaches its own proxy at an address that never changes - unless the proxy only listens elsewhere.
        listen = str(cfg["proxy"].get("listen_host") or "").strip().lower()
        self.own_loopback = not self.advertise and (listen in ("", "0.0.0.0", "::", "localhost") or listen.startswith("127."))
        self._lock = threading.Lock()
        self._at, self._val = None, None
        self._local = None

    def current_host(self):
        return self.advertise or self.lan()

    def get(self, local=False):
        """`local`: the request comes from this machine, so the proxy address is 127.0.0.1 on every network."""
        if local and self.own_loopback:
            if self._local is None:
                self._local = (200, build_pac("127.0.0.1", self.port, self.bypass, self.fail_open, self.local_domains))
            return self._local
        now = self.clock()
        with self._lock:
            if self._val is not None and self._at is not None and now - self._at < PAC_CACHE_SECONDS:
                return self._val
            host = self.current_host()
            if _loopback(host):
                val = (503, "netblock: this PC has no usable LAN address yet (found %s). Retry in a moment.\n" % host)
            else:
                try:
                    val = (200, build_pac(host, self.port, self.bypass, self.fail_open, self.local_domains))
                except ValueError as e:
                    val = (503, "netblock: cannot build the proxy config: %s\n" % e)
            self._at, self._val = now, val
            return val


def start_pac_server(cfg, lan=None):
    pc = cfg.get("pac", {})
    if not pc.get("enabled") or not cfg["proxy"].get("enabled", True):
        return None
    source = PacSource(cfg, lan=lan)
    adv = source.advertise
    if adv and not _HOST_RE.match(adv):
        log.error("PAC server NOT started: bad proxy host %r", adv)
        return None

    class H(BaseHTTPRequestHandler):
        server_version = "netblock-pac"
        timeout = PAC_REQUEST_TIMEOUT
        header_deadline = PAC_HEADER_DEADLINE

        def log_message(self, *a):
            pass

        def handle(self):
            def cut():
                try:
                    self.request.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
            self._deadline = threading.Timer(self.header_deadline, cut)
            self._deadline.daemon = True
            self._deadline.start()
            try:
                super().handle()
            finally:
                self._deadline.cancel()

        def do_GET(self):
            self._deadline.cancel()
            if self.path.split("?", 1)[0] in ("/proxy.pac", "/wpad.dat"):
                status, text = source.get(local=self.client_address[0].startswith("127."))
                body = text.encode("utf-8")
                self.send_response(status)
                if status == 200:
                    self.send_header("Content-Type", "application/x-ns-proxy-autoconfig")
                    self.send_header("Cache-Control", "max-age=%d" % PAC_CACHE_SECONDS)
                else:
                    self.send_header("Content-Type", "text/plain; charset=utf-8")
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("Retry-After", "10")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(body)
            else:
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()

        do_HEAD = do_GET

    try:
        srv = PacHTTPServer((pc.get("host", "127.0.0.1"), pc["port"]), H)
    except OSError as e:
        log.error("PAC server NOT started (port %s): %s", pc.get("port"), e)
        return None
    srv.pac_source = source                      # (tests / diagnostics)
    threading.Thread(target=srv.serve_forever, daemon=True, name="pac").start()
    log.info("PAC listener: %s:%d", *srv.server_address[:2])
    return srv
