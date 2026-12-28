"""Is the Windows laptop netblock runs on really protected? Asks the way every other program does, instead of assuming.

"Protected" needs both layers: Windows sends its lookups to netblock (the laptop guard's DNS rule), and the browser goes
through the page filter. The DNS service cannot see the user's browser setting, so `netblock status` and the control panel
check that part themselves."""
import logging
import os
import pathlib
import socket
import threading
import time

from . import runstate
from .builtin import HEALTH_NAME

try:
    import winreg
except ImportError:                     # not Windows
    winreg = None

log = logging.getLogger("netblock.dns")

CHECK_SECONDS = 30
FRESH_SECONDS = 90                      # an older report means the service is gone
_INTERNET = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
_TITLES = {"protected": "protected", "partial": "partly protected", "off": "not protected",
           "paused": "filtering paused", "offline": "no internet"}


def system_uses_netblock(lookup=socket.getaddrinfo, timeout=5.0):
    """True when an ordinary Windows lookup reaches netblock. False on an error or when it takes longer than `timeout`."""
    found = []

    def ask():
        try:
            found.extend(row[4][0] for row in lookup(HEALTH_NAME, None, socket.AF_INET))
        except Exception:  # noqa: BLE001 - "not found" is the normal answer when the rule is off
            pass
    t = threading.Thread(target=ask, daemon=True, name="laptop-lookup")
    t.start()
    t.join(timeout)
    return any(ip in ("127.0.0.1", "127.0.0.2") for ip in list(found))


def _internet_setting(name):
    if winreg is None:
        return None
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _INTERNET) as key:
            return winreg.QueryValueEx(key, name)[0]
    except OSError:
        return None


def windows_pac_url():
    """The proxy configuration URL in the signed-in user's Windows settings, or None."""
    return _internet_setting("AutoConfigURL") or None


def windows_proxy():
    """The user's manual proxy ("host:port") when it is switched on, or None."""
    return (_internet_setting("ProxyServer") or None) if _internet_setting("ProxyEnable") else None


def page_filter_set(cfg):
    """True when this user's Windows settings send the browser to netblock's page filter."""
    pac, proxy = (cfg.get("pac") or {}).get("port"), cfg["proxy"]["listen_port"]
    return ":%s/" % pac in (windows_pac_url() or "") or (windows_proxy() or "").endswith(":%s" % proxy)


def guard_installed():
    """True when `netblock protect` was run on this PC."""
    return (pathlib.Path(os.environ.get("ProgramFiles") or "C:/Program Files") / "netblock-guard" / "netblock-guard.ps1").exists()


def laptop_status(dns_routed, upstream_ok, proxy_running, paused, loading, guard_installed, pac_ok=None):
    """{"state", "title", "problems"} for people. `pac_ok`: None = not known here, so not mentioned."""
    page_filter = proxy_running and pac_ok is not False
    problems = []
    if not dns_routed:
        if guard_installed:
            problems.append("Windows is not using netblock right now. A VPN may be controlling DNS, "
                            "or netblock has just started.")
        elif page_filter:
            problems.append('Only your browser is filtered. Run "netblock protect" as administrator to cover every app.')
        else:
            problems.append('Windows is not using netblock. Run "netblock protect" as administrator.')
    if not proxy_running:
        problems.append("The page filter is not running, so pop-ups and cookie banners are not removed.")
    elif pac_ok is False:
        problems.append("Windows is not set to use netblock's page filter.")
    if loading:
        problems.append("Block lists are still loading.")
    if not upstream_ok:
        state, problems = "offline", ["No internet, or this network blocks DNS."]
    elif paused:
        state = "paused"
    elif not dns_routed and not page_filter:
        state = "off"
    else:
        state = "partial" if problems else "protected"
    return {"state": state, "title": "This laptop: " + _TITLES[state], "problems": problems}


def _proxy_running():
    from .dashboard import proxy_status
    return proxy_status()["running"]


class LaptopCheck:
    """Runs inside the DNS service: looks every CHECK_SECONDS and records the result in data/run/status.json."""

    def __init__(self, resolver, matcher, routed=system_uses_netblock, proxy=_proxy_running, guard=guard_installed,
                 pac_port=None):
        self.resolver, self.matcher = resolver, matcher
        self._routed, self._proxy, self._guard, self.pac_port = routed, proxy, guard, pac_port
        self.dns_routed = None                          # unknown until the first check

    def inputs(self):
        return {"dns_routed": self.dns_routed, "upstream_ok": self.resolver.can_resolve(), "proxy_running": self._proxy(),
                "paused": time.time() < self.resolver.paused_until, "loading": bool(getattr(self.matcher, "loading", False)),
                "guard_installed": self._guard()}

    def status(self):
        """The verdict right now, or None before the first check."""
        return None if self.dns_routed is None else laptop_status(**self.inputs())

    def step(self):
        self.dns_routed = self._routed()
        inputs = self.inputs()
        runstate.update("laptop", inputs=inputs, pac_port=self.pac_port, without_pac=laptop_status(**inputs, pac_ok=False),
                        **laptop_status(**inputs))

    def start(self):
        def loop():
            while True:
                try:
                    self.step()
                except Exception:  # noqa: BLE001
                    log.debug("laptop check failed", exc_info=True)
                time.sleep(CHECK_SECONDS)
        threading.Thread(target=loop, daemon=True, name="laptop-check").start()
        return self


def report(cfg):
    """The verdict for the signed-in user (`netblock status`), or None when the service has not reported lately."""
    sec = runstate.read().get("laptop")
    if not isinstance(sec, dict) or not isinstance(sec.get("inputs"), dict):
        return None
    try:
        if time.time() - sec["updated"] > FRESH_SECONDS:
            return None
        inputs = dict(sec["inputs"], dns_routed=system_uses_netblock(), pac_ok=page_filter_set(cfg))
        return laptop_status(**inputs)
    except (KeyError, TypeError):                       # written by another version
        return None
