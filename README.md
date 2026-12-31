# NetBlock

[![NetBlock checks](https://github.com/Kswami3/netblock/actions/workflows/checks.yml/badge.svg?branch=main)](https://github.com/Kswami3/netblock/actions/workflows/checks.yml)
[![Python 3.12 or newer](https://img.shields.io/badge/Python-3.12%2B-306998)](pyproject.toml)
[![MIT license](https://img.shields.io/badge/license-MIT-257354)](LICENSE)

**NetBlock is a self-hosted DNS ad blocker for trusted home networks.** Filter requests to advertising, tracking and malware domains, see why a request was blocked in the local dashboard, and set rules for individual devices. Run it with Python, the Windows control panel or Docker on Linux.

[Try DNS locally](#try-dns-on-one-computer) · [Windows control panel](#windows-control-panel) · [Linux and Docker](#linux-and-docker) · [Security and privacy](SECURITY.md) · [Contribute](CONTRIBUTING.md)

If you maintain a hosts file or DNS blocklist, [NetBlock Validator](https://github.com/Kswami3/netblock-validator) checks updates offline. [Try a list in your browser](https://kswami3.github.io/netblock-validator/#demo) without starting a DNS server.

> **Start with one computer.** The trial below binds DNS to localhost. Regular service defaults listen on all IPv4 interfaces, restricted to configured client networks. The dashboard, PAC server and regular HTTP proxy default to localhost. Test on a trusted network before changing DHCP. Save your original DNS settings for recovery.

## Choose a filtering mode

| Mode | What it can filter | Device setup |
|---|---|---|
| Layer 1 · DNS filter (`run_dns.ps1`) | Domains on enabled lists, including tracking pixels, push services, phishing and malware sites | For everyday use, set DNS on the device or router. No certificate required. |
| Layer 2 · Optional page filter (`run_proxy.ps1`) | URLs and page elements, including ads, banners and pop-ups, through mitmproxy and adblock-rust | Proxy settings or a WireGuard profile. HTTPS inspection also requires trusting the local certificate authority. |

DNS cannot distinguish an ad from a video served by the same host. Read the [limitations](#honest-limitations) and [proxy trust model](SECURITY.md#trust-model---read-before-enabling-the-proxy) before enabling HTTPS inspection.

## Try DNS on one computer

Use Python 3.12 or newer and a fresh checkout in its own directory. Use a clean terminal without any `NETBLOCK_*` overrides from an existing installation. Keep the trial's `NETBLOCK_HOME`, settings and data separate.

```sh
git clone https://github.com/Kswami3/netblock.git
cd netblock
```

Choose the commands for your system. They create a virtual environment and download dependencies. The first DNS run also downloads public filter lists. These commands leave system DNS, trusted certificates and startup tasks unchanged.

**Windows PowerShell**

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.lock
.\.venv\Scripts\python.exe -m netblock run dns --listen 127.0.0.1 --port 5353
```

**Linux or macOS**

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.lock
.venv/bin/python -m netblock run dns --listen 127.0.0.1 --port 5353
```

In a second terminal, query the trial resolver directly.

- Windows — `nslookup -port=5353 example.org 127.0.0.1`
- Linux or macOS — `dig @127.0.0.1 -p 5353 example.org`

With internet access and the default query log enabled, look for `example.org` in the local dashboard at `http://127.0.0.1:3000`. If port 5353 is busy, choose an unused local port in both commands. Press Ctrl+C in the server terminal to stop. Keep your existing router configuration during this trial.

### Data and consent

- Queries for allowed names go to the configured upstream resolvers. Defaults use ordinary DNS. The service keeps recent queries in memory, can record domains in security events, and maintains a device inventory. Review [data retention and controls](SECURITY.md#privacy-and-retention) before adding other users.
- DNS filtering works without trusting a certificate. Only use HTTPS filtering with informed consent on devices you administer. Read [the proxy limitations](SECURITY.md#trust-model---read-before-enabling-the-proxy) first.
- Automatic cookie rejection, automatic weekly reports and AI are off by default. Review the [dependency notice](SECURITY.md#dependency-review) before using the optional proxy.
- NetBlock code uses the [MIT license](LICENSE). Review the [third-party notices](THIRD-PARTY-NOTICES.md) for dependencies and filter lists.

### Windows control panel

`Launch-Netblock.cmd` can install Python 3.12 through winget if Python is missing, create a virtual environment, install tray packages and download lists. **Start** launches both DNS and the proxy. Use the foreground DNS command above for a DNS-only trial. Firewall, boot tasks and the laptop guard are separate administrative choices.

### Linux and Docker

`./setup.sh` initializes the environment and downloads the lists. For an always-on DNS server on Linux, review [the Compose configuration](docker-compose.yml) and host firewall before `docker compose up -d`. The optional `proxy` profile starts the page filter. The sample uses host networking.

### Windows CLI / menu
Double-click **`netblock.cmd`** for an interactive menu, or run from any terminal (no execution-policy change needed; requires Python 3.12+):
```
netblock setup        first time: installs everything and downloads the lists
netblock gui          opens the desktop Control Panel
netblock start        DNS filter + proxy in the background (no windows)      | netblock stop / restart / status
netblock info         prints the exact addresses to type into your router / devices
netblock open         opens the dashboard                                     | netblock update / logs
netblock doctor       what is wrong on THIS PC? (port 53, network profile, sleep timers, permissions, lists)
netblock install      (as Administrator) firewall rules + start at every boot + auto-restart if it crashes
netblock protect      (as Administrator) make EVERY program on this PC use netblock, not only the browser | netblock unprotect
```

### Desktop Control Panel (Windows)
Launch via **`Launch-Netblock.cmd`**, `netblock gui`, or `dist\netblock.exe`:
* **First-run welcome card** appears automatically if `.venv` is missing — **Setup & Start** installs and starts both services in one click.
* **Service bar** shows live DNS/proxy health, real-time query/block counts, **Start / Stop / Restart**, **Pause 15m / Resume** (also in the system tray menu), and **Open dashboard**.
* **Stop** verifies the recorded processes after the launcher finishes; if shutdown cannot be confirmed, review **Activity** and run **Tools → Diagnostics**.
* **Update lists** downloads fresh DNS and proxy rules even while stopped, streaming per-list progress in **Activity** (failed downloads keep their previous copies).
* **Device setup** displays one-click **Copy IP**, **Copy PAC URL**, **Open CA Folder**, and **Full Setup Guide** buttons.
* **Tools** provides Diagnostics, Check config, First-time setup, Windows boot tasks & firewall installation, **Set Wi-Fi to Private**, **Keep PC awake (AC)** / **Restore sleep**, and quick links to `data\user`, `config.json`, and `logs\`.
* Closing the window never stops filtering. With `pystray` and `Pillow` installed (auto-installed by `setup.ps1`), closing minimizes to the system tray — use **Show Window** to return or **Exit** to close the panel.
* To build a standalone `dist\netblock.exe`, run `.\build_gui.ps1 -CreateVenv` (builds from `netblock_gui.spec`). Keep `dist\netblock.exe` inside the project folder so it can find `netblock.ps1`.

After `netblock install`, the start, stop, restart and status commands use Task Scheduler.
Use `-NoProxy` to start, stop or restart DNS alone. Preview a service change with `.\netblock.ps1 restart -WhatIf`.
If the PowerShell wrapper exits while a server keeps running, the launcher checks the recorded installation, wrapper PID,
server PID, start time and command line before cleanup. It leaves unverified processes, direct Python launches and
custom-port or WireGuard instances alone. Older servers need one normal restart to record wrapper ownership.

There is also a cross-platform Python command (`python -m netblock <command>` from a checkout, or just `netblock` after
`pip install .`). On Windows, inside this folder, plain `netblock` means the `netblock.cmd` wrapper above (it manages the
background processes and the boot tasks); the Python command does the checking and maintenance jobs:

| Command | What it does |
|---|---|
| `netblock doctor` | checks Python, packages, config, ports, folder permissions (the CA key), the `data\user` files and list ages; when UDP port 53 is taken it names the program holding it (and says whether that is Internet Connection Sharing, Hyper-V / WSL, Docker or another DNS server); it also warns when the active Windows network is classed **Public** (the firewall rules would not apply) and when this PC is set to sleep on AC power. Warnings do not fail it |
| `netblock status` / `netblock info` | health check of a running server (exit code 0 = healthy) / the addresses for your router and devices |
| `netblock update` | downloads DNS and proxy filter lists. It asks the dashboard to reload DNS and signals the proxy to reload local rules on its next five-second check, even if scheduled downloads are off. Failed or rejected downloads return a nonzero exit code |
| `netblock config check` | validates `config.json`: value types, port ranges, upstream syntax, https-only list URLs, device rules, downtime schedules (an invalid one is reported, not silently dropped), bypass hosts (it warns that a `proxy.bypass_hosts` list of yours **replaces** the built-in one - copy over the entries you still want). Errors exit 1, warnings alone exit 0 |
| `netblock unpin <host>` / `netblock unpin --list` | hosts the proxy stopped decrypting because an app rejected its certificate (undo / list them) |
| `netblock run dns` / `netblock run proxy [--wireguard]` | run one layer in the foreground (this is what the Docker image runs) |
| `netblock events` / `devices` / `report` / `explain <domain>` | read what the server recorded (security events, the device inventory, the weekly report) and why a name is blocked - read-only, safe while the server runs |
| `netblock allow <domain>` / `block <domain>` / `allow-temp <domain> [minutes]` | edit your allow / block list, or let a broken site through for a while |
| `netblock ai status` / `rule "<text>"` / `summarize` | the optional, advisory AI assistant (see below) |
| `netblock --version` | prints the version (`netblock.__version__`, also the package version) |

On Windows `.\netblock.ps1 doctor` (and `unpin`, `events`, `devices`, `report`, `explain`, `allow`, `block`, `allow-temp`, `ai`, `config`,
`run`, `--version`) forward to these commands, so one script is enough. `.\netblock.ps1 status` exits with the health check's code (0 = healthy).

Set `NETBLOCK_HOME` to a folder of your own when netblock is pip-installed: `config.json`, `data\` (lists, settings, the CA
key) and `logs\` live there instead of inside the Python installation. From a checkout it defaults to the checkout.

Then do the two router/device steps shown on the dashboard's **Setup** tab (it fills in your real addresses).

**Everything else is controlled from the dashboard - http://localhost:3000** (`#Devices`, `#Lists` ... deep-link to a tab; includes a Light/Dark/Auto theme toggle and a configurable Pause duration menu):
| Tab | What you can do |
|---|---|
| Overview | live stats, 14-day history, top blocked & top clients (with device labels), layer-2 proxy status, runtime warnings banner, filterable query log (`All`/`Blocked`/`Allowed`/`Cached`) with modal **Why?** and **Allow 15m** per row |
| Security | security events (threats, look-alike / mixed-script / DGA / tunnel detections, new devices) with severity chips and filters |
| Devices | the device inventory (label, IP, MAC, vendor, new / random-MAC badges) and per-device rules (IP/CIDR or MAC): block services, adult filter, safe search, **downtime schedule** (block all internet 21:30-07:00), "don't filter this device" |
| Blocking | switch services and described categories on and off for the whole network, safe search for everyone |
| Lists | DNS and proxy filter list status & shrink-guard alerts, **Update lists now** (refreshes both DNS and proxy lists), always-allow / always-block entries, temporary allows, and auto-bypassed (pinned) hosts with one-click **Unpin** |
| Report | formatted weekly report viewer (with Raw markdown toggle): show, save, download, (optionally) summarise with the AI assistant |
| Settings | pick the upstream DNS (Cloudflare, Google, Quad9, AdGuard, encrypted DNS-over-TLS) or enter your own; the AI assistant's status |
| Setup | copyable summary cards (DNS IP, PAC URL, Proxy, one-click **Download .cer** CA certificate) plus interactive OS guides (Router, Windows, macOS, iOS, Android) |

Changes made in the dashboard apply immediately (no restart) and are stored in `data\settings.json`; `config.json` stays yours.
Your own lists are four plain text files in **`data\user\`**: `allowlist.txt`, `custom_blocklist.txt`, `rewrites.txt` and
`custom_filters.txt`. Older versions kept them next to the code; they are moved into `data\user\` automatically the first
time anything starts (nothing is ever overwritten - if both copies exist you get a warning and the one in `data\user\` wins;
`netblock install` does the move before it locks the folder). `NETBLOCK_USER_DIR` points them somewhere else. The files may be saved as
UTF-8, UTF-16 (with or without BOM, as PowerShell 5.1 `>` and Notepad's "Unicode" write them), UTF-32 (with BOM) or ANSI.
Health check: `netblock status` (exit code of `python -m netblock.healthcheck`: 0 = healthy).
The old scripts (`setup.ps1`, `run_dns.ps1`, `run_proxy.ps1`) still work; `netblock.ps1` just wraps them. `start_all.ps1` is deprecated: it
now only calls `netblock.ps1 start`. `setup.ps1` needs Python 3.12+, installs the exact versions of `requirements.lock`, and rewrites
`config.defaults.json` only when it is missing (developers: `-RefreshDefaults`). A block-list download that fails during setup is only a warning (the DNS
server retries when it runs; `python -m netblock.lists` itself exits 1 when every download failed). `netblock.ps1 setup`, `start` and `restart` return a real exit code.
If a proxy filter list file cannot be read during an automatic update, the proxy keeps its previous filter engine and tries again after 5 minutes.

### Protecting the Windows PC netblock runs on
Setting DNS on the router covers your other devices; `netblock protect` covers this PC itself, on any Wi-Fi:
* **What it does:** one Windows DNS rule (NRPT, for every name) sends the lookups of all programs to netblock on `127.0.0.1`. The DNS
  settings of your network adapters are not changed.
* **It never costs you the internet.** A small guard checks netblock every two seconds. When netblock stops answering, the guard removes
  the rule within seconds and Windows uses the network's own DNS again (unfiltered); when netblock is back, so is the rule. A VPN that
  sets its own rule for every name wins - the guard then stays out of the way.
* **Any Wi-Fi:** when a network blocks your upstream DNS servers (or answers for them with errors only), or wants you to log in on a web
  page first, netblock asks that network's own DNS server until the upstreams answer again. Blocking stays on meanwhile. Names that belong
  to the network itself (`.lan`, the domain an office network announces, `fritz.box` and other router names) are always asked there.
* **After sleep:** overdue block lists are refreshed soon after waking.
* **Check it:** `netblock status`, the Control Panel and the dashboard's Overview say **This laptop: protected**, or what is missing.
* **Undo it:** `netblock unprotect` (Administrator) removes the rule, the scheduled task and the folder. `netblock.ps1 uninstall` does so too.

Programs with their own built-in DNS (some browsers' "secure DNS", some VPN and game clients) can still avoid netblock.

### Layer 1 - DNS for the home network
Before changing the router, test one device with the service on port 53. Restore the original DNS settings on clients or the router **before** stopping or uninstalling the service.
Router admin -> DHCP / LAN -> **DNS server = this PC's IP** (give the PC a static IP / DHCP reservation).
Verify: `nslookup doubleclick.net <pc-ip>` -> `0.0.0.0`.

**Reliability trade-off - read this.** If this PC is off, DNS stops and the whole network loses internet unless
the router has a second DNS server. Either (a) run it on a device that is always on (a Raspberry Pi works - it is
plain Python), or (b) add a public secondary DNS on the router: internet keeps working when the PC is down,
but devices *may* use the secondary even while it is up, so some ads leak. There is no way around this trade-off.

**DNS cache.** The server keeps up to 50,000 entries and evicts the least recently used answer when full.
Changing upstreams clears the cache. Responses still in flight from the previous provider can complete their original request
but cannot enter the new cache.

**Local names.** Once the router's DNS is replaced by this PC, names such as `printer.lan` only resolve if you forward them to
the router: `"dns": {"local_forward": {"domains": ["lan", "home.arpa"], "server": "192.168.1.1"}}`. Those names, and the private
reverse zones (lookups of 192.168.x.x, 10.x.x.x, 172.16-31.x.x, link-local and `fc00::/7` addresses), then go to that server only -
never to the public upstreams, never blocked. The server refuses a `server` that would loop back to this PC.
**IPv6:** the server listens on IPv4 by default; set `dns.listen6` (for example `"::"`) to answer IPv6 clients too. The default
`dns.allowed_networks` holds only private IPv6 ranges, so devices that use a global (ISP-assigned) IPv6 address are refused until
you add your prefix there; the server logs a warning at start if `listen6` is on and none is listed.

**Which addresses it listens on (`dns.listen`).** The default `"0.0.0.0"` listens on every interface. On Windows the built-in
*Internet Connection Sharing* service (`SharedAccess`, also behind Mobile Hotspot) often holds `0.0.0.0:53` and restarts itself when
stopped; when - and only when - that bind fails with "address in use" and the holder is not another netblock (a python / netblock
process), netblock does **not** give up: it logs which program holds the port and listens on `127.0.0.1` plus this PC's own addresses
that lie inside `dns.allowed_networks` (never a public (globally routable) address even if `allowed_networks` covers it, never link-local, multicast or another
loopback address; a detected address that is skipped for being outside `allowed_networks` or public is logged once) instead. Those addresses are
re-checked every `dns.rebind_seconds` (default 15, allowed 5-3600), so a new Wi-Fi / router / DHCP lease / VPN, or WSL adapters
appearing and vanishing, are followed without editing anything (a vanished address is closed after two checks in a row and bound
afresh when it returns; the log says `listening on X` / `stopped listening on Y`, and `data\run\status.json` shows the current
list). Windows' Mobile Hotspot / ICS adapter (usually `192.168.137.1`) is an ordinary private address, so it gets a listener too and
netblock answers the hotspot's clients instead of the ICS DNS proxy. `"dns": {"follow_addresses": false}` switches the fallback off
(the old behaviour: retry for about a minute, then exit with an error); `"listen": "auto"` skips the wildcard attempt and always
works this way; a concrete address or a list (`"192.168.1.5"`, `["127.0.0.1", "192.168.1.5"]`) is used exactly as written, with no
following. `dns.listen6` still adds an IPv6 address in every mode. **One instance per port:** the server takes two exclusive locks
named after its port - `data\run\dns-<port>.lock` and a machine-wide one in `%ProgramData%\netblock\` (the temp folder on Linux) -
so a second netblock DNS server on the same port is refused - even with different `listen` addresses and even from another data folder (error in the log and on stderr, exit 1,
`status.json` untouched); a test copy on another port (`run_dns.ps1 --port 5353`) starts normally. If the machine-wide lock file
cannot be used (another Windows account created it), netblock logs one warning and goes on with the per-folder lock only.
**Limit:** a device that was told this PC's IP address as its DNS server keeps using that address - after a router or network
change that gives the PC a new IP, such devices need the new one (a DHCP reservation for the PC avoids this).

### Layer 2 - optional page filtering

For this PC use `http://127.0.0.1:8081/proxy.pac` or the regular proxy at `127.0.0.1:8080`. The LAN instructions below apply only after you explicitly bind `pac.host` and `proxy.listen_host` to the appropriate trusted LAN interface in `config.json` and restart. Restrict both ports to approved devices with the host firewall. WireGuard has its own listener and requires separate network review.
* **Automatic proxy config - recommended** (`.\run_proxy.ps1`, PAC served by the DNS process): Wi-Fi settings -> proxy ->
  *Automatic* -> `http://<pc-ip>:8081/proxy.pac` (or advertise it as WPAD / DHCP option 252 on the router). The PAC
  says `PROXY pc:8080; DIRECT`, so **if the proxy or this PC is down the browser silently goes direct instead of losing
  internet** - a manual proxy can't do that. LAN addresses and `proxy.bypass_hosts` never use the proxy.
* **HTTP proxy** (`.\run_proxy.ps1`): Wi-Fi settings -> manual proxy -> PC IP, port `8080`. Browsers and most apps obey it.
* **WireGuard** (`.\run_proxy.ps1 -Wireguard`): prints a VPN profile + QR code; import it in the WireGuard app and
  *all* traffic from that device (apps included) goes through the filter - no per-app proxy settings.
  (Only works while on your home Wi-Fi.)

Only on a device you administer, after reviewing the privacy implications and verifying the CA, open **http://mitm.it** while proxied, or import `data\mitm\mitmproxy-ca-cert.cer`
(Windows: *Trusted Root Certification Authorities*; iOS also needs *Settings -> General -> About -> Certificate Trust
Settings*; Android needs a user CA and many apps ignore user CAs).

**What the proxy honours from the dashboard.** The *allow-list* (a site you allow is neither filtered nor even decrypted - it
is simply tunnelled), the *pause* switch (the dashboard writes `data\pause_until.txt`; the proxy reads it), and a device whose
rule says `"filtering": false` are all respected by layer 2, not just by DNS. The proxy refuses requests to loopback, link-local
and its own addresses (it is not a gateway into this PC), takes policy decisions from the real destination rather than the
client-controlled `Host` header, and only auto-tunnels an app that rejected its certificate after *two different devices*
rejected it. A device only counts once it has completed at least three real handshakes with the proxy's certificate in the last ten
minutes (a forged ClientHello has none), IPv6 privacy addresses inside one /64 are one device, and YouTube / Google search hosts are never
auto-tunnelled while their filtering is on. An automatic pin lasts 14 days and is listed in the proxy's `proxy_stats.json` and by
`netblock unpin --list`; undo one with `netblock unpin <host>`. Homes with a single device can opt in to the old, slower rule (three
rejections over ten minutes from that one device) with `"proxy": {"pin_min_clients": 1}`.
A device named by MAC address only (`"macs"`, no IP) is matched by the proxy too: it reads the DNS server's `data\devices.json`
read-only, so `"filtering": false` for a MAC rule passes that device through layer 2 as well.
**Content-Security-Policy is kept.** The CSS/JavaScript the proxy injects is allowed through the page's own policy by nonce or
by the sha256 hash of exactly those blocks, so the site's XSS protection stays on. A policy that cannot be rewritten is preserved by default. Keep `proxy.strip_csp` off.

**Protect `data\mitm\`** - it holds the CA private key; anyone with it can impersonate websites to devices that
trust the CA. `install_tasks.ps1` restricts the folder to you / Administrators / SYSTEM (and makes the whole of `data\` and `logs\` private
the same way, because `devices.json` holds MAC addresses and host names and the history shows what your devices looked up).

## Per-device rules, whole-service blocking, parental controls
Easiest: the dashboard's **Devices** tab. Power users can also write them in `config.json` (shown read-only in the dashboard). Example, including downtime schedules (`block` = `["all"]` or service ids; windows may cross midnight; `"to": "24:00"` means the end of the day):

(services / categories can also be toggled from the dashboard - saved to `data\settings.json`):
```json
{
  "blocked_services": ["tiktok"],
  "safe_search": false,
  "clients": [
    {"name": "Kids tablet", "ids": ["192.168.1.50", "192.168.1.64/28"],
     "blocked_services": ["roblox", "discord"], "categories_on": ["adult"], "safe_search": true,
     "schedules": [{"days": ["mon","tue","wed","thu","sun"], "from": "21:30", "to": "07:00", "block": ["all"]}]},
    {"name": "My debug PC", "ids": ["192.168.1.9"], "filtering": false}
  ]
}
```
* **22 services** can be blocked wholesale (`netblock/services.py`: YouTube, TikTok, Facebook, Instagram, WhatsApp, X,
  Snapchat, Reddit, Discord, Twitch, Netflix, Roblox, Steam, ...). OS-critical hosts stay protected; your allow-list still wins for the name you list (and its subdomains), but a block on a more specific subdomain still beats an allow on its parent.
* **Adult-content list** (HaGeZi NSFW, ~100 k domains) is loaded but only applied to clients that list `"adult"` in
  `categories_on` (set `"client_only": false` on the category to apply it network-wide).
* **Safe search** (Google / Bing / DuckDuckGo / YouTube-moderate) is enforced in DNS for the clients that ask for it.
* Per client you can also set `"disabled_categories": ["ads"]` or `"filtering": false`. A client is matched by IP/CIDR
  (give the device a DHCP reservation) or by MAC address (`"macs"`, follows the device across DHCP changes - but a MAC is not a security boundary). A client can only *add* to the global rules.

## What gets blocked / what's inside the proxy

| Feature | How |
|---|---|
| Cookie consent pop-ups | CMP scripts sinkholed (DNS) + uBlock/EasyList/AdGuard cookie lists + our CSS + optional automatic rejection (`cosmetic.auto_reject_cookies`, off by default) + scroll-lock removal |
| Distraction control (basic + enhanced) | annoyance lists + curated selectors + heuristics for newsletter / survey / app-install overlays and floating videos |
| Pop-ups, pop-unders, "click anywhere" overlays | `popupguard.py` is injected first in every page and iframe: `window.open()` / script-made link clicks / form posts are blocked unless they follow a real click on a control (link, button, small clickable thing) - not the page background, the video or a transparent layer; transparent full-page links, and empty transparent cross-site cover links over at least 15% of the page (the "click anywhere on the video" trick), are neutralised on the first click; sign-in / payment pop-ups of well-known providers keep working; a script that redirects this tab to another site right after a click on the page background / video / a transparent layer is cancelled (Navigation API: Chrome / Edge), and pop-ups opened through script-made about:blank iframes are caught too *(browser-side, so it needs the proxy + CA)* |
| AI search summaries | Google searches rewritten to the Web view (`udm=14`) + selectors for Google / Bing / DuckDuckGo / Brave (best-effort) |
| Additional tracking / social tracking | DNS lists (HaGeZi Pro++, EasyPrivacy, ...) + URL rules (`facebook.com/tr` ...) + share/like widgets hidden |
| Push notifications | push-service domains sinkholed + `Notification` / `PushManager` answer "denied" (chat/mail sites allow-listed) |
| Malware / phishing | HaGeZi threat-intel list (1.1 M domains) + uBlock badware list |
| YouTube (web) | ad data stripped from the page's inline data and from the `/youtubei/v1` API responses (POST calls included) *(best effort - YouTube changes it often; not the mobile/TV apps)* |
| Generic element hiding | the engine returns `##.ad-banner`-style rules for the classes/ids actually on each page |

## Detection & events
Defensive checks that run inside the DNS server (config section `detection`; each is `"block"`, `"log"` or `"off"`, case-insensitive;
an unknown value falls back to the documented default - a typo never silently switches a protection off):

| Check | Default | What it catches |
|---|---|---|
| `lookalike` | block | IDN (`xn--`) names that look like a well-known brand on someone else's domain (a Cyrillic "р" in paypal) |
| `mixed_script` | log | letters of several scripts inside one label (Latin + Cyrillic ...). Japanese / Chinese / Korean names, also mixed with Latin (`tmall天猫`, `ラーメン`), are normal and not flagged |
| `cname_cloak` | log | a name whose CNAME chain ends at a blocked ad / tracker / threat domain on **another** registrable domain. `log` by default because e-mail click-tracking and marketing vanity domains legitimately CNAME into tracker-listed hosts; set `"block"` to enforce it |
| `dga` | log | algorithmically generated looking names (judged only for names that resolve) |
| `tunnel` | log | DNS-tunnelling / exfiltration: many unique *encoded-looking* (hex / base32 / digit-mixed) sub-domains, one very long such label, or a burst of TXT / NULL queries per device and domain. It also sees NXDOMAIN / NODATA answers (exfiltration queries often fail), whereas the CNAME-cloak and DGA checks only judge names that *resolve*. Readable names never count; shared hosting such as `github.io` is judged per tenant |
| `typosquat` | off | one-letter-off brand names (false-positive prone) |

* An allow-list entry or a temporary "site is broken" allow always wins over a detection.
* **Events** (`data/events.jsonl`, `events` section): threats, DoH-bypass attempts, newly-registered-domain hits, detections and
  new devices. Ordinary ad / tracker blocks are only counted. Events are written by a worker thread - they can never slow DNS down.
  Severities: brand look-alike / DNS-tunnel *blocks* / malware are **high**; a script mix or a *logged* tunnel / DGA / typosquat is
  **medium**; DoH bypass, CNAME cloaking and NRD hits are **low**; new devices are **info**. Weak signals (look-alike, script mix,
  typosquat) raise at most one event per device and name per 10 minutes; a burst of new devices raises at most 20 events plus one
  summary. Retention (`events.keep_days`) is enforced while the server runs, not only at start.
* **Privacy mode** (`events.store_domains: false`) hashes names in new security events, removes hostnames from event details
  and omits the top-domain table from new weekly reports. Matching events still group by a salted hash. Keep `events.jsonl.salt`
  private. This setting leaves existing files, the in-memory query log, device inventory and diagnostic logging separate.
  Periodic DNS statistics in the log contain aggregate counts only. Verbose logs can include requested domains and addresses.
* **Devices**: the neighbour table (ARP / NDP, no scanning) and the DNS clients are kept in `data/devices.json` (devices unseen for 180
  days are forgotten); a rule with `"macs": ["aa:bb:..."]` follows the device when DHCP gives it a new address. An address belongs to one
  device at a time (the previous owner loses it), a dual-stack device keeps one identity, and sources that were only ever *refused*
  never become devices. The first scan on a new install is a silent baseline.
  **A MAC rule is not a security boundary**: anyone on the LAN can spoof a MAC, and phones with a "private" / randomised Wi-Fi address
  show a different MAC per network (some rotate it). For a device that must not escape use a DHCP reservation plus an IP rule.
  Reverse-DNS names go through this PC's resolver and may use LLMNR / NetBIOS on Windows; PTR queries for LAN addresses reach the public
  upstream unless `dns.local_forward` points at the router.
* **Newly registered domains**: category `nrd` (off, client-only): enable it, then `"categories_on": ["nrd"]` on a device. The list file
  name follows HaGeZi's scheme and was not verified live when it was added.
* **Popularity guard** (`safety.popular_url`, off): domains of a top-sites ranking are refused as list entries unless
  `popular_min_lists` independent lists agree - a poisoned list cannot block your bank, `doubleclick.net` stays blocked. Built-in
  entries, your own blocks, client-only categories (adult, nrd) and `doh_bypass` are exempt: a ranking must not be able to
  switch off the DoH-bypass or adult lists.
* **Why is this blocked?** `Matcher.explain(name)` names the list, line and rule (or the allow rule / safety rule / device policy that
  overrides it); its detection verdict is computed by the same function as the resolver's, so the two cannot disagree.
* **Reports** are opt-in. With `report.weekly` enabled, a Markdown report is written to `data/reports/` when the newest one is a week old, the server has been up for an hour
  (or two days of history exist) and old ones are pruned (`report.keep`, `report.keep_days`). The summary and the per-category counters
  cover the whole period (the history stores counters only - no domains, no addresses); the top-domain and per-device tables come
  from the running server and the report says so (with the uptime).

## Optional AI assistant
**Off by default and advisory only.** With `ai.enabled` left at `false` no AI button is shown, no network call is made and
`netblock status` does not even look at the settings. When you turn it on it offers three helpers - each returns a *proposal* you
review; nothing is ever saved, allowed or blocked by the assistant itself:

| Helper | Where | What it does |
|---|---|---|
| Why does this site break? | Explain dialog (Overview / Security -> *Why?*) | looks at the domains blocked recently for that device and suggests which ones the site probably needs; *Allow selected for 15 min* then uses the normal "site is broken" path, including its confirmation for security blocks |
| Describe a rule in words | Devices tab, `netblock ai rule "..."` | "block tiktok for Kids tablet after 9pm until 7am" becomes a device rule. Common sentences are parsed **on this PC without any model**; a model is only asked when they cannot be |
| Summarize the report | Report tab, `netblock ai summarize` | at most 8 plain bullets; without a model you get an extractive summary |

**Turn it on** (local model, recommended - needs [Ollama](https://ollama.com) running on this PC; nothing leaves your machine):
```json
{ "ai": { "enabled": true } }
```
`ai.model` defaults to `llama3.2` for Ollama; restart netblock after editing `config.json`. `netblock ai status` shows what is active.

**A remote service** (any OpenAI-compatible endpoint) needs three explicit steps, because it receives the domain names your devices
visit: `"allow_remote": true`, an `https://` `base_url`, and the key in the **`NETBLOCK_AI_KEY` environment variable or the `.env`
file next to `config.json` - never in `config.json`** (a key found there is ignored with a warning). The dashboard asks you to confirm
before each page session's first remote request and the server refuses a remote request that does not carry that confirmation; the
CLI needs `--confirm-remote`. In privacy mode (`events.store_domains: false` in the config) the dashboard refuses all three remote calls (explain, rule and summarize), and
`netblock ai ...` with a remote endpoint exits with code 5 without sending anything.
```json
{ "ai": { "enabled": true, "provider": "openai-compat", "base_url": "https://api.example.com/v1",
          "model": "your-model", "allow_remote": true } }
```

**What is sent to the model** (a remote service gets exactly this; a local one only your own PC):

| Helper | Sent | Never sent |
|---|---|---|
| Why does this break | the site name and the *currently blocked* domain names you picked (at most 40; the server re-checks every one against the block lists - the page cannot make it send anything else) | IP / MAC addresses, device names, anything unblocked |
| Rule in words | your sentence with device names / addresses replaced by `Device-1`, `Device-2` ..., the service catalogue | the real device names, IPs, MACs (they stay in a local map used to translate the answer back) |
| Summarize | the report text, masked the same way | the raw logs |

Limits, honestly: domain names are sent as they are - they are what gets analysed, and they reveal browsing. The `Device-N`
aliases hide identifiers from the service, not the *structure* ("device 2 visited X at night"). Prompts, replies and the key are never
logged. Local Ollama traffic bypasses any system proxy.

**Why a bad answer cannot hurt:** every piece of data is fenced as untrusted `<data>` under a fixed charter, hostile text (markup, URLs,
"ignore previous instructions") is stripped before it reaches the model, and the answer is validated structurally - a suggested domain
that was not in the input is dropped (so is anything on a malware list, a security block, or a protected OS name), a rule for an
unknown device or service is dropped, and the final rule must pass the same validation as a rule you type. A model can make a proposal
worse, never unsafe; you still read it before clicking *Save rule* / *Allow*. Requests are limited to 10 a minute, one at a time, with
a hard ceiling of `ai.timeout` + 5 seconds (35 by default), and a failing model shows an error instead of a guess. `netblock status` warns if AI is on but its endpoint
cannot be reached (a TCP connect only).

## What was borrowed from AdAway, AdGuard Home and Shadowrocket-ADBlock-Rules-Forever
The features below were re-implemented from documented behavior. Lists are downloaded at runtime
(check each list's own licence if you redistribute).

| From | Adopted |
|---|---|
| **AdAway** | its curated `hosts.txt` as a source; the rule that only `0.0.0.0`/`127.0.0.1` hosts lines are blocks (other IPs are redirects - ignored); ETag conditional updates; the "suspicious host -> allow it" workflow (dashboard) |
| **AdGuard Home** | client access control (private networks only), per-client rate limit, 10 s TTL on blocked answers (allow-list changes apply fast), optimistic cache (serve stale, refresh in background), parallel upstreams + DNS-over-TLS, DNS rewrites, `@@` exception rules, block modes, query log + stats dashboard, list size cap + change detection |
| **Shadowrocket rules** | only its `Reject` domain rules (`sr_ad_only.conf`). *Measured:* 99.7 % already covered by the other lists - 285 new regional/app-ad domains. Its Proxy / Direct routing rules, URL-rewrite and MITM sections are **ignored on purpose** (routing / redirect semantics) |
| beyond all three | page-level filtering with a real engine, cookie / annoyance / AI-summary handling, fail-open PAC delivery, pinned-app auto-bypass, true TLS passthrough, shrink guard + threat-tier allow rules, malware list + adult list in one tool |
| not adopted | AdGuard's 296-service catalogue (we ship 22 curated ones), DHCP server, Safe-Browsing hash lookups (our threat list covers it), Shadowrocket's China routing rules |

## Safety design (why a bad list can't hurt you)
* **Lists can only cause blocking.** No list can make us answer with an address of its choosing; hosts lines mapping to other IPs are dropped.
* **Hardened downloads** (`fetch.py`): HTTPS only (and no http redirects), 64 MB cap, HTML-instead-of-list detection, minimum entry count, **shrink guard** (an update that loses >50 % of its entries is rejected; it applies once the previous copy had 100 entries or more, and a rejected list is **never accepted automatically** - the manifest records `rejected_count` / `rejected_reason` / `rejected_at`, and after 3 rejections in a row the healthcheck and the dashboard show a warning instead of letting the list freeze silently), a whole-transfer deadline (`safety.download_timeout_s`, default 120 s, minimum 10), a body shorter than the server's `Content-Length` is rejected as an incomplete download, SHA-256 manifest in `data\manifest.json`. A bad download keeps the previous good copy.
* **Protected names** (`safety.py`): OS update / connectivity / certificate-revocation / time hosts and the list servers can never be blocked; apex domains like `google.com`, `amazonaws.com`, `blogspot.com` and big country registries like `co.uk` are refused as block entries (their *subdomains* such as `ads.google.com` remain blockable).
* **Exceptions can't unblock threats.** `@@` rules found in downloaded ads / tracker lists never override the malware, adult, DoH-bypass or newly-registered-domain categories or your own blocks; only *your* `allowlist.txt` can. An allow on a parent domain does not lift a block on a more specific subdomain (allowing `example.com` leaves `ads.example.com` blocked - allow that name too).
* **Proxy never decrypts** hosts in `proxy.bypass_hosts` (real TLS passthrough) nor apps that reject our CA - those are detected (two different devices that *do* trust the CA rejected our certificate, see above) and tunnelled untouched for 14 days.
* **Engine limits:** `$removeparam`, `$csp` and HTML filtering are not supported. Scriptlets (`##+js`) are **off**: the engine's
  injected script is ignored unless you set `filters.allow_scriptlets` (and the shipped Brave resources file has only redirect
  resources, no scriptlet library, so nothing would run today anyway). Cosmetic output is CSS only.
* **DNS server is not an open resolver:** only RFC1918 / loopback / link-local clients are answered; per-client rate limit. The client check comes
  before any parsing: a UDP source outside `dns.allowed_networks` gets no reply at all, a TCP one is closed before it takes a connection slot. TCP connections get
  5 s per read / 10 s in total, at most 8 per client and 64 in all. UDP replies larger than the client's EDNS size (clamped to 512..1232 bytes) are sent
  truncated (TC=1) and the client retries over TCP. A query that cannot be parsed or has an overlong name gets FORMERR / SERVFAIL (or no answer), with a rate-limited log line.
  One client can have at most 32 lookups waiting for the upstream (its surplus gets SERVFAIL, everybody else is unaffected), and background refreshes of stale
  cache entries run on their own small pool. An upstream reply is only accepted if it echoes the question that was asked. On Windows a second
  instance on the same port fails with a clear error instead of silently sharing it. The PAC server cuts a request whose headers take longer than 10 s and allows
  4 connections per client address and 32 in all.
* **The proxy only touches page loads:** XHTML pages and requests that are not browser navigations (no `Accept: text/html` and no `Sec-Fetch-Dest`) are left unmodified.
  The host lists (`proxy.bypass_hosts`, `cosmetic.skip_hosts`, `popup_allow_hosts`, `push_allow_hosts`) share one reader: `bank.com`, `.bank.com`, `*.bank.com` and
  `bank.com:443` mean the same suffix match, upper case is lowered and non-ASCII names become punycode. An entry that is not a plain host name (not text, empty, an IPv6 literal,
  with `_` or spaces) is skipped and reported as an error by `netblock config check`. The snippet the proxy injects goes in front of the page's own scripts and stylesheets
  (a `<meta charset>` that comes before them stays first).
* **Dashboard:** loopback only by default (a LAN bind is refused unless a token is set - `NETBLOCK_DASHBOARD_TOKEN` in the environment or in a
  `.env` file beats `dashboard.token`), Host-header + custom-header checks done on the parsed request path (an absolute-form
  request target cannot skip them), strict CSP, UI never uses `innerHTML` (domain names in the log are attacker-influenced).
  To reach it from another device: set `"dashboard": {"host": "0.0.0.0", "token": "..."}` (or the environment variable); a token is
  still required. The Host header must name this machine: when `dashboard.host` is not loopback its own LAN addresses and host names
  (with the port) are accepted automatically, and `dashboard.allowed_hosts` (a list, default `[]`) adds more names (`["nas.home"]`).
  The token travels in a header over plain HTTP, so do this only on a LAN you trust. A token must be at least 16 characters when the dashboard is
  bound to a non-loopback address (the dashboard then does not start; on loopback it only logs a warning), and 10 wrong tokens in a minute from one
  address are answered with 429. **On loopback there is no token by default**, so any program or account on this PC can use the API - set a token if
  that matters (see SECURITY.md). Allowing a name that is blocked as a security risk (or that has such a block below it, or that the look-alike / DGA /
  typosquat detectors flag right now) needs `confirm: true` in `/api/allow` as well (`/api/unallow` does not); a confirmed permanent allow is recorded as a
  `broken_site` event, and switching the threats category off or pausing filtering is recorded as a `schedule_bypass` event. The page stops polling after a 401 / 429; `/api/safe_search` needs a real `true` / `false` and `/api/pause` refuses a bad duration.
* **Your own files are written atomically** (temp file + rename, under a cross-process lock) and a failed read never turns into an
  overwrite; a cached list file is only ever pruned under strict rules (never offline, at most three, never a fresh non-empty one).

## Running unattended
* **Windows boot tasks** - `netblock install` (Administrator) opens the firewall for your local subnet and registers two scheduled
  tasks that start at boot and restart on failure. By default they run **as you** with a limited token (task logon type S4U:
  no password stored, no need to be logged on), and the installer locks the project folder so that only Administrators can
  change the code: you may write `data\` and `logs\` only, so a bug in the server cannot rewrite its own code or plant files next to it. The
  account needs the *Log on as a batch job* right (Administrators have it) - reboot once and run `netblock status` to confirm. If the
  tasks refuse to start, `install_tasks.ps1 -RunAsSystem` is the old behaviour (keep the folder lock!). `-WhatIf` shows what would
  change, `-Remove` undoes the tasks, the lock and the sleep setting. The installer runs no Python elevated (the legacy-file move is plain
  PowerShell). `data\` and `logs\` are private to you / Administrators / SYSTEM, and `config.json` (and `.env`) are **read-only** for
  the service - a compromised server cannot rewrite its own configuration; edit them from an elevated editor, or install with
  `-ConfigWritable` to trade that protection for convenience. If `NETBLOCK_HOME` is set the tasks are registered with it.
  The scripts and tasks pass the server's real exit code on (1 if the wrapped script never ran or threw), so Task Scheduler's restart-on-failure works. **Upgrading from an older
  version: an existing install keeps its old task action (which always exited 0) until you run `netblock install` / `install_tasks.ps1` again as Administrator.**
  The proxy runs with `flow_detail=0`, so its console log (`data\run\proxy.out.log` when started by `netblock start` without boot tasks) does not get one line per URL you visit.
* **Opt-in helpers** (nothing below happens unless you pass the switch; each prints exactly what it will change and supports `-WhatIf`):
  `setup_firewall.ps1 -SetNetworkPrivate` switches the Public network you are connected to over to Private after asking (the firewall
  rules only apply to Private networks - do not use it on a cafe or guest network); `-IncludeDomain` adds Domain networks;
  `install_tasks.ps1 -PreventSleep` stops this PC from sleeping or hibernating **on AC power** (it records the old values; `-RestoreSleep`
  or `-Remove` puts them back; a laptop's lid action is a separate setting). `netblock doctor` tells you when either is needed.
* **Docker / Raspberry Pi** - `docker compose up -d` (DNS) and `docker compose --profile proxy up -d` (+ proxy); use
  `network_mode: host` on Linux so per-device rules see real client addresses. The image runs as a non-root user from `requirements.lock`;
  everything the service writes, including your allow / block lists, is in the `netblock-data` volume that both containers share.
  Container logs (`docker logs`) are rotated: at most 3 files of 10 MB per service. The image is built on Python 3.15. CI builds the image and checks imports as its non-root user with networking disabled.
  Details and caveats are in the header of `docker-compose.yml`. Docker Desktop on Windows/macOS has no real host networking - use the native install there.
* See `SECURITY.md` for the trust model of the TLS-intercepting proxy and a hardening checklist.

## Customising
* `config.json` holds **only your overrides** (default `{}`), deep-merged over the built-in defaults. Full reference: `config.defaults.json`. Note: *a list you put in config.json replaces the default list* (e.g. setting `dns.upstream` replaces both upstreams).
* In `data\user\`: `allowlist.txt` - never block, also not by the proxy (use when something breaks; dashboard *Allow* writes here). It covers the name and its subdomains, but an allow on a parent domain does not lift a block on a more specific subdomain: allow that name as well. `custom_blocklist.txt` - your own blocks (`||x^` / hosts / plain domains; `@@||x^` = allow). `custom_filters.txt` - full Adblock-syntax rules for the proxy engine. `rewrites.txt` - local DNS names (`nas.home 192.168.1.10`).
* Environment: `NETBLOCK_HOME` (where `config.json`, `data\`, `logs\` and `.env` live), `NETBLOCK_USER_DIR` (the four text files), `NETBLOCK_DASHBOARD_TOKEN` (the dashboard token; also readable from a `KEY=VALUE` line in `.env` - keep that file private), `NETBLOCK_CONFIG` / `NETBLOCK_SETTINGS` (other config / settings files), `NETBLOCK_STATUS_FILE` (where the server writes `status.json`, default `data\run\status.json`: pid, start time and whether DNS and the dashboard are up, with the error if not).
* Unknown keys in `config.json` are reported once in the log, and `netblock config check` lists every problem it can find. At start only a config that cannot work at all is fatal (exit code 2, one line on stderr and in `logs\dns.log`); a bad single upstream is dropped with a log line.
* **Add your bank / work sites to `proxy.bypass_hosts`.**
* DNS-over-TLS upstream example: `"dns": {"upstream": ["tls://9.9.9.9", "tls://8.8.8.8"]}`. Note: some ISPs or corporate middleboxes intercept port 853 with a self-signed certificate; netblock verifies the upstream TLS certificate and refuses intercepted connections (try another DoT provider or plain UDP/TCP if your network intercepts 853).

## Honest limitations
* **"Everything" is not achievable.** Ads served from the same host as the content (YouTube/Twitch video, Spotify, in-app ads, server-side-stitched streams) can only be fought per-site; the YouTube handling is best-effort.
* **Bypass paths:** programs on this PC with built-in DNS are not covered by `netblock protect` either; devices with their own DNS-over-HTTPS / Android Private DNS skip layer 1 (DoH hosts and the Firefox canary are blocked; turn Private DNS off on phones). For hard enforcement block outbound 53/853/443-to-DoH from everything except this PC on your *router firewall*.
* **Cert-pinned apps** (banking, Apple/Microsoft, many mobile apps) can't be filtered; they're auto-tunnelled once two devices have
  proved it (a one-device home never auto-pins by default - add the host to `proxy.bypass_hosts` or set `proxy.pin_min_clients` to 1).
* **Identity is by address.** Per-device rules match an IP/CIDR or a MAC; both can be spoofed or randomised by the device, and DNS only sees
  what a device asks for - a child who changes the DNS setting or uses mobile data is outside every rule here.
* **Router DNS relay.** If your router forwards DNS (every query reaches this PC from the router's address), per-device rules, the device
  inventory and the tunnel detector cannot tell devices apart. netblock warns once when more than 80 % of the last 500 queries come from
  the default gateway - use the router's DHCP "DNS server" option instead of a relay.
* **The proxy decrypts HTTPS for devices that opt in.** It keeps each page's Content-Security-Policy and adds only hashes of its own injected blocks; The optional `proxy.strip_csp` fallback is off by default. Cosmetic selectors for AI boxes / pop-ups drift as sites change.
* **The pop-up guard is a heuristic, not an extension.** What it covers: `window.open()`, script link clicks and form posts into new windows (also from `about:blank` iframes / objects a script makes itself, the first time the script touches `contentWindow` / `contentDocument`), and - in Chrome / Edge only, via the Navigation API - script redirects of the tab (`location.href = ...`, `assign`, `replace`, `form.submit()`, `a.click()`, `top.location` from an iframe) to another site, but by default only when they follow a click on the page background, the video or a transparent layer (a click on a link, button, form field or small clickable element counts as a real control; a big `cursor:pointer` card does not). Empty, unlabelled (no aria-label / aria-labelledby / title) transparent cross-site cover links over at least 15% of the page (the "click anywhere on the video" trick, usually the site's own markup) are swallowed and hidden on the first click. A redirect with no click at all (single sign-on, redirect pages) and a redirect after a click on a real control are allowed. `popup_strict: true` also cancels redirects without a recent control click and cross-site script link clicks - and, as a side effect, a redirect after a click inside a cross-origin iframe (a payment widget doing `top.location`): list such sites in `popup_allow_hosts`. What it does not cover: Firefox / Safari (no Navigation API: redirects are not stopped there), a script that waits longer than 4 s after the click, `window[0]` / `window.frames[i]` access, `<meta http-equiv=refresh>` (only where the same navigation event fires), `srcdoc` iframes whose own script runs before the page touches them, and redirects started inside cross-origin ad iframes. A cancelled `navigation.navigate()` rejects with AbortError for code that awaits it. A site whose own button opens an ad window is allowed in the default mode; `cosmetic.popup_strict: true` blocks every script-opened cross-site window (may break odd sign-ins), `cosmetic.popup_allow_hosts: ["site.example"]` switches it off for one site, `cosmetic.popup_guard: false` switches it off. The stand-in window a blocked `window.open()` returns reports `closed` after 15 s, and a script-made ctrl / shift / meta click on a cross-site link counts as a new-window click. A page that blocked something gets a `data-netblock-popups` attribute on `<html>` and a console line `[netblock] blocked ...`. Separately the proxy refuses a top-level page load the user did not type (`Sec-Fetch-Site` not `none`) whose URL query carries pop-traffic markers: `adsterra_clid` / `adsterra_placement_id` style parameters, a `utm_source` naming a pop network (Adsterra, PropellerAds, ClickAdu, ExoClick, ...), or `popunder` in a `utm_*` value (`netblock/adclick.py`; it shows the usual 'Blocked by netblock' page, the dashboard allow-list for the site overrides it). It cannot catch ad URLs without such markers.
* Blocking cookie-consent scripts occasionally makes a site behave as "no consent given" - allow-list the CMP domain.

## Day-2 operations (what happens when ...)
| Situation | What happens | What to do |
|---|---|---|
| **The PC reboots** | the boot tasks start the DNS server first; it answers at once with the built-in rules and loads the cached lists a few seconds later, then refreshes them in the background. With no network yet (or on a fresh install) it filters with the built-ins only and **retries the downloads after 1, 2, 5, 15 and 30 minutes, then every 60 minutes, until the first one succeeds**; after that `dns.update_hours` applies. The dashboard's `/api/stats` carries a `warnings` list (for example "lists offline") while that lasts | nothing; `netblock status` shows the state. `netblock update` forces a download once the network is up |
| **The PC sleeps / is switched off** | every device that uses it as its only DNS server loses name resolution until it wakes | keep it awake (`install_tasks.ps1 -PreventSleep`), run netblock on an always-on device (Raspberry Pi / Docker), or give the router a second, public DNS server (some ads then leak) |
| **The network is classed Public** | the firewall rules do not apply, other devices cannot reach DNS / the proxy - the whole LAN loses DNS | `netblock doctor` warns; `setup_firewall.ps1 -SetNetworkPrivate` (home networks only) |
| **Port 53 is busy** (Internet Connection Sharing / Mobile Hotspot, Hyper-V / WSL, Docker, another DNS server) | with the default `dns.listen` an "address in use" on `0.0.0.0:53` (typically Internet Connection Sharing) is not fatal: the server names the holder in the log and listens on this PC's own addresses instead (see *Which addresses it listens on*). Any other bind problem, or a busy port on a fixed `listen` address, is retried for about 60 seconds with back-off, naming the program that holds the port (netstat / tasklist on Windows, `ss` on Linux). If it still cannot bind it writes the error to `data\run\status.json` (`NETBLOCK_STATUS_FILE` moves it) and **exits 1**, so the boot task's restart policy takes over (a minute later) instead of the server hanging half-started | `netblock doctor` shows the owner and what to do about it (ICS: `Stop-Service SharedAccess`; WSL: `wsl --shutdown`; Docker: stop the container publishing 53) |
| **Both upstream resolvers are down** (or this network blocks them) | netblock asks the current network's own DNS server until an upstream answers again (Windows; checked every 15 s, blocking stays on). With no such server, answers come from the cache (stale answers are served for up to `dns.stale_seconds` with a 10 s TTL); everything else fails with SERVFAIL once the 6.5 s parallel window ends. One lost UDP packet is not a failure: queries are repeated after 0.7 s on the same socket and once more on a fresh socket after 0.8 s | check the upstream list on the dashboard's Settings tab; use another resolver or DNS-over-TLS |
| **A blocklist is poisoned or shrinks** | the shrink guard rejects an update that lost more than half its entries (from 100 previous entries up) and keeps the previous copy - **a rejected list is never accepted automatically**; after 3 rejections in a row the healthcheck and the dashboard show a warning; protected names (OS updates, certificate checks, big apex domains) can never be blocked; popular domains can additionally be guarded (`safety.popular_url`) | allow the wrongly blocked name (dashboard *Allow*, or *Site is broken* for 15 minutes); `netblock explain <domain>` shows which list is responsible; a list that was *genuinely* restructured stays on its previous copy until you remove its entry from `data\manifest.json` (stop netblock first) - there is deliberately no automatic accept |
| **The disk is full / `logs\` is not writable** | list, history and settings writes fail and the dashboard answers 500 on writes; DNS keeps answering. An unwritable `logs\` falls back to console logging instead of crashing the server | free space; `netblock status` warns when `data\` or `logs\` is not writable or less than 200 MB is free |
| **The dashboard port is in use** | the dashboard does not start (the DNS server keeps running); the reason is in `data\run\status.json` (`dashboard.ok` / `dashboard.error`) and the DNS log, and `netblock status` warns that the dashboard is configured but not listening | change `dashboard.port`, or stop the program that holds it |
| **`config.json` has a typo** | a JSON syntax error stops the start with one line naming the file and position. A config that cannot work at all (bad or clashing ports, bad `allowed_networks`, `upstream_mode`, `block_mode` or `local_forward`) exits with code 2 and one line on stderr and in `logs\dns.log`. A single bad upstream entry (`1.1.1.1:abc`, empty) is dropped and logged - if none are left the defaults are used. A corrupt `settings.json` is ignored with a warning and kept as `settings.json.corrupt`. `netblock status` exits 2 on a bad config | run `netblock config check` after every edit |
| **Your router relays DNS** | every query reaches this PC from the router's address, so per-device rules, the device inventory and the tunnel detector cannot tell devices apart. When more than 80 % of the last 500 queries (at least 200) come from the default gateway, a one-time warning says so (in the log and in `/api/stats` `warnings`) | hand out this PC as the DHCP "DNS server" instead of relaying through the router |
| **The proxy address changes** (DHCP, or the PC booted before Wi-Fi) | the PAC file is built per request (cached 30 s) from the current LAN address. A browser on this PC always gets `127.0.0.1`, so a new address does not matter to it. Other devices get **503 plain text** while the LAN address is unknown, and go direct | reserve this PC's address in the router |
| **The PC connects to a new Wi-Fi / gets a new IP** | the DNS listener detects the change within `dns.rebind_seconds` (default 15 s) and starts listening on the new address automatically (see *Which addresses it listens on*). Devices pointing at the **old** IP lose DNS until they are updated | give the PC a DHCP reservation so its IP never changes; or check `data\run\status.json` → `dns.listen` for the current addresses and update your router's DHCP DNS option; `netblock status` shows the live list |

## Tests and the dev gate

First contribution? [Run the focused checks](CONTRIBUTING.md#start-with-a-small-change) for built-in DNS lists or default settings without starting any service. For a reproducible problem, [open an issue](https://github.com/Kswami3/netblock/issues/new) with synthetic data. Please use [private reporting](SECURITY.md#reporting) for security concerns.

Use a clean environment. [Test isolation](tests/_isolate.py) assigns temporary directories when `NETBLOCK_HOME` and `NETBLOCK_USER_DIR` are unset. Existing overrides can point to live data. Keep production settings out of the test shell. Python 3.12+ is required.

```powershell
$env:NETBLOCK_ONLINE = '0'                                         # skip live upstream DNS tests
scripts\check.ps1                                                    # the whole gate: lint (ruff: syntax errors + pyflakes), the unit tests (offline), pip-audit on requirements.lock
.\.venv\Scripts\python.exe -m unittest discover -s tests -v          # full offline unit test suite: parsing, safety, downloads, DNS, clients, services, PAC, dashboard, proxy, TLS policy, config, CLI, GUI, install scripts
.\.venv\Scripts\python.exe tests\browser_check.py                    # headless Chrome: heuristics hide popups, keep nav/content
.\.venv\Scripts\python.exe tests\browser_popups.py [--strict]        # optional (needs playwright + Chrome/Edge): local-only real-browser matrix for the pop-up guard
```
The full dependency audit needs internet access. The offline unit tests can open temporary local listeners and need no downloaded blocklists.
The dependency audit requires network access. CI requires lint, the offline suite and `pip-audit --strict` with no exclusions. A missing tool or an unavailable audit service fails CI. Local-only `NETBLOCK_SKIP_AUDIT=1` skips the audit when disconnected and gives an incomplete check. See [dependency review](SECURITY.md#dependency-review) for upstream limitations.

### Built-in DNS list checks

On pull requests and pushes to `main`, [NetBlock Validator 0.2.0](https://github.com/Kswami3/netblock-validator/releases/tag/v0.2.0) checks the four
categories in [builtin.py](netblock/builtin.py) together. CI compares the proposed domains with the pull request base or
the commit before the push. Reports distinguish new, existing and resolved duplicate copies. Strict mode still rejects warnings in either list. The check also fails if the list shrinks
by more than 10% or loses more than 10% of the previous domains, even if new entries replace them.
This check uses committed data only. It leaves downloaded lists, user settings and the running DNS service untouched.

## Layout
```
Launch-Netblock.cmd          turnkey Windows launcher (auto-runs setup.ps1 on first launch, then opens the Control Panel)
setup.ps1 / setup.sh         one-command environment, dependency, and block-list setup (Windows / Linux / macOS)
netblock.cmd / netblock.ps1  the one control script (menu, gui, start, stop, status, install, protect ...)
install_guard.ps1            installs / removes the laptop guard (`netblock protect` / `unprotect`)
guard/netblock-guard.ps1     the guard itself: DNS rule on while netblock answers, off when it does not (runs from Program Files)
netblock/dns_server.py   DNS server: ACL, rate limit, cache, upstreams (UDP/TCP/DoT), rewrites, block modes
netblock/lists.py        list parsing (hosts / domain / ||abp^ / Shadowrocket), Matcher + allow tiers
netblock/safety.py       protected names, apex / public-suffix guard
netblock/fetch.py        hardened downloader + manifest
netblock/engine.py       adblock-rust wrapper (network + cosmetic rules) for the proxy
netblock/proxy_addon.py  mitmproxy add-on: blocking, cosmetics, YouTube, TLS bypass / auto-pin
netblock/cosmetic.py     our CSS selectors + injected JavaScript
netblock/popupguard.py   pop-up / pop-under / click-overlay guard injected first in every page
netblock/adclick.py       recognises pop-under / direct-link ad landing URLs (utm_source=adsterra ...) for the proxy
netblock/youtube.py      ad-data pruning for YouTube web JSON
netblock/netdns.py       the current network's own DNS servers + when to fall back to them
netblock/schedule.py     when the next list update is due (by wall clock, so sleep does not delay it)
netblock/selfcheck.py    "is this laptop protected?" for the dashboard, Control Panel and `netblock status`
netblock/admin.py        everything the dashboard can change (devices, upstream, lists, rules) - validated
netblock/history.py      daily totals that survive restarts (counters only)
netblock/ui.py           dashboard page (DOM calls + textContent only)
netblock/services.py     blocked-services catalogue, per-client policies, safe search
netblock/pac.py          fail-open PAC server (proxy auto-config)
netblock/dashboard.py    local web UI;  netblock/querylog.py  in-memory stats;  netblock/healthcheck.py
netblock/config.py       defaults, config.json loading + validate_config(), NETBLOCK_HOME / data\user paths, user-file migration
netblock/fsutil.py       atomic file writes, cross-process file lock (allow/block lists, fetch manifest)
netblock/proxy_state.py  what the proxy honours from the dashboard: allow-list, pause file, per-device policy
netblock/ai.py           optional, advisory AI assistant (off by default): breakage hints, rule from a sentence, report summary
netblock/cli.py          the `netblock` command (doctor, status, info, update, config check, unpin, run, events, devices, report, explain, allow, ai, ...)
netblock/detect.py       look-alike / script-mix / DGA / DNS-tunnel heuristics        netblock/events.py   security-event store + severities
netblock/devices.py      passive device inventory (ARP / NDP, MAC-keyed)               netblock/report.py   markdown report builder
netblock/tempallow.py    temporary "site is broken" allows shared by DNS, proxy and dashboard
netblock/__init__.py     __version__ (pyproject reads it)
netblock_gui.py              desktop Control Panel (Welcome setup, Start/Stop/Restart/Pause, live stats, system tray, Activity/Device setup/Tools/Help tabs)
build_gui.ps1 / netblock_gui.spec   builds dist\netblock.exe (standalone Windows Control Panel) via PyInstaller
Dockerfile, docker-compose.yml, pyproject.toml, requirements.lock, scripts/check.*, .github/   packaging, CI, dev gate
SECURITY.md, THIRD-PARTY-NOTICES.md, LICENSE, .gitattributes                                    trust model, dependency / list licences, line endings
```
