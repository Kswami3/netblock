# Security policy

netblock is a home-network ad blocker. It runs a DNS server, a web dashboard, a PAC file server and (optionally)
an HTTPS-intercepting proxy on the machine you install it on. This file covers vulnerabilities in **netblock's own
code**, not in the block lists it downloads or in third-party packages (report those upstream).

## Reporting

Use **Security → Report a vulnerability** if private reporting is available on GitHub. Otherwise ask the maintainer for a private channel without posting details. Include a minimal synthetic reproduction, the revision and affected platform. Do not post real traffic, private keys, domains from your history or device identifiers.

## Privacy and retention

Review the settings before running a resolver for other people. Explain which requests are logged and get permission before handling their traffic. Use a dedicated host and a private data directory.

| Data | Fresh installation | Controls |
| --- | --- | --- |
| DNS requests | Recent requests in memory. Upstreams see allowed names. | Set `dns.query_log` to `false` to turn off the in-memory query log. Review upstreams, fallback and local forwarding. |
| Security events | Local records can include domains, retained for up to 30 days or 5,000 entries. | Set `events.store_domains` to `false` to hash event names. See limitations below. |
| Device inventory | May contain IP, MAC, hostname and labels, retained for up to 180 days. | Restrict access to the data folder. Review the inventory and remove obsolete data when the service is stopped. |
| Reports | Automatic generation off. | With `report.weekly` enabled, defaults keep up to 12 reports for up to 90 days. |
| AI | Disabled. | A remote provider requires separate opt-in. Review exactly what leaves the machine below. |

Never publish `data/`, `logs/`, `config.json`, environment files, certificates, network captures or backup archives. Periodic DNS summaries log aggregate counts. Verbose and diagnostic logs can still include domain names or addresses. Event privacy does not erase existing files or disable the separate in-memory query log. Redact diagnostics before sharing. A fresh checkout must use its own runtime directory. Existing overrides can change all defaults.

## Dependency review

The reference installation uses mitmproxy 12.3.2 with Tornado 6.6.1, the highest version permitted by [its declared bounds](https://raw.githubusercontent.com/mitmproxy/mitmproxy/v12.3.2/pyproject.toml). [Tornado 6.6.2](https://www.tornadoweb.org/en/stable/releases/v6.6.2.html) contains additional security fixes. CI audits the resolved requirements without advisory exclusions. Passing that check does not cover every upstream issue.

NetBlock uses `mitmdump` for page filtering. It does not start the separate `mitmweb` interface. Do not use this environment for unrelated web tools. Prefer DNS-only operation if your policy requires avoiding the affected features. Recheck upstream compatibility and rerun the audit before deployment.

## In scope

* The DNS server answering clients outside the allowed private networks (open resolver), rate-limit bypass, crashes
  from a malformed query.
* The dashboard: authentication / Host / CSRF-header bypass, XSS from attacker-influenced data (domain names in the
  query log), path traversal, writes outside `data/`.
* The proxy / PAC server: ways for a web page or LAN device to learn the CA key, or to use the proxy to reach
  destinations it refuses by default (loopback, link-local / cloud-metadata and this host's own addresses - such requests
  get a 403).
* List handling (`fetch.py`, `lists.py`, `safety.py`): anything that lets a list make netblock answer with an address
  of the list's choosing, block OS-critical hosts, or bypass the download size / HTTPS / shrink guards.
* Install scripts (`install_tasks.ps1`, `setup_firewall.ps1`, `install_guard.ps1`) and the laptop guard: privilege-escalation or over-broad firewall rules.

## Out of scope

* Ads or trackers that are not blocked, or sites that break (use the dashboard's Allow button / open a normal issue).
* Attacks that need an already-compromised machine, or physical access.
* Devices that bypass DNS on purpose (own DoH, hard-coded resolvers, mobile data).

## Trust model - read before enabling the proxy

* **DNS-only mode.** netblock never sees page content. A malicious list can only cause *blocking*; it
  cannot redirect traffic (hosts lines with non-null IPs are dropped). The DNS server answers only RFC 1918 /
  loopback / link-local clients (a source outside them gets no UDP reply and its TCP connection is closed unread).
* **Proxy layer.** The Windows Start command launches the proxy alongside DNS. HTTPS inspection requires routing traffic through the proxy and trusting its certificate. The proxy **decrypts HTTPS** for participating devices that trust the mitmproxy CA
  (`data\mitm\mitmproxy-ca-cert.cer`; also downloadable from the dashboard via `/api/ca.cer`, which serves **only** the public `.cer` certificate and never the private key). Whoever holds `data\mitm\mitmproxy-ca.pem` (the **CA private key**) can
  impersonate any website to those devices. Therefore: keep `data\mitm` private (the installer restricts it to
  you / Administrators / SYSTEM), never copy or back it up to shared locations, install the CA only on devices you
  own, and remove it from a device when you stop using the proxy. `proxy.bypass_hosts` hosts (banking, OS updates)
  and apps that reject the CA are tunnelled untouched. A `proxy.bypass_hosts` list in your `config.json` replaces the built-in
  one (`netblock config check` warns about it).
* The regular proxy (8080) and PAC server (8081) start on loopback. The proxy has no client-address allow-list of its own. Before switching to a LAN bind, restrict both ports to trusted devices. Never forward them from the internet. On Linux, Compose uses the host network.
* The proxy injects a small CSS/JavaScript block into every page it filters. It **keeps the page's
  Content-Security-Policy** and adds the sha256 hashes of exactly those inline blocks to it (or reuses the page's own
  nonce), so the site's XSS protection stays in force. Keep `proxy.strip_csp` disabled, its default. Enabling it allows an unparseable policy to be removed.
  UTF-16/32 pages are never modified. Scriptlet injection from filter lists is off (`filters.allow_scriptlets`).
* **The proxy is not a gateway to this machine.** A device that uses the proxy cannot reach loopback, link-local
  (cloud-metadata style) or this host's own addresses through it: such requests get a 403 (names that *resolve*
  there are refused at connect time). Policy decisions (allow-list, bypass list, per-device rules) use the real
  destination, never the client-controlled `Host` header. `proxy.allow_local_destinations` exists for tests only.
* **Automatic TLS bypass ("pinned apps") needs consensus.** A host is tunnelled untouched only after two *different devices*
  rejected our certificate. A device only counts after it completed at least three real handshakes with our certificate in the
  last ten minutes (a forged ClientHello cannot add one), and IPv6 privacy addresses inside one /64 are one device. YouTube /
  Google search hosts the proxy exists to filter are never auto-bypassed, an automatic pin expires after 14 days, and the list is
  in `proxy_stats.json` and `netblock unpin --list` (undo with `netblock unpin <host>`). `proxy.pin_min_clients` can lower the
  requirement to one device for single-device homes (then three rejections over ten minutes). **Limit:** two cooperating LAN
  devices that both really use the proxy can still pin a host for everybody - the proxy treats the LAN as semi-trusted.
* **The laptop guard (`netblock protect`, opt-in) is the only part that runs as SYSTEM**, because Windows lets only administrators
  change DNS rules. It is one PowerShell script of about 130 lines, copied to `%ProgramFiles%\netblock-guard`; the installer refuses to register it
  when anyone but SYSTEM / Administrators / TrustedInstaller could change that folder. It reads no file and no setting: its only input
  is netblock's answer on `127.0.0.1`. All it can do is add or remove one DNS rule that points at `127.0.0.1`, and write its own log. It
  touches no rule it did not make. **Limit:** a program already running on this PC that takes port 53 while netblock is stopped could
  answer in its place and so receive this PC's lookups. **Limit:** the installer itself runs from the project folder, so check that folder
  is yours (or locked by `netblock install`) before you run it as Administrator. Undo: `netblock unprotect`.
* **Network fallback.** While the configured upstreams do not answer, lookups go to the DNS server of the current network, unencrypted even
  when the upstreams are `tls://`. That is what makes Wi-Fi login pages work; it also means that network sees the names meanwhile.
* **Optional AI assistant (`ai.enabled`, off by default).** Data flow: with it off nothing is sent anywhere and no AI code
  path runs. With a **local** endpoint (Ollama on loopback) prompts stay on this PC. With a **remote** endpoint (`ai.allow_remote`,
  https only) the service receives the blocked domain names of the request (they reveal browsing), a pseudonymised
  (`Device-N`) view of your devices and the report text - never IP / MAC addresses or device names, never the allow/block
  lists as such. **Limit:** a free-text rule request ("block tiktok for ...") is cleaned only of identifiers netblock knows
  (its devices' names, addresses, MACs) and of any IP / MAC found in it; a real name you type that is not one of them
  (a child's name, say) is sent to the remote model as written. The API key is read only from the `NETBLOCK_AI_KEY` environment variable or `.env` (never `config.json`) and is never
  logged, returned by the dashboard or printed. The model is advisory: model output is treated as hostile, fenced / validated
  against what was sent (invented domains, devices and services are dropped), it can never allow, block or save anything by
  itself, and lifting a security block still needs the dashboard's explicit confirmation. Dashboard AI calls are rate limited
  (10/min, one at a time, hard deadline); a remote call must carry an explicit `confirm_remote` and is refused in privacy mode
  (`events.store_domains: false`) for all three helpers (explain, rule, summarize), also from the CLI (exit code 5). Redirects to another host are refused so a key cannot be forwarded elsewhere.
* The dashboard is bound to loopback. **By default it has no token on loopback: any local account or process on this PC
  can call its API** (the `X-Netblock` header it asks for is no secret), including changing the upstream DNS resolver or
  allowing blocked names. If other people or untrusted programs use this PC, set `dashboard.token` (or, better, the
  `NETBLOCK_DASHBOARD_TOKEN` environment variable / `.env`). A non-loopback bind is refused unless `dashboard.token` is
  set and at least 16 characters long (on loopback a shorter one only logs a warning); 10 wrong tokens a minute from one
  address are answered with 429. The token travels in a header over plain HTTP (as does the PAC file; known and
  accepted for a home LAN), so do not expose it beyond a network you trust. When `dashboard.host` is not loopback the Host
  header must name this machine: its own LAN addresses and host names (with the port) are accepted automatically and
  `dashboard.allowed_hosts` (default `[]`) adds more - the token is still required. The token itself belongs in the
  `NETBLOCK_DASHBOARD_TOKEN` environment variable or `.env`, not in a file other users can read.
* **MAC-address rules are not a security boundary.** A device can spoof a MAC and phones randomise it per network; a rule by
  MAC only follows a *cooperating* device across DHCP changes. Use a DHCP reservation plus an IP rule for a device that must be held.

## Known and accepted gaps

* The dashboard on loopback is shared by every local account: with no token anyone on this PC can use it, and with a token
  another local user can lock you out for a minute by sending wrong tokens (the limiter counts per address, and all local
  users share `127.0.0.1`).
* The "confirm to allow a security block" gate cannot see DNS-tunnel detections once privacy mode (`events.store_domains:
  false`) is on: event names are hashed there, so a recorded tunnel event no longer matches the name being allowed.
* The dashboard and the PAC file are plain HTTP (see above); the proxy has no client allow-list of its own.

## Hardening checklist

- [ ] Give this PC a static IP / DHCP reservation and keep its Wi-Fi/Ethernet network profile **Private**
      (`netblock status` and `netblock doctor` warn if it is Public).
- [ ] Install the boot tasks with `netblock.cmd install` / `install_tasks.ps1` (runs as you with a limited token and locks
      the folder so only Administrators can change the code). Avoid `-RunAsSystem` unless the folder lock is in place.
      Caveats of the default (S4U, "run whether logged on or not"): the account needs the *Log on as a batch job* right
      (Administrators have it), the user profile/HKCU and network shares are not available to the task, and the TEMP /
      USERPROFILE environment of a profile-less task can differ from your session - so **reboot once and run
      `netblock status`** to confirm both tasks really started on their own. The installer checks every `icacls`
      call and rolls the folder back (no tasks registered) if one fails; `install_tasks.ps1 -Remove` undoes the lock.
      What the runtime user can do, exactly (default, user mode): **write** `data\` and `logs\` only (the allow/block lists
      live in `data\user\`; the installer moves old copies there once, in plain PowerShell, before it locks the folder - it
      never runs Python elevated); **read** `config.json` and `.env` but *not* write them (so a compromised server cannot rewrite
      its own configuration; `-ConfigWritable` opts into write access); nothing in the project folder itself, so it cannot plant
      files next to the code. `data\` and `logs\` are private - inheritance is cut, so other local accounts cannot read
      `settings.json`, `devices.json` (MACs, host names), events, reports, the query history, `.env` or `data\mitm`; only
      SYSTEM, Administrators and the installing user can. With `-RunAsSystem` the service is the only reader of `data\` (you
      keep read access to `logs\`). Local Administrators can always read everything - that is not a boundary netblock can enforce.
      **Caveats.** The installer applies the private permissions to `config.json` and `.env` only if they **exist when it runs**:
      create `.env` (dashboard token, AI key) *before* `install_tasks.ps1`, or run the installer again afterwards - a `.env`
      created later just inherits the folder's permissions (with the default layout the installer lets all local users read the project folder). The folder lock also
      relies on the folder being owned by Administrators / SYSTEM: an owner can always grant itself write access again, so a
      checkout owned by the runtime user would not be protected (not verified on a live ACL - check with `icacls <folder>`
      after installing). Upgrade note: the boot tasks made by an older version keep their old action (it always exited 0, so
      "restart on failure" never fired) until you run `install_tasks.ps1` again as Administrator.
- [ ] Network profile and sleep: Windows classes many home networks as *Public*, where the firewall rules do not apply and
      the whole LAN loses DNS - `setup_firewall.ps1 -SetNetworkPrivate` fixes it on a network you trust (it asks first; never
      on a cafe / guest network). A PC that sleeps stops answering DNS: `install_tasks.ps1 -PreventSleep` (AC power only,
      reversible with `-RestoreSleep`) or run netblock on an always-on device. `netblock doctor` reports both.
- [ ] Docker: the allow/block lists live in `/app/data/user`, inside the shared data volume, so they survive re-creating
      the containers and the proxy container sees dashboard "Allow" clicks. Do not bind-mount single files over
      them. See `docker-compose.yml`. Dependencies in the image come from `requirements.lock`.
- [ ] Keep `data\mitm` private; trust the CA only on devices you own; add your bank / work sites to `proxy.bypass_hosts`.
- [ ] Leave `dns.allowed_networks` at private ranges and never port-forward 53, 8080 or 8081 on your router.
- [ ] Keep `dashboard.host` on `127.0.0.1`; if you must expose it, set `dashboard.token` (16+ characters) and prefer a VPN.
      On a PC that other people or untrusted programs use, set a token even on loopback.
- [ ] Prefer encrypted upstream DNS (`tls://9.9.9.9`) if your ISP should not see your queries.
- [ ] Update regularly: `netblock update` (lists) and review new pins in `requirements.lock` and run `pip-audit -r requirements.lock --strict`.
- [ ] Run `netblock doctor` after changes.
