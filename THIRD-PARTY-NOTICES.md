# Third-party notices

netblock itself is MIT-licensed (see `LICENSE`). It depends on the open-source packages below and downloads third-party block / filter lists at runtime. Nothing here replaces the licences themselves: each package ships its licence text in its own distribution, and each list is governed by its own project's terms.

## Runtime dependencies (direct)

Licences below were read from the package metadata installed in this project's virtual environment (`importlib.metadata`), not from memory.

| Package | Version | Licence (from package metadata) | Used for |
|---|---|---|---|
| adblock | 0.6.0 | MIT OR Apache-2.0 | Python bindings to Brave's `adblock-rust` filter-list engine (URL blocking, cosmetic filtering) |
| dnslib | 0.9.26 | BSD | DNS packet parsing and the DNS server |
| mitmproxy | 12.3.2 | MIT License | the filtering proxy (TLS interception, HTTP add-on API) |

Note on `adblock`: its metadata states `MIT OR Apache-2.0` for the Python package. The compiled wheel embeds Rust crates (notably Brave's `adblock-rust`); the licences of those crates are published by their upstream projects and are **not** listed in the installed metadata, so they are not asserted here. Check https://github.com/brave/adblock-rust and https://github.com/ArniDagur/python-adblock before redistributing a bundle that contains the compiled wheel.

## Transitive dependencies

The public repository distributes source. Installers resolve additional dependencies according to the platform and Python version. Tornado is constrained to 6.6.1 in the reference environment by mitmproxy's compatibility range. It is Apache-2.0 licensed. See [the dependency review](SECURITY.md#dependency-review) before deployment.

For a particular installation, run `python -m pip inspect` inside its virtual environment to examine resolved packages, versions and license metadata. Keep that output private because it may contain local paths. Before redistributing a binary or image, collect the licenses for the exact packages and native components in that build.

## Optional Windows Control Panel & packaging dependencies

Not required for the DNS server, filtering proxy, or web dashboard; used only when running the optional system tray icon (`netblock_gui.py`) or building a standalone Windows executable (`build_gui.ps1`):

| Package | Licence (upstream) | Used for |
|---|---|---|
| pystray | LGPL-3.0-or-later | optional Windows system tray icon and menu in `netblock_gui.py` |
| Pillow | MIT-CMU | optional shield icon rendering for the Control Panel and tray |
| PyInstaller | GPL-2.0-or-later (with bootloader exception) | build-time only (`build_gui.ps1`): packages `netblock_gui.py` into `dist\netblock.exe` |

## Block and filter lists downloaded at runtime

netblock does not ship these lists; `netblock setup` / `netblock update` download them over HTTPS from the sources below (`config.defaults.json` is the authoritative list). **Each list has its own licence and terms - check them before you redistribute the downloaded files or build a product on them.** Lists you add yourself are your responsibility.

### DNS layer (`categories`)

| Category | Source |
|---|---|
| ads | https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts |
| ads | https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt |
| ads | https://adaway.org/hosts.txt |
| ads | https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/popupads-onlydomains.txt |
| regional_ads | https://raw.githubusercontent.com/Johnshall/Shadowrocket-ADBlock-Rules-Forever/release/sr_ad_only.conf |
| trackers | https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/pro.plus-onlydomains.txt |
| trackers | https://v.firebog.net/hosts/Easyprivacy.txt |
| threats | https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif-onlydomains.txt |
| doh_bypass | https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/doh-onlydomains.txt |
| adult | https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/nsfw-onlydomains.txt |
| nrd | https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/nrd7-onlydomains.txt |

### Proxy layer (`filters.lists`)

| Name | Source |
|---|---|
| easylist | https://easylist.to/easylist/easylist.txt |
| easyprivacy | https://easylist.to/easylist/easyprivacy.txt |
| ublock-filters | https://ublockorigin.github.io/uAssets/filters/filters.txt |
| ublock-privacy | https://ublockorigin.github.io/uAssets/filters/privacy.txt |
| ublock-badware | https://ublockorigin.github.io/uAssets/filters/badware.txt |
| ublock-quick-fixes | https://ublockorigin.github.io/uAssets/filters/quick-fixes.txt |
| ublock-unbreak | https://ublockorigin.github.io/uAssets/filters/unbreak.txt |
| ublock-annoyances-cookies | https://ublockorigin.github.io/uAssets/filters/annoyances-cookies.txt |
| ublock-annoyances-others | https://ublockorigin.github.io/uAssets/filters/annoyances-others.txt |
| adguard-base | https://filters.adtidy.org/extension/ublock/filters/2.txt |
| adguard-mobile | https://filters.adtidy.org/extension/ublock/filters/11.txt |
| adguard-annoyances | https://filters.adtidy.org/extension/ublock/filters/14.txt |
| fanboy-annoyance | https://secure.fanboy.co.nz/fanboy-annoyance.txt |
| fanboy-cookiemonster | https://secure.fanboy.co.nz/fanboy-cookiemonster.txt |
| fanboy-social | https://secure.fanboy.co.nz/fanboy-social.txt |
| peter-lowe | https://pgl.yoyo.org/adservers/serverlist.php?hostformat=adblockplus&showintro=0&mimetype=plaintext |
| engine resources | https://raw.githubusercontent.com/brave/adblock-resources/master/dist/resources.json |

Built-in domain lists in `netblock/builtin.py` and the service catalogue in `netblock/services.py` are original to this project.

## Ideas and inspiration

No code was copied from AdAway, AdGuard Home or Shadowrocket-ADBlock-Rules-Forever; features were re-implemented from their documented behaviour (see README, 'What was borrowed'). The design ideas of the optional AI assistant (a fixed safety charter, fenced untrusted data, "curated first, model fills the gap", never executing anything) follow the AI layer of the hackingtool project, as stated in the header of `netblock/ai.py`; no code from it is shared.
