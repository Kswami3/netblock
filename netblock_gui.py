"""
netblock Control Panel
A modern tkinter + pystray GUI for managing the netblock DNS/proxy ad-blocker.
Handles first-time setup, service lifecycle, live status, pause/resume,
device setup copy cards, diagnostics, and Windows boot/firewall integration.
"""

import ctypes
import json
import os
import pathlib
import queue
import re
import subprocess
import sys
import threading
import time
import tkinter as tk
import urllib.request
import webbrowser
from tkinter import messagebox, scrolledtext, ttk

try:
    import winreg
except ImportError:         # not Windows
    winreg = None

try:
    import pystray
    PYSTRAY_AVAILABLE = True
except ImportError:
    PYSTRAY_AVAILABLE = False

try:
    from PIL import Image, ImageDraw, ImageFont
    PIL_AVAILABLE = True
except ImportError:
    PIL_AVAILABLE = False


# ---------------------------------------------------------------------------
# DPI awareness (crisp rendering on High-DPI Windows displays)
# ---------------------------------------------------------------------------

def enable_dpi_awareness():
    if os.name != "nt":
        return
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Root & home detection
# ---------------------------------------------------------------------------

def find_root():
    if getattr(sys, "frozen", False):
        base = pathlib.Path(sys.executable).parent
    else:
        base = pathlib.Path(__file__).parent
    for d in [base, base.parent]:
        if (d / "netblock.ps1").exists():
            return d
    return base


def get_data_root(root):
    home = os.environ.get("NETBLOCK_HOME", "").strip()
    return pathlib.Path(home).expanduser() if home else pathlib.Path(root)


def is_setup_complete(root):
    return (pathlib.Path(root) / ".venv" / "Scripts" / "python.exe").is_file()


# ---------------------------------------------------------------------------
# UAC elevation
# ---------------------------------------------------------------------------

def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def elevate():
    args = sys.argv[1:] if getattr(sys, "frozen", False) else [str(pathlib.Path(__file__).resolve()), *sys.argv[1:]]
    result = ctypes.windll.shell32.ShellExecuteW(
        None, "runas", sys.executable, subprocess.list2cmdline(args), None, 1)
    if result > 32:
        sys.exit(0)
    # UAC was cancelled or Windows could not launch the elevated copy. Keep this window usable.


# ---------------------------------------------------------------------------
# Status & config reading
# ---------------------------------------------------------------------------

def _read_json(root, override, *parts):
    home = get_data_root(root)
    path = pathlib.Path(os.environ.get(override) or home.joinpath(*parts))
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError, RecursionError):
        return {}


def read_status(root):
    return _read_json(root, "NETBLOCK_STATUS_FILE", "data", "run", "status.json")


def read_pause_until(root):
    """Epoch timestamp until which filtering is paused, or 0.0 when active."""
    home = get_data_root(root)
    path = pathlib.Path(os.environ.get("NETBLOCK_PAUSE_FILE") or home / "data" / "pause_until.txt")
    try:
        val = float(path.read_text(encoding="utf-8-sig").split()[0])
        return val if val > time.time() else 0.0
    except (OSError, ValueError, IndexError):
        return 0.0


def _process_alive(data):
    """Windows can recycle a PID. The process must predate the recorded service start."""
    pid, started = data.get("pid"), data.get("started")
    if os.name != "nt" or type(pid) is not int or not 0 < pid < 2**32 or type(started) is not int:
        return None
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.OpenProcess.restype = ctypes.c_void_p
    handle = kernel.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
    if not handle:
        return False if ctypes.get_last_error() == 87 else None  # missing PID vs. access denied
    handle = ctypes.c_void_p(handle)
    try:
        created, exited, system, user = (ctypes.c_ulonglong() for _ in range(4))
        if not kernel.GetProcessTimes(handle, ctypes.byref(created), ctypes.byref(exited),
                                      ctypes.byref(system), ctypes.byref(user)):
            return None
        created_s = created.value // 10_000_000 - 11_644_473_600  # Windows FILETIME to Unix seconds
        code = ctypes.c_ulong()
        if not kernel.GetExitCodeProcess(handle, ctypes.byref(code)):
            return None
        return code.value == 259 and created_s <= started
    finally:
        kernel.CloseHandle(handle)


def _owns_dns_port(pid, port):
    """A boot task may run as SYSTEM. Its UDP socket is visible even if OpenProcess is denied."""
    if os.name != "nt" or type(pid) is not int or pid <= 0 or type(port) is not int or not 1 <= port <= 65535:
        return None
    try:
        netstat = pathlib.Path(os.environ["SystemRoot"]) / "System32" / "netstat.exe"
    except KeyError:
        return None
    seen = False
    for proto in ("udp", "udpv6"):
        try:
            result = subprocess.run([str(netstat), "-ano", "-p", proto], capture_output=True, timeout=2,
                                    creationflags=subprocess.CREATE_NO_WINDOW, text=True, errors="replace")
        except (OSError, subprocess.TimeoutExpired):
            return None
        if result.returncode:
            continue
        for line in result.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 4 and parts[0].upper() in ("UDP", "UDPV6"):
                seen = True
                if parts[1].endswith(f":{port}") and parts[-1] == str(pid):
                    return True
    return False if seen else None


def read_dns_ok(root):
    status = read_status(root)
    dns = status.get("dns")
    if not isinstance(dns, dict) or type(dns.get("ok")) is not bool:
        return None
    if not dns["ok"]:
        return False
    alive = _process_alive(status)
    if alive is None:
        return _owns_dns_port(status.get("pid"), dns.get("port"))
    return alive


def windows_pac_url():
    """The proxy configuration URL in this user's Windows settings, or None."""
    if winreg is None:
        return None
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Internet Settings") as key:
            return winreg.QueryValueEx(key, "AutoConfigURL")[0] or None
    except OSError:
        return None


def laptop_line(root):
    """(text, state): is this laptop protected? The DNS service reports it; only this program sees the user's PAC setting."""
    sec = read_status(root).get("laptop")
    try:
        if time.time() - sec["updated"] > 90:
            raise ValueError("the service is silent")
        if ":%s/" % sec["pac_port"] not in (windows_pac_url() or ""):
            sec = sec["without_pac"]
        return "\n".join([sec["title"], *sec["problems"]]), sec["state"]
    except (KeyError, TypeError, ValueError):
        return "This laptop: unknown", "unknown"


def proxy_label(root):
    """The filter engine can be disabled while the proxy still serves built-in rules."""
    data = _read_json(root, "NETBLOCK_STATS_FILE", "data", "run", "proxy_stats.json")
    updated = data.get("updated")
    if data.get("running") is False or _process_alive(data) is False:
        return "Proxy stopped", "red"
    if type(updated) not in (float, int) or not 0 <= time.time() - updated < 120:
        return "Proxy unknown", "gray"
    if data.get("engine") is False:
        return "Proxy · built-in rules only", "amber"
    if data.get("engine") is True:
        return "Proxy filtering", "green"
    return "Proxy unknown", "gray"


def get_dashboard_port(root):
    """Use the configured home and honour the same overrides as the server."""
    cfg = _read_json(root, "NETBLOCK_CONFIG", "config.json")
    for source in (cfg, read_status(root)):
        dashboard = source.get("dashboard")
        if isinstance(dashboard, dict):
            try:
                port = int(str(dashboard.get("port")))
                if 1 <= port <= 65535:
                    return port
            except ValueError:
                pass
    return 3000


def get_dashboard_url(root, fragment=""):
    """Build the local dashboard URL honoring dashboard.host and dashboard.port."""
    cfg = _read_json(root, "NETBLOCK_CONFIG", "config.json")
    dash = cfg.get("dashboard") if isinstance(cfg.get("dashboard"), dict) else {}
    host = str(dash.get("host") or "").strip()
    if not host or host in ("0.0.0.0", "::", "[::]"):
        host = "localhost"
    elif ":" in host and not host.startswith("["):
        host = f"[{host}]"
    port = get_dashboard_port(root)
    suffix = f"#{fragment.lstrip('#')}" if fragment else ""
    return f"http://{host}:{port}{suffix}"


def _read_dashboard_token(root):
    """Best-effort read of dashboard token from env, .env, or config.json for local API calls."""
    tok = os.environ.get("NETBLOCK_DASHBOARD_TOKEN", "").strip()
    if tok:
        return tok
    env_file = get_data_root(root) / ".env"
    try:
        for line in env_file.read_text(encoding="utf-8-sig").splitlines():
            s = line.strip()
            if s.startswith("NETBLOCK_DASHBOARD_TOKEN="):
                return s.split("=", 1)[1].strip().strip('"').strip("'")
    except OSError:
        pass
    cfg = _read_json(root, "NETBLOCK_CONFIG", "config.json")
    dash = cfg.get("dashboard") if isinstance(cfg.get("dashboard"), dict) else {}
    return str(dash.get("token") or "").strip()


def fetch_dashboard_api(root, path, body=None, timeout=1.5):
    """Call a local dashboard JSON endpoint; returns parsed dict or None on failure."""
    url = get_dashboard_url(root).rstrip("/") + path
    headers = {"X-Netblock": "1"}
    tok = _read_dashboard_token(root)
    if tok:
        headers["X-Netblock-Token"] = tok
    data = None
    method = "GET"
    if body is not None:
        method = "POST"
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8", "replace"))
    except Exception:
        return None


def parse_info_text(text):
    """Extract LAN IP, PAC URL, and dashboard URL from `netblock info` output."""
    ip_m = re.search(r"Router DNS server\s*:\s*([^\s]+)", text)
    pac_m = re.search(r"(http://[^\s]+/proxy\.pac)", text)
    dash_m = re.search(r"Dashboard[^:]*:\s*(http://[^\s]+)", text)
    return {
        "ip": ip_m.group(1) if ip_m else "",
        "pac": pac_m.group(1) if pac_m else "",
        "dash": dash_m.group(1) if dash_m else "",
    }


# ---------------------------------------------------------------------------
# Running netblock / helper scripts
# ---------------------------------------------------------------------------

def run_nb(root, *args, timeout=60):
    cmd = [
        "powershell", "-NoProfile", "-NonInteractive",
        "-ExecutionPolicy", "Bypass",
        "-File", str(pathlib.Path(root) / "netblock.ps1"),
    ] + list(args)
    try:
        r = subprocess.run(
            cmd, capture_output=True, text=True,
            timeout=timeout, cwd=str(root), errors="replace",
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        output = (r.stdout + r.stderr).strip()
        if r.returncode:
            return f"Command failed (exit {r.returncode})\n{output}".strip()
        return output
    except subprocess.TimeoutExpired:
        return "Command timed out after %ds" % timeout
    except Exception as e:
        return "Error: %s" % e


def run_ps_stream(root, script_name, args, emit, timeout=180):
    """Run a project PowerShell script streaming each non-empty line to `emit`. Returns (rc, combined_lines)."""
    cmd = [
        "powershell", "-NoProfile", "-NonInteractive",
        "-ExecutionPolicy", "Bypass",
        "-File", str(pathlib.Path(root) / script_name),
    ] + list(args)
    lines = []
    timed_out = False
    try:
        with subprocess.Popen(
            cmd, cwd=str(root), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL, text=True, encoding="utf-8", errors="replace",
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        ) as proc:
            def _kill():
                nonlocal timed_out
                timed_out = True
                try:
                    proc.kill()
                except OSError:
                    pass
            timer = threading.Timer(timeout, _kill)
            timer.daemon = True
            timer.start()
            try:
                for line in proc.stdout:
                    s = line.rstrip()
                    if s:
                        lines.append(s)
                        emit(s)
                rc = proc.wait()
            finally:
                timer.cancel()
        if timed_out:
            emit(f"Command timed out after {timeout}s")
            return 124, lines
        return rc, lines
    except Exception as exc:
        emit(f"Error: {exc}")
        return 1, lines


# ---------------------------------------------------------------------------
# Tray icon image
# ---------------------------------------------------------------------------

def make_icon_image(size=64, accent=(15, 118, 110, 255)):
    if not PIL_AVAILABLE:
        return None
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    s = size
    shield = [
        (s * 0.5,  s * 0.05),
        (s * 0.94, s * 0.2),
        (s * 0.94, s * 0.6),
        (s * 0.5,  s * 0.95),
        (s * 0.06, s * 0.6),
        (s * 0.06, s * 0.2),
    ]
    d.polygon(shield, fill=(15, 23, 42, 255))
    d.polygon(shield, outline=accent, width=max(2, size // 16))
    try:
        font = ImageFont.truetype("arialbd.ttf", size=size // 3)
    except Exception:
        try:
            font = ImageFont.truetype("arial.ttf", size=size // 3)
        except Exception:
            font = ImageFont.load_default()
    d.text((s // 2, s // 2), "NB", fill=(248, 250, 252, 255), font=font, anchor="mm")
    return img


# ---------------------------------------------------------------------------
# Service status helpers
# ---------------------------------------------------------------------------

BG, WHITE, BORDER = "#f1f5f9", "#ffffff", "#dbe3ec"
INK, MUTED = "#0f172a", "#475569"
TEAL, TEAL_DARK, TINT = "#0f766e", "#0b5e57", "#dcf5ef"
RED, RED_BG = "#dc2626", "#fee2e2"
GOLD, GOLD_BG = "#b45309", "#fef3c7"
BLUE, BLUE_BG = "#1d4ed8", "#dbeafe"
BTN_BG = "#e2e8f0"


def service_state(root):
    dns = read_dns_ok(root)
    proxy, color = proxy_label(root)
    return dns, proxy, color


def verify_stop(root, previous, wait=10):
    """Confirm termination independently of Task Scheduler and the wrapper exit code."""
    deadline = time.monotonic() + wait
    while True:
        dns, _, color = service_state(root)
        pending = []
        if dns is True or (dns is None and previous[0] is True):
            pending.append("DNS")
        if color in ("amber", "green") or (color == "gray" and previous[2] in ("green", "amber")):
            pending.append("proxy")
        if not pending:
            if dns is None or color == "gray":
                return "Stop requested. Some service states are unknown. Check Diagnostics."
            return ""
        if time.monotonic() >= deadline:
            return "Could not confirm shutdown of " + " and ".join(pending) + ". Run as administrator and check Diagnostics."
        time.sleep(.5)


def update_lists(root, emit):
    """Run the project's updater directly, without a two-minute cutoff or a surviving shell child."""
    py = pathlib.Path(root) / ".venv" / "Scripts" / "python.exe"
    if not py.is_file():
        emit("Run First-time setup under Tools to install the updater.")
        return 1
    env = dict(os.environ, PYTHONIOENCODING="utf-8", NETBLOCK_UPDATE_PROGRESS="1")
    with subprocess.Popen([str(py), "-u", "-m", "netblock", "update"], cwd=root, env=env,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                          text=True, encoding="utf-8", errors="replace",
                          creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)) as proc:
        for line in proc.stdout:
            if line.strip():
                emit(line.rstrip())
        return proc.wait()


# ---------------------------------------------------------------------------
# Control Panel Application
# ---------------------------------------------------------------------------

class NetblockApp:
    def __init__(self, root_tk, root_dir):
        self.root, self.root_dir = root_tk, pathlib.Path(root_dir)
        self._busy = self._refreshing = False
        self._command_buttons = []
        self._tray_icon = None
        self._paused_until = 0.0
        self._info_values = {"ip": "", "pac": "", "dash": get_dashboard_url(self.root_dir)}
        self._last_action = None
        self._action = ""
        self._since = 0.0
        self._pump_id = None
        self._poll_id = None
        self.events = queue.Queue()
        self._build_ui()
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self._pump_id = self.root.after(50, self._pump)
        self._poll_id = self.root.after(0, self._poll)
        threading.Thread(target=self._initial_load, daemon=True).start()

    def _on_close(self):
        if self._tray_icon is not None and self._tray_icon.visible:
            self.root.withdraw()
        elif getattr(self, "_busy", False):
            self.root.iconify()
        else:
            for attr in ("_pump_id", "_poll_id"):
                aid = getattr(self, attr, None)
                if aid is not None:
                    try:
                        self.root.after_cancel(aid)
                    except Exception:
                        pass
            self.root.destroy()

    def _build_ui(self):
        r = self.root
        r.title("Netblock  •  Control Panel")
        r.configure(bg=BG)
        dpi_scale = max(1.0, float(r.winfo_fpixels("1i")) / 96.0)

        def px(n):
            return max(1, int(round(n * dpi_scale)))

        self._px = px
        sw, sh = r.winfo_screenwidth(), r.winfo_screenheight()
        win_w = min(px(880), max(640, sw - px(60)))
        win_h = min(px(720), max(540, sh - px(90)))
        r.minsize(min(px(740), win_w), min(px(580), win_h))
        r.geometry(f"{win_w}x{win_h}")
        if PIL_AVAILABLE:
            from PIL import ImageTk
            self._window_icon = ImageTk.PhotoImage(make_icon_image(px(32)))
            r.iconphoto(True, self._window_icon)

        style = ttk.Style()
        style.theme_use("clam")
        style.configure("TNotebook", background=BG, borderwidth=0, tabmargins=(0, 0, 0, 0))
        style.configure("TNotebook.Tab", font=("Segoe UI", 9, "bold"), background="#e2e8f0",
                        foreground=MUTED, borderwidth=0, padding=(px(14), px(7)), focuscolor="#e2e8f0")
        style.map("TNotebook.Tab",
                  background=[("selected", WHITE), ("active", "#edf2f7")],
                  foreground=[("selected", TEAL), ("active", INK)],
                  padding=[("selected", (px(14), px(7)))])
        style.configure("Horizontal.TProgressbar", troughcolor=BG, background=TEAL,
                        bordercolor=BG, lightcolor=TEAL, darkcolor=TEAL, thickness=px(4))

        def frame_row(parent, bg=WHITE, **pack):
            f = tk.Frame(parent, bg=bg)
            f.pack(fill="x", **pack)
            return f

        def card(parent, **pack):
            c = tk.Frame(parent, bg=WHITE, highlightthickness=1, highlightbackground=BORDER)
            c.pack(fill="x", **pack)
            return c

        def label(parent, text, size=9, color=INK, bold=False, **pack):
            w = tk.Label(parent, text=text, bg=parent["bg"], fg=color, anchor="w",
                         font=("Segoe UI", size, "bold" if bold else "normal"))
            w.pack(**pack)
            return w

        def button(parent, text, fn, bg=BTN_BG, fg=INK, manage=True, padx=11, pady=6, size=9, side="left", **pack):
            b = tk.Button(parent, text=text, command=fn, bg=bg, fg=fg, relief="flat", bd=0,
                          font=("Segoe UI", size, "bold"), padx=px(padx), pady=px(pady), cursor="hand2",
                          activebackground=TINT, activeforeground=TEAL_DARK, disabledforeground="#94a3b8")
            b.pack(side=side, **pack)
            if manage:
                self._command_buttons.append(b)
            return b

        # ---- Header ----
        header = frame_row(r, INK)
        if is_admin():
            tk.Label(header, text="Administrator", bg="#134e4a", fg="#99f6e4",
                     font=("Segoe UI", 8, "bold"), padx=px(10), pady=px(4)).pack(side="right", padx=px(18), pady=px(10))
        else:
            elev_btn = tk.Button(header, text="Standard · Elevate", command=self.do_elevate,
                                 bg="#78350f", fg="#fde68a", relief="flat", bd=0, cursor="hand2",
                                 font=("Segoe UI", 8, "bold"), padx=px(10), pady=px(4),
                                 activebackground="#92400e", activeforeground=WHITE)
            elev_btn.pack(side="right", padx=px(18), pady=px(10))

        h_left = tk.Frame(header, bg=INK)
        h_left.pack(side="left", padx=px(18), pady=px(10))
        tk.Label(h_left, text="Netblock", bg=INK, fg=WHITE,
                 font=("Segoe UI", 14, "bold")).pack(side="left")
        tk.Label(h_left, text="  ·  Network Ad Blocker", bg=INK, fg="#94a3b8",
                 font=("Segoe UI", 9)).pack(side="left", pady=(px(2), 0))

        # ---- First-run Welcome Card (shown only when .venv is missing) ----
        self.welcome_card = tk.Frame(r, bg="#ecfdf5", highlightthickness=1, highlightbackground="#6ee7b7")
        w_inner = tk.Frame(self.welcome_card, bg="#ecfdf5")
        w_inner.pack(fill="x", padx=px(14), pady=px(10))
        self.btn_welcome = button(w_inner, "Setup & Start", self.do_setup_and_start,
                                  TEAL, WHITE, padx=14, pady=7, size=9, side="right")
        w_text = tk.Frame(w_inner, bg="#ecfdf5")
        w_text.pack(side="left", fill="x", expand=True, padx=(0, px(12)))
        tk.Label(w_text, text="First-time setup required", bg="#ecfdf5", fg="#065f46",
                 font=("Segoe UI", 10, "bold"), anchor="w").pack(fill="x")
        tk.Label(w_text, text="Click once to create the environment, download block lists, and start filtering automatically.",
                 bg="#ecfdf5", fg="#047857", font=("Segoe UI", 8), anchor="w",
                 wraplength=px(520), justify="left").pack(fill="x", pady=(px(2), 0))
        if not is_setup_complete(self.root_dir):
            self.welcome_card.pack(fill="x", padx=px(16), pady=(px(10), 0))

        # ---- Service Status & Controls Card ----
        panel = card(r, padx=px(16), pady=(px(10), px(8)))
        self._status_panel = panel
        title_row = frame_row(panel, WHITE, padx=px(14), pady=(px(10), px(2)))
        self.checked = label(title_row, "", 8, MUTED, side="right")
        self.headline = label(title_row, "Checking services…", 13, INK, True, side="left")

        states = frame_row(panel, WHITE, padx=px(14), pady=(px(2), px(4)))
        self.dns_status_lbl = label(states, "●  DNS checking", 9, MUTED, True, side="left")
        self.proxy_status_lbl = label(states, "●  Proxy checking", 9, MUTED, True, side="left", padx=(px(20), 0))
        self.pause_badge = tk.Label(states, text="", bg=GOLD_BG, fg=GOLD,
                                    font=("Segoe UI", 8, "bold"), padx=px(7), pady=px(2))

        self.laptop_lbl = label(panel, "", 9, MUTED, True, padx=px(14), pady=(0, px(4)), fill="x")
        self.laptop_lbl.configure(justify="left", wraplength=px(560))
        self.metrics_lbl = label(panel, "", 8, MUTED, padx=px(14), pady=(0, px(6)), fill="x")

        bar = frame_row(panel, WHITE, padx=px(14), pady=(px(2), px(12)))
        self.btn_start = button(bar, "Start", self.do_start, TEAL, WHITE, padx=10, pady=6, expand=True, fill="x")
        self.btn_stop = button(bar, "Stop", self.do_stop, RED_BG, RED, padx=10, pady=6, expand=True, fill="x")
        self.btn_stop.pack_configure(padx=(px(6), 0))
        self.btn_restart = button(bar, "Restart", self.do_restart, BTN_BG, INK, padx=10, pady=6, expand=True, fill="x")
        self.btn_restart.pack_configure(padx=(px(6), 0))
        self.btn_pause = button(bar, "Pause 15m", self.do_toggle_pause, GOLD_BG, GOLD, manage=False, padx=10, pady=6)
        self.btn_pause.pack_configure(padx=(px(6), 0))
        button(bar, "Open dashboard", self.do_dashboard, TINT, TEAL_DARK, manage=False, padx=12, pady=6).pack_configure(padx=(px(6), 0))

        # ---- Updates & Live Status Strip ----
        updates = card(r, padx=px(16), pady=(0, px(8)))
        action = frame_row(updates, WHITE, padx=px(12), pady=px(8))
        self.update_btn = button(action, "Update lists", self.do_update, TEAL, WHITE, padx=11, pady=5)
        self.statusbar_lbl = label(action, "Download fresh DNS and proxy lists anytime.", 8, MUTED,
                                   side="left", padx=px(10), fill="x", expand=True)
        self.progress = ttk.Progressbar(updates, mode="indeterminate")
        # Progress bar stays hidden while idle and is packed only when _set_busy(True)

        # ---- Tabs ----
        self.notebook = ttk.Notebook(r)
        self.notebook.pack(fill="both", expand=True, padx=px(16), pady=(px(2), px(12)))

        def tab(title):
            f = tk.Frame(self.notebook, bg=WHITE, highlightthickness=1, highlightbackground=BORDER)
            self.notebook.add(f, text=title)
            return f

        # Tab 1: Activity
        activity = tab("Activity")
        act_bar = frame_row(activity, "#f8fafc", padx=0, pady=0)
        tk.Frame(activity, bg=BORDER, height=1).pack(fill="x")
        tk.Button(act_bar, text="Clear", command=self.do_clear_log, bg="#f8fafc", fg=MUTED,
                  relief="flat", bd=0, font=("Segoe UI", 8, "bold"), padx=px(9), pady=px(4),
                  cursor="hand2", activebackground=BTN_BG).pack(side="right", padx=(0, px(8)), pady=px(2))
        tk.Button(act_bar, text="Copy log", command=self.do_copy_log, bg="#f8fafc", fg=TEAL,
                  relief="flat", bd=0, font=("Segoe UI", 8, "bold"), padx=px(9), pady=px(4),
                  cursor="hand2", activebackground=TINT).pack(side="right", pady=px(2))
        label(act_bar, "Live service output & updates", 8, MUTED, side="left", padx=px(12), pady=px(5))

        self.logs_text = scrolledtext.ScrolledText(
            activity, height=4, width=40, wrap="word", padx=px(12), pady=px(8),
            bg=WHITE, fg=INK, font=("Consolas", 8), bd=0, relief="flat", state="disabled")
        self.logs_text.pack(fill="both", expand=True)
        self.logs_text.tag_configure("ts", foreground="#94a3b8")
        self.logs_text.tag_configure("ok", foreground=TEAL_DARK)
        self.logs_text.tag_configure("err", foreground=RED)

        # Tab 2: Device setup
        setup_tab = tab("Device setup")
        s_wrap = tk.Frame(setup_tab, bg=WHITE)
        s_wrap.pack(fill="both", expand=True, padx=px(14), pady=px(10))

        def setup_row(title_txt, desc_txt, btn_txt, btn_fn):
            box = tk.Frame(s_wrap, bg="#f8fafc", highlightthickness=1, highlightbackground=BORDER)
            box.pack(fill="x", pady=(0, px(7)))
            inner = tk.Frame(box, bg="#f8fafc")
            inner.pack(fill="x", padx=px(12), pady=px(7))
            tk.Button(inner, text=btn_txt, command=btn_fn, bg=TINT, fg=TEAL_DARK, relief="flat", bd=0,
                      font=("Segoe UI", 8, "bold"), padx=px(10), pady=px(5), cursor="hand2",
                      activebackground="#bae6fd").pack(side="right", padx=(px(8), 0))
            left = tk.Frame(inner, bg="#f8fafc")
            left.pack(side="left", fill="x", expand=True)
            tk.Label(left, text=title_txt, bg="#f8fafc", fg=INK,
                     font=("Segoe UI", 9, "bold"), anchor="w").pack(fill="x")
            val_lbl = tk.Label(left, text="Detecting…", bg="#f8fafc", fg=TEAL_DARK,
                               font=("Consolas", 9, "bold"), anchor="w")
            val_lbl.pack(fill="x", pady=(px(1), 0))
            tk.Label(left, text=desc_txt, bg="#f8fafc", fg=MUTED,
                     font=("Segoe UI", 8), anchor="w").pack(fill="x")
            return val_lbl

        self.setup_ip_lbl = setup_row(
            "1. Router DNS Server (Covers every device on Wi-Fi)",
            "Set as Primary DNS in your router's DHCP/LAN settings, and reserve this PC's IP.",
            "Copy IP", lambda: self._copy_value(self._info_values.get("ip"), "DNS IP"))
        self.setup_pac_lbl = setup_row(
            "2. Auto Proxy URL — PAC (Optional: cookie banners, pop-ups, YouTube)",
            "Use the automatic proxy setting. A local URL works only on this PC.",
            "Copy PAC URL", lambda: self._copy_value(self._info_values.get("pac"), "PAC URL"))

        ca_box = tk.Frame(s_wrap, bg="#f8fafc", highlightthickness=1, highlightbackground=BORDER)
        ca_box.pack(fill="x", pady=(0, px(7)))
        ca_in = tk.Frame(ca_box, bg="#f8fafc")
        ca_in.pack(fill="x", padx=px(12), pady=px(7))
        tk.Button(ca_in, text="Full Setup Guide", command=lambda: self.do_dashboard("Setup"),
                  bg=TEAL, fg=WHITE, relief="flat", bd=0, font=("Segoe UI", 8, "bold"),
                  padx=px(10), pady=px(5), cursor="hand2").pack(side="right", padx=(px(6), 0))
        tk.Button(ca_in, text="Open CA Folder", command=self.do_open_ca_folder,
                  bg=BTN_BG, fg=INK, relief="flat", bd=0, font=("Segoe UI", 8, "bold"),
                  padx=px(10), pady=px(5), cursor="hand2").pack(side="right")
        ca_l = tk.Frame(ca_in, bg="#f8fafc")
        ca_l.pack(side="left", fill="x", expand=True)
        tk.Label(ca_l, text="3. CA Certificate (Required for Layer 2 proxy)",
                 bg="#f8fafc", fg=INK, font=("Segoe UI", 9, "bold"), anchor="w").pack(fill="x")
        tk.Label(ca_l, text="Trusting this certificate permits HTTPS inspection. Only use devices you own.",
                 bg="#f8fafc", fg=MUTED, font=("Segoe UI", 8), anchor="w").pack(fill="x", pady=(px(1), 0))

        self.info_text = scrolledtext.ScrolledText(
            s_wrap, height=4, width=40, wrap="word", padx=px(8), pady=px(6),
            bg="#f8fafc", fg=MUTED, font=("Consolas", 8), bd=0, relief="flat",
            highlightthickness=1, highlightbackground=BORDER, state="disabled")
        self.info_text.pack(fill="both", expand=True)

        # Tab 3: Tools
        tools = tab("Tools")
        t_wrap = tk.Frame(tools, bg=WHITE)
        t_wrap.pack(fill="both", expand=True, padx=px(14), pady=px(10))

        label(t_wrap, "Diagnostics & Maintenance", 9, INK, True, fill="x", pady=(0, px(2)))
        label(t_wrap, "Inspect port 53 conflicts, firewall profile, config syntax, or repair installation.",
              8, MUTED, fill="x", pady=(0, px(6)))
        r1 = frame_row(t_wrap, WHITE, pady=(0, px(10)))
        button(r1, "Diagnostics", self.do_doctor, padx=10, pady=5, size=8)
        button(r1, "Check config", self.do_config_check, padx=10, pady=5, size=8).pack_configure(padx=(px(6), 0))
        button(r1, "First-time setup", self.do_setup, padx=10, pady=5, size=8).pack_configure(padx=(px(6), 0))
        button(r1, "Refresh status", self.refresh, manage=False, padx=10, pady=5, size=8).pack_configure(padx=(px(6), 0))

        label(t_wrap, "Windows Startup, Firewall & Power (Administrator)", 9, INK, True, fill="x", pady=(0, px(2)))
        label(t_wrap, "Run Netblock at boot, allow LAN devices through Windows Firewall, or keep PC awake on AC.",
              8, MUTED, fill="x", pady=(0, px(6)))
        r2 = frame_row(t_wrap, WHITE, pady=(0, px(6)))
        button(r2, "Install boot tasks & firewall", self.do_install, TEAL, WHITE, padx=10, pady=5, size=8)
        button(r2, "Remove boot tasks", self.do_uninstall, RED_BG, RED, padx=10, pady=5, size=8).pack_configure(padx=(px(6), 0))
        r2b = frame_row(t_wrap, WHITE, pady=(0, px(10)))
        button(r2b, "Set Wi-Fi to Private", self.do_set_private, BLUE_BG, BLUE, padx=10, pady=5, size=8)
        button(r2b, "Keep PC awake (AC)", self.do_prevent_sleep, padx=10, pady=5, size=8).pack_configure(padx=(px(6), 0))
        button(r2b, "Restore sleep", self.do_restore_sleep, padx=10, pady=5, size=8).pack_configure(padx=(px(6), 0))

        label(t_wrap, "Quick Folders & Files", 9, INK, True, fill="x", pady=(0, px(2)))
        label(t_wrap, "Open your custom allow/block lists, configuration overrides, or server logs.",
              8, MUTED, fill="x", pady=(0, px(6)))
        r3 = frame_row(t_wrap, WHITE)
        button(r3, "User lists (data\\user)", self.do_open_user_dir, manage=False, padx=10, pady=5, size=8)
        button(r3, "Open config.json", self.do_open_config, manage=False, padx=10, pady=5, size=8).pack_configure(padx=(px(6), 0))
        button(r3, "Open logs folder", self.do_open_logs, manage=False, padx=10, pady=5, size=8).pack_configure(padx=(px(6), 0))

        # Tab 4: Help
        help_tab = tab("Help")
        help_box = scrolledtext.ScrolledText(
            help_tab, height=6, width=40, wrap="word", padx=px(16), pady=px(12),
            bg=WHITE, fg=INK, font=("Segoe UI", 9), bd=0, relief="flat", state="disabled")
        help_box.pack(fill="both", expand=True)
        help_box.tag_configure("h", font=("Segoe UI", 10, "bold"), foreground=TEAL_DARK, spacing1=px(8), spacing3=px(2))
        help_box.tag_configure("b", font=("Segoe UI", 9), foreground=INK, spacing3=px(3))
        help_box.configure(state="normal")
        sections = [
            ("Quick start",
             "1. Click Start (or Setup & Start on first launch) to run both the DNS filter and the page-level proxy.\n"
             "2. Open the Device setup tab to copy this PC's IP into your router's DHCP DNS setting so every device on Wi-Fi is protected.\n"
             "3. Click Open dashboard to monitor queries, allow broken sites for 15 minutes, add per-device rules, or inspect security events."),
            ("Service controls & Pause",
             "• Start / Stop / Restart control both DNS filtering and the proxy (using Windows Task Scheduler once boot tasks are installed).\n"
             "• Pause 15m temporarily suspends both DNS and proxy filtering without stopping services; click Resume anytime to re-enable immediately.\n"
             "• Stop leaves boot tasks installed. Use Tools → Remove boot tasks to uninstall startup tasks and firewall rules."),
            ("Updating block lists",
             "Update lists downloads fresh DNS and proxy filter rules even while services are stopped. Failed or shrunken downloads automatically keep their previous working copy."),
            ("Closing the window & system tray",
             "Closing the Control Panel does not stop ad blocking. When a system tray icon is visible, closing hides the window to the tray — right-click the tray shield and choose Show Window to return, or Exit to close the panel."),
        ]
        for idx, (heading, body) in enumerate(sections):
            help_box.insert("end", heading + "\n", "h")
            help_box.insert("end", body + ("\n" if idx < len(sections) - 1 else ""), "b")
        help_box.configure(state="disabled")

        self._append_log("Ready. Service actions, diagnostics, and list updates appear here.")

    # ---- Logging helpers ----
    def _write(self, widget, text, tag=None):
        widget.configure(state="normal")
        if tag:
            widget.insert("end", text + "\n", tag)
        else:
            widget.insert("end", text + "\n")
        widget.see("end")
        widget.configure(state="disabled")

    def _append_log(self, text, tag=None):
        self.logs_text.configure(state="normal")
        self.logs_text.insert("end", time.strftime("%H:%M:%S  "), "ts")
        if tag:
            self.logs_text.insert("end", text + "\n", tag)
        else:
            self.logs_text.insert("end", text + "\n")
        self.logs_text.see("end")
        self.logs_text.configure(state="disabled")

    def do_clear_log(self):
        self.logs_text.configure(state="normal")
        self.logs_text.delete("1.0", "end")
        self.logs_text.configure(state="disabled")
        self._append_log("Log cleared.")

    def do_copy_log(self):
        text = self.logs_text.get("1.0", "end").strip()
        self._copy_value(text, "Activity log")

    def _copy_value(self, value, label_name):
        if not value:
            self.statusbar_lbl.configure(text=f"{label_name} is not available yet — run setup or start Netblock first.", fg=GOLD)
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(value)
        self.statusbar_lbl.configure(text=f"Copied {label_name} to clipboard.", fg=TEAL)

    # ---- Polling & Live Status ----
    def _initial_load(self):
        if not is_setup_complete(self.root_dir):
            self.events.put(("info", "First-time setup has not run yet. Click 'Setup & Start' above to configure Netblock."))
            return
        self.events.put(("info", run_nb(self.root_dir, "info")))

    def _poll(self):
        if not self.root.winfo_exists():
            return
        self.refresh()
        self._poll_id = self.root.after(5000, self._poll)

    def refresh(self):
        if self._refreshing:
            return
        self._refreshing = True

        def worker():
            try:
                state = service_state(self.root_dir)
            except Exception:
                state = (None, "Proxy unknown", "gray")
            paused_until = read_pause_until(self.root_dir)
            stats = None
            if state[0] is True:
                stats = fetch_dashboard_api(self.root_dir, "/api/stats", timeout=1.2)
                if isinstance(stats, dict) and stats.get("paused_until"):
                    try:
                        paused_until = max(paused_until, float(stats["paused_until"]))
                    except (TypeError, ValueError):
                        pass
            self.events.put(("state", (state, paused_until, stats, laptop_line(self.root_dir))))

        threading.Thread(target=worker, daemon=True).start()

    def _show_state(self, payload):
        state, paused_until, stats, (laptop, laptop_state) = payload
        dns, proxy, color = state
        self._refreshing = False
        self._paused_until = paused_until if paused_until > time.time() else 0.0
        paused = self._paused_until > time.time()
        setup_ok = is_setup_complete(self.root_dir)

        if setup_ok and self.welcome_card.winfo_ismapped():
            self.welcome_card.pack_forget()
        elif not setup_ok and not self.welcome_card.winfo_ismapped():
            self.welcome_card.pack(fill="x", padx=self._px(16), pady=(self._px(10), 0), before=self._status_panel)

        active = color in ("green", "amber")
        if not setup_ok:
            title = "Setup required"
        elif paused:
            mins = max(1, int((self._paused_until - time.time() + 59) // 60))
            title = f"Filtering paused ({mins}m remaining)"
        else:
            title = (
                "Both services running" if dns and active else
                "DNS running (proxy stopped)" if dns and color == "red" else
                "Services stopped" if dns is False and color == "red" else
                "Proxy running (DNS stopped)" if active and dns is False else
                "Check service status"
            )
        self.headline.configure(text=title, fg=GOLD if paused else INK)

        if self._last_action and not self._busy:
            if dns and active:
                self.statusbar_lbl.configure(text="Both services are running.", fg=TEAL)
                self._last_action = None
            elif time.monotonic() - self._last_action > 45:
                self.statusbar_lbl.configure(text="Startup incomplete. Run Diagnostics in Tools.", fg=RED)
                self._last_action = None

        self.checked.configure(text=time.strftime("Checked %H:%M:%S"))
        self.laptop_lbl.configure(text=laptop, fg={"protected": TEAL, "partial": GOLD, "paused": GOLD, "off": RED,
                                                   "offline": RED}.get(laptop_state, MUTED))
        dns_fg = TEAL if dns is True else RED if dns is False else MUTED
        self.dns_status_lbl.configure(
            text="●  DNS " + {True: "running", False: "stopped", None: "unknown"}[dns],
            fg=dns_fg)
        proxy_fg = {"green": TEAL, "amber": GOLD, "red": RED}.get(color, MUTED)
        self.proxy_status_lbl.configure(text="●  " + proxy, fg=proxy_fg)

        if paused:
            mins = max(1, int((self._paused_until - time.time() + 59) // 60))
            self.pause_badge.configure(text=f"Paused · {mins}m left")
            if not self.pause_badge.winfo_ismapped():
                self.pause_badge.pack(side="left", padx=(18, 0))
            self.btn_pause.configure(text="Resume", bg=TEAL, fg=WHITE)
        else:
            if self.pause_badge.winfo_ismapped():
                self.pause_badge.pack_forget()
            self.btn_pause.configure(text="Pause 15m", bg=GOLD_BG, fg=GOLD)

        # Adaptive Start/Stop emphasis
        if not self._busy:
            if dns and active:
                self.btn_start.configure(bg=BTN_BG, fg=MUTED)
                self.btn_stop.configure(bg=RED_BG, fg=RED)
            else:
                self.btn_start.configure(bg=TEAL, fg=WHITE)
                self.btn_stop.configure(bg=BTN_BG, fg=MUTED)

        # Compact live stats line when dashboard API responds locally
        if isinstance(stats, dict) and "total" in stats:
            total = int(stats.get("total") or 0)
            blocked = int(stats.get("blocked") or 0)
            pct = float(stats["pct"]) if "pct" in stats else (blocked * 100.0 / total if total else 0.0)
            domains = int(stats.get("domains", stats.get("rules", 0)) or 0)
            metric = f"{total:,} queries  ·  {blocked:,} blocked ({pct:.1f}%)  ·  {domains:,} domains loaded"
            if stats.get("loading") or stats.get("lists_loading"):
                metric += "  ·  loading lists…"
            self.metrics_lbl.configure(text=metric, fg=MUTED)
        else:
            self.metrics_lbl.configure(text="")

        if self._tray_icon:
            try:
                self._tray_icon.title = "Netblock · " + title
            except Exception:
                self._tray_icon = None

    def _pump(self):
        if not self.root.winfo_exists():
            return
        while not self.events.empty():
            kind, value = self.events.get_nowait()
            if kind == "state":
                self._show_state(value)
            elif kind == "info":
                parsed = parse_info_text(value)
                self._info_values.update(parsed)
                self.setup_ip_lbl.configure(text=self._info_values.get("ip") or "Run setup / start to detect LAN IP")
                local = " (this PC only)" if "/proxy.pac (this PC only)" in value else ""
                self.setup_pac_lbl.configure(text=parsed["pac"] + local if parsed["pac"] else "PAC unavailable")
                self.info_text.configure(state="normal")
                self.info_text.delete("1.0", "end")
                self._write(self.info_text, value)
                self.info_text.see("1.0")
            elif kind == "line":
                tag = "err" if any(k in value.lower() for k in ("error", "failed", "warning")) else None
                self._append_log(value, tag=tag)
            elif kind == "status":
                msg, ok = value
                self.statusbar_lbl.configure(text=msg, fg=TEAL if ok else RED)
            elif kind == "done":
                success, message, cmd = value
                if success and cmd in ("start", "restart", "setup_start"):
                    self._last_action = time.monotonic()
                self._set_busy(False)
                self.statusbar_lbl.configure(text=message, fg=TEAL if success else RED)
                self._append_log(message, tag="ok" if success else "err")
                self.refresh()
        if self._busy:
            self.statusbar_lbl.configure(text=f"{self._action}  ·  {int(time.monotonic() - self._since)}s", fg=MUTED)
        self._pump_id = self.root.after(100, self._pump)

    def _set_busy(self, busy, status_text="Working…"):
        self._busy = busy
        self._action, self._since = status_text, time.monotonic()
        for btn in self._command_buttons:
            btn.configure(state="disabled" if busy else "normal")
        if busy:
            if not self.progress.winfo_ismapped():
                self.progress.pack(fill="x")
            self.progress.start(12)
        else:
            self.progress.stop()
            if self.progress.winfo_ismapped():
                self.progress.pack_forget()

    def _require_admin(self, action_name):
        if os.name == "nt" and not is_admin():
            if messagebox.askyesno(
                "Administrator access required",
                f"{action_name} requires Administrator privileges.\n\n"
                "Relaunch the Control Panel as Administrator now?"
            ):
                elevate()
            return False
        return True

    def _run_command_async(self, cmd_args, status_msg="Working…", timeout=120, script="netblock.ps1"):
        if self._busy:
            return
        cmd = cmd_args[0] if cmd_args else script
        self.notebook.select(0)
        self._last_action = None
        self._set_busy(True, status_msg)
        self._append_log(status_msg)

        def emit(line):
            self.events.put(("line", line))

        def worker():
            success = False
            message = "Action failed. See Activity for details."
            try:
                if cmd == "update":
                    success = update_lists(self.root_dir, emit) == 0
                    message = "Lists updated." if success else "Update incomplete. Check Activity for failed lists."
                elif cmd == "setup_start":
                    rc, _ = run_ps_stream(self.root_dir, "setup.ps1", [], emit, timeout=900)
                    if rc == 0:
                        emit("Starting Netblock services...")
                        rc2, lines2 = run_ps_stream(self.root_dir, "netblock.ps1", ["start"], emit, timeout=90)
                        success = rc2 == 0 and not any(ln.startswith(("Command failed", "Error:", "Please run this")) for ln in lines2)
                        message = "Setup complete. Starting services…" if success else "Setup complete, but start failed. See Activity."
                        self._initial_load()
                    else:
                        message = "First-time setup failed. See Activity for details."
                else:
                    previous = service_state(self.root_dir) if cmd == "stop" else None
                    rc, lines = run_ps_stream(self.root_dir, script, cmd_args, emit, timeout=timeout)
                    joined = "\n".join(lines)
                    success = rc == 0 and not joined.startswith(("Command failed", "Command timed out", "Error:", "Please run this"))
                    if cmd == "stop":
                        problem = verify_stop(self.root_dir, previous)
                        if problem:
                            emit(problem)
                            success = False
                        message = "Both services stopped." if success else "Stop unconfirmed. Check Activity and administrator access."
                    elif success:
                        message = {
                            "start": "Start requested. Checking services…",
                            "restart": "Restart requested. Checking services…",
                            "doctor": "Diagnostics finished.",
                            "setup": "Setup finished.",
                            "config": "Config check passed.",
                            "install": "Boot tasks and firewall rules installed.",
                            "uninstall": "Boot tasks and firewall rules removed.",
                        }.get(cmd, "Done.")
                        if cmd in ("setup", "start", "restart", "install"):
                            self._initial_load()
            except Exception as exc:
                emit(str(exc))
            self.events.put(("done", (success, message, cmd)))

        threading.Thread(target=worker, daemon=True).start()

    # ---- Actions ----
    def do_elevate(self):
        elevate()

    def do_setup_and_start(self):
        self._run_command_async(["setup_start"], "Setting up and starting Netblock", timeout=900)

    def do_start(self):
        if not is_setup_complete(self.root_dir):
            if messagebox.askyesno("First-time setup needed", "Netblock isn't set up yet. Run automatic setup and start now?"):
                self.do_setup_and_start()
            return
        self._run_command_async(["start"], "Starting services")

    def do_stop(self):
        if os.name == "nt" and not is_admin():
            if messagebox.askyesno("Administrator access",
                                   "Windows may protect the boot services. Reopen as administrator? "
                                   "Select Stop again in the new window. Choose No to try with current access."):
                elevate()
                return
        self._run_command_async(["stop"], "Stopping services")

    def do_restart(self):
        self._run_command_async(["restart"], "Restarting services")

    def do_toggle_pause(self):
        resuming = self._paused_until > time.time()

        def worker():
            endpoint = "/api/resume" if resuming else "/api/pause"
            body = {} if resuming else {"minutes": 15}
            res = fetch_dashboard_api(self.root_dir, endpoint, body=body, timeout=2.5)
            if isinstance(res, dict) and res.get("ok"):
                msg = "Filtering resumed." if resuming else "Filtering paused for 15 minutes."
                self.events.put(("line", msg))
                self.events.put(("status", (msg, True)))
            else:
                msg = "Could not reach dashboard API (start Netblock or open the Dashboard to pause)."
                self.events.put(("line", msg))
                self.events.put(("status", (msg, False)))
            self.refresh()

        threading.Thread(target=worker, daemon=True).start()

    def do_update(self):
        self._run_command_async(["update"], "Updating DNS and proxy lists")

    def do_doctor(self):
        self._run_command_async(["doctor"], "Running diagnostics")

    def do_config_check(self):
        self._run_command_async(["config", "check"], "Checking config.json")

    def do_dashboard(self, fragment=""):
        webbrowser.open(get_dashboard_url(self.root_dir, fragment=fragment))

    def do_setup(self):
        if messagebox.askyesno("First-time setup", "Create/verify virtual environment, install dependencies, and download block lists?"):
            self._run_command_async(["setup"], "Setting up Netblock", timeout=900)

    def do_install(self):
        if not self._require_admin("Installing boot tasks and firewall rules"):
            return
        if messagebox.askyesno("Windows startup & firewall",
                               "Install LAN firewall rules and register Netblock to start automatically at boot?"):
            self._run_command_async(["install"], "Installing boot tasks & firewall")

    def do_uninstall(self):
        if not self._require_admin("Removing boot tasks and firewall rules"):
            return
        if messagebox.askyesno("Windows startup & firewall",
                               "Remove Netblock boot tasks and Windows firewall rules?"):
            self._run_command_async(["uninstall"], "Removing boot tasks & firewall")

    def do_set_private(self):
        if not self._require_admin("Changing the Windows network profile"):
            return
        if messagebox.askyesno(
            "Switch network to Private",
            "Windows Firewall rules only allow LAN devices on a 'Private' network.\n\n"
            "Only confirm if you are on your OWN trusted home/office network (never on cafe or public Wi-Fi).\n\n"
            "Switch connected Public network(s) to Private now?",
            icon="warning",
        ):
            self._run_command_async(["-SetNetworkPrivate", "-Force"],
                                    "Switching network profile to Private", script="setup_firewall.ps1")

    def do_prevent_sleep(self):
        if not self._require_admin("Updating boot tasks and AC sleep timers"):
            return
        if messagebox.askyesno(
            "Keep PC awake on AC power",
            "If this PC sleeps, devices using it as DNS lose internet.\n\n"
            "Install/refresh boot tasks and disable automatic sleep/hibernate while plugged into AC power?\n"
            "(Reversible via 'Restore sleep'.)"
        ):
            self._run_command_async(["-PreventSleep"],
                                    "Updating boot tasks & AC sleep timers", script="install_tasks.ps1")

    def do_restore_sleep(self):
        if not self._require_admin("Restoring AC power sleep timers"):
            return
        self._run_command_async(["-RestoreSleep"], "Restoring original AC sleep timers", script="install_tasks.ps1")

    def _open_path(self, path, create_dir=False):
        p = pathlib.Path(path)
        if create_dir:
            p.mkdir(parents=True, exist_ok=True)
        if not p.exists():
            messagebox.showinfo("Not found", f"{p}\n\nRun setup or start Netblock first to create it.")
            return
        try:
            if os.name == "nt":
                os.startfile(str(p))
            else:
                webbrowser.open(p.as_uri())
        except OSError as exc:
            messagebox.showerror("Could not open", str(exc))

    def do_open_ca_folder(self):
        self._open_path(get_data_root(self.root_dir) / "data" / "mitm", create_dir=True)

    def do_open_user_dir(self):
        user_dir = os.environ.get("NETBLOCK_USER_DIR") or (get_data_root(self.root_dir) / "data" / "user")
        self._open_path(user_dir, create_dir=True)

    def do_open_config(self):
        cfg = os.environ.get("NETBLOCK_CONFIG") or (get_data_root(self.root_dir) / "config.json")
        self._open_path(cfg)

    def do_open_logs(self):
        self._open_path(get_data_root(self.root_dir) / "logs", create_dir=True)

    def set_tray(self, icon):
        self._tray_icon = icon


# ---------------------------------------------------------------------------
# System tray setup
# ---------------------------------------------------------------------------

def setup_tray(app):
    if not PYSTRAY_AVAILABLE or not PIL_AVAILABLE:
        return None

    icon_img = make_icon_image(64)
    if icon_img is None:
        return None

    def on_show(icon, item):
        app.root.after(0, lambda: (app.root.deiconify(), app.root.lift()))

    def on_exit(icon, item):
        if app._busy:
            app.root.after(0, lambda: (app.root.deiconify(), app.root.lift()))
            return
        icon.stop()
        app.root.after(0, app.root.destroy)

    menu = pystray.Menu(
        pystray.MenuItem("Netblock Control Panel", lambda i, it: None, enabled=False),
        pystray.Menu.SEPARATOR,
        pystray.MenuItem("Start", lambda i, it: app.root.after(0, app.do_start)),
        pystray.MenuItem("Stop", lambda i, it: app.root.after(0, app.do_stop)),
        pystray.MenuItem("Restart", lambda i, it: app.root.after(0, app.do_restart)),
        pystray.MenuItem(
            lambda item: "Resume Filtering" if app._paused_until > time.time() else "Pause 15 min",
            lambda i, it: app.root.after(0, app.do_toggle_pause),
        ),
        pystray.Menu.SEPARATOR,
        pystray.MenuItem("Open Dashboard", lambda i, it: app.root.after(0, app.do_dashboard)),
        pystray.MenuItem("Show Window", on_show, default=True),
        pystray.Menu.SEPARATOR,
        pystray.MenuItem("Exit", on_exit),
    )

    icon = pystray.Icon("netblock", icon_img, "Netblock", menu)
    threading.Thread(target=icon.run, daemon=True).start()
    return icon


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main():
    enable_dpi_awareness()
    if os.name == "nt" and not is_admin():
        tmp = tk.Tk()
        tmp.withdraw()
        result = messagebox.askyesno(
            "Administrator Access",
            "Netblock can manage Windows boot tasks and firewall rules with administrator privileges.\n\n"
            "Relaunch as administrator? (Choose No to open in Standard mode.)",
            icon="info",
            parent=tmp,
        )
        tmp.destroy()
        if result:
            elevate()

    root_dir = find_root()
    root = tk.Tk()
    app = NetblockApp(root, root_dir)

    tray = setup_tray(app)
    if tray is not None:
        app.set_tray(tray)

    root.mainloop()

    if tray is not None:
        try:
            tray.stop()
        except Exception:
            pass


if __name__ == "__main__":
    main()
