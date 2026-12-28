"""MANUAL real-browser scenario matrix for the pop-up guard (netblock/popupguard.py). Not part of the unittest suite
(the file name does not start with test_).

LOCAL ONLY: it serves a few fake pages from 127.0.0.1 on an ephemeral port, maps the fake hosts a.test / b.test /
accounts.google.com to 127.0.0.1 inside the browser (--host-resolver-rules), uses a throw-away browser profile, and
needs no proxy, no CA and no internet. It never touches your real netblock data (NETBLOCK_HOME is redirected).

    pip install playwright          # one-off; a system Chrome or Edge is used, no browser download needed
    python tests/browser_popups.py [--strict] [--only name1,name2] [--headed]

The guard script is built with popupguard.build_js() and inlined first in <head>, exactly like the proxy does.
Each row: what happened (POPUP = a new window opened, NAV = this tab went to another document, STAY = nothing
happened or only a same-document change), what is wanted, OK/FAIL. A full run takes a few minutes (sequential). Exit code 1 when a row fails. Without playwright
or a Chrome/Edge it prints a message and exits 0.

Expectations: ad techniques (script redirect right after a click on the page background, pop-ups from script-made
about:blank iframes, ...) must STAY; legitimate flows (real links, buttons, sign-in providers, hash / pushState,
reload) must keep working. A script redirect with NO click at all is allowed by default (SSO / redirect pages) and
blocked only with --strict. Redirect blocking needs the Navigation API (Chromium); Firefox / Safari are not covered.
"""
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import _isolate  # noqa: E402,F401  (redirects NETBLOCK_HOME & co. to temp folders before netblock is imported)
from netblock import popupguard  # noqa: E402
from netblock.config import DEFAULTS  # noqa: E402

STRICT = "--strict" in sys.argv
ONLY = set(sys.argv[sys.argv.index("--only") + 1].split(",")) if "--only" in sys.argv else None

S = {}      # name -> (expected, page script, action)

def sc(name, expect, js, action="bg", body=""):
    S[name] = (expect, js, action, body)


def on_click(body):
    return "document.addEventListener('click',function(){%s})" % body

IFR = "var f=document.createElement('iframe');f.style.display='none';document.body.appendChild(f);"
OVL = "position:fixed;left:0;top:0;width:100vw;height:100vh;z-index:99999;opacity:0"
# ---- ad techniques: must be blocked (STAY) ----
sc("open_on_bg_click", "STAY", "document.addEventListener('click',function(){window.open(AD)},true)")
sc("open_then_redirect_fallback", "STAY", on_click("var w=window.open(AD);if(!w||w.closed)location.href=AD"))
sc("anchor_click_blank", "STAY", on_click("var a=document.createElement('a');a.href=AD;a.target='_blank';document.body.appendChild(a);a.click()"))
sc("iframe_contentWindow_open", "STAY", on_click(IFR + "f.contentWindow.open(AD)"))
sc("iframe_contentWindow_open_via_src", "STAY", IFR + on_click("f.contentWindow.open(AD)"))
sc("iframe_anchor_click", "STAY", on_click(IFR + "var d=f.contentDocument;var a=d.createElement('a');a.href=AD;a.target='_blank';d.body.appendChild(a);a.click()"))
sc("iframe_srcdoc_open", "STAY", on_click("var f=document.createElement('iframe');f.style.display='none';f.srcdoc='<script>window.open(\"'+AD+'\")<\\/script>';document.body.appendChild(f)"))
sc("location_href_after_bg_click", "STAY", on_click("location.href=AD"))
sc("location_assign_after_bg_click", "STAY", on_click("location.assign(AD)"))
sc("location_replace_after_bg_click", "STAY", on_click("location.replace(AD)"))
sc("top_location_from_iframe", "STAY", IFR + on_click("f.contentWindow.eval('top.location.href=\"'+AD+'\"')"))
sc("window_location_setter_timer_after_click", "STAY", on_click("setTimeout(function(){location.href=AD},300)"))
sc("form_submit_blank", "STAY", on_click("var f=document.createElement('form');f.action=AD;f.target='_blank';document.body.appendChild(f);f.submit()"))
sc("form_submit_top", "STAY", on_click("var f=document.createElement('form');f.action=AD;document.body.appendChild(f);f.submit()"))
sc("synthetic_click_on_anchor_top", "STAY", on_click("var a=document.createElement('a');a.href=AD;document.body.appendChild(a);a.click()"))
sc("overlay_link", "STAY", "var a=document.createElement('a');a.href=AD;a.target='_blank';a.style.cssText='%s';document.body.appendChild(a)" % OVL)
sc("overlay_link_same_tab", "STAY", "var a=document.createElement('a');a.href=AD;a.style.cssText='%s';document.body.appendChild(a)" % OVL)
sc("meta_refresh_after_click", "STAY", on_click("var m=document.createElement('meta');m.httpEquiv='refresh';m.content='0;url='+AD;document.head.appendChild(m)"))
sc("script_open_no_gesture", "STAY", "setTimeout(function(){window.open(AD)},200)", "none")
# ---- legitimate flows: must keep working ----
sc("button_opens_window", "STAY" if STRICT else "POPUP", "document.getElementById('btn').addEventListener('click',function(){window.open(AD)})", "btn")
sc("button_redirects_top", "NAV", "document.getElementById('btn').addEventListener('click',function(){location.href=AD})", "btn")
sc("link_click_navigates", "NAV", "", "lnk")
sc("link_blank_click", "POPUP", "", "lnk_blank")
sc("form_user_submit", "NAV", "", "sub")
sc("same_site_script_redirect_after_bg_click", "NAV", on_click("location.href=SAME"))
sc("auth_host_redirect_after_bg_click", "NAV", on_click("location.href='http://accounts.google.com:%PORT%/signin'"))
sc("auth_window_open", "POPUP", "document.getElementById('btn').addEventListener('click',function(){window.open('http://accounts.google.com:%PORT%/o')})", "btn")
sc("hash_and_pushstate_ok", "STAY", on_click("location.hash='x';history.pushState({}, '', '/p/hash2')"))
sc("reload_ok", "STAY", on_click("location.reload()"))
sc("script_redirect_no_gesture", "STAY" if STRICT else "NAV", "setTimeout(function(){location.href=AD},200)", "none")

# ---- review round 1: frames, form fields, stray keys, named-target forms, <object> ----
POP = "STAY" if STRICT else "POPUP"      # strict blocks every script-opened cross-site window, even after a button click
FIELD = "<input id=q style='position:absolute;left:20px;top:80px'>"
BTN2 = "<button id=b style='position:absolute;left:20px;top:80px'>login</button>"
SIZE = "position:absolute;left:20px;top:80px;width:300px;height:100px;"
CHILD = "var f=document.createElement('iframe');f.src='/child';f.style.cssText='%s';document.body.appendChild(f);" % SIZE
# a same-origin iframe WITH a src (it gets its own injected guard) must judge a real click inside it by its own state
sc("src_iframe_early_read", POP, CHILD + "var w=f.contentWindow;", lambda pg: (pg.wait_for_timeout(500), pg.frames[1].click("#cb")))
sc("src_iframe_no_read", POP, CHILD, lambda pg: (pg.wait_for_timeout(500), pg.frames[1].click("#cb")))
# a script-written widget (document.write into an about:blank iframe): a real click on its button counts
sc("blank_iframe_widget_popup", POP,
   "var f=document.createElement('iframe');document.body.appendChild(f);var d=f.contentDocument;d.open();"
   "d.write('<button id=bb style=width:100px;height:40px>go</button>');d.close();"
   "d.getElementById('bb').onclick=function(){f.contentWindow.open(AD)};f.style.cssText='%s'" % SIZE,
   lambda pg: pg.frames[1].click("#bb"))
sc("click_inside_blank_iframe_then_top_redirect", "STAY",
   "var f=document.createElement('iframe');document.body.appendChild(f);var d=f.contentDocument;d.open();d.write('<body>x');d.close();"
   "f.style.cssText='%s';d.addEventListener('click',function(){top.location.href=AD})" % SIZE, lambda pg: pg.mouse.click(60, 120))
# real input in a text field (typing, Enter without a form, a checkbox), then a script redirect: legitimate
sc("otp_autosubmit_redirect", "NAV", "var i=document.getElementById('q');i.addEventListener('input',function(){if(i.value.length==4)setTimeout(function(){location.href=AD},200)})",
   lambda pg: (pg.click("#q"), pg.keyboard.type("1234")), FIELD)
sc("enter_without_form_then_redirect", "NAV", "document.getElementById('q').addEventListener('keydown',function(e){if(e.key=='Enter')setTimeout(function(){location.href=AD},300)})",
   lambda pg: (pg.click("#q"), pg.keyboard.type("x"), pg.keyboard.press("Enter")), FIELD)
sc("checkbox_then_redirect", "NAV", "document.getElementById('c').addEventListener('change',function(){setTimeout(function(){location.href=AD},300)})",
   lambda pg: pg.click("#c"), "<input type=checkbox id=c style='position:absolute;left:20px;top:80px'>")
sc("button_then_shift_then_redirect", "NAV", "document.getElementById('b').addEventListener('click',function(){setTimeout(function(){location.href=AD},900)})",
   lambda pg: (pg.click("#b"), pg.wait_for_timeout(200), pg.keyboard.press("Shift")), BTN2)
# form posts into a window the page did not have: named target, <base target=_blank>, requestSubmit
sc("form_named_target", "STAY", on_click("var f=document.createElement('form');f.action=AD;f.target='adwin';document.body.appendChild(f);f.submit()"))
sc("form_base_blank", "STAY", on_click("var b=document.createElement('base');b.target='_blank';document.head.appendChild(b);var f=document.createElement('form');f.action=AD;document.body.appendChild(f);f.submit()"))
sc("form_requestSubmit_named", "STAY", on_click("var f=document.createElement('form');f.action=AD;f.target='zz';var s=document.createElement('input');s.type='submit';f.appendChild(s);document.body.appendChild(f);f.requestSubmit()"))
sc("object_contentWindow_open", "STAY", on_click("var o=document.createElement('object');o.data='about:blank';document.body.appendChild(o);try{o.contentWindow.open(AD)}catch(e){}"))
sc("object_contentDocument_anchor", "STAY", on_click("var o=document.createElement('object');o.data='about:blank';document.body.appendChild(o);var d=o.contentDocument;var a=d.createElement('a');a.href=AD;a.target='_blank';d.body.appendChild(a);a.click()"))

# ---- review round 2: the page's OWN empty transparent link stretched over the player (absolute, not fixed) ----
def player(href, target, extra=""):
    return ("var pl=document.createElement('div');pl.style.cssText='position:absolute;left:10px;top:70px;width:640px;height:360px;background:#222';"
            "var a=document.createElement('a');a.href=" + href + ";" + ("a.target='_blank';" if target else "") +
            "a.style.cssText='position:absolute;inset:0;z-index:10;display:block;cursor:pointer';" + extra + "pl.appendChild(a);"
            "var f=document.createElement('iframe');f.style.cssText='width:100%;height:100%;border:0';pl.appendChild(f);document.body.appendChild(pl)")

click_player = lambda pg: pg.mouse.click(330, 190)  # noqa: E731
sc("abs_overlay_link_blank", "STAY", player("AD", True), click_player)
sc("abs_overlay_link_same_tab", "STAY", player("AD", False), click_player)
sc("abs_overlay_link_labelled", "POPUP", player("AD", True, "a.setAttribute('aria-label','Open article');"), click_player)   # accessible name: normal card link
sc("abs_overlay_link_samesite", "POPUP", player("SAME", True), click_player)      # same-site stretched link keeps working
sc("card_stretched_link_text", "POPUP", "var c=document.createElement('div');c.style.cssText='position:absolute;left:10px;top:70px;width:300px;height:120px;background:#eee';"
   "c.textContent='card text';var a=document.createElement('a');a.href=AD;a.target='_blank';a.style.cssText='position:absolute;inset:0;z-index:2';"
   "c.appendChild(a);document.body.appendChild(c)", lambda pg: pg.mouse.click(160, 130))
sc("big_link_with_text", "POPUP", "var a=document.createElement('a');a.href=AD;a.target='_blank';a.style.cssText='position:absolute;display:block;left:10px;top:70px;"
   "width:640px;height:360px;background:#cde';a.textContent='Featured story headline';document.body.appendChild(a)", click_player)

PAGE = """<!doctype html><html><head><meta charset=utf-8><title>%(name)s</title><script>%(guard)s</script></head>
<body style="margin:0"><div style="height:560px;width:900px;background:#fafafa">page</div>
<button id=btn style="position:absolute;left:20px;top:20px;width:80px;height:30px">btn</button>%(extra)s
<a id=lnk href="http://b.test:%(port)d/dest-link" style="position:absolute;left:120px;top:20px">link</a>
<a id=lnk_blank href="http://b.test:%(port)d/dest-blank" target=_blank style="position:absolute;left:220px;top:20px">blank</a>
<form action="http://b.test:%(port)d/dest-form" method=get style="position:absolute;left:340px;top:20px"><input type=submit id=sub value=go></form>
<script>window.__alive=1;var AD='http://b.test:%(port)d/AD';var SAME='http://a.test:%(port)d/same-site-dest';%(js)s</script></body></html>"""

class Handler(BaseHTTPRequestHandler):
    guard = ""

    def do_GET(self):
        port = self.server.server_port
        if self.path.startswith("/p/") and self.path[3:].split("?")[0] in S:
            name = self.path[3:].split("?")[0]
            js = S[name][1].replace("%PORT%", str(port))
            body = (PAGE % {"name": name, "guard": self.guard.replace("</script", "<\\/script"), "port": port, "js": js,
                            "extra": S[name][3]}).encode()
        elif self.path.startswith("/child"):           # same-origin iframe document that gets its own injected guard
            body = ("<!doctype html><html><head><meta charset=utf-8><script>%s</script></head><body style='margin:0'>"
                    "<button id=cb style='position:absolute;left:5px;top:5px'>go</button>"
                    "<script>document.getElementById('cb').onclick=function(){window.open('http://b.test:%d/AD')}</script>"
                    "</body></html>" % (self.guard.replace("</script", "<\\/script"), port)).encode()
        else:
            body = ("<title>dest</title>dest " + self.path).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass

def run_one(browser, port, name):
    expect, _js, action, _body = S[name]
    ctx = browser.new_context(viewport={"width": 1000, "height": 700})
    try:
        pg = ctx.new_page()
        opened = []
        ctx.on("page", lambda q: opened.append(q))
        start = "http://a.test:%d/p/%s" % (port, name)
        pg.goto(start, wait_until="domcontentloaded")
        pg.wait_for_timeout(250)
        try:
            if callable(action):
                action(pg)
            elif action == "bg":
                pg.mouse.click(600, 400)                # empty page background: not a control
            elif action != "none":
                pg.click("#" + action, timeout=3000)    # a real control
        except Exception:
            pass
        pg.wait_for_timeout(1200)
        cur = pg.url
        if opened:
            got = "POPUP"
        elif cur.split("#")[0].split("?")[0] != start:
            try:
                alive = pg.evaluate("window.__alive === 1")
            except Exception:
                alive = False
            got = "STAY" if (alive and cur.startswith("http://a.test:%d/" % port)) else "NAV"   # pushState: same document
        else:
            got = "STAY"
        try:
            blocked = pg.evaluate("document.documentElement.getAttribute('data-netblock-popups')")
        except Exception:
            blocked = None
        return got, expect, blocked
    finally:
        ctx.close()

def main():
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        print("playwright is not installed (pip install playwright); nothing to run.")
        return 0
    cfg = {"cosmetic": dict(DEFAULTS["cosmetic"], popup_strict=STRICT, popup_guard=True)}
    Handler.guard = popupguard.build_js(cfg)
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)          # ephemeral port, loopback only
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    # --no-proxy-server: a system proxy / PAC must never see these fake hosts
    args = ["--no-proxy-server", "--host-resolver-rules=MAP *.test 127.0.0.1, MAP accounts.google.com 127.0.0.1", "--no-first-run"]
    rows = []
    with sync_playwright() as p:
        browser = None
        for channel in ("msedge", "chrome"):
            try:
                browser = p.chromium.launch(channel=channel, headless="--headed" not in sys.argv, args=args)
                break
            except Exception:
                continue
        if browser is None:
            print("No Chrome or Edge found for Playwright (install one, or run 'playwright install chromium'); nothing to run.")
            srv.shutdown()
            return 0
        for name in S:
            if ONLY and name not in ONLY:
                continue
            try:
                got, want, blocked = run_one(browser, srv.server_port, name)
            except Exception as e:
                got, want, blocked = "ERR", S[name][0], str(e)[:50]
            rows.append("%-42s | got %-5s | want %-5s | %-4s | blocked-counter=%s" % (
                name, got, want, "OK" if got == want else "FAIL", blocked))
        browser.close()
    srv.shutdown()
    print("\n".join(rows))
    fails = sum(1 for r in rows if "| FAIL |" in r)
    print("TOTAL %d FAIL %d (%s mode)" % (len(rows), fails, "strict" if STRICT else "default"))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
