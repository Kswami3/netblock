"""Headless-browser check of the injected JS heuristics.

Builds a page with a newsletter modal, a bottom subscribe bar, a floating corner video, a cookie
banner, a fixed navbar (must survive) and normal content (must survive), injects the real
CSS/JS, loads it in headless Chrome/Edge and prints which elements ended up hidden.

Run:  .venv\\Scripts\\python.exe tests\\browser_check.py
"""
import pathlib
import shutil
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from netblock import cosmetic  # noqa: E402
from netblock.config import load_config  # noqa: E402

CANDIDATES = [
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
]
browser = next((c for c in CANDIDATES if pathlib.Path(c).exists()), None) or shutil.which("chrome")
if not browser:
    sys.exit("no Chrome/Edge found")

cfg = load_config()
html = """<!doctype html><html><head><meta charset=utf-8><title>t</title>%s</head><body style="margin:0">
<nav id=navbar style="position:fixed;top:0;left:0;right:0;height:50px;background:#eee;z-index:1000">
  <a href=#>Home</a> <a href=#>News</a> <button>Subscribe</button></nav>
<main id=content style="padding:80px 20px;height:2000px"><h1>Article</h1><p>Real content here.</p></main>
<div id=modal style="position:fixed;inset:0;background:rgba(0,0,0,.6);z-index:9999">
  <div style="background:#fff;margin:100px auto;width:400px;padding:20px">
  <h2>Subscribe to our newsletter</h2><input type=email><button aria-label=Close class=close>x</button></div></div>
<div id=bar style="position:fixed;bottom:0;left:0;right:0;height:80px;background:#fc0;z-index:500">
  Get the app for 20%% off exclusive offer <button class=close-btn>close</button></div>
<div id=floatvid style="position:fixed;bottom:10px;right:10px;width:320px;height:180px;z-index:50"><video></video></div>
<div id=cookie class=cookie-banner>We use cookies</div>
<script>
  setTimeout(function(){
    var ids=['navbar','content','modal','bar','floatvid','cookie'], out={};
    ids.forEach(function(i){var e=document.getElementById(i);
      out[i]=getComputedStyle(e).display==='none'?'HIDDEN':'visible';});
    document.title=JSON.stringify(out);
  }, 4000);
</script></body></html>""" % ("<style>%s</style><script>%s</script>" % (cosmetic.build_css(cfg), cosmetic.build_js(cfg)))

page = ROOT / "logs" / "_browser_check.html"
page.parent.mkdir(exist_ok=True)
page.write_text(html, encoding="utf-8")

r = subprocess.run([browser, "--headless=new", "--disable-gpu", "--virtual-time-budget=8000",
                    "--dump-dom", page.as_uri()], capture_output=True, text=True, timeout=60)
import re
m = re.search(r"<title>(\{.*?\})</title>", r.stdout.replace("&quot;", '"'))
print(m.group(1) if m else "no result; stderr: " + r.stderr[-500:])
