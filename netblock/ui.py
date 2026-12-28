"""Static assets of the dashboard (served by dashboard.py). The page is built with DOM calls and
textContent only - domain names in the query log are attacker-influenced, so never markup."""

HTML = b"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>netblock</title><link rel="stylesheet" href="/app.css"></head><body>
<header>
  <div class="brand"><h1>netblock</h1><div id="status" class="statuspill">connecting...</div></div>
  <div class="actions">
    <button id="tokenbtn" hidden>Enter token</button>
    <select id="pausemin" aria-label="Pause duration"><option value="5">5 min</option><option value="15">15 min</option><option value="30">30 min</option><option value="60">60 min</option></select>
    <button id="pause">Pause blocking 5 min</button>
    <button id="themebtn" type="button" title="Switch light or dark theme">Theme: Auto</button>
  </div>
</header>
<nav id="tabs" role="tablist" aria-label="Sections"></nav>
<div id="banner" class="banner" role="status" hidden></div>
<div id="warnbanner" class="banner warnbanner" role="alert" hidden></div>
<div id="backdrop" class="backdrop" hidden></div>
<div id="explain" class="form modal" role="dialog" aria-live="polite" aria-label="Why this name is blocked or allowed" tabindex="-1" hidden></div>
<main>
<section data-tab="Overview">
  <div id="laptop" class="panel laptop" role="status" hidden></div>
  <div class="cards" id="cards"></div>
  <h2>Page-filtering proxy (layer 2)</h2><div class="cards" id="layer2"></div>
  <div id="detectwrap" hidden><h2>Threat detections</h2><div class="cards" id="detect"></div></div>
  <h2>Last 14 days</h2><div id="history" class="panel"></div>
  <div class="cols">
    <div class="panel"><h2>Top blocked</h2><div class="tablewrap"><table id="topblocked"></table></div></div>
    <div class="panel"><h2>Devices seen</h2><div class="tablewrap"><table id="topclients"></table></div><h2>Upstream resolvers</h2><div class="tablewrap"><table id="upstreams"></table></div></div>
  </div>
  <h2>Recent queries</h2>
  <div class="toolbar">
    <div id="logpills" class="chips"></div>
    <input id="filter" aria-label="Filter the query log" placeholder="filter by domain, device, blocked, allowed ...">
  </div>
  <div class="tablewrap"><table id="log"></table></div>
</section>
<section data-tab="Security">
  <p class="hint">Notable things the DNS filter saw: malware / phishing blocks, look-alike domains, odd DNS patterns, new devices.
  Ordinary ad and tracker blocks are only counted, not listed here.</p>
  <div class="cards" id="secsummary"></div>
  <div class="actions"><input id="seckind" aria-label="Event kind" placeholder="kind (threat, lookalike, dga, tunnel ...)">
  <select id="secsev" aria-label="Minimum severity"><option value="">any severity</option><option value="low">low and up</option><option value="medium">medium and up</option>
  <option value="high">high and up</option><option value="critical">critical only</option></select>
  <button id="secrefresh">Refresh</button><button id="secclear" class="danger">Clear events</button></div>
  <p id="sechint" class="hint"></p><div class="tablewrap"><table id="events"></table></div>
</section>
<section data-tab="Devices">
  <h2>Devices on your network</h2>
  <p class="hint" id="invhint">Seen on the network (from the router table) or in DNS queries. Names you give them are kept on this PC only.</p>
  <div class="tablewrap"><table id="inventory"></table></div>
  <div id="virtualrow" hidden></div>
  <h2>Rules per device</h2>
  <p class="hint">Rules per device (matched by IP or MAC address). Block services, enable
  the adult-content filter, force safe search, or set downtime schedules. Devices without a rule use the global settings.</p>
  <div id="devices"></div><div class="actions"><button id="adddev" class="primary">+ Add device rule</button></div>
  <form id="devform" class="form" hidden></form>
  <div id="airule" class="form ai-only" hidden>
    <h2>Describe a rule in words (optional AI assistant)</h2>
    <p class="hint">For example: block tiktok for Kids tablet after 9pm until 7am. Common sentences are understood on this PC
    without any AI model; a model is only asked when they are not. You always get a preview first - nothing is saved until you click Save rule.</p>
    <div class="row"><input id="airuletext" maxlength="500" aria-label="Describe the rule in words" placeholder="block tiktok for Kids tablet after 9pm until 7am">
    <button id="airulego" class="primary">Preview rule</button></div>
    <div id="airuleout" aria-live="polite"></div>
  </div>
</section>
<section data-tab="Blocking">
  <h2>Block whole services for everyone</h2><p class="hint">Click any service to toggle blocking across all devices.</p><div id="services" class="chips"></div>
  <h2>Filter categories</h2><p class="hint">DNS block list categories. Per-device categories only apply to devices you assign them to.</p><div id="cats" class="catgrid"></div>
  <h2>Search</h2><div id="globals" class="chips"></div>
</section>
<section data-tab="Lists">
  <div class="actions"><button id="updatelists" class="primary">Update lists now</button><span id="listmsg" class="hint"></span></div>
  <h2>DNS block lists (layer 1)</h2>
  <div class="tablewrap"><table id="listtable"></table></div>
  <h2>Proxy filter lists (layer 2)</h2>
  <div class="tablewrap"><table id="proxylisttable"></table></div>
  <div id="pinstablewrap"></div>
  <div id="tempallow"></div>
  <div class="cols">
    <div class="panel"><h2>Always allow</h2><div class="tablewrap"><table id="allowtable"></table></div></div>
    <div class="panel"><h2>Always block</h2><div class="tablewrap"><table id="blocktable"></table></div></div>
  </div>
  <h2>Add a domain</h2><div class="row"><input id="newdomain" aria-label="Domain to allow or block" placeholder="example.com"><button id="doallow">Allow</button><button id="doblock" class="danger">Block</button></div>
</section>
<section data-tab="Report">
  <p class="hint">A plain-text summary of what was blocked, which devices were busiest, security events and list health.
  Built on this PC from your own data; nothing is sent anywhere.</p>
  <div class="actions"><label>Days <select id="repdays"><option value="7">7</option><option value="14">14</option>
  <option value="30">30</option><option value="90">90</option></select></label>
  <button id="repgo" class="primary">Generate</button><button id="repsave">Save on this PC</button>
  <button id="repdl">Download .md</button><button id="repview" type="button">Raw markdown</button><button id="aisum" class="ai-only" hidden>Summarize with AI</button><span id="repmsg" class="hint"></span></div>
  <div id="aisumout" class="form" aria-live="polite" hidden></div>
  <div id="reportrich" class="reportrich"></div>
  <pre id="reporttext" class="report" hidden></pre>
</section>
<section data-tab="Settings">
  <h2>Upstream DNS</h2><p class="hint">Where allowed lookups are forwarded. Encrypted = DNS-over-TLS.</p>
  <div id="presets" class="chips"></div><div class="row"><input id="customup" aria-label="Custom upstream resolvers" placeholder="custom, comma separated: 9.9.9.9, tls://dns.quad9.net"><button id="saveup" class="primary">Save</button></div>
  <p id="upmsg" class="hint"></p>
  <h2>AI assistant (optional, off by default)</h2>
  <div id="aicard" class="form"></div>
</section>
<section data-tab="Setup">
  <p class="hint">Test DNS on one device before changing network settings.</p>
  <div id="setupcards" class="cards"></div>
  <div id="setupwarn" class="banner warnbanner" hidden></div>
  <h2>Quick instructions by device</h2>
  <div id="ostabs" class="chips"></div>
  <div id="osguide" class="panel"></div>
  <h2>Checklist</h2>
  <ol id="steps"></ol>
</section>
</main><div id="toast" role="status"></div>
<script src="/app.js"></script></body></html>"""

CSS = b"""
:root{--bg:#f8fafc;--fg:#0f172a;--mut:#526075;--line:#dbe3ee;--card:#ffffff;--card2:#f1f5f9;--bad:#b91c1c;--ok:#15803d;--acc:#1d4ed8;--accfg:#fff;--warn:#9a5200;--warnbg:#fff7ed;--sh:0 1px 3px rgba(15,23,42,.06)}
@media(prefers-color-scheme:dark){:root{--bg:#0f141c;--fg:#e5ebf3;--mut:#94a3b8;--line:#263042;--card:#161d29;--card2:#1c2534;--bad:#f87171;--ok:#4ade80;--acc:#60a5fa;--accfg:#0b1220;--warn:#ffcc80;--warnbg:#291f12;--sh:0 1px 3px rgba(0,0,0,.35)}}
:root[data-theme="light"]{--bg:#f8fafc;--fg:#0f172a;--mut:#526075;--line:#dbe3ee;--card:#ffffff;--card2:#f1f5f9;--bad:#b91c1c;--ok:#15803d;--acc:#1d4ed8;--accfg:#fff;--warn:#9a5200;--warnbg:#fff7ed;--sh:0 1px 3px rgba(15,23,42,.06)}
:root[data-theme="dark"]{--bg:#0f141c;--fg:#e5ebf3;--mut:#94a3b8;--line:#263042;--card:#161d29;--card2:#1c2534;--bad:#f87171;--ok:#4ade80;--acc:#60a5fa;--accfg:#0b1220;--warn:#ffcc80;--warnbg:#291f12;--sh:0 1px 3px rgba(0,0,0,.35)}
[hidden]{display:none!important}*{box-sizing:border-box}
body{margin:0;padding:18px 20px 44px;background:var(--bg);color:var(--fg);font:14px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;max-width:1220px;margin-inline:auto}
header{display:flex;flex-wrap:wrap;gap:12px;align-items:center;justify-content:space-between;padding-bottom:8px}
.brand{display:flex;flex-wrap:wrap;align-items:center;gap:10px}
h1{margin:0;font-size:21px;font-weight:700;letter-spacing:-.02em}
.statuspill{display:inline-flex;align-items:center;gap:6px;background:var(--card);border:1px solid var(--line);border-radius:999px;padding:4px 12px;font-size:12.5px;color:var(--mut);box-shadow:var(--sh)}
.statuspill.paused{border-color:var(--warn);color:var(--warn);background:var(--warnbg);font-weight:600}
h2{font-size:12px;margin:20px 0 8px;color:var(--mut);text-transform:uppercase;letter-spacing:.06em;font-weight:700}
nav{display:flex;gap:4px;flex-wrap:wrap;margin:10px 0 16px;border-bottom:1px solid var(--line)}
nav button{border:0;border-bottom:2px solid transparent;border-radius:6px 6px 0 0;background:none;padding:9px 14px;font-weight:600;color:var(--mut);white-space:nowrap}
nav button:hover{color:var(--fg);background:var(--card2);border-color:transparent}
nav button.on{color:var(--acc);border-bottom-color:var(--acc)}
.laptop{border-left:4px solid var(--warn);margin-bottom:10px}.laptop.protected{border-left-color:var(--ok)}
.laptop.off{border-left-color:var(--bad)}.laptop b{font-size:16px}.laptop p{margin:4px 0 0}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(165px,1fr));gap:10px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:13px 14px;box-shadow:var(--sh)}
.card b{display:block;font-size:21px;line-height:1.2;margin-bottom:3px;overflow-wrap:anywhere}
.card span{color:var(--mut);font-size:12px}
.card .copyrow{margin-top:8px;display:flex;gap:6px;flex-wrap:wrap}
.panel{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px;box-shadow:var(--sh)}
.panel>h2:first-child{margin-top:0}
.cols{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,340px),1fr));gap:14px;margin-top:14px}
table{width:100%;border-collapse:collapse;font-size:13.5px}
th{font-size:11.5px;text-transform:uppercase;letter-spacing:.04em;color:var(--mut);font-weight:600;background:var(--card2);white-space:nowrap}
td,th{padding:7px 9px;border-bottom:1px solid var(--line);text-align:left;vertical-align:middle;word-break:normal;overflow-wrap:break-word}
tbody tr:hover{background:var(--card2)}
td.n{text-align:right;white-space:nowrap;color:var(--mut);font-variant-numeric:tabular-nums}
td.nw{white-space:nowrap}
td.dom{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12.5px;overflow-wrap:anywhere;word-break:break-word;min-width:110px}
td.dom .domtxt{display:block;max-width:340px;overflow-wrap:anywhere;word-break:break-word}
#topblocked td.dom .domtxt{max-width:260px}
td.devcol{max-width:150px;overflow-wrap:break-word}
#log td,#log th{padding:6px 7px}
.cell-actions{display:flex;flex-wrap:wrap;gap:4px;align-items:center}
.cell-actions button.danger{white-space:normal;text-align:left;line-height:1.25}
.blocked{color:var(--bad);font-weight:600}.allowed,.cached{color:var(--ok)}.refused,.error,.rewritten{color:var(--mut)}
button{font:inherit;font-size:13px;border:1px solid var(--line);background:var(--card);color:var(--fg);border-radius:7px;padding:5px 11px;cursor:pointer;transition:border-color .12s,background .12s}
button:hover{border-color:var(--acc);background:var(--card2)}
button:disabled{opacity:.55;cursor:default}
button:focus-visible,input:focus-visible,select:focus-visible,#explain:focus{outline:2px solid var(--acc);outline-offset:2px}
button.primary,.chips button.on{background:var(--acc);color:var(--accfg);border-color:var(--acc)}
button.primary:hover,.chips button.on:hover{opacity:.92;background:var(--acc);color:var(--accfg)}
button.danger{color:var(--bad)}button.danger:hover{border-color:var(--bad)}
button.sm{padding:3px 8px;font-size:12px}
input[type=text],input:not([type]),input[type=time]{padding:7px 10px;border:1px solid var(--line);border-radius:7px;background:var(--card);color:var(--fg);font:inherit}
.toolbar{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin:8px 0}
.toolbar input{flex:1;min-width:220px}
#filter,.row input{width:100%}.row{display:flex;gap:8px;flex-wrap:wrap}.row input{flex:1;min-width:200px}
.actions{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin:10px 0}.tablewrap{overflow-x:auto}.hint{color:var(--mut)}
.chips{display:flex;flex-wrap:wrap;gap:6px}
.catgrid{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:10px}
.catcard{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px;display:flex;justify-content:space-between;align-items:flex-start;gap:10px;box-shadow:var(--sh)}
.catcard.on{border-color:var(--acc)}
.catcard b{display:block;font-size:14px;margin-bottom:2px}
.catcard p{margin:0;font-size:12px;color:var(--mut)}
.dev{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:13px 14px;margin:8px 0;display:flex;gap:12px;justify-content:space-between;align-items:center;flex-wrap:wrap;box-shadow:var(--sh)}
.dev b{font-size:15px}.tag{display:inline-block;background:var(--card2);border:1px solid var(--line);border-radius:12px;padding:1px 9px;margin:4px 4px 0 0;font-size:12px}
.form{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px;display:grid;gap:10px;box-shadow:var(--sh)}
.form label{display:grid;gap:4px;font-weight:600;font-size:13px}.form .chk{display:flex;gap:8px;align-items:center;font-weight:400}
.form fieldset{border:1px solid var(--line);border-radius:8px;padding:10px 12px;display:grid;gap:8px}.form legend{color:var(--mut);font-size:12px;font-weight:600;padding:0 6px}
.hist{display:grid;grid-template-columns:64px 1fr 160px;gap:10px;align-items:center;margin:4px 0}
.hist progress{width:100%;height:12px;accent-color:var(--acc)}
.hist .histmeta{text-align:right;font-size:12.5px;color:var(--mut);white-space:nowrap;font-variant-numeric:tabular-nums}
#toast{position:fixed;bottom:18px;left:50%;transform:translateX(-50%);background:var(--fg);color:var(--bg);padding:9px 18px;border-radius:9px;opacity:0;transition:opacity .2s;pointer-events:none;z-index:100;box-shadow:0 4px 16px rgba(0,0,0,.25)}#toast.show{opacity:1}
.banner{background:var(--card);border:1px solid var(--acc);border-left:4px solid var(--acc);border-radius:8px;padding:10px 14px;margin:0 0 12px;box-shadow:var(--sh)}
.warnbanner{border-color:var(--warn);border-left-color:var(--warn);background:var(--warnbg);color:var(--fg)}
.warnbanner ul{margin:4px 0 0;padding-left:18px}
.backdrop{position:fixed;inset:0;background:rgba(15,23,42,.45);z-index:40}
.modal{position:fixed;top:50%;left:50%;transform:translate(-50%,-50%);width:min(680px,94vw);max-height:85vh;overflow:auto;z-index:50;box-shadow:0 14px 40px rgba(0,0,0,.35)}
select{font:inherit;font-size:13px;padding:5px 8px;border:1px solid var(--line);border-radius:7px;background:var(--card);color:var(--fg)}
.sev{display:inline-block;border-radius:10px;padding:1px 8px;font-size:11.5px;font-weight:600;border:1px solid var(--line);white-space:nowrap}
.sev-info{color:var(--mut)}.sev-low{color:var(--acc);border-color:var(--acc)}.sev-medium{color:var(--warn);border-color:var(--warn)}.sev-high,.sev-critical{color:var(--bad);border-color:var(--bad)}
.sev-critical{background:var(--bad);color:var(--bg)}
.badge{display:inline-block;background:var(--acc);color:var(--accfg);border-radius:10px;padding:1px 7px;margin-left:5px;font-size:11px;white-space:nowrap}
.badge-warn{background:var(--warnbg);color:var(--warn);border:1px solid var(--warn)}
pre.report{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px;white-space:pre-wrap;word-break:break-word;max-height:70vh;overflow:auto}
.reportrich{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px 18px;box-shadow:var(--sh)}
.reportrich h2{margin:16px 0 6px;font-size:15px;text-transform:none;letter-spacing:0;color:var(--fg);border-bottom:1px solid var(--line);padding-bottom:4px}
.reportrich h1{font-size:19px;margin:0 0 8px}
.reportrich ul{margin:6px 0 10px;padding-left:20px}
.reportrich p{margin:6px 0}
#explain ul{margin:4px 0;padding-left:20px}td.sm{font-size:12px;color:var(--mut)}
.form pre{background:var(--bg);border:1px solid var(--line);border-radius:6px;padding:8px;margin:0;overflow:auto;white-space:pre-wrap;word-break:break-word}
ol#steps li,.ossteps li{margin:9px 0}code{background:var(--card2);border:1px solid var(--line);padding:1px 6px;border-radius:4px;user-select:all;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12.5px}
@media(max-width:640px){
  body{padding:12px 10px 36px}
  nav{flex-wrap:nowrap;overflow-x:auto;-webkit-overflow-scrolling:touch}
  .hist{grid-template-columns:52px 1fr 118px;gap:6px}
}
"""

JS = rb"""
'use strict';
var token = '';
try { token = sessionStorage.getItem('nbtoken') || ''; } catch (e) {}
var authPrompted = false, authFailed = false, lockOnly = false, lockRetries = 0;
/* A wrong / missing token makes every parallel call fail with 401. Ask for the token ONCE per page load (calls that were
   already in flight with the old token are ignored); after that a button in the header lets the user retry on purpose. */
function setToken(t) {
  if (t === null || t === '') return;
  token = t; try { sessionStorage.setItem('nbtoken', token); } catch (e) {}
  authFailed = false; lockOnly = false; lockRetries = 0; $('tokenbtn').hidden = true;
  if (loaders[currentTab]) loaders[currentTab]();
  loadAi();
}
function authError() {
  authFailed = true; lockOnly = false; $('tokenbtn').hidden = false;
  if (!authPrompted) { authPrompted = true; setToken(prompt('Dashboard token:')); }
  else toast('The dashboard token is missing or wrong - use "Enter token".');
}
function api(path, body) {
  if (authFailed) return Promise.reject(new Error('auth'));     /* no requests while the token is wrong or locked out */
  var sent = token, h = {'X-Netblock': '1'}; if (token) h['X-Netblock-Token'] = token;
  var o = {headers: h, cache: 'no-store'};
  if (body !== undefined) { o.method = 'POST'; o.body = JSON.stringify(body); h['Content-Type'] = 'application/json'; }
  return fetch(path, o).then(function (r) {
    if (r.status === 401) { if (sent === token) authError(); throw new Error('auth'); }
    if (r.status === 429 && r.headers.get('Retry-After')) {
      if (!authFailed) {
        authFailed = true; lockOnly = true; $('tokenbtn').hidden = false;
        if (lockRetries < 3) {      /* locked out (maybe by another user of this PC): ONE retry after the delay, never a hammer */
          var secs = Math.max(1, Math.min(120, parseInt(r.headers.get('Retry-After'), 10) || 60)); lockRetries++;
          toast('Too many wrong-token attempts - trying again in ' + secs + ' s.');
          setTimeout(function () {
            if (!lockOnly) return;
            lockOnly = false; authFailed = false; $('tokenbtn').hidden = true;
            if (loaders[currentTab]) loaders[currentTab]();
          }, (secs + 1) * 1000);
        } else toast('Still locked out - wait a minute, then use "Enter token".');
      }
      throw new Error('auth');
    }
    lockRetries = 0;
    return r.json().then(function (j) {
      if (!r.ok) {
        var err = new Error(j.error || ('error ' + r.status)); err.data = j; err.status = r.status;
        if (!j.requires_confirm) toast(j.error || ('error ' + r.status));
        throw err;
      }
      return j;
    });
  });
}
function $(id) { return document.getElementById(id); }
function el(tag, text, cls) { var e = document.createElement(tag); if (text !== undefined) e.textContent = text; if (cls) e.className = cls; return e; }
function setCls(node, cls) { node.className = cls; }
/* A handler that returns a promise keeps its button disabled until the request settles (no double clicks). */
function guard(b, fn) {
  return function (ev) {
    if (b.disabled) return;
    var r = fn(ev);
    if (r && typeof r.then === 'function') { b.disabled = true; var done = function () { b.disabled = false; }; r.then(done, done); }
  };
}
function btn(label, fn, cls) { var b = el('button', label, cls); b.type = 'button'; b.onclick = guard(b, fn); return b; }
function bind(id, fn) { var b = $(id); b.onclick = guard(b, fn); }
/* Tables that refresh by polling are not rebuilt while the pointer is on a button / the keyboard focus is in the table:
   a click that straddles a rebuild used to be lost. `force` = the user asked for this refresh. */
var hoverBtn = false;
document.addEventListener('mouseover', function (e) { var t = e.target; hoverBtn = !!(t && t.closest && t.closest('td button, td input, td select')); });
function interacting() { var a = document.activeElement; return hoverBtn || !!(a && a.closest && a.closest('table')); }
function putLive(node, kids, force) { if (force || !interacting()) put(node, kids); }
function put(node, kids) { node.replaceChildren.apply(node, kids); }
var toastTimer;
function toast(msg) { var t = $('toast'); t.textContent = msg; t.className = 'show'; clearTimeout(toastTimer); toastTimer = setTimeout(function () { t.className = ''; }, 3500); }
function saveBlob(blob, filename) {
  var a = el('a'), url = URL.createObjectURL(blob);
  a.href = url; a.download = filename; document.body.appendChild(a); a.click(); a.remove();
  setTimeout(function () { URL.revokeObjectURL(url); }, 2000);
}
function copyText(text, label) {
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(text).then(function () { toast((label || 'Copied') + ' copied'); }, function () { toast('Select the code to copy'); });
  } else {
    var ta = el('textarea'); ta.value = text; document.body.appendChild(ta); ta.select();
    try { document.execCommand('copy'); toast((label || 'Copied') + ' copied'); } catch (e) { toast('Select the code to copy'); }
    ta.remove();
  }
}
function card(label, value) { var c = el('div', undefined, 'card'); c.appendChild(el('b', String(value))); c.appendChild(el('span', label)); return c; }
function fmtTime(t) { return t ? new Date(t * 1000).toLocaleString() : 'never'; }
var SEV = ['info', 'low', 'medium', 'high', 'critical'];
function sevChip(sev) { var s = SEV.indexOf(sev) >= 0 ? sev : 'info'; return el('span', s, 'sev sev-' + s); }
function cell(text, cls) { return el('td', text === undefined || text === null || text === '' ? '-' : String(text), cls); }
function domCell(name) { var td = el('td', undefined, 'dom'); td.appendChild(el('span', name, 'domtxt')); return td; }
function head(cols) { var tr = el('tr'); cols.forEach(function (h) { tr.appendChild(el('th', h)); }); return tr; }
function emptyRow(msg, span) { var tr = el('tr'), td = el('td', msg, 'hint'); if (span) td.colSpan = span; tr.appendChild(td); return tr; }
function fmtUp(s) { return s > 3600 ? Math.floor(s / 3600) + 'h ' + Math.floor(s % 3600 / 60) + 'm' : Math.floor(s / 60) + 'm ' + (s % 60) + 's'; }
function ago(t) { if (!t) return 'never'; var s = Math.max(0, Math.floor(Date.now() / 1000 - t)); return s < 60 ? 'just now' : s < 3600 ? Math.floor(s / 60) + ' min ago' : s < 172800 ? Math.floor(s / 3600) + ' h ago' : Math.floor(s / 86400) + ' days ago'; }
function chips(box, items, onclick) {
  put(box, items.map(function (it) { var b = btn(it.label, function () { return onclick(it); }, it.on ? 'on' : ''); b.title = it.title || ''; return b; }));
}

/* ---- theme toggle (Auto / Light / Dark) */
var THEMES = ['auto', 'light', 'dark'];
var themeMode = 'auto';
try { var savedTheme = localStorage.getItem('nbtheme'); if (THEMES.indexOf(savedTheme) >= 0) themeMode = savedTheme; } catch (e) {}
function applyTheme(mode) {
  themeMode = THEMES.indexOf(mode) >= 0 ? mode : 'auto';
  if (themeMode === 'auto') delete document.documentElement.dataset.theme;
  else document.documentElement.dataset.theme = themeMode;
  $('themebtn').textContent = 'Theme: ' + themeMode.charAt(0).toUpperCase() + themeMode.slice(1);
  try { localStorage.setItem('nbtheme', themeMode); } catch (e) {}
}
applyTheme(themeMode);
$('themebtn').onclick = function () { applyTheme(THEMES[(THEMES.indexOf(themeMode) + 1) % THEMES.length]); };

/* ---- device label cache (maps IP -> friendly name) */
var devLabels = {};
function refreshDevLabels() {
  api('/api/devices').then(function (d) {
    var m = {};
    (d.devices || []).forEach(function (v) {
      var lbl = v.label || v.hostname || '';
      if (lbl && v.last_ip) m[v.last_ip] = lbl;
      (v.ips || []).forEach(function (ip) { if (lbl && ip) m[ip] = lbl; });
    });
    devLabels = m;
  }).catch(function () {});
}
function devName(ip) { return devLabels[ip] ? devLabels[ip] + ' (' + ip + ')' : ip; }

/* ---- category metadata */
var CAT_INFO = {
  ads: ['Ads & Banners', 'Web, app, and mobile ad networks'],
  regional_ads: ['Regional Ads', 'Non-English and regional ad networks'],
  trackers: ['Trackers & Telemetry', 'Analytics, OS telemetry, and cross-site tracking'],
  threats: ['Malware & Phishing', 'Known malicious, phishing, and scam domains'],
  doh_bypass: ['DoH Bypass', 'Blocks public DNS-over-HTTPS servers apps use to evade filtering'],
  social_tracking: ['Social Trackers', 'Social media pixels and tracking beacons'],
  adult: ['Adult Content', 'Adult websites (applied per device rule)'],
  gambling: ['Gambling', 'Betting and casino websites (applied per device rule)'],
  nrd: ['Newly Registered Domains', 'Domains registered in the last 7 days (common phishing source)']
};
function catTitle(id) { return CAT_INFO[id] ? CAT_INFO[id][0] : id.replace(/_/g, ' '); }
function catDesc(id) { return CAT_INFO[id] ? CAT_INFO[id][1] : ''; }

/* ---- tabs */
var tabs = Array.prototype.slice.call(document.querySelectorAll('section[data-tab]'));
var loaders = {};
var currentTab = '';
function showTab(name) {
  currentTab = name;
  tabs.forEach(function (s) { s.hidden = s.getAttribute('data-tab') !== name; });
  Array.prototype.forEach.call($('tabs').children, function (b) { var on = b.textContent === name; b.className = on ? 'on' : ''; b.setAttribute('aria-selected', on ? 'true' : 'false'); });
  try { sessionStorage.setItem('nbtab', name); } catch (e) {}
  if (loaders[name]) loaders[name]();
  if (!AI.loaded) loadAi();
}
put($('tabs'), tabs.map(function (s) { var n = s.getAttribute('data-tab'); var b = btn(n, function () { showTab(n); }); b.setAttribute('role', 'tab'); b.setAttribute('aria-selected', 'false'); return b; }));

/* ---- overview */
var lastPaused = false;
function pauseBtnLabel() {
  var mins = parseInt($('pausemin').value, 10) || 5;
  return 'Pause blocking ' + mins + ' min';
}
$('pausemin').onchange = function () { if (!lastPaused) $('pause').textContent = pauseBtnLabel(); };
function applyStatus(s) {
  lastPaused = !!s.paused;
  var left = s.paused && s.paused_until ? Math.max(1, Math.ceil((s.paused_until - Date.now() / 1000) / 60)) : 0;
  var st = $('status');
  st.textContent = (s.paused ? 'PAUSED' + (left ? ' (' + left + 'm left)' : '') + ' - ' : '') + s.domains.toLocaleString() + ' domains blocked | up ' + fmtUp(s.uptime_s);
  setCls(st, s.paused ? 'statuspill paused' : 'statuspill');
  $('banner').hidden = !s.loading;
  if (s.loading) $('banner').textContent = 'Starting up: the block lists are still loading, so only the built-in rules are active for the first minute or so.';
  var warns = s.warnings || [];
  var wb = $('warnbanner');
  if (warns.length) {
    var ul = el('ul');
    warns.forEach(function (w) { ul.appendChild(el('li', String(w))); });
    put(wb, [el('b', 'Attention needed'), ul]);
    wb.hidden = false;
  } else {
    wb.hidden = true;
  }
  var pb = $('pause');
  pb.textContent = s.paused ? 'Resume blocking' : pauseBtnLabel();
  setCls(pb, s.paused ? 'primary' : '');
  $('pausemin').hidden = !!s.paused;
}
/* is the PC netblock runs on protected itself? (absent when it is not a Windows PC) */
function drawLaptop(l) {
  var box = $('laptop');
  box.hidden = !l;
  if (!l) return;
  setCls(box, 'panel laptop ' + l.state);
  put(box, [el('b', l.title)].concat(l.problems.map(function (p) { return el('p', p, 'hint'); })));
}
function loadStatus() {
  api('/api/stats').then(applyStatus).catch(function () {});
}
var logFilterKind = '';
var LOG_PILLS = [{id: '', label: 'All'}, {id: 'blocked', label: 'Blocked'}, {id: 'allowed', label: 'Allowed'}, {id: 'cached', label: 'Cached'}];
function drawLogPills() {
  chips($('logpills'), LOG_PILLS.map(function (p) { return {id: p.id, label: p.label, on: p.id === logFilterKind}; }), function (it) {
    logFilterKind = it.id; drawLogPills(); refresh(true);
  });
}
drawLogPills();
var logSeq = 0;
function refresh(force) {
  force = force === true;
  api('/api/stats').then(function (s) {
    applyStatus(s);
    drawLaptop(s.laptop);
    put($('cards'), [card('queries', s.total.toLocaleString()), card('blocked', s.blocked.toLocaleString() + ' (' + s.blocked_pct + '%)'),
      card('answered from cache', s.cached.toLocaleString()), card('refused (not allowed / rate limit)', s.refused.toLocaleString())]);
    var det = s.detect || {}, dkeys = Object.keys(det).filter(function (k) { return det[k] > 0; });
    $('detectwrap').hidden = !dkeys.length;
    put($('detect'), dkeys.slice(0, 8).map(function (k) { return card(k.replace(/_/g, ' '), det[k].toLocaleString()); }));
    putLive($('topblocked'), s.top_blocked.length ? [head(['Domain', 'Hits', ''])].concat(s.top_blocked.map(function (r) {
      var tr = el('tr'); tr.appendChild(domCell(r[0])); tr.appendChild(el('td', r[1].toLocaleString(), 'n'));
      var td = el('td'), act = el('div', undefined, 'cell-actions');
      act.appendChild(btn('Allow', function () { return rule('allow', r[0]); }, 'sm'));
      act.appendChild(btn('Why?', function () { return showExplain(r[0], ''); }, 'sm'));
      td.appendChild(act); tr.appendChild(td); return tr; })) : [emptyRow('No blocked domains yet.', 3)], force);
    putLive($('topclients'), s.top_clients.length ? [head(['Device', 'Queries', ''])].concat(s.top_clients.map(function (r) {
      var tr = el('tr'); tr.appendChild(el('td', devName(r[0]))); tr.appendChild(el('td', r[1].toLocaleString(), 'n'));
      var td = el('td'); td.appendChild(btn('Add rule', function () { showTab('Devices'); openForm({name: devLabels[r[0]] || '', ids: [r[0]]}, true); }, 'sm')); tr.appendChild(td); return tr; })) : [emptyRow('No devices seen yet.', 3)], force);
    var ukeys = Object.keys(s.upstream || {});
    put($('upstreams'), ukeys.length ? [head(['Resolver', 'Latency / errors'])].concat(ukeys.map(function (k) {
      var u = s.upstream[k], tr = el('tr'); tr.appendChild(el('td', k, 'dom')); tr.appendChild(el('td', u.ms + ' ms, ' + u.fail + ' failed', 'n')); return tr; })) : [emptyRow('No upstream queries yet.', 2)]);
  }).catch(function () {});
  var seq = ++logSeq;                      /* answers of older requests (fast typing in the filter) must not overwrite newer ones */
  var qtxt = $('filter').value.trim();
  var qarg = qtxt || logFilterKind;
  api('/api/log?limit=150&q=' + encodeURIComponent(qarg)).then(function (rows) {
    if (seq !== logSeq) return;
    if (logFilterKind && qtxt) rows = rows.filter(function (e) { return e.verdict === logFilterKind; });
    putLive($('log'), rows.length ? [head(['Time', 'Device', 'Domain', 'Verdict', 'Actions'])].concat(rows.map(function (e) {
      var tr = el('tr'); tr.appendChild(el('td', new Date(e.t * 1000).toLocaleTimeString(), 'n'));
      tr.appendChild(el('td', devName(e.client), 'devcol')); tr.appendChild(domCell(e.name));
      tr.appendChild(el('td', e.verdict + (e.category ? ' (' + e.category + ')' : ''), e.verdict + ' nw'));
      var td = el('td'), act = el('div', undefined, 'cell-actions');
      act.appendChild(e.verdict === 'blocked' ? btn('Allow', function () { return rule('allow', e.name); }, 'sm') : btn('Block', function () { return rule('block', e.name); }, 'sm'));
      act.appendChild(btn('Why?', function () { return showExplain(e.name, e.client); }, 'sm'));
      if (e.verdict === 'blocked') {
        var risky = SECURITY.indexOf(e.category) >= 0;
        var br = btn(risky ? 'Allow anyway (security risk)...' : '15m bypass', function () { return markBroken(e.name, e.category); }, risky ? 'sm danger' : 'sm');
        br.title = risky ? 'This block protects you from something dangerous. You will be asked to confirm; it is lifted for 60 minutes at most.'
          : 'Site is broken - allow 15 min in DNS and in the proxy, then block again.';
        act.appendChild(br);
      }
      td.appendChild(act); tr.appendChild(td); return tr; })) : [emptyRow('No matching queries.', 5)], force);
  }).catch(function () {});
  loadLayer2();
}
/* Blocks that exist to protect you (malware, phishing, look-alike domains ...) are not "a broken site": lifting one needs
   an explicit confirmation. The server decides too - it answers requires_confirm for a category the page did not know. */
var SECURITY = ['threats', 'threat', 'lookalike', 'dga', 'tunnel', 'cname_cloak', 'nrd', 'typosquat', 'mixed_script'];
function markBroken(name, category) {
  var risky = SECURITY.indexOf(category) >= 0;
  var warn = function (why) { return 'WARNING: ' + name + ' is blocked as a security risk' + (why ? ' (' + why + ')' : '') + '.\n\nLetting it through can expose every device on your network to malware or phishing. Allow it anyway, for 60 minutes at most?'; };
  if (risky && !confirm(warn(category))) return Promise.resolve();
  var done = function (r) { toast(name + ' allowed for ' + ((r && r.minutes) || 15) + ' minutes'); refresh(true); };
  return api('/api/broken', {domain: name, minutes: 15, confirm: risky, category: category || ''}).then(done, function (err) {
    if (err && err.data && err.data.requires_confirm) {
      if (!confirm(warn(err.data.category))) return;
      return api('/api/broken', {domain: name, minutes: 15, confirm: true}).then(done);
    }
    throw err;
  });
}
var lastFocus = null;
function closeExplain() {
  $('explain').hidden = true;
  $('backdrop').hidden = true;
  if (lastFocus && lastFocus.isConnected && lastFocus.focus) lastFocus.focus();
}
$('backdrop').onclick = closeExplain;
document.addEventListener('keydown', function (e) { if (e.key === 'Escape' && !$('explain').hidden) closeExplain(); });
function showExplain(name, client) {
  return api('/api/explain?name=' + encodeURIComponent(name)).then(function (r) {
    var box = $('explain'), kids = [el('h2', 'Why: ' + (r.name || name))];
    kids.push(el('p', (r.verdict || '?') + (r.category ? ' - category: ' + r.category : '') + (r.matched ? ' - matched rule: ' + r.matched : '')));
    var src = r.sources || [];
    if (src.length) { kids.push(el('b', 'Found in')); var ul = el('ul'); src.slice(0, 20).forEach(function (x) {
      ul.appendChild(el('li', [x.type, x.name, x.url, x.line, x.matched, x.detail, x.dropped ? 'dropped: ' + x.dropped : ''].filter(function (v) { return v; }).join(' | '))); }); kids.push(ul); }
    var al = r.allowed_by || [];
    if (al.length) { kids.push(el('b', 'Allowed by')); var ul2 = el('ul'); al.slice(0, 20).forEach(function (x) {
      ul2.appendChild(el('li', [x.type, x.domain || x.name, x.detail, x.expires ? 'until ' + fmtTime(x.expires) : ''].filter(function (v) { return v; }).join(' | '))); }); kids.push(ul2); }
    (r.notes || []).slice(0, 10).forEach(function (n) { kids.push(el('p', n, 'hint')); });
    if (AI.enabled) kids.push(aiExplainControls(name, client));
    var row = el('div', undefined, 'actions');
    row.appendChild(btn('Close', closeExplain, 'primary'));
    kids.push(row);
    if (box.hidden) lastFocus = document.activeElement;
    put(box, kids); box.hidden = false; $('backdrop').hidden = false; box.focus();
  });
}
function loadLayer2() {
  api('/api/proxy').then(function (p) {
    var st = p.stats || {};
    put($('layer2'), [card('proxy', p.running ? (p.engine ? 'filtering' : 'running (no engine)') : p.seen ? 'not responding' : 'not seen'),
      card('filter rules loaded', (p.rules_loaded || 0).toLocaleString()), card('pages filtered', (st.pages_filtered || 0).toLocaleString()),
      card('requests blocked', (st.blocked || 0).toLocaleString()), card('hosts tunnelled untouched', (p.pins || []).length)]);
  }).catch(function () {});
}
function loadHistory() {
  api('/api/history').then(function (days) {
    if (!days.length) { put($('history'), [el('p', 'Daily totals appear here once queries are logged.', 'hint')]); return; }
    var max = Math.max.apply(null, days.map(function (d) { return d.total; }).concat([1]));
    put($('history'), days.map(function (d) {
      var row = el('div', undefined, 'hist'); row.appendChild(el('span', d.day.slice(5), 'hint'));
      var p = el('progress'); p.max = max; p.value = d.total;
      var pct = d.total ? Math.round(1000 * d.blocked / d.total) / 10 : 0;
      p.title = d.day + ': ' + d.blocked.toLocaleString() + ' blocked of ' + d.total.toLocaleString() + ' (' + pct + '%)';
      row.appendChild(p);
      row.appendChild(el('span', d.blocked.toLocaleString() + ' / ' + d.total.toLocaleString() + ' (' + pct + '%)', 'histmeta')); return row; }));
  }).catch(function () {});
}
loaders.Overview = function () { refreshDevLabels(); refresh(); loadHistory(); };
/* Allowing a name that is blocked as a security risk (or that covers one) is permanent: the server asks (requires_confirm) and
   the page re-sends with confirm: true only after the person agrees. */
function rule(kind, domain, confirmed) {
  var body = {domain: domain}; if (confirmed) body.confirm = true;
  return api('/api/' + kind, body).then(function () { toast(kind + ': ' + domain); refresh(true); if (!$('listtable').closest('section').hidden) loadLists(); }, function (err) {
    if (kind === 'allow' && !confirmed && err && err.data && err.data.requires_confirm) {
      var b = err.data.blocked, what = (b && b !== domain) ? domain + ' (this also unblocks ' + b + ')' : domain;
      if (!confirm('WARNING: ' + what + ' is blocked as a security risk' + (err.data.category ? ' (' + err.data.category + ')' : '') + '.\n\nAllowing it for good can expose every device on your network to malware or phishing. Allow it anyway?')) return;
      return rule(kind, domain, true);
    }
    throw err;
  });
}

/* ---- devices */
var SERVICES = [], CATEGORIES = [];
var DAYS = ['mon', 'tue', 'wed', 'thu', 'fri', 'sat', 'sun'];
function describe(c) {
  var tags = [];
  if (c.filtering === false) tags.push('no filtering');
  (c.blocked_services || []).forEach(function (s) { tags.push('blocks ' + s); });
  (c.categories_on || []).forEach(function (cat) { tags.push(catTitle(cat) + ' on'); });
  (c.disabled_categories || []).forEach(function (cat) { tags.push(catTitle(cat) + ' off'); });
  if (c.safe_search) tags.push('safe search');
  (c.schedules || []).forEach(function (s) {
    var what = (s.block && s.block.length && s.block[0] !== 'all') ? ' (' + s.block.join(', ') + ')' : '';
    tags.push('downtime ' + s.from + '-' + s.to + what);
  });
  return tags;
}
/* adapters Windows makes for Hyper-V / WSL are not devices on the network: hidden until asked for */
var showVirtual = false;
function shownDevices(rows) { return rows.filter(function (v) { return showVirtual || !v.virtual; }); }
function drawVirtualRow(count) {
  var row = $('virtualrow');
  row.hidden = !count;
  if (!count) return;
  var box = check('Show virtual adapters (' + count + ')', showVirtual);
  box.input.onchange = function () { showVirtual = box.input.checked; loadInventory(); };
  put(row, [box]);
}
function loadInventory() {
  api('/api/devices').then(function (d) {
    var t = $('inventory');
    if (!d.enabled) { put(t, [emptyRow('Device tracking is not enabled on this server.', 7)]); $('invhint').textContent = 'Device tracking is not enabled on this server.'; return; }
    drawVirtualRow(d.devices.filter(function (v) { return v.virtual; }).length);
    var rows = shownDevices(d.devices);
    if (!rows.length) { put(t, [emptyRow('No devices seen yet.', 7)]); return; }
    put(t, [head(['Name', 'Address', 'MAC', 'Vendor', 'Last seen', 'Queries / blocked', ''])].concat(rows.map(function (v) {
      var tr = el('tr'), name = v.label || v.hostname || '', c = el('td');
      c.appendChild(document.createTextNode(name || '(unnamed)'));
      if (v.new) c.appendChild(el('span', 'new', 'badge'));
      if (v.random_mac) { var rb = el('span', 'random MAC', 'badge badge-warn'); rb.title = 'Private / randomised address: the MAC changes per network, so this device may show up twice.'; c.appendChild(rb); }
      tr.appendChild(c); tr.appendChild(cell(v.last_ip, 'nw')); tr.appendChild(cell(v.mac, 'sm nw')); tr.appendChild(cell(v.vendor, 'sm'));
      tr.appendChild(cell(fmtTime(v.last_seen), 'sm nw'));
      tr.appendChild(cell(v.stats ? v.stats.queries.toLocaleString() + ' / ' + v.stats.blocked.toLocaleString() : '', 'n'));
      var td = el('td'), act = el('div', undefined, 'cell-actions');
      act.appendChild(btn('Rename', function () {
        var n = prompt('Name for this device (max 40 characters):', v.label || ''); if (n === null) return;
        return api('/api/devices/label', {id: v.id, label: n}).then(function () { toast('saved'); refreshDevLabels(); loadInventory(); }); }, 'sm'));
      act.appendChild(btn('Make rule', function () {
        openForm({name: name || v.vendor || '', ids: v.last_ip ? [v.last_ip] : [], macs: v.mac ? [v.mac] : []}, true); }, 'sm'));
      td.appendChild(act); tr.appendChild(td); return tr; })));
  }).catch(function () {});
}
function loadDevices() {
  loadInventory();
  return api('/api/clients').then(function (d) {
    SERVICES = d.services;
    put($('devices'), d.clients.length ? d.clients.map(function (c) {
      var box = el('div', undefined, 'dev'), left = el('div');
      var addrText = (c.ids || []).concat(c.macs || []).join(', ');
      left.appendChild(el('b', c.name)); left.appendChild(el('span', addrText ? '  ' + addrText : '', 'hint')); left.appendChild(el('br'));
      var t = describe(c); (t.length ? t : ['default rules']).forEach(function (x) { left.appendChild(el('span', x, 'tag')); });
      box.appendChild(left);
      var right = el('div', undefined, 'actions');
      if (c.source === 'dashboard') { right.appendChild(btn('Edit', function () { openForm(c); })); right.appendChild(btn('Delete', function () {
        if (!confirm('Delete the rule for ' + c.name + '?')) return;
        return api('/api/clients/delete', {name: c.name}).then(function () { toast('deleted'); loadDevices(); }); }, 'danger')); }
      else right.appendChild(el('span', 'set in config.json', 'hint'));
      box.appendChild(right); return box; }) : [el('p', 'No device rules yet.', 'hint')]);
  });
}
function field(label, input) { var l = el('label', label); l.appendChild(input); return l; }
function check(label, checked) { var l = el('label', undefined, 'chk'), i = el('input'); i.type = 'checkbox'; i.checked = !!checked; l.appendChild(i); l.appendChild(el('span', label)); l.input = i; return l; }
function openForm(c, prefill) {
  c = c || {};
  var f = $('devform'), orig = prefill ? null : (c.name || null);
  var origCats = (c.categories_on || []).filter(function (x) { return x !== 'adult' && x !== 'gambling'; });
  var origDisabled = (c.disabled_categories || []).slice();
  var extraScheds = (c.schedules || []).slice(1);
  var name = el('input'); name.value = c.name || ''; name.maxLength = 40; name.placeholder = 'e.g. Kids tablet';
  var ids = el('input'); ids.value = (c.ids || []).join(', '); ids.placeholder = '192.168.1.50  (comma separated; ranges like 192.168.1.64/28 work)';
  var macInput = el('input'); macInput.value = (c.macs || []).join(', '); macInput.placeholder = 'aa:bb:cc:dd:ee:ff  (optional; follows device across IP changes)';
  var fs = el('fieldset'); fs.appendChild(el('legend', 'Block these services on this device'));
  var box = el('div', undefined, 'chips'), picked = {};
  (c.blocked_services || []).forEach(function (s) { picked[s] = true; });
  function draw() { chips(box, SERVICES.map(function (s) { return {id: s.id, label: s.label, on: !!picked[s.id]}; }), function (it) { picked[it.id] = !picked[it.id]; draw(); }); }
  if (!SERVICES.length) {
    put(box, [el('span', 'Loading services...', 'hint')]);
    api('/api/clients').then(function (d) { SERVICES = d.services || []; draw(); }).catch(function () {});
  } else draw();
  fs.appendChild(box);
  var adult = check('Block adult content', (c.categories_on || []).indexOf('adult') >= 0);
  var gambling = check('Block gambling', (c.categories_on || []).indexOf('gambling') >= 0);
  var safe = check('Force safe search (Google, Bing, DuckDuckGo, YouTube)', c.safe_search);
  var off = check('Do not filter this device at all (debugging / trusted)', c.filtering === false);
  var s0 = (c.schedules || [])[0] || {};
  var s0Block = (s0.block && s0.block.length) ? s0.block.slice() : ['all'];
  var dt = el('fieldset'); dt.appendChild(el('legend', 'Downtime schedule'));
  var dton = check('Enable downtime (' + (s0Block[0] === 'all' ? 'blocks ALL internet' : 'blocks ' + s0Block.join(', ')) + ')', !!c.schedules && c.schedules.length > 0);
  var from = el('input'); from.type = 'time'; from.value = s0.from || '22:00';
  var to = el('input'), toStored = s0.to || ''; to.type = 'time'; to.value = toStored === '24:00' ? '23:59' : (toStored || '07:00');
  if (toStored === '24:00') to.title = 'Saved as 24:00 (end of the day, shown as 23:59 here). It stays 24:00 unless you change this time.';
  var days = {}, dbox = el('div', undefined, 'chips');
  DAYS.forEach(function (d) { days[d] = !s0.days || s0.days.indexOf(d) >= 0; });
  function drawDays() { chips(dbox, DAYS.map(function (d) { return {id: d, label: d, on: days[d]}; }), function (it) { days[it.id] = !days[it.id]; drawDays(); }); }
  drawDays();
  dt.appendChild(dton); dt.appendChild(field('From', from)); dt.appendChild(field('Until (next morning if earlier)', to)); dt.appendChild(dbox);
  if (extraScheds.length) dt.appendChild(el('p', '+' + extraScheds.length + ' additional schedule(s) on this device will be preserved.', 'hint'));
  function doSave() {
    var cats = origCats.slice();
    if (adult.input.checked) cats.push('adult');
    if (gambling.input.checked) cats.push('gambling');
    var scheds = dton.input.checked ? [{from: from.value, to: (toStored === '24:00' && to.value === '23:59') ? '24:00' : to.value, block: s0Block, days: DAYS.filter(function (d) { return days[d]; })}].concat(extraScheds) : extraScheds;
    var body = {name: name.value, ids: ids.value, blocked_services: Object.keys(picked).filter(function (k) { return picked[k]; }),
      categories_on: cats, disabled_categories: origDisabled, safe_search: safe.input.checked, filtering: !off.input.checked, schedules: scheds};
    var mval = macInput.value.trim();
    if (mval) body.macs = mval;
    return api('/api/clients', {client: body, original: orig}).then(function () { toast('saved'); f.hidden = true; loadDevices(); });
  }
  f.onsubmit = function (ev) { ev.preventDefault(); save.click(); };
  var save = btn('Save', doSave, 'primary');
  put(f, [el('h2', orig ? 'Edit ' + orig : 'New device rule'), field('Name', name), field('IP address(es)', ids), field('MAC address(es)', macInput),
    fs, adult, gambling, safe, off, dt,
    (function () { var r = el('div', undefined, 'actions'); r.appendChild(save); r.appendChild(btn('Cancel', function () { f.hidden = true; })); return r; })()]);
  f.hidden = false; name.focus();
}
loaders.Devices = loadDevices;
$('adddev').onclick = function () { openForm(); };

/* ---- blocking */
function loadBlocking() {
  api('/api/settings').then(function (s) {
    chips($('services'), s.services, function (it) { return api('/api/settings', {service: it.id, on: !it.on}).then(loadBlocking); });
    put($('cats'), s.categories.map(function (c) {
      var box = el('div', undefined, c.on ? 'catcard on' : 'catcard'), left = el('div');
      left.appendChild(el('b', catTitle(c.id)));
      var meta = (c.domains || 0).toLocaleString() + ' domains' + (c.client_only ? ' - per device' : '');
      left.appendChild(el('p', catDesc(c.id) ? catDesc(c.id) + ' (' + meta + ')' : meta));
      box.appendChild(left);
      box.appendChild(btn(c.on ? 'On' : 'Off', function () { return api('/api/settings', {category: c.id, on: !c.on}).then(loadBlocking); }, c.on ? 'primary sm' : 'sm'));
      return box;
    }));
    chips($('globals'), [{id: 'safe', label: 'Safe search for everyone', on: s.safe_search}],
      function (it) { return api('/api/safe_search', {on: !it.on}).then(loadBlocking); });
  });
}
loaders.Blocking = loadBlocking;

/* ---- lists */
var listTimer = null;
function scheduleLists(ms) { clearTimeout(listTimer); listTimer = setTimeout(loadLists, ms); }     /* never stack timers */
function ruleTable(table, items, removeKind) {
  put(table, items.length ? [head(['Domain', ''])].concat(items.map(function (d) { var tr = el('tr'); tr.appendChild(el('td', d, 'dom'));
    var td = el('td'); td.appendChild(btn('Remove', function () { return api('/api/' + removeKind, {domain: d}).then(function () { toast('removed'); scheduleLists(300); }); }, 'sm')); tr.appendChild(td); return tr; }))
    : [emptyRow('Nothing yet.', 2)]);
}
function fmtLastUpdate(lu) {
  if (!lu || !lu.when) return '';
  if (lu.busy) return 'a list update was already running (' + ago(lu.when) + ')';
  if (lu.failed < 0) return 'last update error (' + ago(lu.when) + ') - check logs';
  var msg = 'last manual update ' + ago(lu.when) + ': ' + lu.ok + ' ok, ' + lu.failed + ' failed';
  if (lu.proxy_ok !== undefined) msg += ' | proxy: ' + lu.proxy_ok + ' ok, ' + (lu.proxy_failed < 0 ? 'error' : lu.proxy_failed + ' failed');
  return msg;
}
function loadLists() {
  api('/api/lists').then(function (l) {
    var rows = [head(['Category', 'Domains', 'Updated', 'Checked'])].concat(l.categories.map(function (c) {
      var tr = el('tr'), td = el('td');
      td.appendChild(document.createTextNode(catTitle(c.id) + (c.client_only ? ' (per device)' : '') + (c.enabled ? '' : ' - off')));
      if (c.rejected_count > 0) { var rb = el('span', 'rejected x' + c.rejected_count, 'badge badge-warn'); rb.title = c.rejected_reason || 'update rejected by shrink guard'; td.appendChild(rb); }
      tr.appendChild(td);
      tr.appendChild(el('td', c.domains.toLocaleString(), 'n')); tr.appendChild(el('td', c.sources ? ago(c.updated) : 'built in', 'n'));
      tr.appendChild(el('td', c.sources ? ago(c.checked) : '-', 'n')); return tr; }));
    put($('listtable'), rows);
    var pl = l.proxy_lists || [];
    put($('proxylisttable'), pl.length ? [head(['List', 'Updated', 'Checked'])].concat(pl.map(function (x) {
      var tr = el('tr'), td = el('td');
      td.appendChild(document.createTextNode(x.name + (x.enabled ? '' : ' - off') + (x.present ? '' : ' - not downloaded yet')));
      if (x.rejected_count > 0) { var rb = el('span', 'rejected x' + x.rejected_count, 'badge badge-warn'); rb.title = x.rejected_reason || 'update rejected by shrink guard'; td.appendChild(rb); }
      tr.appendChild(td);
      tr.appendChild(el('td', x.present ? ago(x.updated) : '-', 'n')); tr.appendChild(el('td', x.present ? ago(x.checked) : '-', 'n')); return tr; }))
      : [emptyRow('Layer 2 is not configured.', 3)]);
    $('updatelists').disabled = l.updating;
    $('listmsg').textContent = l.updating ? 'updating...' : fmtLastUpdate(l.last_update);
    if (l.updating) scheduleLists(2000);
  });
  api('/api/proxy').then(function (p) {
    var box = $('pinstablewrap'), pins = p.pins || [];
    if (!pins.length) { put(box, []); return; }
    var tbl = el('table'), wrap = el('div', undefined, 'tablewrap');
    put(tbl, [head(['Auto-bypassed host', 'Clients', 'Last seen', ''])].concat(pins.map(function (x) {
      var tr = el('tr'); tr.appendChild(el('td', x.host, 'dom'));
      tr.appendChild(el('td', String(x.clients || 1), 'n')); tr.appendChild(el('td', ago(x.last), 'n'));
      var td = el('td');
      td.appendChild(btn('Unpin', function () {
        return api('/api/proxy/unpin', {host: x.host}).then(function () { toast('unpinned ' + x.host); loadLists(); });
      }, 'sm'));
      tr.appendChild(td); return tr;
    })));
    wrap.appendChild(tbl);
    put(box, [el('h2', 'Auto-bypassed hosts (certificate-pinned apps)'),
      el('p', 'Apps that reject proxy certificates are bypassed automatically so banking and mobile apps keep working. Click Unpin to resume filtering a host.', 'hint'), wrap]);
  }).catch(function () {});
  api('/api/rules').then(function (r) { ruleTable($('allowtable'), r.allow, 'unallow'); ruleTable($('blocktable'), r.block, 'unblock'); });
  api('/api/tempallow').then(function (t) {
    var box = $('tempallow'), rows = t.entries || [];
    if (!rows.length) { put(box, []); return; }
    put(box, [el('h2', 'Temporarily allowed (site is broken)')].concat(rows.map(function (x) {
      var row = el('div', undefined, 'actions'); row.appendChild(el('span', x.domain + ' - until ' + fmtTime(x.expires)));
      row.appendChild(btn('Stop now', function () { return api('/api/tempallow/remove', {domain: x.domain}).then(function () { toast('removed'); loadLists(); }); }, 'sm')); return row; })));
  }).catch(function () {});
}

/* ---- security events */
var secSeq = 0;
function loadSecurity(force) {
  force = force === true;
  api('/api/events/summary').then(function (s) {
    if (!s.enabled) { put($('secsummary'), []); return; }
    var bs = s.by_severity || {};
    put($('secsummary'), [card('events (30 days)', (s.total || 0).toLocaleString())].concat(['critical', 'high', 'medium', 'low'].map(function (k) { return card(k, (bs[k] || 0).toLocaleString()); })));
  }).catch(function () {});
  var q = '/api/events?limit=200&kind=' + encodeURIComponent($('seckind').value.trim()) + '&min_severity=' + encodeURIComponent($('secsev').value);
  var mySeq = ++secSeq;
  api(q).then(function (d) {
    if (mySeq !== secSeq) return;
    if (!d.enabled) { $('sechint').textContent = 'Security events are not enabled on this server.'; put($('events'), []); return; }
    $('sechint').textContent = d.events.length ? '' : 'Nothing to report - no notable events match.';
    putLive($('events'), d.events.length ? [head(['Last seen', 'Severity', 'Kind', 'Device', 'Domain', 'Detail', 'Count', ''])].concat(d.events.map(function (e) {
      var tr = el('tr'); tr.appendChild(cell(fmtTime(e.last || e.ts), 'sm nw')); var sv = el('td'); sv.appendChild(sevChip(e.severity)); tr.appendChild(sv);
      tr.appendChild(cell(e.kind, 'nw')); tr.appendChild(cell(devName(e.client || ''), 'nw')); tr.appendChild(cell(e.domain, 'dom')); tr.appendChild(cell(e.detail, 'sm')); tr.appendChild(cell(e.count, 'n'));
      var td = el('td');
      if (e.domain && e.domain.indexOf('h:') !== 0) { td.appendChild(btn('Why?', function () { return showExplain(e.domain, e.client); }, 'sm')); }
      tr.appendChild(td); return tr; })) : [], force);
  }).catch(function () {});
}
loaders.Security = loadSecurity;
bind('secrefresh', function () { return loadSecurity(true); });
$('seckind').onchange = function () { loadSecurity(true); }; $('secsev').onchange = function () { loadSecurity(true); };
bind('secclear', function () { if (!confirm('Delete all recorded security events?')) return; return api('/api/events/clear', {}).then(function () { toast('cleared'); loadSecurity(true); }); });

/* ---- report (safe pure-DOM markdown preview + raw toggle) */
var reportText = '', showRawReport = false;
function cleanMd(s) { return s.replace(/\*\*([^*]+)\*\*/g, '$1').replace(/`([^`]+)`/g, '$1').replace(/\\([\\`*_{}[\]()#+\-.!|~$:/@=&"'^%])/g, '$1'); }
function renderMarkdown(md) {
  var box = $('reportrich'), kids = [], lines = (md || '').split('\n'), ul = null, tbl = null, isHead = false;
  function closeList() { if (ul) { kids.push(ul); ul = null; } }
  function closeTbl() { if (tbl) { var w = el('div', undefined, 'tablewrap'); w.appendChild(tbl); kids.push(w); tbl = null; isHead = false; } }
  lines.forEach(function (raw) {
    var ln = raw.trim();
    if (!ln) { closeList(); closeTbl(); return; }
    if (ln.indexOf('|') === 0 && ln.lastIndexOf('|') > 0) {
      closeList();
      var cells = ln.slice(1, -1).split('|').map(function (c) { return cleanMd(c.trim()); });
      if (cells.every(function (c) { return /^[-: ]+$/.test(c); })) { isHead = false; return; }
      if (!tbl) { tbl = el('table'); isHead = true; }
      var tr = el('tr');
      cells.forEach(function (c) { tr.appendChild(el(isHead ? 'th' : 'td', c)); });
      tbl.appendChild(tr);
      return;
    }
    closeTbl();
    if (ln.indexOf('# ') === 0) { closeList(); kids.push(el('h1', cleanMd(ln.slice(2)))); }
    else if (ln.indexOf('## ') === 0) { closeList(); kids.push(el('h2', cleanMd(ln.slice(3)))); }
    else if (ln.indexOf('- ') === 0) { if (!ul) ul = el('ul'); ul.appendChild(el('li', cleanMd(ln.slice(2)))); }
    else { closeList(); kids.push(el('p', cleanMd(ln.replace(/^_(.+)_$/, '$1')))); }
  });
  closeList(); closeTbl();
  put(box, kids.length ? kids : [el('p', 'Click Generate to build a report.', 'hint')]);
}
function syncReportView() {
  $('reportrich').hidden = showRawReport;
  $('reporttext').hidden = !showRawReport;
  $('repview').textContent = showRawReport ? 'Formatted view' : 'Raw markdown';
}
$('repview').onclick = function () { showRawReport = !showRawReport; syncReportView(); };
function loadReport() {
  var days = parseInt($('repdays').value, 10) || 7;
  return api('/api/report?days=' + days).then(function (r) {
    reportText = r.markdown || '';
    $('reporttext').textContent = reportText;
    renderMarkdown(reportText);
    syncReportView();
    $('repmsg').textContent = '';
  });
}
loaders.Report = loadReport;
bind('repgo', loadReport); $('repdays').onchange = loadReport;
bind('repsave', function () {
  return api('/api/report/save', {days: parseInt($('repdays').value, 10) || 7}).then(function (r) { $('repmsg').textContent = 'saved as ' + r.file + ' in the data/reports folder'; });
});
$('repdl').onclick = function () {
  if (!reportText) { toast('generate the report first'); return; }
  saveBlob(new Blob([reportText], {type: 'text/markdown'}), 'netblock-report.md');
};
loaders.Lists = loadLists;
bind('updatelists', function () { return api('/api/lists/update', {proxy: true}).then(function () { toast('updating DNS and proxy lists...'); scheduleLists(500); }); });
bind('doallow', function () {
  var v = $('newdomain').value.trim(); if (!v) { toast('enter a domain name'); return; }
  return rule('allow', v).then(function () { $('newdomain').value = ''; scheduleLists(300); });
});
bind('doblock', function () {
  var v = $('newdomain').value.trim(); if (!v) { toast('enter a domain name'); return; }
  return rule('block', v).then(function () { $('newdomain').value = ''; scheduleLists(300); });
});
$('newdomain').onkeydown = function (e) { if (e.key === 'Enter') { e.preventDefault(); $('doallow').click(); } };

/* ---- settings */
function loadSettingsTab() {
  loadAi();
  api('/api/upstream').then(function (u) {
    var cur = u.current.join(',');
    chips($('presets'), u.presets.map(function (p) { return {id: p.id, label: p.label, on: p.servers.join(',') === cur, title: p.servers.join(', ')}; }),
      function (it) { return api('/api/upstream', {preset: it.id}).then(function () { toast('upstream changed'); loadSettingsTab(); }); });
    $('upmsg').textContent = 'Current: ' + u.current.join(', ');
    $('customup').value = '';
  });
}
loaders.Settings = loadSettingsTab;
bind('saveup', function () {
  var list = $('customup').value.split(',').map(function (x) { return x.trim(); }).filter(Boolean);
  return api('/api/upstream', {servers: list}).then(function () { toast('upstream changed'); loadSettingsTab(); });
});

/* ---- setup */
function step(parts) { var li = el('li'); parts.forEach(function (p) { li.appendChild(typeof p === 'string' ? document.createTextNode(p) : p); }); return li; }
function copyCard(label, value, extraBtn) {
  var c = card(label, value);
  var r = el('div', undefined, 'copyrow');
  r.appendChild(btn('Copy', function () { copyText(value, label); }, 'sm'));
  if (extraBtn) r.appendChild(extraBtn);
  c.appendChild(r);
  return c;
}
function downloadCaCert() {
  var h = {'X-Netblock': '1'}; if (token) h['X-Netblock-Token'] = token;
  return fetch('/api/ca.cer', {headers: h, cache: 'no-store'}).then(function (r) {
    if (!r.ok) { toast('CA certificate not created yet - start the proxy once'); return; }
    return r.blob().then(function (b) { saveBlob(b, 'netblock-ca.cer'); toast('Downloaded netblock-ca.cer'); });
  });
}
var setupOs = 'router';
function renderOsGuide(i) {
  function proxySteps(setup, cert) {
    if (!i.pac_url) return [];
    if (i.pac_local) return [['Automatic proxy setup is available only on the computer running NetBlock.']];
    return [setup, cert];
  }
  var guides = {
    router: ['Router (all devices at once - recommended)', [
      ['Open your router admin page (often ', el('code', 'http://192.168.1.1'), ' or ', el('code', 'http://192.168.0.1'), ').'],
      ['Give this PC a fixed LAN IP (DHCP reservation) for ', el('code', i.lan_ip), '.'],
      ['Under LAN / DHCP settings, set the DNS Server to ', el('code', i.lan_ip), ' and leave secondary DNS blank (or set both to ', el('code', i.lan_ip), ').'],
      ['Reconnect Wi-Fi on your devices. Ads and trackers are now blocked network-wide!']
    ]],
    windows: ['Windows 10 / 11', [
      ['DNS: Settings -> Network & Internet -> Wi-Fi / Ethernet -> DNS server assignment -> Edit -> Manual -> IPv4 On -> Preferred DNS: ', el('code', i.lan_ip), '.'],
      ...proxySteps(
        ['Page proxy (optional): Settings -> Network & Internet -> Proxy -> Use setup script -> On -> Script address: ', el('code', i.pac_url), '.'],
        ['Certificate (for proxy): double-click ', el('code', 'netblock-ca.cer'), ' -> Install Certificate -> Current User -> Trusted Root Certification Authorities.'])
    ]],
    macos: ['macOS', [
      ['DNS: System Settings -> Network -> Wi-Fi -> Details -> DNS -> set to ', el('code', i.lan_ip), '.'],
      ...proxySteps(
        ['Page proxy (optional): Details -> Proxies -> Auto Proxy Configuration -> ', el('code', i.pac_url), '.'],
        ['Certificate: open ', el('code', 'netblock-ca.cer'), ' in Keychain Access -> set Trust to Always Trust.'])
    ]],
    ios: ['iPhone / iPad (iOS)', [
      ['DNS: Settings -> Wi-Fi -> (i) next to your network -> Configure DNS -> Manual -> set to ', el('code', i.lan_ip), '.'],
      ...proxySteps(
        ['Page proxy (optional): same screen -> Configure Proxy -> Automatic -> URL: ', el('code', i.pac_url), '.'],
        ['Certificate: open ', el('code', i.ca_url), ' in Safari -> Install Profile -> then Settings -> General -> About -> Certificate Trust Settings -> enable mitmproxy.'])
    ]],
    android: ['Android', [
      ['Turn off Private DNS (Settings -> Network & Internet -> Private DNS -> Off) so Android uses your local DNS instead of bypassing it.'],
      ['DNS: Wi-Fi -> gear icon -> Edit -> Advanced -> IP settings -> Static (or set DNS on your router so every device gets it automatically).'],
      ...proxySteps(
        ['Page proxy (optional): Wi-Fi -> Edit -> Proxy -> Proxy Auto-Config -> ', el('code', i.pac_url), '.'],
        ['Certificate: download ', el('code', 'netblock-ca.cer'), ' -> Settings -> Security -> Encryption & credentials -> Install a certificate -> CA certificate.'])
    ]]
  };
  var keys = ['router', 'windows', 'macos', 'ios', 'android'];
  chips($('ostabs'), keys.map(function (k) { return {id: k, label: guides[k][0].split(' (')[0], on: k === setupOs}; }), function (it) {
    setupOs = it.id; renderOsGuide(i);
  });
  var cur = guides[setupOs] || guides.router, ol = el('ol', undefined, 'ossteps');
  cur[1].forEach(function (parts) { ol.appendChild(step(parts)); });
  put($('osguide'), [el('b', cur[0]), ol]);
}
loaders.Setup = function () {
  api('/api/info').then(function (i) {
    var isLoop = i.lan_ip === '127.0.0.1' || i.lan_ip === '::1';
    var sw = $('setupwarn');
    sw.hidden = !isLoop;
    if (isLoop) sw.textContent = 'This PC appears offline (address is ' + i.lan_ip + '). Connect to Wi-Fi/Ethernet and refresh this tab to see your LAN IP.';
    if (!i.lan_dns || isLoop) {
      var local = 'nslookup -port=' + i.dns_port + ' example.org 127.0.0.1';
      put($('setupcards'), [card('DNS port ' + i.dns_port, 'Custom DNS setup')]);
      put($('ostabs'), []);
      put($('osguide'), [el('b', 'Keep your current router settings.')]);
      put($('steps'), [
        step(['Router setup requires a LAN listener on port 53.']),
        i.dns_loopback ? step(['Test on this PC with ', el('code', local), '.']) :
          step(['Test the address configured in dns.listen on port ' + i.dns_port + '.'])
      ]);
      return;
    }
    var cards = [copyCard('DNS Server IP', i.lan_ip)];
    if (i.pac_url) cards.push(copyCard('Automatic Proxy (PAC) URL' + (i.pac_local ? ' (this PC only)' : ''), i.pac_url));
    if (i.proxy) {
      cards.push(copyCard('Manual Proxy Address' + (i.proxy_local ? ' (this PC only)' : ''), i.proxy));
      var caCard = card('Trust allows HTTPS inspection. Only use devices you own.', 'Optional CA certificate');
      var caRow = el('div', undefined, 'copyrow');
      if (i.ca_path) caRow.appendChild(btn('Download .cer', downloadCaCert, 'primary sm'));
      caRow.appendChild(btn('Copy mitm.it', function () { copyText(i.ca_url, 'CA URL'); }, 'sm'));
      caCard.appendChild(caRow);
      cards.push(caCard);
    }
    put($('setupcards'), cards);
    renderOsGuide(i);
    var testCmd = 'nslookup doubleclick.net ' + i.lan_ip;
    var steps = [
      step(['Router admin page -> DHCP / LAN settings -> set the DNS server to ', el('code', i.lan_ip), '. Give this PC a fixed address (DHCP reservation). This alone blocks ads on every device.']),
      step(['Check it works: run ', el('code', testCmd), ' ', btn('Copy', function () { copyText(testCmd, 'Test command'); }, 'sm'), ' - the answer should be 0.0.0.0.']),
      ...(i.pac_url ? [step([i.pac_local ? 'Optional on this PC only. Use this setup script in the system proxy settings: ' :
        'Optional on trusted devices. Set Automatic Proxy Configuration to ', el('code', i.pac_url), '.'])] : []),
      step([i.upstream_ok ? 'Upstream resolvers: OK.' : 'Upstream resolvers: failing - see Settings.'])
    ];
    put($('steps'), steps);
  });
};

/* ---- optional AI assistant. ADVISORY ONLY: every answer is a suggestion shown for review. Nothing in this block saves, allows
   or blocks anything by itself (saving goes through the normal Save / Allow buttons and endpoints, with their usual checks). Every
   string that comes from the assistant is treated as hostile and is only ever shown with textContent. */
var AI = {enabled: false, remote: false, host: '', status: null, loaded: false}, aiRemoteOk = false;
var AI_LABEL = 'AI suggestion - review before applying';
function aiLabel(source) { return source === 'curated' ? 'Suggestion (parsed on this PC, no AI model used) - review before applying' : AI_LABEL; }
function applyAi() { Array.prototype.forEach.call(document.querySelectorAll('.ai-only'), function (n) { n.hidden = !AI.enabled; }); }
function loadAi() {
  return api('/api/ai/status').then(function (s) {
    AI = {enabled: !!s.enabled, remote: !!s.is_remote, host: s.host || '', status: s, loaded: true};
    applyAi(); renderAiCard();
  }).catch(function () {});
}
/* A remote service gets the domain names involved in the request: ask once per page load, and send the confirmation with every call
   (the server never trusts an earlier answer). */
function aiCall(path, body) {
  if (AI.remote && !aiRemoteOk) {
    if (!confirm('PRIVACY: the AI assistant is a REMOTE service (' + AI.host + ').\n\nThe domain names and the device structure involved in this request will be sent to ' + AI.host + '. Device names, addresses and MACs are replaced by Device-1, Device-2 ... but domain names show what your devices visit.\n\nSend it anyway?')) return Promise.resolve(null);
    aiRemoteOk = true;
  }
  var b = {}; Object.keys(body).forEach(function (k) { b[k] = body[k]; });
  if (AI.remote) b.confirm_remote = true;
  return api(path, b).catch(function (err) { if (err && err.data && err.data.requires_confirm_remote) aiRemoteOk = false; throw err; });
}
function bullets(items) { var ul = el('ul'); items.forEach(function (t) { ul.appendChild(el('li', String(t))); }); return ul; }
function renderAiCard() {
  var box = $('aicard'), s = AI.status || {}, kids = [];
  kids.push(el('p', s.enabled ? 'On: ' + (s.provider || '?') + ', model ' + (s.model || 'default') + ', ' + (s.is_remote ? 'REMOTE service ' + s.host : 'running on this PC (' + (s.host || 'localhost') + ')')
    : 'Off. ' + (s.error ? 'Problem with the ai settings: ' + s.error : 'Nothing is sent anywhere and no AI buttons are shown.')));
  (s.warnings || []).slice(0, 5).forEach(function (w) { kids.push(el('p', w, 'hint')); });
  kids.push(el('b', 'What it does'));
  kids.push(bullets([
    'Suggests which blocked domains to allow when a site is broken, turns a sentence into a device rule, and summarizes the report.',
    'Advisory only: it never changes anything by itself. You review every suggestion first, and lifting a security block still needs its usual confirmation.',
    'Device names, IP and MAC addresses are replaced by Device-1, Device-2 ... before anything leaves the server. Domain names are sent as they are - they are what gets analysed.']));
  kids.push(el('b', 'How to turn it on'));
  kids.push(el('p', 'Local model (recommended; needs Ollama running on this PC, nothing leaves your machine). Add this to config.json and restart netblock:', 'hint'));
  kids.push(el('pre', '{ "ai": { "enabled": true } }'));
  kids.push(el('p', 'A remote service also works but receives the domain names your devices visit. It needs allow_remote, an https URL and a key in the NETBLOCK_AI_KEY environment variable or in the .env file next to config.json - never in config.json:', 'hint'));
  kids.push(el('pre', '{ "ai": { "enabled": true, "provider": "openai-compat", "base_url": "https://api.example.com/v1", "model": "your-model", "allow_remote": true } }'));
  put(box, kids);
}
function ruleLines(c) {
  var out = ['Device: ' + c.name];
  if ((c.ids || []).length) out.push('Addresses: ' + c.ids.join(', '));
  if ((c.macs || []).length) out.push('MAC: ' + c.macs.join(', '));
  if ((c.blocked_services || []).length) out.push('Blocks: ' + c.blocked_services.join(', '));
  (c.schedules || []).forEach(function (s) { out.push('Downtime ' + s.from + ' - ' + s.to + ' on ' + (s.days || []).join(', ') + ', blocking ' + ((s.block || []).join(', ') || 'all')); });
  if ((c.categories_on || []).indexOf('adult') >= 0) out.push('Adult content filter on');
  if ((c.categories_on || []).indexOf('gambling') >= 0) out.push('Gambling filter on');
  if (c.safe_search) out.push('Safe search forced on');
  if (c.filtering === false) out.push('NOT filtered at all');
  return out;
}
function showAiRule(r) {
  var box = $('airuleout'), kids = [];
  var warn = (r.warnings || []).slice(0, 6).map(function (w) { return el('p', w, 'hint'); });
  if (!r.ok || !r.client_rule) { put(box, [el('p', r.error || 'No rule could be made from that sentence.', 'hint')].concat(warn)); return; }
  var rule = r.merged_rule || r.client_rule;
  var orig = r.existing && r.existing.source === 'dashboard' ? r.existing.name : null;
  kids.push(el('b', aiLabel(r.source)));
  kids.push(el('p', r.merged_rule ? 'Merged with the existing rule for ' + rule.name + ' (nothing is saved yet):' : 'New rule (nothing is saved yet):', 'hint'));
  kids.push(bullets(ruleLines(rule)));
  warn.forEach(function (w) { kids.push(w); });
  var row = el('div', undefined, 'actions');
  row.appendChild(btn('Save rule', function () {
    return api('/api/clients', {client: rule, original: orig}).then(function () { toast('saved'); put(box, []); $('airuletext').value = ''; loadDevices(); });
  }, 'primary'));
  row.appendChild(btn('Discard', function () { put(box, []); }));
  kids.push(row);
  put(box, kids);
}
bind('airulego', function () {
  var text = $('airuletext').value.trim(); if (!text) { toast('describe the rule first'); return; }
  return aiCall('/api/ai/rule', {text: text}).then(function (r) { if (r) showAiRule(r); });
});
$('airuletext').onkeydown = function (e) { if (e.key === 'Enter') $('airulego').click(); };
function guessSite(name) { var p = String(name).split('.'); return p.length > 2 ? p.slice(-2).join('.') : String(name); }
function showAiExplain(out, r) {
  if (!r.ok) { put(out, [el('p', r.error || 'The assistant had nothing to suggest.', 'hint')]); return; }
  var kids = [el('b', aiLabel(r.source))];
  if (r.reasoning) kids.push(el('p', r.reasoning));
  (r.warnings || []).slice(0, 6).forEach(function (w) { kids.push(el('p', w, 'hint')); });
  var items = (r.suggest_allow || []).map(function (d) { var c = check(d + (r.categories && r.categories[d] ? '  (' + r.categories[d] + ')' : ''), true); c.domain = d; return c; });
  if (!items.length) { kids.push(el('p', 'It suggests allowing nothing: the blocked domains look like advertising or tracking.', 'hint')); put(out, kids); return; }
  items.forEach(function (c) { kids.push(c); });
  kids.push(btn('Allow selected for 15 min', function () {
    var chosen = items.filter(function (c) { return c.input.checked; }).map(function (c) { return c.domain; });
    if (!chosen.length) { toast('nothing selected'); return; }
    return chosen.reduce(function (p, d) { return p.then(function () { return markBroken(d, ''); }); }, Promise.resolve());
  }, 'primary'));
  put(out, kids);
}
function aiExplainControls(name, client) {
  var wrap = el('div', undefined, 'form'), out = el('div'), site = el('input');
  site.value = guessSite(name); site.maxLength = 253;
  var go = btn('Ask AI why this site breaks', function () {
    var s = site.value.trim(); if (!s) { toast('type the site that is broken'); return; }
    return api('/api/log?limit=500&q=' + encodeURIComponent(client || 'blocked')).then(function (rows) {
      var seen = {}, list = [];
      [name].concat(rows.filter(function (e) { return e.verdict === 'blocked' && (!client || e.client === client); }).map(function (e) { return e.name; })).forEach(function (d) { if (!seen[d]) { seen[d] = 1; list.push(d); } });
      return aiCall('/api/ai/explain', {site: s, domains: list.slice(0, 200)});
    }).then(function (r) { if (r) showAiExplain(out, r); });
  }, 'primary');
  wrap.appendChild(el('b', 'Ask the AI assistant (optional)'));
  wrap.appendChild(el('p', 'Looks at the domains blocked recently for this device and suggests which ones the site probably needs. Only blocked domain names are sent' + (AI.remote ? ' to ' + AI.host + ' (a remote service)' : ' to your local model') + '.', 'hint'));
  wrap.appendChild(field('Site that is broken', site)); wrap.appendChild(go); wrap.appendChild(out);
  return wrap;
}
bind('aisum', function () {
  return aiCall('/api/ai/summarize', {days: parseInt($('repdays').value, 10) || 7}).then(function (r) {
    if (!r) return;
    var box = $('aisumout'), kids = [el('b', aiLabel(r.source))];
    if (!r.ok) kids.push(el('p', r.error || 'No summary available.', 'hint')); else kids.push(bullets(r.bullets || []));
    (r.warnings || []).slice(0, 4).forEach(function (w) { kids.push(el('p', w, 'hint')); });
    put(box, kids); box.hidden = false;
  });
});

/* ---- wiring */
bind('pause', function () {
  var mins = parseInt($('pausemin').value, 10) || 5;
  return api('/api/status').then(function (s) { return api(s.paused ? '/api/resume' : '/api/pause', {minutes: mins}); }).then(function () { refresh(true); });
});
$('filter').oninput = function () { refresh(true); };
$('tokenbtn').onclick = function () { setToken(prompt('Dashboard token:')); };
var first = 'Overview'; try { first = sessionStorage.getItem('nbtab') || first; } catch (e) {}
if (location.hash.length > 1) { try { first = decodeURIComponent(location.hash.slice(1)); } catch (e) { /* a malformed #hash (e.g. "#%") is just ignored */ } }
showTab(tabs.some(function (s) { return s.getAttribute('data-tab') === first; }) ? first : 'Overview');
loadStatus(); setInterval(function () {
  if (document.hidden || authFailed) return;      /* no polling for a hidden tab or while the token is wrong */
  if (currentTab === 'Overview') refresh(); else loadStatus();
  if (currentTab === 'Security') loadSecurity();
}, 3000);
document.addEventListener('visibilitychange', function () { if (!document.hidden && !authFailed && loaders[currentTab]) loaders[currentTab](); });
"""
