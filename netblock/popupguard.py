"""Pop-up / pop-under / click-hijack guard that the proxy injects at the very top of every HTML page and iframe.

DNS cannot stop these: the script that opens the pop-up often comes from the same host as the video, and the
"ad" is just `window.open()` fired by a click anywhere on the page. This guard runs before any page script and

  * lets `window.open()` through only when it follows a real, trusted user gesture on something that looks like
    a control (link / button / small clickable thing) - NOT a click on the page background, the video, or a big
    transparent layer (the classic pop-under trigger),
  * blocks script-made link clicks (`a.click()`, synthetic click events, `form.submit()` to a new window) that
    have no such gesture,
  * neutralises transparent links that are fixed over (nearly) the whole viewport ("click anywhere" overlays), and
    empty, unlabelled (no aria-label / aria-labelledby / title) transparent cross-site cover links over at least 15% of the page (the "click anywhere on the video"
    trick) - on the first click, which is swallowed and the link hidden,
  * always allows sign-in / payment pop-ups of well-known providers and the sites you list in
    `cosmetic.popup_allow_hosts`,
  * cancels script-made redirects of this tab to another site (`location.href = ...`, assign / replace,
    `form.submit()` without target, `a.click()` on a plain link, `top.location` from an iframe) via the Navigation
    API - but by default only when they come right after a click on the page background / video / transparent
    layer (the "click anywhere" trick). A redirect with no click at all (single sign-on, redirect pages) and one
    after a click on a real control stay allowed; strict mode (`popup_strict`) also blocks the no-click ones.
    Hash / pushState / reload / back-forward and sign-in provider hosts are never touched,
  * arms same-origin about:blank iframes / objects the first time page script reaches them through
    `contentWindow` / `contentDocument` / `getSVGDocument()`, so `iframe.contentWindow.open(url)` and anchors built
    inside them are judged like the page's (clicks inside such a child feed the same gesture state; a child that
    gets its own injected guard, e.g. a same-origin iframe with a `src`, is judged by that guard alone).

What counts as a "real control" gesture: a trusted click / tap / key press on a link, button, form field
(typing counts), label, select, role=button-like element or a small `cursor:pointer` element. A click on the
page background, the video, a transparent layer - or on a big (over 15% of the viewport) `cursor:pointer` card -
counts as NOT a control (accepted trade-off: a script redirect right after such a click is cancelled).

A blocked `window.open()` returns a harmless stand-in window, so scripts that fall back to
`location.href = ...` when they see `null` don't get to redirect the page.

Limits (honest):
  * The redirect part needs the Navigation API (Chrome / Edge); Firefox and Safari are not covered for redirects.
  * The gesture window is 4 s: a script that waits longer than that after the click beats the guard.
  * `window[0]` / `window.frames[i]` cannot be hooked, so a child window reached only that way is not armed;
    `srcdoc` iframes whose own script runs before the page touches them and redirects started by cross-origin ad
    iframes are not covered; `<meta http-equiv=refresh>` only where the browser fires the navigate event.
  * Clicks inside cross-origin iframes are invisible to the top window, so in strict mode a redirect after a
    legitimate click in an embedded cross-origin widget (a payment frame doing `top.location`, ...) is cancelled:
    list such sites in `cosmetic.popup_allow_hosts`.
  * A cancelled navigation started with `navigation.navigate()` / `location` rejects with AbortError for code that
    awaits it.
  * Strict mode (`popup_strict`) blocks every script-opened cross-site window, every cross-site script `a.click()`
    without a recent click on a control, and every script redirect without a recent click on a control.
Real-browser check: tests/browser_popups.py (manual, local-only).
"""
import json

from .config import host_list

# Providers whose sign-in / payment windows must keep working (target host match, suffix).
AUTH_HOSTS = [
    "accounts.google.com", "appleid.apple.com", "login.microsoftonline.com", "login.live.com",
    "login.microsoft.com", "github.com", "facebook.com", "twitter.com", "x.com", "api.twitter.com",
    "linkedin.com", "paypal.com", "stripe.com", "pay.google.com", "discord.com", "slack.com", "zoom.us",
    "auth0.com", "okta.com", "firebaseapp.com", "login.salesforce.com", "amazon.com", "line.me",
    "id.twitch.tv", "gitlab.com", "bitbucket.org", "dropbox.com", "spotify.com", "reddit.com",
    "patreon.com", "paypalobjects.com", "adyen.com", "braintreegateway.com", "razorpay.com",
]

JS_TEMPLATE = r"""
(function () {
  'use strict';
  var C = /*CFG*/;
  try { if (window.__nbPopupGuard) return; Object.defineProperty(window, '__nbPopupGuard', { value: 1 }); } catch (e) { return; }
  var host = (location.hostname || '').toLowerCase().replace(/\.$/, '');
  function hostIn(h, list) { h = h.replace(/\.$/, ''); for (var i = 0; i < list.length; i++) { if (h === list[i] || h.endsWith('.' + list[i])) return true; } return false; }
  if (host && hostIn(host, C.skip)) return;

  var WINDOW_MS = 4000;
  var last = { t: 0, ok: false, el: null };
  var blocked = 0;
  var INTENT = 'a[href],button,summary,label,select,textarea,input:not([type="hidden"]),[contenteditable]:not([contenteditable="false"]),[role="button"],[role="link"],[role="menuitem"],[role="tab"],[role="option"]';
  var SECOND = { co: 1, com: 1, org: 1, net: 1, gov: 1, edu: 1, ac: 1 };

  function base(h) {
    var p = h.replace(/^www\./, '').split('.');
    if (p.length <= 2) return p.join('.');
    var n = (p[p.length - 1].length === 2 && SECOND[p[p.length - 2]]) ? 3 : 2;
    return p.slice(-n).join('.');
  }
  function sameSite(a, b) { return !a || !b || base(a) === base(b); }

  function note(kind, url) {
    blocked++;
    try { document.documentElement.setAttribute('data-netblock-popups', String(blocked)); } catch (e) {}
    try { console.info('[netblock] blocked ' + kind + (url ? ': ' + String(url).slice(0, 120) : '')); } catch (e) {}
  }

  // ---- what counts as a transparent click-catcher layer -----------------------------------------
  function alpha(c) {
    if (!c || c === 'transparent') return 0;
    var m = /^rgba?\(([^)]+)\)$/.exec(c);
    if (!m) return 1;                                   // unknown colour syntax: treat as painted (conservative)
    var p = m[1].split(/[ ,\/]+/).filter(Boolean);
    return p.length > 3 ? parseFloat(p[3]) || 0 : 1;
  }
  function viewOf(el) { return (el && el.ownerDocument && el.ownerDocument.defaultView) || window; }
  // an empty, unpainted, positioned element covering at least `minArea` of the viewport (a click catcher)
  function emptyCover(el, minArea, vw, vh) {
    try {
      var cs = viewOf(el).getComputedStyle(el);
      if (cs.position !== 'fixed' && cs.position !== 'absolute') return false;
      if (cs.pointerEvents === 'none' || cs.display === 'none' || cs.visibility === 'hidden') return false;
      var r = el.getBoundingClientRect();
      if (r.width * r.height < minArea * vw * vh) return false;
      var z = parseInt(cs.zIndex, 10); if (isNaN(z)) z = 0;
      if (z < 1 && cs.position !== 'fixed') return false;
      if (parseFloat(cs.opacity) <= 0.05) return true;
      if (alpha(cs.backgroundColor) > 0.05 || (cs.backgroundImage && cs.backgroundImage !== 'none')) return false;
      if (el.textContent && el.textContent.trim()) return false;
      if (el.querySelector('img,video,canvas,svg,input,button,textarea,select,picture,audio')) return false;
      return true;
    } catch (e) { return false; }
  }
  function overlayLike(el, vw, vh) { return emptyCover(el, 0.4, vw, vh); }
  // an accessible name (aria-label / aria-labelledby / title) makes an empty stretched link the "whole card is a link" pattern
  function labelled(a) {
    try {
      return ['aria-label', 'title'].some(function (n) { return String(a.getAttribute(n) || '').trim() !== ''; }) ||
             a.hasAttribute('aria-labelledby');
    } catch (e) { return true; }
  }
  var COVER_MIN = 0.15;      // an empty cross-site link over this share of the page ("click anywhere on the video") is a cover

  // ---- is this click on something the user plausibly meant to click? ----------------------------
  function intentional(t) {
    try {
      if (t && t.nodeType !== 1) t = t.parentElement;
      if (!t || !t.closest) return false;
      var v = viewOf(t);
      var vw = v.innerWidth || 1, vh = v.innerHeight || 1;
      var hit = t.closest(INTENT);
      var el = hit || t;
      if (overlayLike(el, vw, vh)) return false;
      if (hit) return true;
      if (/^(HTML|BODY|VIDEO|IFRAME|CANVAS|EMBED|OBJECT|AUDIO|MAIN)$/.test(el.tagName)) return false;
      var r = el.getBoundingClientRect();
      if (r.width * r.height > 0.15 * vw * vh) return false;
      return v.getComputedStyle(el).cursor === 'pointer';
    } catch (e) { return false; }
  }
  // w = the (child) window the event came from; clicks in about:blank iframes the page script armed feed the same state
  function record(e, w) {
    if (!e || !e.isTrusted) return;
    var cw = w || window, t = e.target, ok;
    try { var cp = e.composedPath && e.composedPath(); if (cp && cp.length && cp[0]) t = cp[0]; } catch (x) {}   // innermost target, through shadow DOM
    if (e.type === 'keydown') {
      var a = cw.document.activeElement;
      while (a && a.shadowRoot && a.shadowRoot.activeElement) a = a.shadowRoot.activeElement;
      var field = !!a && (/^(INPUT|TEXTAREA|SELECT)$/.test(a.tagName) || a.isContentEditable === true);   // typing = real intent
      ok = field || ((e.key === 'Enter' || e.key === ' ') && !!a && a !== cw.document.body && intentional(a));
      if (!ok && recent() && last.ok) return;            // a stray key (Shift, ...) must not cancel a recent control click
      t = a;
    } else {
      ok = intentional(t);
    }
    last.t = Date.now(); last.ok = ok; last.el = t || null;
  }
  var EVENTS = ['pointerdown', 'mousedown', 'mouseup', 'pointerup', 'touchstart', 'touchend', 'click', 'auxclick', 'keydown'];
  // returns a function that (re)adds the listeners: document.open() erases a window's listeners, and adding the very
  // same handler again is a no-op while it is still registered
  function listen(w) {
    var h = function (e) { record(e, w); };
    var add = function () {
      EVENTS.forEach(function (n) { try { w.addEventListener(n, h, true); } catch (e) {} });
    };
    add();
    return add;
  }
  function recent() { return last.t > 0 && Date.now() - last.t <= WINDOW_MS; }

  // ---- decision: true = block ---------------------------------------------------------------------
  function parse(url) {
    try { return new URL(String(url === undefined || url === null || url === '' ? 'about:blank' : url), location.href); }
    catch (e) { return null; }
  }
  function mustBlock(u) {
    if (!u) return false;
    var p = u.protocol;
    if (p === 'blob:' || p === 'mailto:' || p === 'tel:') return false;
    var th = (u.hostname || '').toLowerCase();
    if (th && hostIn(th, C.auth)) return false;
    if (!recent()) return true;                                       // no real gesture: script-made pop-up
    var blank = (p === 'about:' || p === 'javascript:' || p === 'data:');
    var cross = !!th && !sameSite(th, host);
    if (cross && C.strict) return true;
    if (cross || blank) return !last.ok;
    return false;
  }
  function crossOpen(u) { return !!u && (u.protocol === 'http:' || u.protocol === 'https:') && !sameSite((u.hostname || '').toLowerCase(), host); }

  // ---- stand-in window for blocked window.open() ----------------------------------------------------
  // `closed` reads false at first (a "was the pop-up blocked?" check right after open() must not fall back to
  // redirecting the page) and true after 15 s (a script that polls w.closed on a slow timer must not redirect
  // either, but must not wait for ever).
  function makeStub() {
    var born = Date.now();
    var stub = new Proxy(function () {}, {
      get: function (t, k) {
        if (k === 'closed') return Date.now() - born > 15000;
        if (k === Symbol.toPrimitive) return function () { return ''; };
        if (k === 'then') return undefined;
        return stub;
      },
      set: function () { return true; },
      apply: function () { return stub; },
      construct: function () { return stub; }
    });
    return stub;
  }

  // _self / _top / _parent (or the window's own name) navigate an existing window: not a pop-up.
  function ownTarget(t, w) {
    t = String(t === undefined || t === null ? '' : t).toLowerCase();
    var n = ''; try { n = String((w || window).name || '').toLowerCase(); } catch (e) {}
    return t === '_self' || t === '_top' || t === '_parent' || (t !== '' && t === n);
  }
  function namesFrame(d, t) {                           // target="name" of an iframe / object in the same document
    try {
      var n = d.getElementsByName(t);
      for (var i = 0; i < n.length; i++) { if (/^(IFRAME|FRAME|OBJECT|EMBED)$/.test(n[i].tagName)) return true; }
    } catch (e) {}
    return false;
  }
  function newWindowTarget(el) {
    var d = el.ownerDocument || document;
    var t = el.getAttribute && el.getAttribute('target');
    if (!t) { var b = d.querySelector && d.querySelector('base[target]'); t = b && b.getAttribute('target'); }
    if (!t || ownTarget(t, d.defaultView)) return false;
    return !namesFrame(d, t);
  }
  function disguise(fn, orig) {                          // make a wrapper print like the native function
    try {
      var s = Function.prototype.toString.call(orig);
      Object.defineProperty(fn, 'toString', { value: function () { return s; } });
    } catch (e) {}
  }

  // a script-made cross-site redirect of this page: default = only right after a click on a non-control (page
  // background, video, transparent layer); strict = also with no click at all. After a click on a real control: allowed.
  function redirectBlocked() { return C.strict ? !(recent() && last.ok) : (recent() && !last.ok); }

  function blockAnchor(a, modified) {
    try {
      if (!a || a.hasAttribute('download')) return false;
      var u = parse(a.href);
      if (!u || !crossOpen(u)) return false;
      if (hostIn((u.hostname || '').toLowerCase(), C.auth)) return false;
      if (modified || newWindowTarget(a)) return C.strict || !(recent() && last.ok);
      // a plain link that navigates THIS page (the Navigation API does not flag a script a.click() inside a
      // click handler as script-made): same rule as a script redirect
      var t = String(a.getAttribute('target') || '').toLowerCase();
      if (a.ownerDocument !== document && t !== '_top') return false;
      return redirectBlocked();
    } catch (e) { return false; }
  }
  function blockForm(f) {
    try {
      if (!f || !newWindowTarget(f)) return false;
      var u = parse(f.action);
      if (!u || !crossOpen(u)) return false;
      if (hostIn((u.hostname || '').toLowerCase(), C.auth)) return false;
      return C.strict || !(recent() && last.ok);
    } catch (e) { return false; }
  }

  // ---- the wrappers: window.open, script link clicks, script form posts, frame getters ------------------
  // patch(w) is applied to this window and, the first time page script is handed one, to every same-origin
  // about:blank child window (they never get the injected script themselves). The decision logic and the
  // gesture state are always this (top) window's; clicks inside the child feed it too. A child that later gets its
  // own injected guard (same-origin navigation reuses the initial about:blank window) is judged by that guard only:
  // these wrappers then call straight through.
  function stand(w) {
    try { return w !== window && !!w.__nbPopupGuard; } catch (e) { return true; }
  }
  function patch(w) {
    var relisten = listen(w);
    try {
      var realDocOpen = w.Document.prototype.open;
      var docOpen = function open() {
        var r = realDocOpen.apply(this, arguments);
        try { relisten(); } catch (e) {}
        return r;
      };
      disguise(docOpen, realDocOpen);
      w.Document.prototype.open = docOpen;
    } catch (e) {}
    try {
      var realOpen = w.open;
      if (typeof realOpen === 'function') {
        var wrapped = function open(url, target) {
          if (stand(w) || ownTarget(target, w)) return realOpen.apply(this, arguments);
          var u = parse(url);
          if (mustBlock(u)) { note('window.open', u && u.href); return makeStub(); }
          return realOpen.apply(this, arguments);
        };
        disguise(wrapped, realOpen);
        w.open = wrapped;
      }
    } catch (e) {}

    try {
      var realClick = w.HTMLAnchorElement.prototype.click;
      var click = function click() {
        if (!stand(w) && blockAnchor(this)) { note('script link click', this.href); return; }
        return realClick.apply(this, arguments);
      };
      disguise(click, realClick);
      w.HTMLAnchorElement.prototype.click = click;
      var realDispatch = w.EventTarget.prototype.dispatchEvent;
      var dispatchEvent = function dispatchEvent(ev) {
        try {
          if (ev && ev.type === 'click' && !ev.isTrusted && this instanceof w.HTMLAnchorElement && !stand(w) &&
              blockAnchor(this, !!(ev.ctrlKey || ev.shiftKey || ev.metaKey))) {
            note('script link click', this.href); return false;
          }
        } catch (e) {}
        return realDispatch.apply(this, arguments);
      };
      disguise(dispatchEvent, realDispatch);
      w.EventTarget.prototype.dispatchEvent = dispatchEvent;
    } catch (e) {}

    try {
      var realSubmit = w.HTMLFormElement.prototype.submit;
      var submit = function submit() {
        if (!stand(w) && blockForm(this)) { note('script form post', this.action); return; }
        return realSubmit.apply(this, arguments);
      };
      disguise(submit, realSubmit);
      w.HTMLFormElement.prototype.submit = submit;
      if (w.HTMLFormElement.prototype.requestSubmit) {
        var realReq = w.HTMLFormElement.prototype.requestSubmit;
        var requestSubmit = function requestSubmit() {
          if (!stand(w) && blockForm(this)) { note('script form post', this.action); return; }
          return realReq.apply(this, arguments);
        };
        disguise(requestSubmit, realReq);
        w.HTMLFormElement.prototype.requestSubmit = requestSubmit;
      }
    } catch (e) {}

    // contentWindow / contentDocument / getSVGDocument() of iframes, objects, embeds: arm the child window the
    // first time script gets hold of it
    function hookGetter(ctor, name, pick) {
      try {
        var proto = w[ctor].prototype;
        var d = Object.getOwnPropertyDescriptor(proto, name);
        if (!d || !d.configurable || typeof d.get !== 'function') return;
        var g = d.get;
        var ng = function () {
          var r = g.call(this);                           // illegal-invocation errors stay the browser's own
          try { arm(pick(r)); } catch (e) {}
          return r;
        };
        disguise(ng, g);
        Object.defineProperty(proto, name, { get: ng, set: d.set, enumerable: d.enumerable, configurable: true });
      } catch (e) {}
    }
    function hookMethod(ctor, name) {
      try {
        var proto = w[ctor].prototype;
        var d = Object.getOwnPropertyDescriptor(proto, name);
        if (!d || !d.configurable || typeof d.value !== 'function') return;
        var f = d.value;
        var nf = function () {
          var r = f.apply(this, arguments);
          try { arm(r && r.defaultView); } catch (e) {}
          return r;
        };
        disguise(nf, f);
        Object.defineProperty(proto, name, { value: nf, writable: d.writable, enumerable: d.enumerable, configurable: true });
      } catch (e) {}
    }
    ['HTMLIFrameElement', 'HTMLFrameElement', 'HTMLObjectElement', 'HTMLEmbedElement'].forEach(function (c) {
      hookGetter(c, 'contentWindow', function (r) { return r; });
      hookGetter(c, 'contentDocument', function (r) { return r && r.defaultView; });
      hookMethod(c, 'getSVGDocument');
    });
  }
  function arm(w) {
    try {
      if (!w || w === window) return;
      if (w.__nbPopupGuard || w.__nbArmed) return;        // own injected guard, or armed before; throws if cross-origin
      void w.document;                                    // sandboxed / cross-origin: throws, nothing to do
      Object.defineProperty(w, '__nbArmed', { value: 1 });   // NOT __nbPopupGuard: the child's own guard must still install
      patch(w);
    } catch (e) {}
  }
  patch(window);

  // ---- script-made top-level redirects (Navigation API; Chromium) ------------------------------------------
  // location.href = / assign / replace, form.submit() without a target, a.click() on a plain link, a redirect fired
  // from an about:blank iframe via top.location. Real clicks, user-submitted forms, hash / pushState / reload /
  // back-forward are never touched. Default: only when it follows a click on a non-control (page background, video,
  // transparent layer); strict: every script redirect to another site.
  try {
    if (window.top === window && window.navigation && typeof window.navigation.addEventListener === 'function') {
      window.navigation.addEventListener('navigate', function (e) {
        try {
          if (!e.cancelable || e.userInitiated || e.hashChange) return;
          if (e.destination && e.destination.sameDocument) return;
          if (e.navigationType !== 'push' && e.navigationType !== 'replace') return;
          var u = parse(e.destination && e.destination.url);
          if (!u || (u.protocol !== 'http:' && u.protocol !== 'https:')) return;
          var th = (u.hostname || '').toLowerCase();
          if (!th || sameSite(th, host) || hostIn(th, C.auth)) return;
          if (redirectBlocked()) { e.preventDefault(); note('script redirect', u.href); }
        } catch (x) {}
      });
    }
  } catch (e) {}

  // ---- real clicks on a transparent full-page link ("click anywhere" overlay) -----------------------------
  try {
    window.addEventListener('click', function (e) {
      if (!e.isTrusted || !e.target || !e.target.closest) return;
      var a = e.target.closest('a[href]');
      if (!a) return;
      var vw = window.innerWidth || 1, vh = window.innerHeight || 1;
      var u = parse(a.href);
      if (!u || hostIn((u.hostname || '').toLowerCase(), C.auth)) return;
      var r = a.getBoundingClientRect();
      // (1) a fixed, transparent link over (nearly) the whole page; (2) an empty cross-site cover link over >= 15% of
      // the page (the "click anywhere on the video" trick). A stretched link of a card with text / image is normal.
      var full = overlayLike(a, vw, vh) && getComputedStyle(a).position === 'fixed' && r.width * r.height >= 0.9 * vw * vh;
      if (!full && !(crossOpen(u) && !labelled(a) && emptyCover(a, COVER_MIN, vw, vh))) return;
      e.preventDefault(); e.stopImmediatePropagation();
      a.style.setProperty('display', 'none', 'important');
      a.setAttribute('data-netblock-hidden', '1');
      note('overlay link', u.href);
    }, true);
  } catch (e) {}
})();
"""


def build_js(cfg):
    """The guard script for this config, or "" when it is switched off."""
    c = (cfg or {}).get("cosmetic") or {}
    if not c.get("popup_guard", True):
        return ""
    skip = host_list(host_list(c.get("skip_hosts")) + host_list(c.get("popup_allow_hosts")))
    data = {"skip": skip, "auth": list(AUTH_HOSTS), "strict": bool(c.get("popup_strict", False))}
    return JS_TEMPLATE.replace("/*CFG*/", json.dumps(data))
