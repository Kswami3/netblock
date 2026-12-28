"""Builds the CSS + JavaScript that the proxy injects into every HTML page.

This is the layer DNS cannot do: cookie banners, newsletter pop-ups, floating videos,
AI search summaries and push-notification prompts are all rendered *inside* the page.
"""
import json
import re

from .config import host_list, str_list


def _not_root(css):
    """A body / html class such as "has-cookie-banner" must never hide the whole page: substring selectors that
    start a selector get :not(html):not(body)."""
    return re.sub(r"(?<=[,\n])(\[(?:class|id)\*=)", r":not(html):not(body)\1", css)


# ---- CSS selector groups ---------------------------------------------------------------------
COOKIE_CSS = _not_root("""
#onetrust-consent-sdk,#onetrust-banner-sdk,.onetrust-pc-dark-filter,#CybotCookiebotDialog,
#CybotCookiebotDialogBodyUnderlay,#didomi-host,#didomi-notice,.didomi-popup-container,
#usercentrics-root,#usercentrics-cmp-ui,#cmpbox,#cmpbox2,#cmpwrapper,[id^="sp_message_container"],
.qc-cmp2-container,#qc-cmp2-container,#truste-consent-track,.truste_overlay,.truste_box_overlay,
#consent_blackbar,#cookie-law-info-bar,#cookie-notice,#cookie-banner,.cookie-banner,#cookieConsent,
.cookie-consent,#cookie-consent,.cookie-notice,#cookie-notice-container,.cc-window,.cc-banner,
.cmplz-cookiebanner,#cmplz-cookiebanner-container,#moove_gdpr_cookie_info_bar,#gdpr-cookie-notice,
.gdpr-banner,#gdpr-banner,#CookieBanner,#cookiescript_injected,#cookiescript_injected_wrapper,
.osano-cm-window,.osano-cm-dialog,#hs-eu-cookie-confirmation,.fc-consent-root,.fc-dialog-overlay,
#iubenda-cs-banner,.iubenda-cs-container,#cookie-bar,#eu-cookie-law,.eupopup,#eu-cookie-notice,
#_evidon_banner,.evidon-banner,#consent-banner,.consent-banner,.js-consent-banner,#cookieModal,
#cookiePopup,.cookie-popup,.cookie-modal,.cookies-banner,#cookies-banner,#cookiesBanner,
.cookie-disclaimer,#cookie-disclaimer,.cookie-message,#cookie-message,.privacy-banner,
#privacy-banner,#privacy-consent,.truste-consent-track,#sd-cmp,#tarteaucitronRoot,
#tarteaucitronAlertBig,#axeptio_overlay,#axeptio_main_button,.axeptio_mount,.klaro,
#CookieConsent,#ccc,#ccc-overlay,#ez-cookie-dialog-wrapper,.ez-cookie-dialog,
[id*="cookie-banner" i],[id*="cookie-consent" i],[id*="cookiebanner" i],[id*="consent-banner" i],
[class*="cookie-banner" i],[class*="cookie-consent" i],[class*="cookiebanner" i],
[class*="cookie-notice" i],[class*="consent-banner" i],[class*="cookie-wall" i]
{display:none!important;visibility:hidden!important;pointer-events:none!important}
""")

# Click "reject / necessary only" on platforms where the button is reachable from the page DOM.
COOKIE_REJECT_SELECTORS = [
    "#onetrust-reject-all-handler", "#CybotCookiebotDialogBodyButtonDecline",
    "#CybotCookiebotDialogBodyLevelButtonLevelOptinDeclineAll",
    "#didomi-notice-disagree-button", ".osano-cm-denyAll", ".cc-deny", "#wt-cli-reject-btn",
    "#sp-cc-rejectall-link", ".fc-cta-do-not-consent", ".iubenda-cs-reject-btn",
    ".cmplz-deny", "#truste-consent-required", ".cky-btn-reject", "button#cookie-reject",
    "#tarteaucitronAllDenied2", ".js-cookie-reject", "button[data-cookiebanner='reject_button']",
]

BASIC_DISTRACTION_CSS = _not_root("""
/* app-install bars */
.smartbanner,#smartbanner,.smart-banner,.app-banner,#app-banner,.open-in-app,.openinapp,
[class*="app-install" i],[class*="install-app" i],[class*="get-the-app" i],[class*="download-app-banner" i],
[id*="app-install" i],.branch-banner-is-active .branch-banner,#branch-banner-iframe,
/* newsletter / marketing pop-ups */
.pum-overlay,.pum-container,.popmake,[id^="popup-maker"],.optinmonster-campaign,[id^="om-"][class*="optin"],
.om-holder,.mc-modal-bg,.mc-modal,.mc4wp-overlay,#mailchimp-popup,.klaviyo-popup,[class*="klaviyo-form"][class*="popup" i],
.needsclick[class*="kl-private-reset-css"][role="dialog"],#privy-container,.privy-popup,.wisepops-popup,
[id^="wisepops"],.sleeknote,.sumome-popup,.sumo-modal,.drip-popup,#hubspot-messages-iframe-container,
[class*="newsletter-popup" i],[id*="newsletter-popup" i],
[class*="email-popup" i],[class*="subscribe-popup" i],
[class*="exit-intent" i],[class*="exitintent" i],
/* pay / subscribe nags */
.tp-modal,.tp-backdrop,.tp-iframe-wrapper,.piano-offer,#piano-offer,.fc-ab-root,
[class*="regwall" i],
/* survey / feedback prompts */
#QSIFeedbackButton-container,[id^="QSI"],._hj-widget-container,#_hj_feedback_container,
#usabilla_live_button_container,.fsrAbandonedContainer,.fsrFloatingMid,#fsrOverlay,#kampyleButtonContainer,
[class*="survey-popup" i],[class*="feedback-popup" i],
/* sticky / floating video boxes */
.floating-video,.sticky-video,.video-sticky,.float-video,.pip-video,.mini-player-sticky,
[class*="sticky-video" i],[class*="floating-video" i],[class*="video-floating" i],[class*="float-player" i],
[class*="sticky-player" i],.jw-flag-floating .jw-wrapper,.cnx-floating,.floating-player-container,
/* push-notification soft prompts */
#onesignal-slidedown-container,#onesignal-bell-container,.onesignal-slidedown-container,
#pushengage-prompt,.pe-bell,[id^="webpushr"],#webpushr-prompt,[class*="push-prompt" i],
[class*="notification-prompt" i],[class*="push-notification-popup" i],.pn-optin,.sendpulse-prompt,
.izooto-prompt,#izooto-optin
{display:none!important;visibility:hidden!important;pointer-events:none!important}
""")

SOCIAL_WIDGET_CSS = """
.fb-like,.fb-share-button,.fb-comments,.fb-page,.fb-follow,.fb-send,iframe[src*="facebook.com/plugins"],
.twitter-tweet-button,.twitter-share-button,.twitter-follow-button,iframe[src*="platform.twitter.com/widgets"],
.linkedin-share-button,.IN-widget,.pinterest-follow,[data-pin-do],.g-plusone,.addthis_toolbox,
.addtoany_share_save_container,.a2a_kit,.sharethis-inline-share-buttons,.st-sticky-share-buttons,
.shareaholic-canvas,.tumblr-share-button
{display:none!important}
"""

# Search-engine AI answer boxes. Selectors drift - add your own via cosmetic.extra_ai_selectors.
AI_SUMMARY_CSS_SELECTORS = [
    "[data-attrid='AIOverview']", "#eKIzJc", "div[jsname='N760b']", "#bres .ai-overview",
    ".b_ans.b_copilot", "#b_copilot", ".b_gptAns", "#b_context [class*='copilot' i]",
    "[data-testid='duckai-promo']", "[data-testid='ai-chat-promo']",
    "#llm-summary", "[data-testid='brave-summarizer']", ".summarizer-container",
    ":not(html):not(body)[class*='ai-overview' i]", ":not(html):not(body)[id*='ai-overview' i]",
]

JS_TEMPLATE = r"""
(function () {
  'use strict';
  if (window.__netblockLoaded) return;
  window.__netblockLoaded = true;
  var C = /*CFG*/;
  var host = location.hostname.toLowerCase().replace(/\.$/, '').replace(/^www\./, '');
  function inList(list) {
    return list.some(function (h) {
      var b = h.replace(/^www\./, '');
      return host === h || host.endsWith('.' + h) || host === b || host.endsWith('.' + b);
    });
  }

  // ---- 1. push notification prompts: pretend the user already said "no" ----------------------
  if (C.push && !inList(C.pushAllow)) {
    try {
      if (window.Notification) {
        Object.defineProperty(Notification, 'permission', { get: function () { return 'denied'; }, configurable: true });
        Notification.requestPermission = function (cb) {
          if (typeof cb === 'function') { try { cb('denied'); } catch (e) {} }
          return Promise.resolve('denied');
        };
      }
      if (window.PushManager && PushManager.prototype) {
        PushManager.prototype.subscribe = function () {
          return Promise.reject(new DOMException('Push subscription blocked', 'NotAllowedError'));
        };
        PushManager.prototype.getSubscription = function () { return Promise.resolve(null); };
      }
    } catch (e) {}
  }

  var skipHeuristics = inList(C.skipHosts);
  var seen = (typeof WeakSet === 'function') ? new WeakSet() : { has: function () { return false; }, add: function () {} };
  var hiddenSomething = false;

  function hide(el) {
    if (!el || seen.has(el)) return;
    seen.add(el);
    el.style.setProperty('display', 'none', 'important');
    el.setAttribute('data-netblock-hidden', '1');
    hiddenSomething = true;
  }

  function unlockScroll() {
    if (!hiddenSomething) return;
    hiddenSomething = false;
    [document.documentElement, document.body].forEach(function (el) {
      if (!el) return;
      var cs = getComputedStyle(el);
      if (cs.overflow === 'hidden' || cs.overflowY === 'hidden' || cs.position === 'fixed') {
        el.style.setProperty('overflow', 'auto', 'important');
        if (cs.position === 'fixed') el.style.setProperty('position', 'static', 'important');
      }
      (el.className && typeof el.className === 'string' ? el.className.split(/\s+/) : []).forEach(function (c) {
        if (/(modal-open|no-?scroll|noscroll|scroll-?lock|overflow-hidden|didomi-popup-open|sp-message-open|cookie-?(wall|open)|has-?modal|popup-open)/i.test(c)) el.classList.remove(c);
      });
    });
  }

  // ---- 2. cookie consent: auto "reject", the CSS layer hides whatever is left ---------------
  var rejected = {};
  function cookieSweep() {
    if (!C.cookieReject) return;
    C.rejectSelectors.forEach(function (sel) {
      if (rejected[sel]) return;
      var b = document.querySelector(sel);
      if (b) { rejected[sel] = true; try { b.click(); } catch (e) {} hiddenSomething = true; }
    });
    if (C.cookieHide && document.querySelector('#onetrust-consent-sdk,#CybotCookiebotDialog,#didomi-host,[id^="sp_message_container"],.fc-consent-root,#usercentrics-root')) {
      hiddenSomething = true;
    }
  }

  // ---- 3. AI search summaries ------------------------------------------------------------------
  function aiSweep() {
    if (!C.ai) return;
    var onGoogle = /(^|\.)google\.[a-z.]+$/.test(host) && location.pathname === '/search';
    if (onGoogle) {
      document.querySelectorAll('h1,h2,h3,[role="heading"]').forEach(function (h) {
        if (seen.has(h)) return;
        var t = (h.textContent || '').trim();
        if (/^AI Overviews?$/i.test(t) || /^AI-?generated overview$/i.test(t)) {
          seen.add(h);
          var el = h, top = null;
          for (var i = 0; i < 14 && el && el.parentElement; i++) {
            if (el.parentElement.id === 'rso' || el.parentElement.id === 'center_col' || el.parentElement.id === 'search') { top = el; break; }
            el = el.parentElement;
          }
          hide(top || h.closest('[data-hveid],[jscontroller]'));
        }
      });
    }
  }

  // ---- 4. enhanced distraction control (heuristics, opt-out per host via skipHosts) -----------
  var KW = /(subscribe|newsletter|sign[ -]?up for|join (our|the|\d)|get (our|the) app|(install|download) (our|the) (free )?app|open in (the )?app|enable (push )?notifications|allow notifications|turn on notifications|take (our|a|this) (short |quick )?survey|share your feedback|we value your|before you go|don'?t miss out|exclusive offer|\d+% off|unlock (unlimited|full) access|continue reading with|create a free account to)/i;
  var CLOSE = 'button[aria-label*="close" i],button[class*="close" i],[class*="close-btn" i],[class*="dismiss" i],[data-dismiss],[aria-label*="dismiss" i],a[class*="close" i]';

  function isNav(el) {
    var tag = el.tagName;
    if (tag === 'HEADER' || tag === 'NAV' || tag === 'MAIN' || tag === 'ARTICLE') return true;
    var role = el.getAttribute('role');
    if (role === 'navigation' || role === 'banner' || role === 'main') return true;
    return el.querySelectorAll('a').length > 12;
  }

  function overlayCandidate(el, vw, vh) {
    if (seen.has(el) || el.nodeType !== 1) return;
    var cs = getComputedStyle(el);
    if (cs.display === 'none' || cs.visibility === 'hidden' || cs.position !== 'fixed') return;
    var r = el.getBoundingClientRect();
    if (r.width < 120 || r.height < 40) return;
    if (isNav(el) || el.querySelector('input[type="password"]')) return;
    var text = (el.innerText || '').slice(0, 700);
    if (!KW.test(text)) return;
    var z = parseInt(cs.zIndex, 10) || 0;
    var area = (r.width * r.height) / (vw * vh);
    var hasClose = !!el.querySelector(CLOSE);
    var hasEmail = !!el.querySelector('input[type="email"],input[name*="email" i]');
    var modal = area >= 0.2 && z >= 10;                                   // centered modal / full overlay
    var banner = r.width >= vw * 0.8 && r.height <= vh * 0.4 && (hasClose || hasEmail); // top/bottom bar
    var corner = r.width <= vw * 0.5 && r.height <= vh * 0.6 && r.bottom > vh * 0.5 && (hasClose || hasEmail);
    if (modal || banner || corner) hide(el);
  }

  function videoCandidate(v, vw, vh) {
    var el = v;
    for (var i = 0; i < 5 && el && el !== document.body; i++, el = el.parentElement) {
      var cs = getComputedStyle(el);
      if (cs.position === 'fixed' || cs.position === 'sticky') {
        var r = el.getBoundingClientRect();
        var small = r.width >= 120 && r.width <= 640 && r.height <= 420;
        var corner = r.bottom > vh * 0.5 && (r.right > vw * 0.55 || r.left < vw * 0.45) && (r.left < 60 || vw - r.right < 60 || vh - r.bottom < 60);
        if (cs.position === 'fixed' && small && corner) hide(el);
        return;
      }
    }
  }

  // Heavy sweep: at most one per THROTTLE_MS (a trailing run is kept), and at most BUDGET elements are
  // style-checked per run - likely overlay containers first, then a rotating window over the rest.
  var THROTTLE_MS = 1500, BUDGET = 150, MAX_MEDIA = 40;
  var lastEnhanced = 0, enhancedTimer = null, rotor = 0;
  var PRIORITY = '[role="dialog"], [aria-modal="true"], dialog, [class*="modal" i], [class*="popup" i], [class*="overlay" i], [class*="banner" i], [class*="toast" i]';

  function enhancedSweep() {
    if (!C.enhanced || skipHeuristics || !document.body) return;
    var now = Date.now();
    if (now - lastEnhanced < THROTTLE_MS) {
      if (!enhancedTimer) {
        enhancedTimer = setTimeout(function () { enhancedTimer = null; try { enhancedSweep(); } catch (e) {} },
                                   THROTTLE_MS - (now - lastEnhanced) + 20);
      }
      return;
    }
    lastEnhanced = now;
    var vw = window.innerWidth, vh = window.innerHeight, left = BUDGET, i, k;
    var pri = document.querySelectorAll(PRIORITY);
    for (i = 0; i < pri.length && left > 0; i++) {
      if (!seen.has(pri[i])) { left--; overlayCandidate(pri[i], vw, vh); }
    }
    var rest = document.querySelectorAll('body > *, body > * > *');
    var n = rest.length;
    for (k = 0; k < n && left > 0; k++) {
      var el = rest[(rotor + k) % n];
      if (!seen.has(el)) { left--; overlayCandidate(el, vw, vh); }
    }
    rotor = n ? (rotor + k) % n : 0;
    var media = document.querySelectorAll('video,iframe');
    for (i = 0; i < media.length && i < MAX_MEDIA; i++) videoCandidate(media[i], vw, vh);
  }

  // ---- 5. generic element-hiding rules from the filter lists (the proxy answers this call) ----
  var NONCE = (document.currentScript && (document.currentScript.nonce || document.currentScript.getAttribute('nonce'))) || '';
  var sentC = Object.create(null), sentI = Object.create(null), nReq = 0, genStyle = null, genSheet = null, genText = '';
  function genericSweep() {
    if (!C.dynamic || nReq > 40 || !document.documentElement) return;
    var cs = [], is = [];
    var els = document.querySelectorAll('[class],[id]');
    for (var i = 0; i < els.length && cs.length + is.length < 800; i++) {
      var e = els[i];
      if (e.id && typeof e.id === 'string' && !sentI[e.id]) { sentI[e.id] = 1; is.push(e.id); }
      var cl = e.classList;
      if (cl) for (var j = 0; j < cl.length; j++) { var c = cl[j]; if (!sentC[c]) { sentC[c] = 1; cs.push(c); } }
    }
    if (!cs.length && !is.length) return;
    nReq++;
    try {
      fetch('https://netblock.internal/cosmetic', {
        method: 'POST', mode: 'cors', credentials: 'omit', cache: 'no-store',
        headers: { 'Content-Type': 'text/plain' }, body: JSON.stringify({ u: location.href, c: cs, i: is })
      }).then(function (r) { return r.json(); }).then(function (sels) {
        if (!sels || !sels.length) return;
        genText += sels.map(function (s) { return s + '{display:none!important}'; }).join('\n') + '\n';
        // Constructable stylesheets are not subject to a page's style-src CSP; fall back to a <style> element.
        try {
          if (typeof CSSStyleSheet === 'function' && 'adoptedStyleSheets' in document) {
            if (!genSheet) {
              genSheet = new CSSStyleSheet();
              document.adoptedStyleSheets = Array.prototype.concat.call(document.adoptedStyleSheets || [], [genSheet]);
            }
            genSheet.replaceSync(genText);
            return;
          }
        } catch (e) { genSheet = null; }
        if (!genStyle) {
          genStyle = document.createElement('style');
          genStyle.setAttribute('data-netblock', 'generic');
          if (NONCE) genStyle.setAttribute('nonce', NONCE);
          (document.head || document.documentElement).appendChild(genStyle);
        }
        genStyle.textContent = genText;
      }).catch(function () {});
    } catch (e) {}
  }

  // Lifetime: the observer stops after MAX_SWEEPS runs or after QUIET_MS without any DOM change, so busy
  // pages (chat, infinite scroll) don't keep paying for sweeps forever.
  var MAX_SWEEPS = 120, QUIET_MS = 40000, sweeps = 0, obs = null, quietTimer = null, timer = null;
  function stopWatching() {
    if (obs) { try { obs.disconnect(); } catch (e) {} obs = null; }
    if (timer) { clearTimeout(timer); timer = null; }
    if (quietTimer) { clearTimeout(quietTimer); quietTimer = null; }
  }
  function sweep() {
    sweeps++;
    try { cookieSweep(); aiSweep(); enhancedSweep(); genericSweep(); unlockScroll(); } catch (e) {}
    if (sweeps >= MAX_SWEEPS) stopWatching();
  }
  function schedule() {
    if (quietTimer) clearTimeout(quietTimer);
    quietTimer = setTimeout(stopWatching, QUIET_MS);
    if (timer) return;
    timer = setTimeout(function () { timer = null; sweep(); }, 600);
  }
  function start() {
    sweep();
    var n = 0, iv = setInterval(function () { sweep(); if (++n > 20) clearInterval(iv); }, 1000);
    try {
      obs = new MutationObserver(schedule);
      obs.observe(document.documentElement, { childList: true, subtree: true });
      quietTimer = setTimeout(stopWatching, QUIET_MS);
    } catch (e) {}
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start); else start();
})();
"""


def build_css(cfg):
    c = cfg["cosmetic"]
    parts = []
    if c["cookie_consent"]:
        parts.append(COOKIE_CSS)
    if c["basic_distraction"]:
        parts.append(BASIC_DISTRACTION_CSS)
    if c["block_social_tracking"]:
        parts.append(SOCIAL_WIDGET_CSS)
    if c["hide_ai_summaries"]:
        sels = AI_SUMMARY_CSS_SELECTORS + str_list(c.get("extra_ai_selectors"))
        parts.append(",".join(sels) + "{display:none!important}")
    if c.get("extra_css"):
        parts.append(c["extra_css"])
    return "\n".join(p.strip() for p in parts)


def build_js(cfg):
    c = cfg["cosmetic"]
    data = {
        "push": bool(c["block_push_prompts"]),
        "pushAllow": host_list(c["push_allow_hosts"]),
        "cookieReject": bool(c["cookie_consent"] and c["auto_reject_cookies"]),
        "cookieHide": bool(c["cookie_consent"]),
        "rejectSelectors": COOKIE_REJECT_SELECTORS,
        "ai": bool(c["hide_ai_summaries"]),
        "enhanced": bool(c["enhanced_distraction"]),
        "skipHosts": host_list(c["skip_hosts"]),
        "dynamic": bool(cfg["filters"]["enabled"]),
    }
    return JS_TEMPLATE.replace("/*CFG*/", json.dumps(data))
