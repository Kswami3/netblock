"""Built-in domain lists so the blocker is useful even before any download succeeds."""

SOCIAL_TRACKING = """
connect.facebook.net pixel.facebook.com an.facebook.com staticxx.facebook.com
platform.instagram.com
platform.twitter.com analytics.twitter.com ads-api.twitter.com ads-twitter.com
static.ads-twitter.com syndication.twitter.com
px.ads.linkedin.com snap.licdn.com dc.ads.linkedin.com
ct.pinterest.com log.pinterest.com widgets.pinterest.com analytics.pinterest.com
analytics.tiktok.com analytics-sg.tiktok.com ads.tiktok.com business-api.tiktok.com
tr.snapchat.com sc-static.net pixel.snapchat.com
alb.reddit.com events.redditmedia.com pixel-config.reddit.com ads.reddit.com events.reddit.com
platform.tumblr.com
widgets.outbrain.com sharethis.com platform-api.sharethis.com
static.addtoany.com addthis.com s7.addthis.com
""".split()

PUSH_NOTIFICATIONS = """
onesignal.com cdn.onesignal.com api.onesignal.com
pushengage.com clientcdn.pushengage.com
pushwoosh.com cp.pushwoosh.com
pushcrew.com webpushr.com cdn.webpushr.com
izooto.com cdn.izooto.com aimtell.com
pushalert.co cdn.pushalert.co
truepush.com gravitec.net pushpushgo.com cleverpush.com
pushassist.com notix.io wonderpush.com pushnami.com
subscribers.com pushprofit.net pushmonkey.com
push.sendpulse.com webpush.vwo.com push.webengage.com
""".split()

COOKIE_CONSENT = """
cookiebot.com consent.cookiebot.com consentcdn.cookiebot.com
cdn.cookielaw.org cookielaw.org geolocation.onetrust.com cookiepro.com cdn.cookiepro.com
consent.trustarc.com consent-pref.trustarc.com trustarc.com
cdn.privacy-mgmt.com privacy-mgmt.com sourcepoint.mgr.consensu.org
quantcast.mgr.consensu.org cmp.quantcast.com
sdk.privacy-center.org sdk.didomi.io api.privacy-center.org
app.usercentrics.eu cmp.usercentrics.eu consent.usercentrics.eu
cdn.iubenda.com consent.cookiefirst.com consent.cookie-script.com cookie-script.com
cdn.cookie-script.com app.termly.io policies.termly.io
cookieinfoscript.com cdn.consentmanager.net delivery.consentmanager.net
consentmanager.net cdn.civiccomputing.com cc.cdn.civiccomputing.com
fundingchoicesmessages.google.com
cmp.osano.com cdn.osano.com consent.osano.com cdn.securiti.ai
""".split()

DOH_PROVIDERS = """
dns.google dns.google.com cloudflare-dns.com mozilla.cloudflare-dns.com
one.one.one.one chrome.cloudflare-dns.com dns.quad9.net doh.opendns.com
dns.nextdns.io doh.dns.sb dns.adguard.com dns.adguard-dns.com
""".split()

DOH_CANARY = ["use-application-dns.net"]

# Asked by the laptop guard and the self-check on this machine; never forwarded, never counted as a query.
# 127.0.0.1 = netblock answers and can look names up, 127.0.0.2 = netblock answers but nothing resolves.
HEALTH_NAME = "health.netblock.internal"

BUILTIN = {
    "doh_bypass": DOH_PROVIDERS,
    "social_tracking": SOCIAL_TRACKING,
    "push_notifications": PUSH_NOTIFICATIONS,
    "cookie_consent": COOKIE_CONSENT,
}
