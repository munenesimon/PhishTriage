"""Where do account, security and billing notices send the reader?  (VALIDATION.md, "Third-party destinations")

    python -m tools.link_destinations OUT.jsonl PATH [PATH ...]   (PATH: a folder of .eml/.mbox files, or an .mbox)

For each message: is it an account/security/billing notice; the sender's registrable domain; whether Gmail-style
DMARC pass is recorded; and, for each *action* link (anchor text or path asks the reader to sign in, verify, pay,
manage, review...), which kind of site it goes to. Prints nothing from the messages; writes one JSON line each
with only domains classes, counts and (for public sets) the third-party registrable domain.
"""
import json, mailbox, re, sys, pathlib
from urllib.parse import urlsplit

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from engine.email_parser import parse_eml          # noqa: E402
from engine.domains import registrable_domain     # noqa: E402

NOTICE = re.compile(
    r"(?i)\b(sign(ed)?[- ]?in|log(ged)?[- ]?in|password|security (alert|notice|code)|verif(y|ication)|two[- ]factor|2fa|"
    r"one[- ]time (code|password)|passcode|new device|unusual activity|suspicious activity|account (update|change|access|"
    r"locked|suspended|on hold|limited|verification|recovery)|payment (failed|declined|method|information|details|received|"
    r"due)|billing|invoice|subscription|renew(al)?|card (ending|expir)|receipt|charge(d)?|security|recovery (email|phone|"
    r"code)|backup code|app password|access to your|permission|third[- ]party app|new (app|device|phone)|"
    r"verification code|your (google|microsoft|apple|meta|facebook|instagram|amazon|paypal) account|account)\b")
ACTION = re.compile(
    r"(?i)(sign[- ]?in|log[- ]?in|verify|confirm|update|review|manage|secure|reset|change|pay\b|pay now|view (invoice|"
    r"bill|receipt|statement|account|activity|details)|check activity|unlock|restore|reactivate|billing|subscription|"
    r"account|invoice|password|access|validate|authori[sz]e|accept|claim|download)")
PATH_ACTION = re.compile(r"(?i)(login|signin|sign-in|verify|account|billing|invoice|pay|subscription|password|reset|"
                         r"secure|auth|portal|manage|confirm|wallet)")
SKIP_ANCHOR = re.compile(r"(?i)(unsubscribe|privacy|terms|preferences|view (this|in) (email|browser)|help center|"
                         r"contact us|support)")
STATIC = re.compile(r"(?i)\.(png|jpe?g|gif|svg|webp|ico|css|js|woff2?|ttf)$")

def _sfx(host, names):
    return any(host == n or host.endswith("." + n) for n in names)

# Same company, different domain (public ownership facts; applied to legitimate and phishing mail alike).
SIBLINGS = [
    {"google.com", "c.gle", "g.co", "cloud.google", "goo.gle", "youtube.com", "gmail.com", "googlemail.com", "android.com",
     "withgoogle.com", "google.dev", "gstatic.com", "googleusercontent.com", "blog.google", "about.google"},
    {"microsoft.com", "live.com", "microsoftonline.com", "office.com", "office365.com", "outlook.com", "microsoft365.com",
     "azure.com", "windows.com", "xbox.com", "skype.com", "bing.com", "msn.com", "aka.ms", "linkedin.com", "github.com"},
    {"apple.com", "icloud.com", "me.com"}, {"amazon.com", "amazonaws.com", "aws.amazon.com", "primevideo.com", "amazon.co.uk"},
    {"anthropic.com", "claude.ai", "claude.com"}, {"cisco.com", "netacad.com", "cisconetspace.com", "webex.com"},
    {"meta.com", "facebook.com", "facebookmail.com", "instagram.com", "whatsapp.com", "fb.com"},
    {"paypal.com", "paypal.me", "venmo.com", "xoom.com"}, {"xmglobal.com", "xm.com"},
]
SIBLING_OF = {d: g for g in SIBLINGS for d in g}
REDIRECTS = [("google.com", "/url"), ("google.com", "/goto"), ("share.google", ""), ("bing.com", "/ck"),
             ("youtube.com", "/redirect"), ("facebook.com", "/l.php"), ("l.facebook.com", ""), ("linkedin.com", "/redir"),
             ("t.umblr.com", ""), ("away.vk.com", "")]
ESP_RE = re.compile(r"(?i)(^|\.)(list-manage\d*\.com|hubspotemail(-\w+)?\.net|hubspotlinks\.com|intercom-clicks\.com|"
                    r"kmail-lists\.com|embluemail\.com|ct\.sendgrid\.net|awstrack\.me|mailchimpapp\.net|"
                    r"klclick\d*\.com|rs6\.net|mjt\.lu|sendibt\d\.com|exct\.net|mcusercontent\.com)$")
REWRAP = re.compile(r"(?i)(^|\.)(safelinks\.protection\.outlook\.com|urldefense(\.proofpoint)?\.com)$")

def unwrap(url):
    """Microsoft Safe Links / Proofpoint wrappers carry the real address; return it (or the url unchanged)."""
    from urllib.parse import parse_qs, unquote
    parts = urlsplit(url)
    if not REWRAP.search(parts.hostname or ""):
        return url
    q = parse_qs(parts.query)
    if "url" in q: return q["url"][0]
    if "u" in q:   # Proofpoint v2: -3A -2F encoding
        return unquote(q["u"][0].replace("_", "/").replace("-", "%"))
    m = re.search(r"/v3/__(.+?)__;", url)
    return m.group(1) if m else ""

CLASSES = [  # class, host suffixes (checked in order)
    ("identity provider", ["okta.com", "oktapreview.com", "auth0.com", "microsoftonline.com", "login.live.com",
                           "account.live.com", "account.microsoft.com", "login.microsoft.com", "accounts.google.com",
                           "myaccount.google.com", "appleid.apple.com", "idmsa.apple.com", "onelogin.com",
                           "duosecurity.com", "pingidentity.com", "pingone.com", "login.gov", "id.me",
                           "amazoncognito.com", "clerk.accounts.dev", "workos.com", "stytch.com", "fusionauth.io",
                           "login.xero.com", "secureauth.com", "jumpcloud.com"]),
    ("identity verification", ["onfido.com", "jumio.com", "withpersona.com", "veriff.com", "veriff.me", "sumsub.com",
                               "idnow.de", "socure.com", "yoti.com", "trulioo.com", "smileidentity.com"]),
    ("billing platform", ["stripe.com", "paddle.com", "chargebee.com", "recurly.com", "zuora.com", "chargify.com",
                          "fastspring.com", "gumroad.com", "lemonsqueezy.com", "billing.stripe.com", "invoice.stripe.com",
                          "pay.stripe.com", "freshbooks.com", "quickbooks.intuit.com", "connect.intuit.com", "xero.com",
                          "invoicesherpa.com", "bill.com", "zohoinvoice.com", "waveapps.com", "billdesk.com"]),
    ("payment processor", ["paypal.com", "paypal.me", "venmo.com", "wise.com", "payoneer.com", "squareup.com",
                           "square.link", "adyen.com", "klarna.com", "afterpay.com", "flutterwave.com", "paystack.com",
                           "paystack.co", "razorpay.com", "pesapal.com", "safaricom.co.ke", "skrill.com", "2checkout.com",
                           "authorize.net", "braintreegateway.com", "checkout.com", "mollie.com", "payu.com",
                           "mercadopago.com", "revolut.com", "cash.app"]),
    ("help desk / CRM portal", ["zendesk.com", "freshdesk.com", "helpscout.net", "intercom.help", "my.site.com",
                                "force.com", "servicenow.com", "service-now.com", "atlassian.net",
                                "gorgias.help", "kustomer.com"]),
    ("click tracking (email service)", ["sendgrid.net", "list-manage.com", "mailchimp.com", "mcsv.net", "sparkpostmail.com",
                                        "spgo.io", "mailgun.org", "mandrillapp.com", "rs6.net", "constantcontact.com",
                                        "hubspotlinks.com", "hs-analytics.net", "hubspotemail.net", "klaviyo.com",
                                        "klclick.com", "klclick1.com", "klclick2.com", "klclick3.com", "exct.net",
                                        "customeriomail.com", "mjt.lu", "sendibt2.com", "sendibt3.com", "sendibm1.com",
                                        "r.mailjet.com", "awstrack.me", "emltrk.com", "mktoweb.com", "mkt.com",
                                        "pardot.com", "intercom-mail.com", "via.intercom.io", "pstmrk.it",
                                        "elasticemail.com", "createsend.com", "createsend1.com", "cmail19.com",
                                        "cmail20.com", "sailthru.com", "mailtrack.io", "salesforce.com",
                                        "exacttarget.com", "e.customeriomail.com", "lnk.mx", "ctrk.klclick.com",
                                        "convertkit-mail.com", "ck.page", "substack.com", "beehiiv.com", "mlsend.com",
                                        "mailerlite.com", "brevo.com", "sendinblue.com", "omnisend.com", "iterable.com",
                                        "links.iterable.com", "braze.com", "bnc.lt", "app.link", "branch.io",
                                        "postmarkapp.com", "smtp2go.com", "zohocampaigns.com", "campaign-archive.com",
                                        "emailoctopus.com", "eocampaign1.com", "acems1.com", "activehosted.com",
                                        "lt.acemlna.com", "ml.ink", "trk.klclick.com", "linktrack.info", "ablink"]),
    ("URL shortener", ["bit.ly", "tinyurl.com", "t.co", "ow.ly", "goo.gl", "rebrand.ly", "cutt.ly", "is.gd", "rb.gy",
                       "shorturl.at", "lnkd.in", "tiny.cc", "t.ly", "s.id", "v.gd", "qrco.de", "short.gy", "bl.ink",
                       "buff.ly", "rebrandly.com", "shorturl.asia", "u.to", "clck.ru", "urlz.fr"]),
    ("free hosting / file / form service", ["googleapis.com", "firebasestorage.app", "web.app", "firebaseapp.com",
        "blob.core.windows.net", "sharepoint.com", "1drv.ms", "onedrive.live.com", "docs.google.com", "drive.google.com",
        "sites.google.com", "forms.gle", "dropbox.com", "dropboxusercontent.com", "wetransfer.com", "weebly.com",
        "wixsite.com", "wix.com", "webflow.io", "glitch.me", "netlify.app", "vercel.app", "pages.dev", "workers.dev",
        "github.io", "herokuapp.com", "ngrok.io", "ngrok-free.app", "r2.dev", "ipfs.io", "dweb.link", "typeform.com",
        "jotform.com", "canva.site", "canva.com", "notion.site", "square.site", "godaddysites.com", "000webhostapp.com",
        "azurewebsites.net", "amplifyapp.com", "s3.amazonaws.com", "amazonaws.com", "cloudfront.net", "repl.co",
        "replit.app", "surge.sh", "framer.app", "framer.website", "carrd.co", "wordpress.com", "blogspot.com", "surveymonkey.com", "forms.office.com", "forms.microsoft.com",
        "ghost.io", "mystrikingly.com", "yolasite.com", "jimdosite.com", "site123.me", "webnode.page", "tilda.ws",
        "formstack.com", "zohopublic.com", "airtable.com", "linktr.ee", "telegra.ph", "storage.googleapis.com",
        "digitaloceanspaces.com", "backblazeb2.com", "box.com", "mediafire.com", "docsend.com", "adobe.com",
        "acrobat.adobe.com", "1drv.com", "my.canva.site", "gitbook.io", "hubspotpagebuilder.com", "hs-sites.com",
        "mailchi.mp", "ukit.me", "start.page", "glide.page", "bubbleapps.io", "softr.app", "trycloudflare.com",
        "translate.goog", "appspot.com", "cprapid.com", "myshopify.com", "duckdns.org", "ddns.net", "no-ip.org"]),
]

def classify(host, path=""):
    h = host.lower().rstrip(".")
    for rh, rp in REDIRECTS:
        if _sfx(h, [rh]) and path.startswith(rp):
            return "redirect through a big platform"
    if ESP_RE.search(h):
        return "click tracking (email service)"
    for cls, names in CLASSES:
        for n in names:
            if _sfx(h, [n]):
                return cls
    return "other third party"

def label(reg):
    return reg.split(".")[0] if reg else ""

def dmarc_pass(rec):
    return any(re.search(r"(?i)\bdmarc=pass\b", a) for a in rec.authentication_results)

def dkim_regs(rec):
    out = set()
    for s in rec.dkim_signatures:
        m = re.search(r"(?i)\bd=([a-z0-9.-]+)", s)
        if m: out.add(registrable_domain(m.group(1).lower()))
    return out

def analyse(raw, name):
    p = parse_eml(raw)
    top = p.messages[0]
    from_reg = next((registrable_domain(a.domain.lower()) for a in top.from_ if a.domain), "")
    infra = dkim_regs(top) | {registrable_domain(a.domain.lower()) for a in top.return_path if a.domain}
    text = f"{top.subject}\n{(top.html_visible_text or top.text_body)[:3000]}"
    notice = bool(NOTICE.search(text))
    actions = []
    for u in p.urls:
        if u.scheme not in ("http", "https") or not u.host: continue
        real = unwrap(u.url)
        parts = urlsplit(real)
        if not parts.hostname: continue
        host = parts.hostname.lower()
        if STATIC.search(parts.path or "") or not any(s.startswith("html:a") or s == "text" for s in u.sources):
            continue
        anchors = " ".join(u.anchor_texts)
        if SKIP_ANCHOR.search(anchors) and not ACTION.search(anchors): continue
        if not (ACTION.search(anchors) or PATH_ACTION.search(parts.path or "") or PATH_ACTION.search(host)):
            continue
        reg = registrable_domain(host) or host
        if reg == from_reg or (label(reg) and label(reg) == label(from_reg)):
            where = "sender's own site"
        elif from_reg in SIBLING_OF and (reg in SIBLING_OF[from_reg] or host in SIBLING_OF[from_reg]):
            where = "same company, other domain"
        else:
            cls = classify(host, parts.path or "")
            if cls == "other third party" and reg in infra:
                cls = "sending service's own domain"
            where = cls
        actions.append({"where": where, "reg": reg})
    kinds = sorted({a["where"] for a in actions})
    return {"file": name, "notice": notice, "dmarc_pass": dmarc_pass(top), "n_action": len(actions),
            "kinds": kinds, "third": sorted({a["reg"] for a in actions if a["where"] != "sender's own site"}),
            "pairs": sorted({a["where"] + "|" + a["reg"] for a in actions if a["where"] != "sender's own site"}),
            "from_reg": from_reg}

def items(path):
    path = pathlib.Path(path)
    if path.is_file() and path.suffix.lower() == ".mbox":
        for i, m in enumerate(mailbox.mbox(str(path))):
            yield f"{path.name}#{i}", m.as_bytes()
    else:
        for f in sorted(path.rglob("*")) if path.is_dir() else [path]:
            if f.is_file() and f.suffix.lower() == ".mbox":
                yield from items(f)
            elif f.is_file() and f.suffix.lower() in (".eml", ".txt", ".emlx"):
                yield str(f.relative_to(path.parent)), f.read_bytes()

def main():
    out = open(sys.argv[1], "w")
    for p in sys.argv[2:]:
        for name, raw in items(p):
            try:
                r = analyse(raw, name)
            except Exception as e:
                r = {"file": name, "error": type(e).__name__}
            out.write(json.dumps(r) + "\n")

if __name__ == "__main__":
    main()
