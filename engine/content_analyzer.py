"""Deterministic language indicators. English-language phrases only (a documented limitation).

A single phrase is weak evidence. Each rule class yields at most one finding that lists the phrases
that triggered it, with surrounding context, so the analyst can judge the wording themselves.
"""
from __future__ import annotations

import re

from engine.context import AnalysisContext
from engine.findings import Category, EvidenceStatus, Finding, Severity

_W = r"[\s\S]{0,%d}"
# A large sum: "US$10.5 million", "the sum of $4,500,000", "fifteen million united states dollars".
_AMOUNT = (r"(\b\d[\d,.]*\s*(million|m\b|billion)|\b(million|billion)\b[^.\n]{0,30}\b(dollars|usd|us\$|euros?|pounds)"
           r"|\$\s?\d{1,3}(,\d{3}){2,}|\bsum of\b[^.\n]{0,20}(us\$|usd|\$|\u00a3|\u20ac)\s?\d)")

RULES: list[tuple[str, str, Severity, str, list[str]]] = [
    ("CNT-001", "Credential or account-verification request", Severity.MEDIUM,
     "The text asks the reader to supply, confirm or reset credentials or sign-in details.",
     [r"\b(verify|confirm|validate|update|re-?enter|reset)\b" + _W % 40 + r"\b(password|credentials|log-?in|sign-?in|account details)\b",
      r"\b(enter|provide|submit|send)\b" + _W % 30 + r"\b(password|username|pin|ssn|social security|card number|cvv|credentials)\b",
      r"\bsign in to (view|keep|restore|avoid|secure)\b",
      r"\byour (password|account) (will )?(expire|expires|has expired)\b",
      # bank / authenticator "token" lures: "complete the update of your Digital Token", "re-activate your secure key"
      r"\b(update|renew|re-?activate|re-?validate|re-?register|re-?link|re-?sync)\b" + _W % 40
      + r"\b(digital|security|authentication|soft|secure|hardware) (token|key)\b"]),
    ("CNT-002", "Payment or bank-detail change request", Severity.MEDIUM,
     "The text pushes a payment, a bank-detail change or a payment problem, typical of invoice fraud.",
     [r"\b(change|update|new)\b" + _W % 30 + r"\b(bank|banking|payment|account) (details|information|number|instructions)\b",
      r"\b(wire transfer|bank transfer|remittance|swift|iban)\b" + _W % 60 + r"\b(urgent|today|immediately|asap)\b",
      r"\boverdue (invoice|payment)\b", r"\bunpaid invoice\b",
      r"\bpayment (has been )?(declined|failed|suspended)\b"]),
    ("CNT-003", "Urgency or account-threat language", Severity.LOW,
     "The text uses urgency or threats of loss of access to pressure the reader.",
     [r"\b(urgent(ly)?|immediately|asap|right away|within (24|48) hours|final notice|last warning)\b",
      r"\b(account|access|mailbox|service)\b" + _W % 30 + r"\b(suspend(ed)?|disabled|terminated|locked|closed|deactivated|restricted)\b",
      r"\bfailure to (comply|respond|verify)\b", r"\bact now\b",
      r"\b(token|account|card|access|services?)\b" + _W % 40
      + r"\b(no longer valid|is (now )?invalid|has been invalidated|temporarily (affected|restricted|unavailable|limited|suspended))\b",
      r"\b(to (ensure|avoid|prevent|maintain))\b" + _W % 20 + r"\b(uninterrupted|continued|continuous|disruption|interruption)\b"]),
    ("CNT-004", "Impersonation cue", Severity.LOW,
     "The text claims to come from an IT/security function or an executive, a common impersonation pattern.",
     [r"\b(it|it support|help ?desk|security|admin(istrator)?) (team|department|desk)\b",
      r"\b(ceo|cfo|managing director|chairman)\b" + _W % 40 + r"\b(request|need|urgent|kindly)\b"]),
    ("CNT-005", "Verification-code or MFA approval request", Severity.MEDIUM,
     "The text asks the reader to share a one-time code or approve a sign-in, used to defeat multi-factor authentication.",
     [r"\b(one[- ]time|verification|security|authentication) (code|passcode|pin)\b" + _W % 40 + r"\b(send|share|reply|provide|forward|read)\b",
      r"\b(send|share|reply with|provide|forward|read (?:out|back)|give|tell)\b" + _W % 30 + r"\b(one[- ]time|verification|security|authentication|login|sign-?in) (code|passcode|pin)\b",
      r"\b(approve|accept) (the )?(sign-?in|login|push) (request|notification)\b"]),
    ("CNT-006", "Gift card or cryptocurrency request", Severity.MEDIUM,
     "The text mentions gift cards or crypto payments, which are hard to trace and common in scams.",
     [r"\bgift ?cards?\b", r"\b(itunes|google play|steam|amazon) cards?\b",
      r"\b(bitcoin|btc|usdt|crypto(currency)?) (wallet|payment|transfer)\b"]),
    ("CNT-008", "Instruction to enable macros or editing", Severity.MEDIUM,
     "The text tells the reader to enable macros, content or editing, the usual step that lets a malicious document run.",
     [r"\benable (the )?(macros?|content|editing)\b", r"\bclick (on )?['\"]?enable (macros?|content|editing)\b"]),
    ("CNT-009", "Extortion or ransom demand", Severity.MEDIUM,
     "The text demands money under threat (a ransom, a payment in cash or crypto, or a claim to have recorded the reader). "
     "Wording that merely discusses ransomware or scams is not matched.",
     [r"\b(send|give|bring|transfer|deliver)\s+(me|us)\b[^.\n]{0,80}\b(bitcoin|btc|ransom|\d[\d,.]*\s*(million|billion|thousand))\b",
      r"\byou (must|have to|need to)\s+pay\b",
      r"\b(abducted|kidnapped|hostages?)\b[\s\S]{0,120}\b(ransom|pay|payment)\b",      # may span sentences
      r"\bi (have|hacked|recorded|installed)\b[^.\n]{0,80}\b(webcam|camera|your (device|computer|phone))\b",
      r"\bpay\b[^.\n]{0,40}\b(bitcoin|btc)\b[^.\n]{0,40}\b(within|or else|otherwise)\b"]),
    ("CNT-013", "Vague 'something is waiting for you' lure", Severity.LOW,
     "The text says a message, document or file is waiting without saying what it is, so the reader has to click to "
     "find out. Common in phishing; real notification emails usually name the sender or the subject.",
     [r"\b(new|unread|pending|secure|encrypted|important) (message|document|file|voicemail|fax|notification)s?\b"
      + r"[^.\n]{0,40}\b(waiting|for you|pending|on your dashboard|in your (portal|inbox|account|dashboard))\b",
      r"\b(message|document|file|voicemail|fax)s? (is |are )?(waiting|pending) for you\b",
      r"\byou have (a |\d+ )?(new |unread |pending )(secure )?(message|document|voicemail|fax)s?\b"]),
    ("CNT-007", "Prize, refund or advance-fee language", Severity.LOW,
     "The text promises a prize, inheritance or refund, a common advance-fee or lure pattern.",
     [r"\b(you (have )?won(?!['\u2019]t)|lottery|inheritance|beneficiary|unclaimed (funds|prize))\b",
      r"\bclaim your (prize|reward|refund)\b",
      r"\b(airdrop|air-drop)\b",
      r"\bclaim (your |free )?\$?[A-Za-z0-9]{0,12} ?tokens?\b"]),
]
# Round 22: phrase families measured on half of a public phishing set (phishing_pot) and the message-corpus, checked
# against ~1,600 legitimate emails, then judged on the untouched half. See docs/CALIBRATION.md.
_ADDITIONS: dict[str, list[str]] = {
    # Round 29: wording measured on the tuning halves of public text-only sets, checked on ~45,000 legitimate emails.
    "CNT-001": [
        r"\b(verify|validate|re-?validate|re-?confirm)\s+(your\s+)?(e-?mail\s+|mailbox\s+|webmail\s+|outlook\s+|office\s?365\s+)?account\b",
    ],
    "CNT-004": [
        r"\bare you (available|at your desk|in the office|free)\s*\?",
        r"\bno calls?\b[^.\n]{0,15}\b(text|sms|email)( me)? only\b",
        r"\b(can'?t|cannot|unable to) (talk|take (any )?(phone )?calls?)\b",
        r"\bi('?m| am) (in|stuck in) (a )?(meeting|conference)\b[^.\n]{0,60}\b(need|help|favou?r)\b",
        r"\b(do me|i need) a (quick )?favou?r\b",
    ],
    "CNT-002": [
        "\\b(membership|subscription)\\b[^.\\n]{0,30}\\b(not\\s+(been\\s+)?renewed|could\\s?n[o']t\\s+be\\s+renewed|has\\s+expired|is\\s+suspended|on\\s+hold)",
        '\\b(unable|failed)\\s+to\\s+(process|charge|renew|collect)\\b[^.\\n]{0,30}\\b(payment|card|subscription|renewal|membership)',
        '\\b(add|enter|provide|confirm|verify|update)\\s+(your\\s+)?(new\\s+)?(payment|billing|card)\\s+(details|information|method)',
        '\\b(payment|billing)\\s+(details|information)\\s+(required|needed|missing)',
        '\\b(pay|settle)\\b[^.\\n]{0,30}\\b(re-?shipping|redelivery|delivery|customs|shipping|postage)\\s+(fee|fees|tax|taxes|charge|charges)',
    ],
    "CNT-003": [
        '\\byour\\s+(account|access|profile|mailbox|card|wallet|apple\\s?id|icloud)\\b[^.\\n]{0,30}\\b(blocked|limited|frozen|on hold|suspended|deactivated|locked|restricted)\\b',
        "\\bwe('ve|\\s+have)\\s+(blocked|suspended|limited|locked|frozen|restricted)\\s+your\\b",
        '\\byour\\s+(storage|mailbox|cloud|icloud|drive|quota|inbox)\\b[^.\\n]{0,25}\\b(is\\s+)?(full|almost\\s+full|exceeded|limit\\s+reached|over\\s+(its\\s+)?limit)',
        '\\b(your\\s+)?(photos|videos|files|documents|emails|messages)\\b[^.\\n]{0,30}\\b(will\\s+be|are\\s+being|are\\s+going\\s+to\\s+be)\\s+(permanently\\s+)?(deleted|removed|lost|erased)',
    ],
    "CNT-006": [
        '\\b(seed|recovery|secret)\\s+phrase\\b',
        '\\b(withdraw|claim)\\b[^.\\n]{0,25}\\b(btc|eth|usdt|bitcoin|crypto|tokens?)\\b',
        '\\bbalance:?\\s*\\d+[.,]?\\d*\\s*(btc|eth|usdt|bitcoin)\\b',
        '\\b(staking|airdrop|mining)\\s+(rewards?|summary|balance|bonus)\\b',
    ],
    "CNT-007": [
        '\\bfree\\s+spins\\b',
        '\\b\\d{2,3}%\\s+(deposit\\s+|match\\s+)?bonus\\b|\\bwelcome\\s+bonus\\b|\\bno[\\s-]deposit\\s+bonus\\b',
        "\\b(today'?s|lucky)\\s+winner\\b",
        '\\bclaim\\s+(your\\s+)?(free\\s+)?(gift|reward|bonus|prize|voucher|payout|winnings)\\b',
        '\\brefund\\b[^.\\n]{0,40}\\b(ready|pending|approved|available|failed|issued)\\b',
        '\\b(eligible|qualif(y|ied))\\s+for\\s+(a\\s+)?(tax\\s+)?refund\\b',
    ],
}
# Round 30 (rules rc16): Spanish versions of the lures the English rules cover, written from half A of SpaPhish
# (hashes 0-7) and judged on half B and every legitimate set. Accents are optional because they are often dropped.
_SPANISH: dict[str, list[str]] = {
    "CNT-001": [
        r"\b(verifi(que|ca|car)|confirm(e|a|ar)|valid(e|a|ar))\s+(su|tu|sus|tus)\s+(cuenta|contrase[ñn]a|credenciales|datos\s+de\s+acceso)\b",
        r"\b(inici(e|a)|ingres(e|a))\s+sesi[óo]n\s+para\s+(verificar|confirmar|restaurar|reactivar|desbloquear)\b",
        r"\b(restaur(ar|e)|desbloque(ar|e))\s+(su|tu)\s+(cuenta|acceso)\b",
    ],
    "CNT-002": [
        r"\bno\s+(pudimos|hemos\s+podido|se\s+pudo)\s+(procesar|renovar|cobrar|completar)\s+(su|tu|el)\s+(pago|suscripci[óo]n|cobro)",
        r"\b(actualic(e|a)|actualiz(a|ar))\s+(su|tu)\s+(m[ée]todo|informaci[óo]n|datos)\s+de\s+(pago|facturaci[óo]n)\b",
    ],
    "CNT-003": [
        r"\b(su|tu)\s+(cuenta|suscripci[óo]n|membres[íi]a|servicio)\s+(ha\s+)?(sido\s+)?(caducad[oa]|expirad[oa]|suspendid[oa]|bloquead[oa]|cancelad[oa]|eliminad[oa]|restringid[oa])",
        r"\bser[áa]n?\s+(eliminad|bloquead|suspendid|borrad|desactivad)[oa]s?\b",
        r"\b[úu]ltim[oa]\s+(alerta|advertencia|aviso|recordatorio|oportunidad)\b",
        r"\b(en|dentro\s+de)\s+(las\s+pr[óo]ximas\s+)?(24|48|72)\s+horas\b",
        r"\b(acci[óo]n\s+requerida|requiere\s+su\s+atenci[óo]n\s+inmediata)\b",
    ],
    "CNT-007": [
        r"\b(has|ha)\s+(sido\s+(seleccionad|elegid)[oa]|ganado)\b",
        r"\bfelicidades\b[^.\n]{0,60}\b(ganador|ganadora|premio|seleccionad[oa]|elegid[oa])\b",
        r"\breclam(a|e|ar)\s+(su|tu)\s+(premio|regalo|recompensa|reembolso)\b",
    ],
    "CNT-013": [
        r"\btienes?\s+\(?\d+\)?\s+(paquete|mensaje|env[íi]o)s?\b",
        r"\b(su|tu)\s+(paquete|env[íi]o|pedido)\s+(est[áa]|ha\s+sido|fue)\s+(detenido|retenido|en\s+espera|esperando|suspendid[oa])",
        r"\bpaquete\s+esperando(\s+ser\s+entregado)?\b",
        r"\b(entrega|env[íi]o)\s+(del\s+paquete\s+)?(suspendid[oa]|fallid[oa]|pendiente|detenid[oa])\b",
        r"\bno\s+(pudimos|hemos\s+podido)\s+entregar\b",
        r"\b(programe|programa|confirme|confirma)\s+(su|tu)\s+entrega\b",
    ],
}

RULES = [(rid, title, sev, why, pats + _ADDITIONS.get(rid, []) + _SPANISH.get(rid, [])) for rid, title, sev, why, pats in RULES] + [
    ("CNT-014", "Account-security alert wording", Severity.LOW,
     "The text warns of unusual sign-in activity or a login from a new device. Real services send such alerts too, so "
     "this only adds weight; check where the message really comes from and never sign in through its links.",
     [
        '\\b(unusual|suspicious|unrecogni[sz]ed|unauthori[sz]ed|irregular)\\s+(sign-?\\s?in|log-?\\s?in|login|activity|access\\s+attempt)',
        '\\b(we\\s+(have\\s+)?detected|someone\\s+(just\\s+)?(tried|attempted|logged|signed))\\b[^.\\n]{0,40}\\b(sign|log|access|activity|login|your account)',
        '\\b(logged|signed)\\s+in(to)?\\s+(to\\s+)?your\\s+account\\s+from\\s+(a\\s+)?new\\s+(device|location|browser)',
    ]),
    ("CNT-015", "Account-threat or verification wording in another language", Severity.LOW,
     "German, Portuguese, Dutch, French or Spanish wording that an account, card or parcel is blocked or must be "
     "verified or updated. Measured on phishing only: there is no legitimate mail in these languages to check it "
     "against, so it is weighted low.",
     [
        '\\b(ihr|dein)\\s+(konto|zugang|postfach|paket)\\b[^.\\n]{0,40}\\b(gesperrt|eingeschr[äa]nkt|deaktiviert|blockiert|best[äa]tigen|verifizieren|aktualisieren)',
        '\\b(sua|seu)\\s+(conta|acesso|cart[ãa]o|cadastro|encomenda)\\b[^.\\n]{0,40}\\b(bloquead[ao]|suspens[ao]|desativad[ao]|confirm(ar|e)|verific(ar|ue)|atualiz(ar|e))',
        '\\b(uw|je)\\s+(account|rekening|pakket|toegang|mailbox)\\b[^.\\n]{0,40}\\b(geblokkeerd|opgeschort|verifi[eë]ren|bevestigen|bijwerken)',
        '\\bvotre\\s+(compte|acc[eè]s|colis|carte|dossier)\\b[^.\\n]{0,40}\\b(bloqu[ée]|suspendu|d[ée]sactiv[ée]|v[ée]rifier|confirmer|mettre\\s+[àa]\\s+jour)',
        '\\b(su|tu)\\s+(cuenta|acceso|paquete|tarjeta)\\b[^.\\n]{0,40}\\b(bloquead[ao]|suspendid[ao]|desactivad[ao]|verificar|confirmar|actualizar)',
    ]),
    ("CNT-016", "Advance-fee story", Severity.MEDIUM,
     "The text tells the classic advance-fee story: a large sum, a deceased client or relative, a 'next of kin', and a "
     "share for helping move the money into your account. Real banks and lawyers do not recruit strangers this way.",
     [
        _AMOUNT + r"[\s\S]{0,600}\bnext of kin\b", r"\bnext of kin\b[\s\S]{0,600}" + _AMOUNT,
        r"\b(transfer|move|remit|release)\b[^.\n]{0,50}\b(this|the|these|said) (funds?|money|sum|amount|inheritance)\b"
        r"[^.\n]{0,60}\b(into|to|in) your (bank |personal |private )?account\b",
        # a share offered to the reader: "30% of the total sum will be for you", "your share of 25% of the fund"
        r"\b\d{1,2}(\.\d+)?\s*(%|percent\b|per cent\b)[^.\n]{0,60}\b(of the|of this|of the said) (total|fund|funds|money|sum)\b"
        r"[^.\n]{0,80}\b(for you|to you|your share|for your (assistance|help|co-?operation|services|efforts))\b",
        r"\b(you (will|shall|would|are to) (get|receive|take|have|be given|be entitled to)|you are entitled to|your share)\b[^.\n]{0,40}\b\d{1,2}(\.\d+)?\s*(%|percent\b|per cent\b)[^.\n]{0,40}\b(of the|of this|of the said) (total|fund|funds|money|sum)\b",
        r"\b(late|deceased|dead)\b[^.\n]{0,60}\b(client|customer|husband|father|depositor|investor)\b[\s\S]{0,600}" + _AMOUNT,
        r"\b(foreign|overseas) (partner|business partner|account)\b[\s\S]{0,400}" + _AMOUNT,
        r"\b(consignment|trunk|box)\b[^.\n]{0,80}\b(diplomat(ic)?|security company|courier company)\b",
     ]),
    ("CNT-017", "Favour request typical of CEO fraud", Severity.MEDIUM,
     "The text asks for something CEO-fraud emails usually ask for: buying gift cards for the sender, sending staff W-2 "
     "or payroll records, or changing the sender's own payroll or bank details. Confirm with the person by phone or in "
     "person, using details you already have.",
     [
        r"\b(i need|i want you to|can you|could you|would you|help me|need (your )?help|please)\b[^.\n]{0,60}"
        r"\b(buy|purchase|get|getting|pick up|grab)\b[^.\n]{0,40}\bgift ?cards?\b",
        r"\b(send|forward|email|scan)\b[^.\n]{0,60}\b(w-?2s?|w2 forms?|wage and tax statements?)\b[^.\n]{0,60}\b(employees?|staff|all)\b",
        r"\b(employees?'?s?|staff)\b[^.\n]{0,60}\b(w-?2s?|w2 forms?|wage and tax statements?)\b[^.\n]{0,60}\b(send|forward|email)\b",
        r"\b(send|forward|email|scan)\b[^.\n]{0,80}\b(employees?'?s?|staff)\b[^.\n]{0,40}\b(w-?2s?|w2 forms?|wage and tax statements?)\b",
        r"\b(change|update|switch)\b[^.\n]{0,25}\bmy\b[^.\n]{0,25}\b(direct deposit|payroll (account|details|information)|salary account|bank (account|details))\b",
     ]),
]
_COMPILED = [(rid, title, sev, why, [re.compile(p, re.IGNORECASE) for p in pats]) for rid, title, sev, why, pats in RULES]


# Request rules (credentials, codes) must not fire on notices that only REPORT a change, PROMISE never to ask, or offer
# an option. Judged per sentence; a sentence that also carries a request cue ('please', 'click', 'must') still counts.
REQUEST_RULES = {"CNT-001", "CNT-005"}
# CNT-002's change-of-details pattern is a request too ("update your payment details"); security alerts that report a
# change ("if you didn't update your payment information") are notices. Its other patterns are not request-shaped.
REQUEST_PATTERNS = {"CNT-002": {0}}
NOT_A_REQUEST = re.compile(
    r"(?i)\b(never|will not|won't|do not|don't|would never)\s+(ask|request|e-?mail|call|text|send|contact)\b"
    r"|\b(successfully|has been|have been|was|were|you've|you have)\s+(\w+\s+){0,2}?"
    r"(reset|changed|updated|verified|confirmed|re-?activated|renewed|registered)\b"
    r"|\b(at any time|whenever you (like|want|wish)|if you (ever )?wish)\b"
    r"|\byou (recently |just )?(requested|asked) (to|for|a|that)\b"
    r"|\bno (further )?action (is )?(required|needed)\b")
# Only for CNT-002's change-of-details pattern: "if you didn't update your payment details" reports a change. (For
# CNT-001, "if you did not make this change, reset your password" stays a request: it tells the reader to act.)
CHANGE_NOTICE = re.compile(
    r"(?i)\bif (you )?(did not|didn't|didn’t|have not|haven't|haven’t)\s+(\w+\s+){0,2}?(make|made|request|requested|"
    r"authori[sz]e|recogni[sz]e|update|updated|change|changed|do|sign)\b|\bif (this|that|it) (was not|wasn't|wasn’t) you\b")
REQUEST_CUE = re.compile(r"(?i)\b(please|kindly|click|tap|follow the link|must|required to|need to|immediately|now)\b")


def _sentence(text: str, m: re.Match[str]) -> str:
    start = max(text.rfind(c, 0, m.start()) for c in ".!?\n") + 1
    ends = [i for i in (text.find(c, m.end()) for c in ".!?\n") if i != -1]
    return text[start:min(ends) if ends else len(text)]


def _is_request(text: str, m: re.Match[str], change_notice: bool = False) -> bool:
    s = _sentence(text, m)
    notice = NOT_A_REQUEST.search(s) or (change_notice and CHANGE_NOTICE.search(s))
    return not notice or bool(REQUEST_CUE.search(s))


def _context(text: str, m: re.Match[str], width: int = 40) -> str:
    start, end = max(0, m.start() - width), min(len(text), m.end() + width)
    return " ".join(text[start:end].split())


def analyze_content(ctx: AnalysisContext) -> list[Finding]:
    cap = ctx.det("content", "max_phrase_evidence", 5)
    out: list[Finding] = []
    for rule_id, title, sev, why, patterns in _COMPILED:
        hits: list[dict[str, str]] = []
        paths: list[str] = []
        for rec in ctx.parsed.messages:
            body = "\n".join(p for p in (rec.subject, rec.text_body, rec.html_visible_text) if p)
            body = body[:200_000]
            for i, pat in enumerate(patterns):
                for m in pat.finditer(body):
                    change_pattern = i in REQUEST_PATTERNS.get(rule_id, ())
                    if (rule_id in REQUEST_RULES or change_pattern) and not _is_request(body, m, change_pattern):
                        continue                    # a notice, a promise or an option, not a request: try the next match
                    if len(hits) < cap:
                        hits.append({"phrase": " ".join(m.group(0).split())[:120], "context": _context(body, m)})
                    if rec.path not in paths:
                        paths.append(rec.path)
                    break
        if hits:
            out.append(Finding(rule_id, Category.CONTENT, sev, title, why, "body", EvidenceStatus.VERIFIED,
                               {"matches": hits, "message_paths": paths}, signal_group=f"content-{rule_id}"))
    out += _mentioned_attachment(ctx)
    out += _callback_scam(ctx)
    return out


# Callback ("telephone-oriented") scams: a fake renewal, order or charge, and a phone number to call to cancel or
# dispute it. There is usually no link at all, so link checks see nothing; the call leads to a remote-access tool or
# a "refund" payment. Genuine bank and shop notices with a phone number also link to their own site, so a link on
# the sender's own domain keeps this rule from firing (round 32).
_CB_AMOUNT = re.compile(r"(?i)(?:[$€£₹]|\b(?:usd|eur|gbp|kes|ksh|inr)\b)\s?\d[\d,]*(?:\.\d\d)?"
                        r"|\b\d[\d,]*\.\d\d\s?(?:usd|eur|gbp|dollars)\b")
_CB_CHARGE = re.compile(r"(?i)\b(renew(ed|al)?|charged?|deducted|debited|order(ed)?|invoice|transaction|purchase[ds]?|"
                        r"subscription|billing|payment|refund|auto[- ]?pay)\b")
_CB_OBJECT = r"(this|the|your|that|above|said)\s+(\w+\s+){0,2}?(charge|payment|order|purchase|transaction|renewal|" \
             r"subscription|invoice|debit|deduction|amount|plan|membership)"
_CB_DISPUTE = re.compile(
    r"(?i)\b(if (you )?(did not|didn'?t|didn’t|do not|don'?t)\s+(\w+\s+){0,2}?(authori[sz]e|make|place|recogni[sz]e|"
    r"request|order|initiate)\s+" + _CB_OBJECT + r"|to (cancel|stop|reverse|dispute)\s+" + _CB_OBJECT +
    r"|(cancel|dispute|reverse)\s+" + _CB_OBJECT + r"|for (a|your) (full )?refund|to (claim|request|get) (a|your) refund"
    r"|not (you|authori[sz]ed by you)\?)")
_CB_PHONE = re.compile(r"(?<![\w/=.-])(\+?\d{1,3}[\s.-]?)?\(?\d{2,4}\)?[\s.-]\d{3,4}[\s.-]\d{3,4}(?![\w/-])")
_CB_CALL = re.compile(r"(?i)\b(call|dial|phone|contact|helpline|help ?desk|support|toll[- ]?free|customer care|"
                      r"billing (team|department)|reach us)\b")


def _callback_scam(ctx: AnalysisContext) -> list[Finding]:
    from engine.domains import registrable_domain
    top = ctx.parsed.top
    frm = top.from_[0] if top.from_ else None
    from_reg = registrable_domain(frm.domain.lower()) if frm and frm.domain else ""
    if from_reg and any(u.scheme in ("http", "https") and registrable_domain((u.host or "").lower()) == from_reg
                        and any(s.startswith("html:a") or s == "text" for s in u.sources) for u in ctx.parsed.urls):
        return []                                            # the sender links to its own site: not this pattern
    body = "\n".join(p for p in (top.subject, top.text_body, top.html_visible_text) if p)[:200_000]
    amount, charge, dispute = _CB_AMOUNT.search(body), _CB_CHARGE.search(body), _CB_DISPUTE.search(body)
    if not (amount and charge and dispute):
        return []
    for m in _CB_PHONE.finditer(body):
        if not 9 <= len(re.sub(r"\D", "", m.group(0))) <= 15:
            continue
        if _CB_CALL.search(body[max(0, m.start() - 80): m.end() + 20]):
            return [Finding("CNT-018", Category.CONTENT, Severity.MEDIUM, "Call-back scam: a charge to dispute by phone",
                            "The message reports a payment, renewal or order and asks you to phone a number to cancel "
                            "or dispute it, without a link to the sender's own site. Fake renewals and orders work "
                            "this way: the person who answers asks for remote access to your computer or for a "
                            "\"refund\" payment. Check charges in your account through the official app or website.",
                            "body", EvidenceStatus.VERIFIED,
                            {"amount": amount.group(0), "dispute": " ".join(dispute.group(0).split())[:120],
                             "phone": " ".join(m.group(0).split()), "context": _context(body, m, 60)},
                            signal_group="content-CNT-018")]
    return []


# "Please see the attached invoice" with nothing attached: the file is often replaced by a link. A note, 0 points.
_MENTIONS_ATTACHMENT = re.compile(
    r"\b(see|find|open|review|check|view|download)\b[^.\n]{0,30}\b(the )?(attached|attachment|enclosed)\b"
    r"|\b(attached|enclosed) (is|are|please find|you will find)\b|\bplease find attached\b|\bin the attachment\b",
    re.IGNORECASE)


def _mentioned_attachment(ctx: AnalysisContext) -> list[Finding]:
    top = ctx.parsed.top
    if ctx.parsed.attachments:
        return []
    body = "\n".join(p for p in (top.subject, top.text_body, top.html_visible_text) if p)[:200_000]
    m = _MENTIONS_ATTACHMENT.search(body)
    if not m:
        return []
    return [Finding("ATT-010", Category.ATTACHMENT, Severity.INFO, "Attachment mentioned but none is attached",
                    "The text refers to an attachment, but the message has none. Phishing often replaces the file "
                    "with a link to a sign-in or download page; open any document only through a route you trust.",
                    "body", EvidenceStatus.VERIFIED,
                    {"phrase": " ".join(m.group(0).split())[:120], "context": _context(body, m)},
                    signal_group="content-ATT-010")]
