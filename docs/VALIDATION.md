# RC15 validation round

Rules are frozen at **1.6.0-rc15** for this round. Any rule change during the round becomes rc16 and the whole round
runs again. The criteria below were written before any sample was run.

## Sets

None of these messages was used to write or tune rules. Personal mail is analysed on the owner's computer; only
counts and rule IDs leave it.

| Set | Source | Kind | Target size |
| --- | --- | --- | --- |
| V1 Payments and receipts | Owner's mailbox (Gmail Updates category) | legitimate | 100 to 300 |
| V2 Security alerts and password resets | Owner's mailbox (Gmail Updates category) | legitimate | 50 to 200 |
| V3 Recent phishing and scams | Public sample repositories chosen by the owner; licence and sample dates recorded per source | phishing | all available |
| V4 Business-email compromise and advance-fee | V3 samples of that kind | phishing | all available, reported only |
| V5 Legitimate mail in other languages | Owner's mailbox, if any | legitimate | all available |
| V6 Lookups | V3 samples dated within the last 90 days, plus 50 to 100 legitimate from V1 and V2 | both | limited by free API quotas |

Each V3 source's licence is recorded. A source whose licence does not allow evaluating a product that may be sold (for
example phishing_pot, CC BY-NC) is reported separately and not counted as release evidence. Lookups are only
meaningful on recent samples: reputation services list old campaigns long after they ended, which overstates what a
lookup adds on the day an email arrives.

## Pass criteria

| ID | Criterion | Applies to |
| --- | --- | --- |
| P1 | No crash, and no real email refused as unreadable | all sets |
| P2 | No legitimate message rated High | V1, V2, V5 |
| P3 | Legitimate messages rated Medium or High: at most 3% per set | V1, V2, V5 |
| P4 | Phishing rated Medium or High without lookups: at least 50% | V3 phishing |
| P5 | Lookups add no new Medium or High to legitimate messages | V6 legitimate |
| P6 | Lookups: per-provider and combined results reported, new evidence separated from confirmation | V6 |

V4 is reported without a threshold, because a personal Spam folder holds too few such messages to judge.

## If a criterion fails

The message-level result is recorded and the failure is either written up as a known limitation in the release notes,
or fixed in rc16, after which every set is run again. No threshold is changed after results are seen.

## Results

### Sources received
| Source | Licence | Use |
| --- | --- | --- |
| SpaPhish (Mendeley Data, DOI 10.17632/hz2d6gz7pc.5) | CC BY 4.0 | V3 Spanish phishing (731) and V5 Spanish legitimate (664); text-only rebuild, no sender headers |
| Zenodo 23954793, v4 | CC BY 4.0 | All 2,000 are synthetic, from 36 templates: supplementary only, not evidence |
| EPVME | GPL-3.0, "for research purpose" | Not used: it is the evidence behind rc15's SND-005 change |
| Kled.ai payment-redirect scams | Commercial, by request | Not used: phone screenshots, not email files |

### rc15 (2026-12-28)
| Criterion | Result |
| --- | --- |
| P1 no crash or refusal | Pass: 3,395 messages, none refused |
| P2 no legitimate High | **Fail**: 3 of 664 SpaPhish legitimate (two link bugs) |
| P3 legitimate Medium or High at most 3% | Pass: SpaPhish legitimate 2.4% |
| P4 phishing at least 50% without lookups | **Fail**: SpaPhish phishing 4.7% |

Both failures were fixed in rc16 (CALIBRATION.md round 30), so the round restarts on rc16.

### rc16 (2026-12-28)
| Criterion | Result |
| --- | --- |
| P1 no crash or refusal | Pass |
| P2 no legitimate High | Pass on SpaPhish legitimate (0 of 664) |
| P3 legitimate Medium or High at most 3% | Pass on SpaPhish legitimate: 1.5% (10 of 664) |
| P4 phishing at least 50% without lookups | **Fail** on SpaPhish phishing: 15.3% (112 of 731). Recorded as a known limitation: Spanish phishing, text only |
| P1 on phishing_pot (new samples) | Pass: 2 of 1,318 refused by the documented 25 MB size limit, none by a parsing failure |
| P4 on phishing_pot, hand-labelled phishing | Pass, narrowly: 51.3% (20 of 39); with 39 messages the true rate is roughly 35% to 67% |
| P5 lookups add no new false alarms | Pass: 0 of 47 legitimate messages scored Low were moved by lookups |
| P6 per-provider results | Reported below |
| V1 payments and receipts | Not run: the owner chose not to export this mail. Covered only by templates (below) |
| V2 security alerts (owner's mail, 47) | P2 pass (no High); **P3 fail, narrowly**: 2 of 47 Medium (4.3%; with 47 messages roughly 1% to 14%) |

### V3: recent phishing with headers (phishing_pot, added 2026-12-11 to 2026-12-26)
phishing_pot is CC BY-NC 4.0. On the owner's decision it is used here for internal testing only: no email content is
in PhishTriage and only aggregate results are reported. 1,318 samples, dated October to December 2026, every one
with Received and Authentication-Results headers. A random sample of 150 was labelled by hand:

| Category | Messages | Medium or High (rc16) |
| --- | --- | --- |
| Credential, account and payment phishing, and advance-fee fraud | 39 | 51.3% |
| Prize and survey scams | 19 | 36.8% |
| Online-casino spam | 78 | 10.3% |
| Other marketing spam | 14 | 21.4% |

More than half of the trap's recent traffic is casino spam from throwaway domains that pass DMARC, with nothing to
spoof and no request to make; PhishTriage is not built to catch it. Gap found: look-alike brand names in the sender's
display name (a Cyrillic letter in "Ledger", hidden tag characters in "Coinbase") are not flagged.

### V6: lookups (owner's PC, 2026-12-28 09:36 and 09:51 UTC)
20 of the 39 hand-labelled phishing messages (the tool's default limit) and 50 of the owner's promotions; VirusTotal,
AlienVault OTX and AbuseIPDB, weighted by consensus, attribution and age (URLScan not used: no URLs were approved).

| Lookups | Phishing Medium or High (of 20) | Legitimate Medium or High (of 50) |
| --- | --- | --- |
| None (local only) | 11 | 3 (all three already Medium locally) |
| All providers | 14 | 3 |
| VirusTotal only | 14 | 3 |
| All except VirusTotal | 11 | 3 |
| OTX only / AbuseIPDB only | 11 / 11 | 3 / 3 |

Provider hits on phishing: 5 new evidence, 5 confirming a local finding. OTX flagged 2 phishing and 4 legitimate
messages without changing any band; AbuseIPDB flagged none. In this sample all of the lookups' value comes from
VirusTotal.

### Supplementary: transactional and security templates (not counted towards the criteria)
Templates, not delivered mail, so they support V1 and V2 but do not replace them. MailPace templates (MIT; welcome,
confirmation, password reset, receipt, security alert, account deleted) sent as MailPace from mailpace.com; Supabase
Auth templates (Apache-2.0; 14 distinct snippets from its documentation) sent as an app whose sign-in links point to
its Supabase project. 20 messages, 2 Medium (10%), none High.

Both Medium results are security notices ("Wasn't you? Reset your password", "reset your password and contact support
immediately"): CNT-001 (14) plus CNT-003 (6) reaches 20 although neither message has any link, attachment or form.
Candidate for rc17, to be measured against phishing first (some scams ask the reader to phone instead): count
credential-request wording for less when the message offers nowhere to enter credentials.

## Round closed (2026-12-28, rules 1.6.0-rc16)
The round is closed without V1: the owner chose not to export payment mail. V2 ran afterwards on 47 of the owner's own
security alerts (analysed in the private workspace; only counts and rule IDs recorded) and failed P3 narrowly. Every
other criterion passed on rc16, P4 narrowly and on a small sample. Release notes carry these known limitations:

* **Genuine security alerts can reach Medium.** 2 of the owner's 47 security alerts (4.3%) did: "change your account
  details" (CNT-002) or hidden HTML text (CNT-010), each with "immediately" (CNT-003); both had links and passed SPF,
  DKIM and DMARC. On templates, 2 of 20 security notices did the same with no link at all. Payment mail was tested
  on templates only.
* **Spanish phishing is largely missed** on text-only data: 15.3% (SpaPhish), against 51.3% on recent phishing with
  headers.
* **Recent phishing detection is about half:** 51.3% of hand-labelled credential, account and payment phishing (39
  messages, roughly 35% to 67%); prize and survey scams 36.8%; online-casino spam 10.3%.
* **Look-alike brand names in the sender's display name** (homoglyphs, hidden characters) are not flagged.
* **Lookups:** VirusTotal raised phishing caught from 11 to 14 of 20 with no new false alarms; OTX and AbuseIPDB added
  nothing in this sample.
* **Messages over 25 MB are refused** by design.

Candidates for rc17, each needing its own measurement and a new round: display-name homoglyphs; credential wording with
nowhere to enter credentials; how urgency wording combines with account-change wording in security alerts; OTX's
weight.

