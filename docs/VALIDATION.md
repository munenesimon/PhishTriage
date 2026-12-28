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
| V1, V2 payments and security alerts | Waiting for the owner's Gmail Updates export |
| V6 lookups | Waiting for recent phishing with headers; reported as limited by data if none arrives |
