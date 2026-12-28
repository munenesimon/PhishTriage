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

To be filled in when the round is run.
