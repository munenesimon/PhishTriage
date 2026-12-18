# Authentication evidence and provenance

An `Authentication-Results` header inside an imported .eml is **not trustworthy by itself**: a sender can write any
header they like. PhishTriage therefore reports it as a receiving-server observation only when all of these hold:

1. its `authserv-id` matches a system the user listed under *Settings > Trusted receiving systems*;
2. at least one `Received` header was added by a trusted host, and every `Received` header **above** the topmost trusted
   one is an internal hand-off of that system, addressed by an IP literal (this is how Gmail records its internal hop).
   A named, unrecognised host above the trusted hop means the chain cannot be trusted;
3. the header sits above the first `Received` header added by an untrusted host **below** the trusted hop.

Why this works: RFC 8601 asks receivers to remove pre-existing headers that claim their own `authserv-id` when a
message arrives. A compliant trusted receiver therefore strips a forged header that uses its identity, so a surviving
header with that identity came from the trusted system.

Everything else is **unverified**: shown to the analyst, never scored as a pass or a fail, and it lowers confidence.
By default nothing is trusted (the list is empty), so a fresh install treats all such headers as unverified.

| Situation | Result |
|---|---|
| No authentication headers | `unavailable` (not a failure) |
| Header present, no trusted system configured | `unverified` |
| Trusted id, but no hop was added by a trusted system, or a named unrecognised host sits above the trusted hop, or the header is below an untrusted hop | `unverified` |
| Trusted and supported by the Received chain | `verified`; fail results are scored |
| Two trusted headers that disagree | `inconclusive` |

## Local DKIM
Optional (needs `dkimpy`). Runs on the original bytes and reports separately from the receiver's results.
It requires **both** "Allow DNS lookups" and "Verify DKIM signatures locally", because fetching the signing key from
DNS reveals the signing domain to your resolver. Every DNS name queried is recorded in the report.
Outcomes are `verified`, `failed` (key retrieved, signature invalid), `inconclusive` (key or DNS unavailable) and
`not_run`. A key that cannot be retrieved is never reported as a failure.

## Known limits
* SPF and DMARC cannot be recomputed from an exported message, so they appear only via a trusted header.
* ARC chains and unusual internal relays are not interpreted.
* A message re-saved by a mail client can fail local DKIM even though it was genuine.

## Gmail
Gmail stores a message with: an internal hop on top (`by 2002:a92:...`, an IPv6 literal), then the hop that accepted the
mail (`by mx.google.com`), then `Received-SPF` and `Authentication-Results` (authserv-id `mx.google.com`), then the
sender's own hop. Earlier versions required the topmost hop to be trusted, so Gmail results never verified. Now: add
`mx.google.com` under Trusted receiving systems and Gmail's results are shown as verified.

## What the position rules do and do not protect against
They exclude headers that clearly sit on the sender's side of the chain. They cannot, by themselves, stop a sender who
writes a forged `Received` and `Authentication-Results` pair into the message body they submit; that case relies on the
receiver removing headers that claim its own identity on arrival (RFC 8601), which large providers do. If you trust a
receiver that does not, treat its results as unverified.

## Received headers used by other rules (SND-009 fake-mailer relay)
The same provenance rule decides whether a relay name taken from the `Received` chain is a fact or a claim. SND-009 is
`verified` only when the fake-mailer name is the reverse-DNS name recorded by a trusted receiving system in its own
`Received` header. It stays `unverified` (fewer points, no correlation bonus, and confidence is lowered) when:
* no trusted receiving system is configured;
* the matching header is below the trusted hop, so the sender could have written it;
* an unrecognised host sits above the trusted hop;
* only the HELO name matched (the connecting server chooses that name itself).
