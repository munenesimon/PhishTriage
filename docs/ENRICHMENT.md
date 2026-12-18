# Threat-intelligence lookups (Phase 6)

Optional. Off by default. The core investigation never depends on them.

## What can leave your computer, and only after you confirm
| Indicator | Sent? |
|---|---|
| Public IP addresses | yes (to providers that handle IPs) |
| Domains | the **registrable domain only** (not subdomains, which can carry per-victim identifiers) |
| Full URLs | **no**, unless you tick "Also send full URLs" (they can contain tokens or personal data) |
| Attachment hashes (SHA-256) | yes. The files themselves are never uploaded, and are not even stored |
| Message text, recipients, your own domains, private IPs, well-known brand domains | never |

Before anything is sent the Enrichment tab lists every item per provider, shows what was skipped and why, and
requires an explicit confirmation. Lookups are per investigation; nothing runs in the background on its own.

## Behaviour you can rely on
* **A provider problem never stops local analysis.** Rate limits, bad keys, timeouts, outages and malformed
  responses are recorded per indicator and shown. A rate-limited or key-rejected provider is skipped for the rest of
  that job; three failures in a row also stop it.
* **No result is `unknown`, never `clean`.** Only `malicious` and `suspicious` verdicts add risk, and `clean` never
  lowers it.
* **Provider confidence is shown only when the provider supplies one** (AbuseIPDB's abuse score). Counts are never
  turned into invented percentages.
* **Scoring:** each indicator counts once, plus a small bonus when providers agree (not summed); providers are
  weighted by quality (OTX pulses are community reports, so they weigh less); disagreements are kept side by side and
  lower confidence.
* **Cache:** URL 24 h, domain 24 h, public IP 12 h, file hash 7 days (configurable). Cached results keep their
  original check time and are labelled `cache`. Errors are never cached. URLs are stored hashed in the cache. The
  cache is shared across investigations: *Clear lookup cache* in Settings, or Delete all, empties it.
* **Background worker:** one thread per process, jobs stored in SQLite. Jobs interrupted by a restart are re-queued
  (up to 3 attempts). Cancelling keeps the results gathered so far.

## Freshness
Each result shows when the provider was actually asked (`checked`), whether it came from the local cache or a live
request, and its age. The Assessment tab and the PDF summarise it, e.g. `1 live, 3 from cache (oldest checked 7h 14m
earlier)`; the PDF measures age at the time the report was generated. Cache lifetimes are set per indicator type in
Settings; clear the cache to force live lookups.

## API keys
Stored in the operating-system credential store (Windows Credential Manager) when the optional `keyring` package
works. Otherwise a local file is used and the Settings page says plainly that it is weaker (not encrypted). Keys are
never written to the database, reports, `settings.json` or logs; the field is emptied after saving; errors never
contain key material; HTTP redirects are disabled so a key header can never be forwarded to another host.

## Provider details checked against official or widely-used documentation
* **AbuseIPDB:** `GET https://api.abuseipdb.com/api/v2/check`, parameters `ipAddress` and `maxAgeInDays`, `Key` header,
  `data.abuseConfidenceScore`, HTTP 429 with `Retry-After`. The adapter only calls CHECK and never reports an IP.
* **OTX:** `GET https://otx.alienvault.com/api/v1/indicators/{type}/{indicator}/general`, `X-OTX-API-KEY` header,
  `pulse_info.count`; types IPv4, IPv6, domain, hostname, url, file.

## Still to confirm against the live services when you add real keys
* OTX: exact rate limits; the status code for a bad key (401 and 403 are both treated as invalid key); how URL
  indicators should be encoded in the path; whether "whitelist" appears in `validation` as assumed.
* AbuseIPDB: the free-tier daily limit (the client-side guard of 1000/day is a conservative default, not a promise).
* Free tiers and terms change. A key of your own does not override a provider's restrictions.

## Adding keys later
Settings > Threat-intelligence providers: tick the provider, paste the key, Save key, then Test key (this sends the
public address 8.8.8.8 to check the key works).
