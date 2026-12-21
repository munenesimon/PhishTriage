# Threat-intelligence lookups and local scanners (Phases 6 and 7)

Optional. Off by default. The core investigation never depends on them.

## What can leave your computer, and only after you confirm
| Indicator | Sent? |
|---|---|
| Public IP addresses | yes (to providers that handle IPs) |
| Domains | the **registrable domain only** (not subdomains, which can carry per-victim identifiers) |
| Full URLs | **no**, unless you tick "Also send full URLs" (they can contain tokens or personal data). URLScan only ever receives approved URLs |
| Attachment hashes (SHA-256) | yes. The files themselves are never uploaded, and are not even stored |
| Message text, recipients, your own domains, private IPs, well-known brand domains, free webmail domains (gmail.com, hotmail.com...), home-page links of well-known brands (`https://facebook.com/`) | never (a lookup would describe the provider, not this message; deeper brand links such as a specific post or form are still checked) |

Before anything is sent the Lookups tab lists every item per provider, shows what was skipped and why, and
requires an explicit confirmation. Lookups are per investigation; nothing runs in the background on its own.

## Behaviour you can rely on
* **A provider problem never stops local analysis.** Rate limits, bad keys, timeouts, outages and malformed
  responses are recorded per indicator and shown. A rate-limited or key-rejected provider is skipped for the rest of
  that job; three failures in a row also stop it.
* **No result is `unknown`, never `clean`.** Only `malicious` and `suspicious` verdicts add risk, and `clean` never
  lowers it.
* **Provider confidence is shown only when the provider supplies one** (AbuseIPDB's abuse score). Counts are never
  turned into invented percentages.
* **Context (role):** every link and provider result says where the indicator appears in this message: the link the
  reader is asked to follow, the sender or reply-to address, an attachment, an icon or brand home-page link, an email
  address, or an image or other resource only. Provider findings are weighted by it: full weight for links to follow,
  senders, reply-to, attachments and relay IPs; x0.5 for icon/home-page links and email addresses; x0.25 for domains
  that only serve images or resources (a suspicious rating for the service hosting a logo is a lead, not evidence
  about this message). Indicators found only inside attachments count in full.
* **One site, one signal:** results for a domain and for URLs on that registrable domain share one signal group,
  so a domain verdict and a URL verdict about the same place count once in full and then x0.25.
* **Caps are shown per row:** when the provider category (40) or the total is capped, the reduction is shared out
  over the rows it cuts, in proportion; each row shows "counted" and "after caps", and the rows add up to the score.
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
request, and its age. The report summary (Score details) and the PDF summarise it, e.g. `1 live, 3 from cache (oldest checked 7h 14m
earlier)`; the PDF measures age at the time the report was generated. Cache lifetimes are set per indicator type in
Settings; clear the cache to force live lookups.

## API keys
Stored in the operating-system credential store (Windows Credential Manager) when the optional `keyring` package
works. Otherwise a local file is used and the Settings page says plainly that it is weaker (not encrypted). Keys are
never written to the database, reports, `settings.json` or logs; the field is emptied after saving; errors never
contain key material; HTTP redirects are disabled so a key header can never be forwarded to another host.

## VirusTotal (lookups only)
* Reads existing reports for hashes, public IPs, registrable domains and (approved) URLs. **It never uploads a file and
  never submits a URL for scanning.** No record (404) is `unknown`.
* Verdict: 3 or more engines flag it as malicious → `malicious`; 1-2 malicious or 2+ suspicious → `suspicious`;
  otherwise `unknown` (never `clean`). VirusTotal gives no confidence figure, so none is shown; the counts are.
* The free public API allows 500 requests a day and 4 a minute, and **must not be used in commercial products or
  services**. Settings will not enable it until you tick that your use is allowed under VirusTotal's terms.

## URLScan.io (approved URLs only)
* First searches for a scan of the same URL in the last 30 days and reuses it. Only if none exists does it submit a
  new scan, which makes **URLScan's own browser visit the page** (PhishTriage still never fetches it).
* New scans are **private** by default. Unlisted or public scans can be seen by URLScan's researchers or by anyone;
  Settings warns when you choose them, and the enrichment confirmation says URLScan will visit the page.
* Waits up to 90 s for a result; if the scan is still running the result is `unknown` with a note. A deleted scan
  (410) is an error, not a result. Verdict: URLScan's malicious flag → `malicious`; score 50+ → `suspicious`;
  otherwise `unknown`.

## Local scanners: ClamAV and YARA (no network)
Settings > Local scanners. Both are off by default and run on this computer only.
* **ClamAV:** uses `clamdscan` (faster, needs the daemon) or `clamscan`, found on PATH or at the path you give. Each
  attachment is passed on standard input; nothing is written to disk. A detection is AV-001 (high). Keep signatures
  current with `freshclam`; *Check ClamAV* shows the engine and signature version.
* **YARA:** compiles every `.yar`/`.yara` file in the folder you choose (rules are not shipped). Attachments and the
  message source are scanned, 10 s each. A match is YAR-001. Severity comes from the rule's `meta: severity`
  (low/medium/high; critical counts as high) or, failing that, a 0-100 `score` as YARA Forge uses (80+ high, 60-79
  medium, below 60 low); otherwise medium. Tested with the YARA Forge core set (about 5,000 rules, compiles in ~1 s).
* **A scanner that is missing, broken or times out is SCN-001, "unknown, not clean", and is never scored.** "No
  match" is not proof of safety either; the report says so.
* Scanning happens before attachment inspection and the bytes are released afterwards. Archive members are not yet
  scanned individually (only the archive file itself).
* Redacted exports keep scanner results but redact attachment names.

## Provider details checked against official or widely-used documentation
* **AbuseIPDB:** `GET https://api.abuseipdb.com/api/v2/check`, parameters `ipAddress` and `maxAgeInDays`, `Key` header,
  `data.abuseConfidenceScore`, HTTP 429 with `Retry-After`. The adapter only calls CHECK and never reports an IP.
* **OTX:** two or more pulses = `suspicious`; one pulse = `unknown` (a single community report often names a big
  shared service or a victim's own domain). `GET https://otx.alienvault.com/api/v1/indicators/{type}/{indicator}/general`, `X-OTX-API-KEY` header,
  `pulse_info.count`; types IPv4, IPv6, domain, hostname, url, file.
* **VirusTotal v3:** `x-apikey` header; `GET /files/{hash}`, `/ip_addresses/{ip}`, `/domains/{domain}`,
  `/urls/{id}` where id is the unpadded URL-safe base64 of the URL; `data.attributes.last_analysis_stats`.
* **URLScan:** `API-Key` header; `GET /api/v1/search/?q=`, `POST /api/v1/scan/` with `url` and `visibility`,
  `GET /api/v1/result/{uuid}/` (404 while pending, 410 when deleted).

## Still to confirm against the live services when you add real keys
* OTX: exact rate limits; the status code for a bad key (401 and 403 are both treated as invalid key); how URL
  indicators should be encoded in the path; whether "whitelist" appears in `validation` as assumed.
* AbuseIPDB: the free-tier daily limit (the client-side guard of 1000/day is a conservative default, not a promise).
* VirusTotal: how the 4/minute limit is enforced (the client waits up to 65 s), and the exact error for a quota hit.
* URLScan: real scan durations (the 15 s first wait and 90 s limit are defaults), and per-account visibility limits.
* Free tiers and terms change. A key of your own does not override a provider's restrictions.

## Adding keys later
Settings > Threat-intelligence providers: tick the provider, paste the key, Save key, then Test key (this sends the
public address 8.8.8.8 to check the key works).

## Measuring what lookups add (`tools/enrich_eval.py`)
`python -m tools.enrich_eval <folder> [--max-messages 20] [--max-lookups 4] [--urls] [--csv out.csv]` analyses a
folder locally, keeps the messages scored Low, shows every indicator it would send and to which provider, asks for
confirmation, then runs the lookups with the providers and keys set up in Settings and re-scores each message the
same way the app does after a lookup job. It uses a temporary database (deleted at the end), so nothing is added to
the investigation history; full URLs are sent only with `--urls`; provider rate limits apply (VirusTotal free: 4 a
minute, 500 a day). Use only samples you may send indicators from; VirusTotal's free API is for non-commercial use.

## Which indicators are looked up first
The per-investigation limit is spent in this order: the sender's and the links' own domains; attachment hashes and
indicators found inside attachments; other hosts (images, footer links); the relaying servers' public IPs last (large
mail platforms relay for everyone and are almost never listed). Never sent: text that is not a real domain name
(look-alike letters such as mathematical bold are folded to plain ones first), and shared platforms whose reputation
says nothing about one sender: brand-owned and free-tenant domains, link shorteners and `lookup_skip_domains`
(clouds, CDNs, image hosts, bulk-mail services) in `config/scoring_rules.json`. These lists affect lookups only, not
local scoring. Measured on 15 locally missed phishing samples: with IPs first and 4 lookups each, 2 were caught; with
12 lookups each (domains reached VirusTotal), 9 (60%).

## Weighting how strongly a result counts (on from rules 1.6.0-rc14)
`scoring.ti_weighting` in `config/scoring_rules.json` can lower a provider result's weight; it never raises it:
* **Consensus**: VirusTotal by engines calling it malicious (5+ x1.0, 2-4 x0.8, 1 or only "suspicious" x0.5; the
  ratio, e.g. "1 malicious, 1 suspicious of 92 engines", is kept in the evidence); AbuseIPDB by its own score
  (75+ x1.0, 50-74 x0.6, 25-49 x0.3, below 25 not counted).
* **Attribution**: an IP found only in Received hops your trusted receiving system did not write x0.5. Its
  reputation is real; that it relayed this message is only claimed by the message.
* **Age**: up to 1 day x1.0, 7 days x0.75, 30 days x0.5, older x0.25.

Measured before it was switched on (CALIBRATION round 26): `tools/enrich_eval.py --save RUN.json` keeps every answer, and
`python -m tools.ti_compare RUN.json ...` re-scores saved runs offline under today's and the proposed weighting, with
per-provider hit counts and whether each hit was new evidence or confirmed a local finding. Set `"enabled": false`
to compare against unweighted scoring.
