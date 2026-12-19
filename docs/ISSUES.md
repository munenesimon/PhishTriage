# Open issues and decisions

Status key: DONE, NEXT (the phase that will handle it), OPEN (needs a decision).

## From plan review
| # | Item | Status | Notes |
|---|------|--------|-------|
| 1 | Emit JSON from Phase 2 | DONE | `reports/report_generator.py`; written for every investigation. |
| 2 | Seed labelled regression corpus early | DONE | 24 synthetic samples, drift baseline, regression tests. See `docs/CALIBRATION.md`. |
| 3 | Define `Authentication-Results` provenance | DONE | `docs/AUTH_PROVENANCE.md`; mutation-tested. |
| 4 | DKIM needs raw bytes | DONE | Raw bytes preserved; signed/tampered/key-unavailable fixtures tested. |
| 5 | DNS lookups are network egress | DONE | DKIM needs two opt-in switches; every DNS name queried is recorded. |
| 6 | Streamlit + worker threads | DONE | Process-wide singleton worker via `st.cache_resource`; SQLite job table with restart recovery; atomic job claim tested under concurrency. |
| 7 | Lookalike-domain data sources | DONE (partly) | tldextract public suffix data (offline snapshot, private suffixes on); curated confusables subset and bundled brand list. Full Unicode `confusables.txt` is a possible upgrade. |
| 8 | Redaction rules and fixtures | DONE | `engine/redaction.py` plus leak tests (one real leak found and fixed). |
| 9 | Table truncation in PDF plan | OPEN | Confirm real layout or extraction artefact. |
| 10 | Original .eml retention agreement | DONE | Opt-in, default OFF. |

## Done since the first build
Hidden and decoded text (rules 1.4.0-rc1): CNT-010/011/012 for the email, INS-016 for Office attachments, decoded-text
previews shown defanged and removed from redacted exports. See `docs/HIDDEN_CONTENT.md`.
Automatic IP locating: every extracted IP (headers, links, relay hops, attachment contents) is classified and located
offline in the Indicators tab, the IP Locator tab and the PDF, with no manual entry. See `docs/IP_LOCATOR.md`.
Office inspection precision and depth (rules 1.3.0-rc1), prompted by the testing summary of the lab message: no XML
namespace indicators; ordinary hyperlinks no longer flagged as remote content; worksheet and Word text, document
properties, hidden and very-hidden sheets, Excel 4.0 macro sheets, risky formulas and external workbook links; bounded
base64 decoding; precise double-extension flag; Assessment tab states whether external lookups contributed.
Known gap: the labelled corpus still does not exercise attachment inspection (Office behaviour is covered by
`tests/test_office_content.py` instead).
IP Locator tab and optional offline GeoLite2 enrichment (merged from the `v1_3-dev1` suggestion with fixes): see
`docs/IP_LOCATOR.md`. Fixes made while merging: accurate message when a configured database file is missing; defanged,
bracketed and IPv4-mapped input accepted; coordinates and postal code hidden by default; database build date and staleness
shown; paths configurable in Settings; no directory ever echoed; informational country/AS notes on relay hops and IPs;
a shared `is_public_address` helper because Python's `is_global` also reports multicast addresses as public (this also
corrected the parser, the AbuseIPDB guard, the redactor and the attachment inspector).
Static attachment inspection (opt-in, isolated process). See `docs/ATTACHMENT_INSPECTION.md`.
Phase 6 (AbuseIPDB and OTX adapters, planning with privacy rules, cache, background jobs, key storage, re-scoring). See `docs/ENRICHMENT.md`.

Phase 3 analyzers (sender, authentication, local DKIM, content, URLs, lookalike/IDN domains, attachments), Phase 4
scoring/correlation, risk/confidence separation, PDF and redacted exports, restore, history filters, settings UI.

## Decisions
* Migrations: small built-in runner (idempotent steps) instead of Alembic.
* Deletion: a file that cannot be removed keeps the row and reports the error; paths outside the data directory are never deleted. Exports named after the reference are deleted with the investigation.
* Parse timeout is cooperative (between MIME parts). A hard process-level timeout is a Phase 8 item.
* Parse and analysis run in-process. Restore does not bring back report files, only database content.
* Python target: 3.11+; Windows and Linux first.

## Found during the live test with a real lab message: DONE (rules 1.2.0-rc1)
Gmail provenance, Received-chain relay extraction, archive-posing-as-document severity, extortion wording, plus a
fake-mailer relay rule. Details in `docs/CALIBRATION.md`. Still open: the corpus does not exercise attachment inspection.

## External review (Dec 2026): DONE
SND-009 provenance, uncapped score shown, independent-source confidence, provider result age, hidden-text wording,
malformed Office files inside archives reported as partial, and a test per row of the reviewer's inspection matrix
(tests/test_review_inspection_matrix.py).

## PDF parser: DONE (rules 1.5.0-rc1)
Bounded in-house PDF reader in the isolated inspector: hidden text (INS-016), active content (INS-017), text
indicators and decoded payloads. See ATTACHMENT_INSPECTION.md.

## Input formats: DONE
`.msg`, `.emlx`, mbox and pasted source (see ARCHITECTURE.md, "Input formats and fidelity"). Validated against three
real Outlook files (a message with six attached emails and large attachments, a non-English bounce carrying the
original, and a draft without transport headers).

## Calibration leads from real mail (to review)
* LKD-003 rates `onmicrosoft.com` as a lookalike of `microsoft.com`. It is Microsoft's own tenant domain; attackers
  do send from free tenants, so it needs its own signal ("sent from a Microsoft 365 trial tenant"), not a lookalike.
* URL-011 ("sign-in style link") fires on image URLs whose path contains words like "account".
* Legitimate marketing mail hides a preview line with `display:none`; CNT-010 already says so, but repeated across
  attached newsletters it adds up.

## Not yet implemented
* PDF reader gaps: text covered by later images/shapes or clipped away, annotation/form-field text, LZW streams,
  encrypted PDFs (reported as unknown).
* Phase 7: VirusTotal, URLScan, ClamAV/YARA. Sandbox hand-off (Windows Sandbox config with networking disabled) is a possible add-on.
* Phase 8: process-isolated parsing, security test suite, packaging, release docs.
* Licence file (Apache-2.0 proposed; awaiting your confirmation).

## Needs confirming when real API keys exist
Provider details that could not be checked offline are listed in `docs/ENRICHMENT.md`. Everything else about the
adapters is tested against fakes and a local HTTP server.
