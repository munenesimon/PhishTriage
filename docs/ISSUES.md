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

## Phase 8 (release hardening): in progress
* DONE: Windows process isolation for all untrusted parsing (Job Object, Low integrity, fail closed), verified on a
  real PC and in CI. See ISOLATION.md.
* DONE: failure paths keep the investigation (unwritable files, provider outages and quotas, malformed input fuzzing,
  inspection timeouts). See ARCHITECTURE.md, Failure handling.
* DONE: CI on Linux and Windows, dependency audit, repository hygiene checks; SECURITY.md and RELEASE.md. First
  run green on all four jobs (993 tests on each platform; the isolation self-check passes on GitHub's Windows runner).
* DONE: GitHub private vulnerability reporting switched on (the route SECURITY.md describes), and `main` protected:
  the four CI checks are required, force pushes and deletion are blocked, the maintainer can still push directly.
* DONE: dependency lock files with SHA-256 hashes (`requirements.lock`, `requirements-dev.lock`), used by setup and
  CI with `--require-hashes`; third-party licence list (`THIRD_PARTY_LICENSES.md`).
* DONE: signed releases. Tags are signed with the maintainer's SSH key (`.github/allowed_signers`), and the Release
  workflow publishes the source archives, SBOM and checksums only for a verified tag. First release: 1.6.0.
* DONE: network blocking for the isolated worker: an AppContainer with no capabilities on Windows, an empty network
  namespace on Linux where allowed, a deny-network profile on macOS, and a socket/program guard everywhere
  (ISOLATION.md). Linux and macOS (also for 1.7.0): seccomp and Landlock, and a home-folder-denying sandbox
  profile, so the worker cannot read your files there either. ClamAV still runs without the AppContainer. Verified on the Windows CI runner and on the
  maintainer's PC (Anaconda in the user profile, 2026-12-29): `tools.sandbox_check` PASS, every probe blocked.
* DONE: licence chosen: the PhishTriage Evaluation Licence (proprietary, all rights reserved; 90-day evaluation for
  organisations, personal non-commercial learning use for individuals; commercial licences separately). See LICENSE.
* OPEN: the message's own MIME parsing still runs in-process (bounded and fuzzed, not isolated).

## Detection: unfrozen (rules 1.6.0-rc15, CALIBRATION.md round 29)
Rollback point: branch `baseline-rules-1.6.0-rc14`. Adopted: SND-005 reaches Medium alone (15 points) and counts a
broken From line before the headers; CNT-016 advance-fee story; CNT-017 CEO-fraud favours; new openers for CNT-004;
"verify your account" (CNT-001); Spanish "tu cuenta" (CNT-015); ATT-010 note for a mentioned but missing attachment.
Decided against for now, with reasons in round 29: a general single-medium rule, script markup in content, S/MIME
structure checks, SND-003 relief for bulk-mail providers, and the reverse link-text case.

## Detection: rules 1.6.1 (CALIBRATION.md round 32)
Rollback point: branch `baseline-rules-1.6.0`. Adopted: look-alike spellings for SND-004, SND-014 disguised display
names, CNT-018 call-back scams. No legitimate message changed band in any set. Still open: phishing sent through
genuine platforms (no measurement set), Spanish wording beyond the rc16 patterns.

## Decisions
* Migrations: small built-in runner (idempotent steps) instead of Alembic.
* Deletion: a file that cannot be removed keeps the row and reports the error; paths outside the data directory are never deleted. Exports named after the reference are deleted with the investigation.
* Attachment inspection, YARA scanning and `.msg` conversion run in the isolated worker with a hard timeout and
  memory cap. The message's own MIME parse is still in-process with a cooperative timeout (between MIME parts).
* Analysis runs in-process. Restore does not bring back report files, only database content.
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

## Calibration from real mail: DONE (rules 1.5.0-rc2)
Brand-owned domains no longer count as lookalikes, new SND-010 for tenant senders, image links are not sign-in
links, hidden text is judged per message. See CALIBRATION.md, round 7.

## Phase 7: DONE (rules 1.6.0-rc1)
VirusTotal (lookups only, terms gate), URLScan (approved URLs, search first, private by default), local ClamAV and
YARA scanning. See ENRICHMENT.md and CALIBRATION.md, round 9.

## Not yet implemented
* PDF reader gaps: text covered by later images/shapes or clipped away, annotation/form-field text, LZW streams,
  encrypted PDFs (reported as unknown).
* Phase 7 follow-ups: YARA/ClamAV on individual archive members; sandbox hand-off (Windows Sandbox config with
  networking disabled) is a possible add-on.
* Phase 8 remainder: see the OPEN items above. Packaging: DONE in 1.8.0 (portable Windows download, built and
  smoke-tested in CI and by the Release workflow); Linux and macOS install from source.

## Needs confirming when real API keys exist
Provider details that could not be checked offline are listed in `docs/ENRICHMENT.md`. Everything else about the
adapters is tested against fakes and a local HTTP server.
