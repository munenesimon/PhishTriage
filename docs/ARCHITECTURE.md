# Architecture

This describes PhishTriage as the code stands. Current versions are defined in one place each: the app in
`config/settings.py` (`APP_VERSION`), the rules in `config/scoring_rules.json` (`version`) and the database schema in
`database/connection.py` (migrations); every report records the app and rules versions it was made with. Open design
questions are listed at the end; they are not decided here.

## At a glance

PhishTriage is a single-user, local application: a Streamlit UI bound to `127.0.0.1`, a pure-Python analysis engine,
and a SQLite database in a local data directory. Core analysis needs no network, account or API key. Every network
use is opt-in.

```mermaid
flowchart TD
    U["Analyst<br/>(browser on 127.0.0.1)"] -->|uploads original .eml| APP["app.py<br/>Streamlit UI"]
    APP --> PIPE["engine/pipeline.py"]

    subgraph LOCAL["Runs locally, no network"]
        PIPE --> PARSE["1-2  email_parser<br/>safe, bounded parse"]
        PARSE --> ANALYSE["3  analysis.py<br/>header, auth, content, URL,<br/>domain, attachment, hidden text"]
        PARSE -. "opt-in" .-> INSP["4  inspection.py"]
        INSP --> RUNNER["inspect_runner<br/>whitelists the output"]
        RUNNER -->|"bytes on stdin"| WORKER["inspect_worker<br/>separate process: python -I,<br/>minimal env, hard timeout"]
        WORKER --> ZIP["attachment_inspector<br/>ZIP / Office"]
        WORKER --> PDF["pdf_content<br/>PDF"]
        ANALYSE --> CORR["5  correlation + risk_scoring<br/>risk, confidence, rationale"]
        RUNNER --> CORR
        CORR --> REP["6  report_generator<br/>JSON report"]
        REP --> DB[("SQLite<br/>user_data/")]
        REP --> FILES["JSON / PDF exports<br/>(raw or redacted)"]
        GEO["ip_intelligence<br/>offline GeoLite2 (optional)"] -.-> REP
    end

    subgraph NET["Leaves the machine only with consent"]
        PLAN["integrations/manager<br/>build_plan: what would be sent"] -->|"analyst approves"| PROV["AbuseIPDB, OTX<br/>(cached, rate-limited)"]
        PROV --> OBS["observations"]
    end

    DB --> PLAN
    OBS --> ENR["enrichment.py<br/>re-score"] --> DB
    KEYS["config/secrets<br/>OS credential store"] -.-> PROV
```

## Investigation pipeline

`engine/pipeline.py::analyze_upload` (files) and `analyze_paste` (pasted source) first turn the input into one or
more RFC 822 messages (`engine/ingest.py`), then `analyze_eml` runs the stages below for each message. A failure in one analyser is recorded and never aborts the
investigation; a failure while writing removes any partial files.

| Stage | Module | What it does |
|---|---|---|
| 0 Unpack | `ingest.py`, `msg_reader.py` | Detects the format from the content: `.eml`, Outlook `.msg`, Apple Mail `.emlx`, mbox (up to 200 messages, 200 MB) or pasted source. Records a **source** with a fidelity: *original* bytes, *converted* (`.msg`) or *pasted*. |
| 1-2 Acquire and parse | `email_parser.py` | Parses the original bytes with hard limits (25 MB, nesting depth 3, 50 attachments, 500 MIME parts, 10 s). Records the Received chain and relays, attachments with their real type by content, and SHA-256 hashes. Keeps attachment bytes in memory only when inspection is on. |
| 3 Analyse | `analysis.py` and the analysers | Each analyser receives an `AnalysisContext` and returns `Finding`s. See the analysers below. |
| 3b Scan (opt-in) | `scanners.py` | Local ClamAV (stdin) and YARA on attachments and the message source. A missing scanner is SCN-001 (unknown, not clean, never scored). |
| 4 Inspect (opt-in) | `inspection.py` | Static inspection of PDF, ZIP and Office attachments in a separate process. See Isolation. |
| 5 Correlate and score | `correlation.py`, `risk_scoring.py` | Combines all findings into a risk band, a score, a separate confidence level, a rationale and recommended actions. |
| 6 Report and store | `report_generator.py`, `database/repository.py` | Builds the JSON report, optionally adds offline GeoIP notes, writes it and saves the investigation. |

### Analysers
| Module | Covers |
|---|---|
| `header_analyzer.py` | From, Reply-To and Return-Path mismatches, display-name tricks, fake-mailer relays |
| `auth_analyzer.py` | SPF, DKIM and DMARC from Authentication-Results, with provenance (see below) |
| `dkim_check.py` | Optional local DKIM verification on the original bytes (needs DNS, opt-in) |
| `content_analyzer.py` | Credential, payment, urgency and extortion language (English phrases) |
| `url_analyzer.py` | URLs analysed as strings only; nothing is fetched |
| `domain_analyzer.py`, `domains.py`, `watchlist.py` | Lookalike, confusable and internationalised domains against brands and your own domains |
| `attachment_analyzer.py` | Name, declared type and real type disagreeing, risky types, PDF markers. Metadata only |
| `hidden_content.py` | Text a reader cannot see in the email (CSS tricks, invisible characters) and base64 that decodes to something meaningful |

### Input formats and fidelity

| Format | How it is read | Fidelity | DKIM re-check |
|---|---|---|---|
| `.eml` | As is | original | Yes (opt-in) |
| `.emlx` (Apple Mail) | Length prefix and trailing property list removed; message bytes unchanged | original | Yes (opt-in) |
| mbox | Split on `From ` lines that start the file or follow an empty line; `>From ` quoting undone; each message analysed separately and shown in a batch summary | original | Yes (opt-in) |
| Outlook `.msg` | `msg_reader.py`, a reader written for this project on `olefile` (BSD). Keeps the transport headers Outlook saved, rebuilds the body from plain-text, HTML or compressed-RTF properties, adds attachments and unwraps attached messages | converted | No: not the signed bytes |
| Pasted source | Text from a mail client's "show original" view | pasted | No: line endings or encoding may differ |

When Outlook did not save the transport headers (drafts, sent items, some exports), headers are rebuilt from the
message properties and the report says that no Received chain or authentication result is available. Limits in the
`.msg` reader: 20,000 internal entries, 64 MB read, 50 attachments per message, messages nested 3 deep, 8 MB of
decompressed RTF. When evidence retention is on, the file is kept as provided (for example the `.msg` itself).

## Findings and scoring

Every analyser produces the same `Finding` record (`findings.py`): rule ID, category, severity, title, rationale,
evidence reference, **evidence status** (`verified`, `unverified`, `inconclusive`, `unavailable`) and a signal group.

`risk_scoring.py` turns findings into points using weights from `config/scoring_rules.json`, so every point is
traceable to a finding:
* unverified evidence counts half; informational and unavailable evidence counts nothing;
* findings in the same signal group (two views of the same fact) count in full once, then at 25%;
* per-category caps and a total cap of 100 apply. The points before caps are kept and shown;
* correlation findings (`COR-*`) add points only when independent kinds of verified evidence agree.

`correlation.py` keeps **risk** (how bad what was observed is) separate from **confidence** (how complete and
trustworthy the evidence is). Confidence rises with verified authentication and with corroboration from independent
sources of evidence (sender and authentication headers, message text, links and domains, attachments), and with
strong external intelligence (a malicious verdict, or provider confidence of at least `confidence.min_provider_confidence`,
default 50). It falls for unverified evidence (by two steps when a high-severity finding that adds to the score is
unverified, since the sender could have forged it), conflicting provider verdicts and incomplete analysis.

The labelled corpus (`tests/fixtures/labelled_corpus`, built by `tools/build_corpus.py`) pins expected bands, and
`tools/corpus_eval.py` checks for false positives, false negatives and score drift whenever the rules change.

## Trust boundaries

1. **Everything in the email is untrusted input**, headers included. Parsing is bounded, and no part is executed,
   rendered, previewed or fetched.
2. **Header provenance.** An Authentication-Results header, or a relay named in a Received header, counts as verified
   only when it was written by a receiving system you have marked as trusted. The topmost trusted hop must have nothing
   above it except IP-literal internal hops. Everything else is a claim (`AUTH_PROVENANCE.md`).
3. **The inspector's output is untrusted.** `inspect_runner.validate_result` rebuilds it from a whitelist of fields
   with bounded sizes, so a compromised worker cannot inject oversized or unexpected data.
4. **Nothing from an email reaches the UI as markup.** Table cells are defanged and every punctuation character is
   escaped (`defang.md_escape`), and free text is shown with `st.text` or `st.code`. URLs, domains, emails and IPs are
   defanged everywhere they are displayed. The only raw HTML the UI emits is a fixed stylesheet.
5. **Provider responses are untrusted.** Adapters normalise them into `Observation` records; a missing record means
   unknown, never clean.

## Isolation of untrusted parsing

Attachment inspection (PDF, ZIP, Office), YARA scanning and Outlook `.msg` conversion run in one locked-down worker
(`sandbox.run_worker` starting `inspect_worker.py`); ClamAV runs in a Job Object on Windows. Full model, limits and
the self-check: [`ISOLATION.md`](ISOLATION.md). In short:
* `python -I -B` (ignores environment variables and user site-packages), a minimal environment with no keys, tokens or
  proxy settings, an empty working directory, and the untrusted bytes passed on stdin;
* Windows: an AppContainer with no capabilities (no network; it reads only its own code and the interpreter), started
  suspended and put in a kill-on-close Job Object (memory and CPU caps, one process, no UI access) before it runs; it
  also drops to Low integrity. Job, Low integrity, AppContainer, a blocked network probe and the guard must all be
  confirmed or the output is discarded;
* Linux: a seccomp filter (no sockets, no programs), Landlock (reads only its code and Python, writes nothing; also
  TCP on newer kernels) and an empty network namespace where allowed; macOS: a sandbox profile (no network, writes or
  programs, no reading in your home folder except its code and Python); both: resource limits on CPU, memory and file
  size (zero, so it cannot write files);
* everywhere: a Python audit hook, installed before any input is read, that refuses sockets and starting programs;
* a hard timeout of 20 s from the parent and an 8 s cooperative budget inside the inspector;
* inside: at most 1,000 archive members, 20 MB decompressed per attachment, 2 MB per member, archives nested 2 deep,
  and compression ratios above 100 are never fully read. The PDF reader (`pdf_content.py`, written for this project with
  no third-party PDF library) adds limits on objects, decoded bytes, drawing operations, form nesting and pages.

The worker has no code that makes network calls, and the operating system blocks it from the network as above. Any failure, timeout
or limit becomes a `partial` result and an `INS-009` finding: unknown, not clean. Attachment bytes are never written to
disk or stored.

## Failure handling

The database row is the record of an investigation; files are copies.

| Failure | What happens |
|---|---|
| JSON report or original copy cannot be written (disk full, permissions, locked folder) | Investigation saved; the reason is shown on the report and in Export, with **Write the report file again** |
| Database save fails | Nothing is kept half-saved: files already written for it are removed and the error is shown |
| A provider is unreachable, times out or fails | Its lookups are errors (unknown, never clean); other providers continue; the local assessment stands |
| A provider's rate limit or daily quota runs out | That provider stops for the job and its remaining lookups are marked skipped; the job ends as partial |
| Lookups cancelled, or the app closes mid-job | Results so far are kept; an interrupted job is retried on restart, then marked failed |
| Malformed or hostile message structure | Analysed with notes, or rejected with a readable message; fuzzed in `tests/test_failure_paths.py` |
| First lines are a broken header (a header-injection trick) | Up to three such lines are skipped when a real header block follows; a parsing note quotes them, escaped. Anything else that is not mail is still refused |
| Attachment cannot be extracted, or inspection times out or is refused for lack of isolation | Marked partial or not inspected (INS-009), never clean; the investigation is saved |

## Network use (all opt-in)

| Feature | Sends | Control |
|---|---|---|
| Threat-intelligence lookups (`integrations/`) | Public IPs, registrable domains and hashes; URLs only if explicitly approved | Provider enabled in Settings, then per-investigation approval of a plan showing exactly what will be sent |
| DNS lookups and local DKIM | DNS queries for the sending domain | Settings checkboxes, off by default |
| VirusTotal (`integrations/virustotal.py`) | Lookups of hashes, public IPs, registrable domains, approved URLs. Never uploads | Terms acknowledgement in Settings, then the per-investigation plan |
| URLScan (`integrations/urlscan.py`) | Approved full URLs only. Reuses a recent scan, otherwise submits one (private by default); URLScan's browser then visits the page | Settings visibility (warned when not private), the per-investigation plan |
| Local ClamAV and YARA (`engine/scanners.py`) | Nothing | Settings checkboxes, off by default |
| Offline GeoIP | Nothing; reads local `.mmdb` files | Paths set in Settings |

`integrations/manager.py` builds an `EnrichmentPlan` from the stored report (private addresses, your own domains,
well-known brand domains and URLs you have not approved are left out), runs approved items through `base.py`'s safe HTTP client with rate limiting and a
SQLite cache, and stores `ProviderObservation`s. `engine/enrichment.py` then re-scores the investigation, keeping
local and provider evidence separate. Lookups can run on a background thread (`jobs/worker.py`, backed by the
`enrichment_jobs` table).

## Data and storage

Everything lives under the data directory (`PHISHTRIAGE_DATA_DIR`, default `./user_data`, git-ignored):

| Path | Content |
|---|---|
| `phishtriage.db` | SQLite (WAL mode, foreign keys on) through SQLAlchemy 2 |
| `reports/JSON/`, `reports/PDF/` | Generated reports and exports |
| `evidence/` | The original `.eml`, only if retention is turned on (off by default) |
| `settings.json` | User settings. No secrets |
| `logs/` | Logs, with secrets redacted |

Tables (`database/models.py`): `investigations`, `findings`, `indicators`, `attachments` (metadata and hashes, never
bytes), `provider_cache`, `provider_observations`, `enrichment_jobs` and `schema_version`. `database/connection.py`
applies numbered migrations in order (currently 1-3). Deleting an investigation removes its rows by cascade and its
files through the repository. Backup and restore copy the SQLite file.

**Secrets.** API keys are stored only in the operating system's credential store (`config/secrets.py`, via `keyring`),
with a clearly labelled weaker file fallback where no store exists. They are never written to the database, reports,
logs or `settings.json`.

**Redacted exports** (`engine/redaction.py`) remove message bodies, names, URL secrets and tokens, hidden and decoded
text, document author fields and private relay addresses, so a report can be shared more safely.

## User interface

`app.py` is a single Streamlit script with four top-level tabs (Analyse, IP Locator, History, Settings) and a report
view (Assessment, Findings, Enrichment, Authentication, Observations, Indicators, Attachments, Exports, Raw JSON). The
engine does not import the UI, so the analysis can run without it (as the tests and corpus tools do). The server binds
to `127.0.0.1` with XSRF protection on and usage statistics off (`.streamlit/config.toml`).

## Code layout

| Folder | Role |
|---|---|
| `engine/` | Ingestion, parsing, analysers, local scanners, inspection, scoring, correlation, redaction, pipeline |
| `integrations/` | Provider framework, AbuseIPDB, OTX, VirusTotal and URLScan adapters, the enrichment plan and manager |
| `database/` | Models, connection and migrations, repository |
| `reports/` | JSON and PDF reports, exports |
| `config/` | Settings, user settings, scoring rules, secrets, logging |
| `jobs/` | Background enrichment worker |
| `tools/` | Corpus builder and evaluator |
| `tests/` | Unit, integration, UI (Streamlit AppTest), hostile-file and corpus tests, with synthetic fixtures only |

## Testing

`pytest` runs the whole suite. It covers: each analyser and rule, the scoring and
confidence logic, header provenance including forged headers, parsing limits, inspector containment and its output
whitelist, PDF and Office parsing against generated and deliberately hostile files, redaction, storage, migrations,
and the UI rendering hostile text safely. New safety checks are also verified by breaking them on purpose and
confirming a test fails. All test data is synthetic; no real mail is kept in the repository
(`tests/test_repo_hygiene.py` enforces it, and that the app listens only on `127.0.0.1`).

CI (`.github/workflows/ci.yml`) runs on every push and pull request: the suite on Linux (Python 3.11 and 3.13) and
Windows (3.13), the isolation self-check on a real Windows runner, and `pip-audit` on the required and optional
dependencies. Actions are pinned to commit hashes and the workflow has read-only access.

## Open questions (not decided)

* **UI framework.** Streamlit reruns the page on each interaction, which limits animation and transitions. Alternatives
  are a local web app (for example FastAPI with a separate frontend) or a desktop wrapper around one. The engine is
  already separate from the UI, so this would replace only `app.py`.
* **Further input sources.** File formats now share one ingestion layer (`ingest.py`). Standalone file
  investigations and mailbox connections (IMAP, Microsoft Graph, Gmail API) would plug in there. Mailbox connections
  also bring sign-ins and access to real inboxes, which affects the local-first design.
* **Single user or team.** Today it is single-user and local; a shared deployment would change storage,
  authentication and redaction.
* **Sandbox depth.** Static inspection only, or a later hand-off to a dynamic sandbox (Windows Sandbox or a VM).
* **Known gaps.** The isolated worker can still open network connections (it never does, but nothing blocks it);
  the message's own MIME parsing runs in-process; GeoIP needs your own GeoLite2 download (not redistributed).
