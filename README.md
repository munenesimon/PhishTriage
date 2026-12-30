# PhishTriage

[![CI](https://github.com/munenesimon/PhishTriage/actions/workflows/ci.yml/badge.svg)](https://github.com/munenesimon/PhishTriage/actions/workflows/ci.yml)

PhishTriage is a Python-based, local-first phishing investigation and triage tool. It analyses `.eml`, Outlook `.msg`, Apple Mail
`.emlx` and mbox mailbox files (or pasted message source), evaluates
email headers and authentication indicators, checks IP and domain reputation (opt-in, with your consent for each
investigation), inspects nested attachments, and identifies suspicious or concealed content. It generates evidence-based
risk assessments and investigation reports, with SQLite storage for locally managed investigation data to help reduce
unnecessary exposure of sensitive information.

The project is designed to evolve further, with planned support for email services
and standalone file investigations. Its extensible architecture aims to bring multiple sources of potentially malicious
content into a unified investigation and triage workflow.

Built to support cybersecurity analysts, IT administrators and security researchers in phishing investigation and
incident triage.

Rule-based and transparent: no ML, chatbot, cloud account or API key needed for core use. Python + Streamlit + SQLite.

**Status: Phases 1-7 of 8 built; Phase 8 (release hardening) in progress.**

* **Built:** safe ingestion (`.eml`, `.msg`, `.emlx`, mbox, pasted source); local analysis (sender, authentication,
  content, URLs, lookalike domains, attachments, optional local DKIM); explainable scoring with separate risk and
  confidence; PDF and JSON reports with defanged and redacted modes; history, backup and restore.
* **Optional, off by default:** threat-intelligence lookups that you approve per investigation (AbuseIPDB, OTX,
  VirusTotal lookups only, URLScan for approved URLs), weighted by provider consensus, attribution and age; local
  ClamAV and YARA scanning; static inspection of PDF, ZIP and Office attachments (hidden text, active content, encoded
  payloads). The IP Locator works offline, with optional GeoLite2 country and network notes.
* **Phase 8 so far:** all untrusted parsing in an isolated worker (Windows Job Object at Low integrity, failing
  closed), investigations kept when files cannot be written, failure-path and fuzz tests, CI on Linux and Windows,
  dependency audit, and [`SECURITY.md`](SECURITY.md). Releases are signed from 1.6.0 (see [`docs/RELEASE.md`](docs/RELEASE.md)). Licence: [proprietary evaluation licence](LICENSE).
  See `docs/ISSUES.md`.

A risk band is a triage aid, never a verdict. Missing or unknown results are not evidence a message is safe.

## Screenshots

All screenshots show a made-up phishing email (`example` domains only, no real mail or data). Its PDF hides an
instruction in white text and carries JavaScript; its spreadsheet hides base64 text in a white-font cell. Nothing in
either file is run, rendered or fetched, and every indicator is shown defanged.

**The answer first**: risk, plain advice, score, confidence and whether lookups ran, then the main reasons, what to do
now, and every finding sorted by severity.

![Report](docs/images/02-report.png)

| | |
|---|---|
| **Score details**: every point traced to a finding, with caps and the confidence reasoning | **Links & files**: defanged links, domains, IPs and relays, and static inspection of attachments |
| ![Score details](docs/images/03-score-details.png) | ![Links and files](docs/images/04-links-files.png) |
| **Message**: headers and sender authentication, with what is and is not trusted | **History**: past investigations, searchable, opened in one click |
| ![Message](docs/images/05-message.png) | ![History](docs/images/06-history.png) |
| **Check a suspicious email**: upload or paste the original, with help on getting it | **Dark mode**: one click in the corner, remembered per browser |
| ![Upload](docs/images/01-upload.png) | ![Dark mode](docs/images/07-dark-mode.png) |

## Download (Windows)

From the [latest release](https://github.com/munenesimon/PhishTriage/releases/latest), download
`PhishTriage-<version>-windows-x64.zip`, unzip it anywhere, and double-click **PhishTriage.cmd**. Nothing needs
installing: the download carries its own Python and the hash-checked dependencies. Your investigations are kept in
`%LOCALAPPDATA%\PhishTriage\data`, so a newer download keeps them. **Check isolation.cmd** shows the sandboxed worker
refusing the network and your files. Each download is built from the signed tag on a Windows runner, checked
(dependencies, a test analysis, the isolation check, the app starting), and listed in the release's `SHA256SUMS.txt`.

## Run from source

Windows (PowerShell, from this folder):
```
powershell -ExecutionPolicy Bypass -File .\setup.ps1
powershell -ExecutionPolicy Bypass -File .\run_tests.ps1
powershell -ExecutionPolicy Bypass -File .\run.ps1       # http://127.0.0.1:8501, local only
```
Linux/macOS: `./setup.sh`, then `. .venv/bin/activate && streamlit run app.py`.

First thing to do in the app: Settings, then list your receiving mail system under *Trusted receiving systems* and
your own domains, otherwise authentication headers are treated as unverified.

Data lives in `./user_data` (git-ignored). Override with `PHISHTRIAGE_DATA_DIR` (see `.env.example`).

## Test

```bash
pip install --require-hashes --no-deps -r requirements-dev.lock   # exact versions, hash-checked
python -m pytest
python -m tools.corpus_eval      # labelled corpus: bands, false positives/negatives, drift
```

## Safe handling

- Original bytes are hashed (SHA-256) and never re-serialised.
- Links are never opened and nothing is fetched; indicators are shown defanged.
- Email HTML is never rendered; it is shown as escaped source.
- Attachments are never executed, previewed or stored (metadata and hashes only).
- Input is bounded: 25 MB, nesting depth 3, 50 attachments, parse timeout. Hitting a limit marks the result incomplete.
- Original file retention (the `.eml`, `.msg` or `.emlx` as provided) is OFF by default.
- SQLite is not encrypted: use full-disk encryption. File deletion is not forensic erasure.

## Layout

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the pipeline, trust boundaries, isolation, data storage and
network policy, with a diagram, and [`docs/ISOLATION.md`](docs/ISOLATION.md) for how untrusted files are parsed in a
locked-down process (check it on your computer with `python -m tools.sandbox_check`).

**Security:** what leaves your computer, how untrusted files are contained, the known limits and how to report a
problem privately are in [`SECURITY.md`](SECURITY.md). Releases follow [`docs/RELEASE.md`](docs/RELEASE.md).

`engine/` parsing, analysers, inspection and scoring, `database/` SQLAlchemy and repository,
`reports/` JSON and PDF reports, `config/` settings, logging and rules file,
`integrations/` threat-intelligence providers, `jobs/` background enrichment, `tools/` corpus builder and evaluator,
`tests/` synthetic fixtures only.

## Licence

PhishTriage is proprietary software: © 2026 Simon Munene Kinyua. All rights reserved. It is available under the
[PhishTriage Evaluation Licence](LICENSE):

- **Organisations** may install and evaluate it for 90 days, including on a limited number of their own real emails.
- **Individuals** may use it for personal, non-commercial learning and research, with no time limit.
- **Production or commercial use, redistribution, hosting it as a service and changes beyond local testing** need a
  separate commercial licence. Contact munenesimon254@gmail.com.

Third-party components (the Python packages in the requirements files, ClamAV, YARA, GeoLite2) keep their own licences;
the Python packages are listed with their licences in [`THIRD_PARTY_LICENSES.md`](THIRD_PARTY_LICENSES.md).
Lookup services (VirusTotal, AbuseIPDB, OTX, URLScan) are used with your own accounts and under their own terms,
including any limits on commercial use.

**Contributions:** bug reports and security reports are welcome (see [`SECURITY.md`](SECURITY.md)). Code contributions
are not accepted without a written contributor agreement, so that the licensing stays with the copyright holder.
