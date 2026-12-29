# Security

PhishTriage analyses email that was written by attackers. This page explains how it protects you while doing that,
what it does not protect against, and how to report a problem.

## Reporting a vulnerability

Please report security problems **privately**, not in a public issue: on GitHub, open the repository's **Security**
tab and choose **Report a vulnerability**. Include what you did, what happened and, if you can, a synthetic sample
that shows it. Never attach real mail, real credentials or personal data.

This is a small project maintained by one person: reports are read and acknowledged as soon as possible, and fixes go
into the next release with a note in the release history. Only the latest version on `main` is supported.

## Security model in one page

**Local first.** Analysis runs on your computer. Nothing is sent anywhere unless you switch on a lookup provider *and*
approve the lookup plan for that investigation. The plan lists every value before it is sent.
* Sent, after approval: public IP addresses, registrable domains and attachment hashes; full URLs only if you tick that
  option for that investigation.
* Never sent: message text, attachments or their contents, recipient addresses, your own domains, private IPs.
* DNS lookups (for local DKIM checks) are a separate opt-in. GeoIP lookups use local database files only.

**Untrusted content is never rendered or run.** HTML is never rendered, links are never fetched or opened, and every
URL, domain, email address and IP is shown defanged. Text taken from a message is shown as plain text, or escaped,
never as markdown or HTML. Attachments are never opened in another program or written to disk.

**Untrusted parsing is isolated** ([`docs/ISOLATION.md`](docs/ISOLATION.md)). Attachment inspection, YARA scanning and
Outlook `.msg` conversion run in a separate worker. On Windows the worker is in a Job Object (memory and CPU caps, one
process, no clipboard or desktop, killed with the app) at **Low integrity** (it cannot write to your files). On Linux
and macOS it has OS limits, including a zero file-size limit. If the isolation cannot be confirmed, nothing is parsed
(fail closed). ClamAV runs in a Job Object on Windows. Check it with `python -m tools.sandbox_check`.

**Missing is not safe.** A lookup that fails, a scanner that is not installed, or an inspection that times out is
reported as *unknown*, never as clean. A clean reputation never lowers a score.

**The app listens only on this computer** (`127.0.0.1`), with cross-site request protection on and usage statistics
off. It has no login: do not change the server address or put it behind a public proxy.

**Secrets.** Provider API keys are kept in the operating system's credential store (Windows Credential Manager,
macOS Keychain, Secret Service). They never appear in settings files, reports, logs or the isolated worker's
environment. If no credential store is available the app says so and falls back to a local file that is not encrypted.

**Stored data.** Investigations are kept in a local SQLite database and report files under your data folder. They
are **not encrypted** by PhishTriage: use full-disk encryption (BitLocker, FileVault, LUKS). Deleting an investigation
removes its files, but deletion is not forensic erasure (SSDs, snapshots and backups can keep copies). Keeping the
original message file is off by default.

**Sharing.** Redacted exports remove message bodies and mask names, local parts, URL query values and tokens. Redaction
is best effort: review an export before you share it.

## Known limitations

* The isolated worker is blocked from the network and from starting programs on Windows (AppContainer), Linux
  (seccomp, plus Landlock and a network namespace where available) and macOS (sandbox profile). It can read only its
  own code and the interpreter on Windows and on Linux with Landlock (kernel 5.13+). On macOS it cannot read your home
  folder but can read files elsewhere that your account can read.
* ClamAV runs as its own program in a Job Object on Windows, without the AppContainer.
* MIME parsing of the message itself runs in the app (Python's standard `email` library, no third-party parser),
  bounded by size, nesting and part limits; it is fuzzed in the tests but not isolated.
* For a file you believe was crafted against you specifically, use a disposable virtual machine.
* A risk score is a capped total of evidence points for triage, not a probability and not a verdict. Provider
  reputation data can be wrong, out of date or about shared infrastructure.

## Accepted advisories
The dependency audit in CI ignores an advisory only when it is listed here with the reason and a review date.

| Advisory | Package | Why it does not affect PhishTriage | Review by |
| --- | --- | --- | --- |
| CVE-2026-137940 | Pillow 13.0.0 (pulled in by Streamlit and ReportLab) | A crash in `ImageMath` integer division and modulo on mode "I" images. PhishTriage never imports Pillow, never calls `ImageMath`, and never decodes images from emails or attachments. No fixed release was on PyPI on 2026-12-28. | Upgrade as soon as a fixed Pillow is released; check again by 2027-01-31 |

## How security is checked

Every push runs the test suite on Linux and Windows, the isolation self-check (on a real Windows runner), a check
that nothing private or secret is committed, and a scan of dependencies for known vulnerabilities
(`.github/workflows/ci.yml`). The release checklist is in [`docs/RELEASE.md`](docs/RELEASE.md).
