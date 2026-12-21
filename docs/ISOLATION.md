# Process isolation

PhishTriage reads files written by attackers. Everything that **parses** untrusted bytes runs in a separate worker
process that is locked down before it receives a single byte (`engine/sandbox.py`, `engine/inspect_worker.py`).

| Work | Where it runs |
| --- | --- |
| ZIP, Office and PDF inspection (opt-in) | Isolated worker |
| YARA scanning (opt-in) | Isolated worker (rules are compiled in the app from your own folder, then handed over compiled) |
| Outlook `.msg` conversion | Isolated worker |
| ClamAV (opt-in) | ClamAV's own program, inside a Job Object on Windows |
| Email parsing (MIME), magic-byte checks on attachments | Main app (Python's email library; no third-party parsers) |

## What the worker cannot do

**Windows**
* Runs in a **Job Object** created by PhishTriage and assigned before any untrusted byte is sent: memory cap
  (1.5 GB; 2 GB for YARA), CPU-time cap, **one process only** (it cannot start other programs), no clipboard,
  desktop, global atoms or system settings, no error dialogs, and it is **killed when PhishTriage closes the job**
  (also if the app crashes).
* Lowers itself to **Low integrity** before reading its input, so it cannot write to your files, your registry
  keys or your other processes.
* Gets a minimal environment (no API keys or tokens) and an empty working folder.

**Linux and macOS**: CPU-time, memory and file-size limits (it cannot create or grow files); no core dumps.

**Fail closed.** The worker reports what was applied. On Windows the app requires *both* the Job Object and Low
integrity; if either is missing the worker refuses to parse and the app discards its output, marking the file as
"not inspected" (or refusing the `.msg` upload) rather than trusting it. Everything the worker returns is rebuilt
from a whitelist with size limits.

## What it does not do

* **Network access is not blocked.** The worker contains no network code, but an exploited parser could open a
  connection. Blocking that needs an AppContainer or a firewall rule for the worker's Python, or analysing on a
  separate machine or VM.
* **Reading** files your account can read is not blocked (Low integrity blocks writing, not reading).
* It is not a virtual machine. For files you believe are targeted at you, use a disposable VM.

## Check it on your computer

```
python -m tools.sandbox_check
```

It starts the worker exactly as an inspection would and has it try to write a file in your temp folder, start a
program and use 600 MB when 300 MB is allowed. All three must say `blocked`, and the Job Object and Low integrity
must be confirmed, for it to print `PASS`. The test suite runs the same checks on Windows
(`tests/test_sandbox.py`).
