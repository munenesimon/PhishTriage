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
* Runs in an **AppContainer** with no capabilities (`engine/appcontainer.py`): Windows refuses every network
  connection (internet, local network and this computer's own loopback). It can read only what was granted to it:
  PhishTriage's `engine` and `config` folders and the Python interpreter (not your cases, samples or documents).
* Is started **suspended** and put in a **Job Object** before it runs: memory cap (1.5 GB; 2 GB for YARA), CPU-time
  cap, **one process only** (it cannot start other programs), no clipboard, desktop, global atoms or system
  settings, no error dialogs, and it is **killed when PhishTriage closes the job** (also if the app crashes).
* Runs at **Low integrity**, so it cannot write to your files, your registry keys or your other processes.
* Gets a minimal environment (no API keys or tokens) and only its two pipes: input in, result out.

**Linux**: an empty **network namespace** (no interfaces, so no network), where the system allows unprivileged
namespaces; CPU-time, memory and file-size limits (it cannot create or grow files); no core dumps.

**macOS**: started under `sandbox-exec` with a profile that denies all network access; the same limits as Linux.

**Everywhere**: before reading any input the worker installs a Python **audit hook** that refuses sockets, name
lookups and starting programs for the rest of its life (audit hooks cannot be removed from Python). Native code could bypass this layer; the operating-system layers above it cannot be bypassed that way.

**Fail closed.** The worker reports what was applied, including a network probe made before the hook (a TCP
connection to `192.0.2.1`, an address reserved for documentation that is never routed, and to loopback; nothing is
sent anywhere). On Windows the app requires the Job Object, Low integrity, the AppContainer, a **blocked** probe and
the hook. If any is missing the worker refuses to parse and the app discards its output, marking the file as "not
inspected" (or refusing the `.msg` upload) rather than trusting it. On Linux and macOS the limits and the hook are
required, and the network block is reported. Everything the worker returns is rebuilt from a whitelist with size
limits.

## Read access the worker is given (Windows)

The AppContainer can read nothing of yours unless granted. The first isolated run, or `setup.ps1`, runs
`python -m tools.sandbox_setup`, which grants **read-only** access, for that one container only, to:
* PhishTriage's `engine` and `config` folders, and the list of names in PhishTriage's top folder (so Python can find
  `engine`; nothing in its other folders, such as your cases in `user_data`, can be opened);
* the interpreter's own files, `DLLs`, the standard library (`Lib`, but not a venv's base `site-packages`) and, for
  Anaconda, `Library\bin`; the list of names in the interpreter's folder and in `Lib`, so Python can find modules;
* the `site-packages` the app runs from.

Folders are granted on every file in them (`icacls /T`), because conda installs many files as hard links to its
package cache, and those keep their own permissions instead of inheriting from the folder. On Anaconda the first
run takes a few minutes. No administrator rights are needed. The grants are recorded in `%LOCALAPPDATA%\PhishTriage\appcontainer-grants.json`;
`python -m tools.sandbox_setup --undo` removes them all and deletes the container profile.

## What it does not do

* **ClamAV** runs as its own program in a Job Object on Windows, not in the AppContainer.
* On **Linux** systems that forbid unprivileged namespaces (some distributions do), the network is blocked only by the
  Python hook; `tools.sandbox_check` says so.
* On **Linux and macOS**, **reading** files your account can read is not blocked.
* It is not a virtual machine. For files you believe are targeted at you, use a disposable VM.

## Check it on your computer

```
python -m tools.sandbox_check
```

It starts the worker exactly as an inspection would and has it try to reach the network (the reserved test address
and loopback, at the operating-system level and from Python), write a file in your temp folder, start a program and
use 600 MB when 300 MB is allowed. Each must say `blocked`, and on Windows the Job Object, Low integrity and the
AppContainer must be confirmed, for it to print `PASS`. The test suite runs the same checks on Windows
(`tests/test_sandbox.py`).
