"""Set up (or remove) the Windows AppContainer the isolated worker runs in.

    python -m tools.sandbox_setup          grant the worker read-only access to what it needs
    python -m tools.sandbox_setup --undo   remove every grant this made and delete the container profile

The worker runs in an AppContainer with no network permission. It can read only what this grants: PhishTriage's
`engine` and `config` folders and the Python interpreter it runs on (not your cases, samples or documents). Grants
are read-only, for that one container, and recorded in %LOCALAPPDATA%\\PhishTriage\\appcontainer-grants.json. No
administrator rights are needed. The app also does this by itself the first time it isolates a file.
"""
from __future__ import annotations

import sys

from engine.sandbox import IS_WINDOWS, worker_python


def main(argv: list[str]) -> int:
    if not IS_WINDOWS:
        print("Nothing to do: the AppContainer is Windows only.")
        return 0
    from engine.appcontainer import app_site_paths, grant_read_access, remove_access
    if "--undo" in argv:
        res = remove_access()
        print(f"Removed {res['removed']} grants; container profile deleted.")
        for p in res["failed"]:
            print(f"  could not remove: {p}")
        return 1 if res["failed"] else 0
    print("Granting the isolated worker read-only access to its code and the Python interpreter "
          "(the first run can take a few minutes on Anaconda)...")
    res = grant_read_access(worker_python()[0], app_site_paths(), force="--force" in argv)
    print(f"Container {res['sid']}: {res['granted']} granted now, {res['already']} already granted.")
    for p in res["failed"]:
        print(f"  could not grant (often fine: Windows-owned folders are readable anyway): {p}")
    print("Next: python -m tools.sandbox_check")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
