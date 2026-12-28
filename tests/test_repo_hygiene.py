"""Nothing private or bulky is committed: evaluation samples, user data, databases, GeoIP files, secrets, real mail.

Uses `git ls-files` when the tests run inside a git checkout (CI and development); skipped otherwise."""
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]

FORBIDDEN_DIRS = ("data/", "user_data/", "eval_samples/", "backups/", ".venv/", "venv/")
FORBIDDEN_SUFFIXES = (".db", ".sqlite", ".sqlite3", ".mmdb", ".mbox", ".msg", ".emlx", ".pst", ".zip", ".7z",
                      ".pem", ".key", ".pfx", ".p12", ".csv")
FORBIDDEN_NAMES = (".env", "secrets.json", "credentials.json", "settings.json")
SECRET_PATTERNS = {
    "private key": re.compile(rb"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
    "AWS access key": re.compile(rb"\bAKIA[0-9A-Z]{16}\b"),
    "GitHub token": re.compile(rb"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
    "API key assignment": re.compile(rb"(?i)\b(?:x-apikey|api[_-]?key|apikey)\b\s*[:=]\s*['\"][A-Za-z0-9]{32,}['\"]"),
}


def tracked() -> list[str]:
    if not shutil.which("git") or not (ROOT / ".git").exists():
        pytest.skip("not a git checkout")
    out = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, capture_output=True, check=True).stdout
    return [p for p in out.decode("utf-8", "replace").split("\0") if p]


def test_no_private_or_generated_data_is_committed():
    bad = [p for p in tracked()
           if p.startswith(FORBIDDEN_DIRS) or p.lower().endswith(FORBIDDEN_SUFFIXES) or Path(p).name in FORBIDDEN_NAMES]
    assert not bad, f"these must not be committed: {bad}"


def test_email_files_live_only_in_the_synthetic_test_corpus():
    bad = [p for p in tracked() if p.lower().endswith(".eml") and not p.startswith("tests/")]
    assert not bad, f".eml files outside tests/: {bad}"


def test_no_secrets_in_tracked_files():
    hits = []
    for p in tracked():
        path = ROOT / p
        if not path.is_file() or path.stat().st_size > 2_000_000 or p.endswith(".png"):
            continue
        blob = path.read_bytes()
        hits += [f"{p}: {name}" for name, rx in SECRET_PATTERNS.items() if rx.search(blob)]
    assert not hits, f"possible secrets: {hits}"


def test_gitignore_covers_local_data():
    ignore = (ROOT / ".gitignore").read_text()
    for entry in ("data/", "eval_samples/", "*.eml", ".env"):
        assert entry in ignore, f".gitignore should list {entry}"


def test_app_listens_only_on_this_computer():
    """The app has no login and holds message evidence and API keys: it must never listen on the network."""
    import tomllib
    cfg = tomllib.loads((ROOT / ".streamlit" / "config.toml").read_text())
    assert cfg["server"]["address"] == "127.0.0.1"
    assert cfg["server"]["enableXsrfProtection"] is True
    assert cfg["browser"]["gatherUsageStats"] is False


def test_licence_file_is_present_and_names_the_holder():
    text = (ROOT / "LICENSE").read_text(encoding="utf-8")
    assert text.startswith("PhishTriage Evaluation Licence")
    assert "Copyright (c) 2026 Simon Munene Kinyua. All rights reserved." in text
    assert "{{" not in text


def test_every_ignored_advisory_is_explained_in_security_md():
    import re
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    security = (ROOT / "SECURITY.md").read_text(encoding="utf-8")
    ignored = re.findall(r"--ignore-vuln\s+(\S+)", ci)
    for advisory in ignored:
        assert f"| {advisory} |" in security, f"{advisory} is ignored in CI but not listed in SECURITY.md"


def test_code_does_not_use_pillow_imagemath():
    hits = [p for p in ROOT.rglob("*.py") if ".venv" not in p.parts and "ImageMath" in p.read_text(encoding="utf-8", errors="ignore")
            and p.name != "test_repo_hygiene.py"]
    assert not hits, hits


def _names(path):
    import re
    out = set()
    for line in (ROOT / path).read_text(encoding="utf-8").splitlines():
        line = line.split("#")[0].strip()
        if line and not line.startswith("-"):
            out.add(re.split(r"[<>=!~\[; ]", line)[0].lower().replace("_", "-"))
    return out


def test_lock_files_pin_every_listed_requirement_with_hashes():
    import re
    for txt, lock in (({"requirements.txt", "requirements-optional.txt"}, "requirements.lock"),
                      ({"requirements.txt", "requirements-optional.txt", "requirements-dev.txt"}, "requirements-dev.lock")):
        text = (ROOT / lock).read_text(encoding="utf-8")
        pinned = {m.lower().replace("_", "-") for m in re.findall(r"^([A-Za-z0-9_.-]+)==", text, re.M)}
        wanted = set().union(*(_names(t) for t in txt))
        assert wanted <= pinned, f"{lock} is missing {sorted(wanted - pinned)}: regenerate it (see docs/RELEASE.md)"
        blocks = re.split(r"\n(?=[A-Za-z0-9_.-]+==)", text.strip())
        assert all("--hash=sha256:" in b for b in blocks if "==" in b), f"every pin in {lock} needs a hash"


def test_ci_installs_from_the_lock_with_hashes():
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "--require-hashes --no-deps -r requirements-dev.lock" in ci
    assert "pip_audit -r requirements.lock --require-hashes" in ci


def test_release_workflow_only_publishes_verified_tags():
    wf = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    for needed in ("git verify-tag", "allowedSignersFile .github/allowed_signers", "APP_VERSION",
                   "--is-ancestor", "check-runs", "--require-hashes", "SHA256SUMS", "--verify-tag"):
        assert needed in wf, needed
    assert wf.index("git verify-tag") < wf.index("gh release create")
    signers = ROOT / ".github" / "allowed_signers"
    if signers.exists():
        for line in signers.read_text(encoding="utf-8").splitlines():
            if line.strip() and not line.startswith("#"):
                assert line.split()[0] == "329637777+munenesimon@users.noreply.github.com"
                assert "ssh-" in line and "PRIVATE" not in line
