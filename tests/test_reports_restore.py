import sqlite3
from pathlib import Path

import pytest
from pypdf import PdfReader

from config.settings import Settings
from database.repository import Repository, RestoreError
from engine.pipeline import analyze_eml
from reports.exports import ExportError, export_json, export_pdf
from tests import samples
from tests.builders import make


def pdf_text(path: Path) -> str:
    return "\n".join(p.extract_text() for p in PdfReader(str(path)).pages)


@pytest.fixture()
def phish(settings, repo):
    raw = make([("From", '"Jane Doe" <jane.doe@example.com>'), ("To", "victim.person@example.net"), ("Subject", "Verify your password"),
                ("Reply-To", "x@example.org")],
               body="Verify your password at https://evil.example/login?session=SECRETTOKEN123 immediately or your account will be suspended.",
               html='<a href="https://evil.example/login?session=SECRETTOKEN123">https://www.paypal.com/signin</a>',
               attachments=[(b"MZ\x90fake", "application", "pdf", "invoice.pdf.exe")])
    return analyze_eml(raw, "phish.eml", settings, repo)


# ---------------------------------------------------------------------- PDF
def test_pdf_is_valid_and_contains_assessment(settings, repo, phish):
    path = export_pdf(repo, settings, phish.reference)
    reader = PdfReader(str(path))
    assert path.read_bytes().startswith(b"%PDF") and len(reader.pages) >= 1
    text = pdf_text(path)
    for needle in (phish.reference, phish.parsed.sha256, "RISK: HIGH", "Confidence", "URL-001", "Recommended actions", "Limitations"):
        assert needle in text.replace("\n", ""), needle


def test_pdf_defangs_indicators_by_default_and_raw_view_is_opt_in(settings, repo, phish):
    default = pdf_text(export_pdf(repo, settings, phish.reference)).replace("\n", "")
    assert "hxxps://evil[.]example" in default and "https://evil.example" not in default
    raw = pdf_text(export_pdf(repo, settings, phish.reference, raw_indicators=True)).replace("\n", "")
    assert "https://evil.example" in raw


def test_pdf_has_no_clickable_links(settings, repo, phish):
    for kw in ({}, {"raw_indicators": True}):
        reader = PdfReader(str(export_pdf(repo, settings, phish.reference, **kw)))
        assert all("/Annots" not in p for p in reader.pages)


def test_redacted_pdf_hides_personal_data_and_tokens(settings, repo, phish):
    text = pdf_text(export_pdf(repo, settings, phish.reference, redacted=True)).replace("\n", "")
    for leak in ("jane.doe", "victim.person", "SECRETTOKEN123", "Jane Doe"):
        assert leak not in text, leak
    squashed = "".join(text.split())
    assert "REDACTEDEXPORT" in squashed and "evil[.]example" in squashed
    with pytest.raises(ExportError):
        export_pdf(repo, settings, phish.reference, redacted=True, raw_indicators=True)


def test_pdf_survives_markup_injection_and_homographs(settings, repo):
    raw = make([("From", "a@example.com"), ("Subject", "<b>bold</b> <font color=red>x</font> & <para>")],
               body="visit https://\u0440\u0430ypal.com/signin?q=<script>alert(1)</script>",
               attachments=[(b"x", "application", "octet-stream", "<img src=x onerror=1>.txt")])
    res = analyze_eml(raw, "<weird>.eml", settings, repo)
    text = pdf_text(export_pdf(repo, settings, res.reference)).replace("\n", "")
    assert "<U+0440>" in text                      # homograph characters made explicit
    assert "<para>" in text                         # shown literally, not interpreted


def test_pdf_is_saved_and_tracked_and_json_export(settings, repo, phish):
    p = export_pdf(repo, settings, phish.reference)
    assert p.parent == settings.pdf_reports_dir
    j = export_json(repo, settings, phish.reference, redacted=True)
    assert j.name.endswith("-redacted.json") and "jane.doe" not in j.read_text()
    with pytest.raises(ExportError):
        export_pdf(repo, settings, "PT-00000000-NOPE00")


def test_deleting_an_investigation_removes_all_exports(settings, repo, phish):
    files = [export_pdf(repo, settings, phish.reference), export_pdf(repo, settings, phish.reference, redacted=True),
             export_pdf(repo, settings, phish.reference, raw_indicators=True),
             export_json(repo, settings, phish.reference, redacted=True)]
    assert all(f.exists() for f in files)
    out = repo.delete([phish.reference])
    assert out.deleted == [phish.reference] and not out.file_errors
    assert not any(f.exists() for f in files) and not phish.json_report_path.exists()
    assert list(settings.pdf_reports_dir.iterdir()) == []


def test_deleting_one_investigation_does_not_touch_anothers_exports(settings, repo, phish):
    other = analyze_eml(samples.simple_plain(), "o.eml", settings, repo)
    keep = export_pdf(repo, settings, other.reference)
    repo.delete([phish.reference])
    assert keep.exists()


# ------------------------------------------------------------------ restore
def test_backup_and_restore_round_trip(settings, repo, tmp_path):
    a = analyze_eml(samples.simple_plain(), "a.eml", settings, repo)
    backup = repo.backup(tmp_path / "snap.db")
    b = analyze_eml(samples.html_phish(), "b.eml", settings, repo)
    assert repo.count() == 2
    info = repo.restore(backup)
    assert info["restored_investigations"] == 1 and repo.count() == 1
    assert repo.get_by_reference(a.reference) and repo.get_by_reference(b.reference) is None
    assert Path(info["pre_restore_backup"]).exists()
    # the safety backup really contains the pre-restore state
    con = sqlite3.connect(info["pre_restore_backup"])
    assert con.execute("SELECT count(*) FROM investigations").fetchone()[0] == 2
    con.close()
    # app keeps working on the restored database
    analyze_eml(samples.simple_plain(), "c.eml", settings, repo)
    assert repo.count() == 2


@pytest.mark.parametrize("content,msg", [
    (b"this is not a database at all", "not a readable SQLite"),
])
def test_restore_rejects_garbage(repo, tmp_path, content, msg):
    bad = tmp_path / "bad.db"
    bad.write_bytes(content * 50)
    with pytest.raises(RestoreError, match=msg):
        repo.restore(bad)


def test_restore_rejects_foreign_database_and_missing_file(repo, tmp_path):
    other = tmp_path / "other.db"
    con = sqlite3.connect(other); con.execute("CREATE TABLE t(x)"); con.commit(); con.close()
    with pytest.raises(RestoreError, match="not a PhishTriage database"):
        repo.restore(other)
    with pytest.raises(RestoreError, match="not found"):
        repo.restore(tmp_path / "nope.db")


def test_failed_restore_changes_nothing(settings, repo, tmp_path):
    analyze_eml(samples.simple_plain(), "a.eml", settings, repo)
    bad = tmp_path / "bad.db"
    bad.write_bytes(b"junk" * 100)
    with pytest.raises(RestoreError):
        repo.restore(bad)
    assert repo.count() == 1 and not (settings.data_dir / "backups").exists()


def test_restore_rejects_newer_schema(repo, tmp_path):
    snap = repo.backup(tmp_path / "s.db")
    con = sqlite3.connect(snap); con.execute("INSERT INTO schema_version(version,name,applied_at) VALUES (99,'future','2030-01-01')"); con.commit(); con.close()
    with pytest.raises(RestoreError, match="newer schema"):
        repo.restore(snap)


def test_restore_upgrades_an_older_schema(settings, repo, tmp_path):
    analyze_eml(samples.simple_plain(), "a.eml", settings, repo)
    snap = repo.backup(tmp_path / "old.db")
    con = sqlite3.connect(snap)
    con.execute("ALTER TABLE investigations DROP COLUMN risk_score")
    con.execute("DELETE FROM schema_version WHERE version = 2")
    con.commit(); con.close()
    repo.restore(snap)
    assert repo.schema_version == 3
    cols = {r[1] for r in sqlite3.connect(settings.db_path).execute("PRAGMA table_info(investigations)")}
    assert "risk_score" in cols and repo.count() == 1
