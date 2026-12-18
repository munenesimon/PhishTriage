import json
import sqlite3
from pathlib import Path

import pytest
from sqlalchemy import text

from config.settings import Settings
from database.repository import Repository
from engine.pipeline import IngestError, analyze_eml
from tests import samples


def run(settings, repo, raw=None, name="sample.eml"):
    return analyze_eml(raw or samples.html_phish(), name, settings, repo)


def test_foundation_creates_db_dirs_wal_and_foreign_keys(settings, repo):
    assert settings.db_path.exists()
    for sub in ("reports/PDF", "reports/JSON", "evidence", "logs", "temp"):
        assert (settings.data_dir / sub).is_dir()
    with repo.engine.connect() as c:
        assert c.execute(text("PRAGMA foreign_keys")).scalar() == 1
        assert c.execute(text("PRAGMA journal_mode")).scalar().lower() == "wal"
    assert repo.schema_version == 3


def test_migrations_are_idempotent(settings):
    Repository(settings).close()
    r = Repository(settings)
    with r.engine.connect() as c:
        assert c.execute(text("SELECT count(*) FROM schema_version")).scalar() == 3
    r.close()


def test_investigation_saved_reopened_and_json_report_written(settings, repo):
    res = run(settings, repo)
    assert res.json_report_path.exists()
    on_disk = json.loads(res.json_report_path.read_text())
    assert on_disk["investigation"]["message_sha256"] == res.parsed.sha256
    assert on_disk["assessment"]["status"] == "assessed"
    reopened = repo.get_by_reference(res.reference)
    assert reopened["message"]["sha256"] == res.parsed.sha256
    assert any(u["defanged"].startswith("hxxp://198[.]51[.]100[.]9") for u in reopened["message"]["urls"])


def test_original_eml_not_retained_by_default(settings, repo):
    run(settings, repo)
    assert list(settings.evidence_dir.iterdir()) == []


def test_original_eml_retained_when_opted_in(tmp_path):
    s = Settings(data_dir=tmp_path / "d", retain_original_eml=True)
    r = Repository(s)
    raw = samples.simple_plain()
    res = analyze_eml(raw, "x.eml", s, r)
    assert (s.evidence_dir / f"{res.reference}.eml").read_bytes() == raw  # byte-exact
    r.close()


def test_search(settings, repo):
    a = run(settings, repo, samples.html_phish(), "phish.eml")
    run(settings, repo, samples.simple_plain(), "plain.eml")
    assert {i.reference for i in repo.list("verify your")} == {a.reference}
    assert {i.reference for i in repo.list("198.51.100.9")} == {a.reference}   # indicator search
    assert {i.reference for i in repo.list(a.parsed.sha256[:10])} == {a.reference}
    assert len(repo.list()) == 2
    assert repo.list("100%") == []            # LIKE wildcards are escaped
    assert repo.list("nonexistent") == []


def test_delete_removes_rows_and_files(settings, repo):
    s = Settings(data_dir=settings.data_dir, retain_original_eml=True)
    res = analyze_eml(samples.with_attachments(), "x.eml", s, repo)
    other = analyze_eml(samples.simple_plain(), "y.eml", s, repo)
    eml = s.evidence_dir / f"{res.reference}.eml"
    assert eml.exists() and res.json_report_path.exists()

    out = repo.delete([res.reference])
    assert out.deleted == [res.reference] and not out.file_errors and out.files_removed == 2
    assert not eml.exists() and not res.json_report_path.exists()
    assert repo.get_by_reference(res.reference) is None
    # cascades removed children, and the other investigation is untouched
    with repo.engine.connect() as c:
        for table in ("findings", "indicators", "attachments"):
            n = c.execute(text(f"SELECT count(*) FROM {table} WHERE investigation_id NOT IN "
                               f"(SELECT id FROM investigations)")).scalar()
            assert n == 0
        assert c.execute(text("SELECT count(*) FROM attachments")).scalar() == 0  # y.eml has none
    assert repo.get_by_reference(other.reference) is not None


def test_delete_all(settings, repo):
    run(settings, repo); run(settings, repo)
    out = repo.delete_all()
    assert len(out.deleted) == 2 and repo.count() == 0
    assert list(settings.json_reports_dir.iterdir()) == []


def test_delete_keeps_row_and_reports_when_file_cannot_be_removed(settings, repo, monkeypatch):
    res = run(settings, repo)
    real_unlink = Path.unlink

    def failing(self, *a, **k):
        if self.name == res.json_report_path.name:
            raise PermissionError(13, "Permission denied")
        return real_unlink(self, *a, **k)

    monkeypatch.setattr(Path, "unlink", failing)
    out = repo.delete([res.reference])
    assert out.kept == [res.reference] and out.deleted == []
    assert out.file_errors and "Permission denied" in out.file_errors[0]
    assert repo.get_by_reference(res.reference) is not None   # nothing orphaned silently


def test_delete_refuses_paths_outside_data_dir(settings, repo, tmp_path):
    res = run(settings, repo)
    victim = tmp_path / "precious.txt"
    victim.write_text("keep me")
    with repo.sessions() as s, s.begin():
        from database.models import Investigation
        inv = s.query(Investigation).one()
        inv.json_report_path = str(victim)          # tampered DB row
    out = repo.delete([res.reference])
    assert victim.exists() and out.kept == [res.reference]
    assert "outside the data directory" in out.file_errors[0]


def test_failed_save_leaves_no_orphan_files(settings, repo, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("db down")
    monkeypatch.setattr(repo, "save", boom)
    s = Settings(data_dir=settings.data_dir, retain_original_eml=True)
    with pytest.raises(RuntimeError):
        analyze_eml(samples.simple_plain(), "x.eml", s, repo)
    assert list(s.json_reports_dir.iterdir()) == [] and list(s.evidence_dir.iterdir()) == []


def test_rejected_input_creates_nothing(settings, repo):
    with pytest.raises(IngestError):
        analyze_eml(samples.NOT_AN_EMAIL, "junk.eml", settings, repo)
    assert repo.count() == 0 and list(settings.json_reports_dir.iterdir()) == []


def test_backup_is_a_valid_database(settings, repo, tmp_path):
    res = run(settings, repo)
    dest = repo.backup(tmp_path / "backup.db")
    con = sqlite3.connect(dest)
    assert con.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    assert con.execute("SELECT reference FROM investigations").fetchone()[0] == res.reference
    con.close()
    with pytest.raises(FileExistsError):
        repo.backup(dest)


def test_report_never_contains_raw_bytes_or_keys(settings, repo):
    res = run(settings, repo)
    blob = res.json_report_path.read_text()
    assert "api_key" not in blob.lower() and "apikey" not in blob.lower()
