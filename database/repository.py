"""Persistence operations, including deletion of database rows AND filesystem artifacts.

SQLite cascades remove child rows but never touch files, so the repository removes
saved reports and retained evidence itself. If a file cannot be removed the
investigation row is kept (so nothing is orphaned silently) and the failure is returned
to the caller to show the user.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import secrets
import shutil
import sqlite3
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable

from sqlalchemy import Engine, delete, func, or_, select, text, update
from sqlalchemy.orm import Session, sessionmaker

from config.settings import APP_VERSION, Settings
from database.connection import MIGRATIONS, create_db_engine, init_db, make_session_factory
from database.models import (
    Attachment, EnrichmentJob, Finding, Indicator, Investigation, ProviderCache, ProviderObservation,
)
from engine.email_parser import ParsedMessage
from engine.findings import Finding as FindingData

log = logging.getLogger("phishtriage.repository")


class RestoreError(Exception):
    """The backup was rejected. The message is safe to show to the user; nothing was changed."""


@dataclass
class DeletionResult:
    deleted: list[str] = field(default_factory=list)          # references removed
    kept: list[str] = field(default_factory=list)             # references kept due to file errors
    file_errors: list[str] = field(default_factory=list)      # human-readable problems
    files_removed: int = 0


def _escape_like(term: str) -> str:
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def new_reference() -> str:
    return f"PT-{datetime.now(timezone.utc):%Y%m%d}-{secrets.token_hex(3).upper()}"


class Repository:
    def __init__(self, settings: Settings, engine: Engine | None = None) -> None:
        self.settings = settings
        settings.ensure_dirs()
        self.engine = engine or create_db_engine(settings.db_path)
        self.schema_version = init_db(self.engine)
        self.sessions: sessionmaker[Session] = make_session_factory(self.engine)

    # ------------------------------------------------------------------ create
    def save(
        self,
        parsed: ParsedMessage,
        findings: Iterable[FindingData],
        *,
        reference: str,
        source_filename: str,
        rules_version: str,
        report_dict: dict[str, Any],
        json_report_path: str | None = None,
        original_eml_path: str | None = None,
        risk_band: str | None = None,
        confidence: str | None = None,
        risk_score: int | None = None,
    ) -> int:
        top = parsed.top
        from_addr = top.from_[0].address if top.from_ else ""
        inv = Investigation(
            reference=reference,
            source_filename=source_filename[:255],
            sha256=parsed.sha256,
            size=parsed.size,
            subject=top.subject,
            from_address=from_addr[:320],
            app_version=APP_VERSION,
            rules_version=rules_version,
            risk_band=risk_band,
            risk_score=risk_score,
            confidence=confidence,
            incomplete=parsed.incomplete,
            parsed_json=json.dumps(report_dict, ensure_ascii=False),
            json_report_path=json_report_path,
            original_eml_path=original_eml_path,
        )
        for f in findings:
            inv.findings.append(
                Finding(
                    rule_id=f.rule_id, category=f.category.value, severity=f.severity.value,
                    title=f.title[:200], rationale=f.rationale, evidence_ref=f.evidence_ref,
                    evidence_status=f.evidence_status.value,
                    evidence_json=json.dumps(f.evidence, ensure_ascii=False),
                    signal_group=f.signal_group,
                )
            )
        for u in parsed.urls:
            inv.indicators.append(Indicator(type="url", value=u.url))
        for d in parsed.domains:
            inv.indicators.append(Indicator(type="domain", value=d))
        for ip in parsed.ips:
            inv.indicators.append(Indicator(type="ip", value=ip.ip, is_public=ip.is_public))
        for res in (report_dict.get("inspection") or {}).get("results", {}).values():
            for kind, itype in (("urls", "url"), ("domains", "domain"), ("ips", "ip")):
                for v in res.get("iocs", {}).get(kind, []):
                    inv.indicators.append(Indicator(type=itype, value=v, is_public=True if itype == "ip" else None))
            for m in res.get("members", []):
                if m.get("sha256"):
                    inv.indicators.append(Indicator(type="file_hash", value=m["sha256"]))
        for a in parsed.attachments:
            inv.attachments.append(
                Attachment(
                    filename=a.filename[:255], declared_mime=a.declared_mime[:100],
                    detected_type=a.detected_type[:100], size=a.size, sha256=a.sha256,
                )
            )
            inv.indicators.append(Indicator(type="file_hash", value=a.sha256))
        with self.sessions() as s, s.begin():
            s.add(inv)
            s.flush()
            return inv.id

    def set_pdf_path(self, inv_id: int, path: str) -> None:
        with self.sessions() as s, s.begin():
            inv = s.get(Investigation, inv_id)
            if inv:
                inv.pdf_report_path = path

    # -------------------------------------------------------------------- read
    def list(self, search: str | None = None, limit: int = 100, offset: int = 0) -> list[Investigation]:
        stmt = select(Investigation).order_by(Investigation.created_at.desc(), Investigation.id.desc())
        if search and search.strip():
            like = f"%{_escape_like(search.strip())}%"
            ind_match = select(Indicator.investigation_id).where(Indicator.value.like(like, escape="\\"))
            att_match = select(Attachment.investigation_id).where(
                or_(Attachment.filename.like(like, escape="\\"), Attachment.sha256.like(like, escape="\\"))
            )
            stmt = stmt.where(
                or_(
                    Investigation.reference.like(like, escape="\\"),
                    Investigation.subject.like(like, escape="\\"),
                    Investigation.from_address.like(like, escape="\\"),
                    Investigation.sha256.like(like, escape="\\"),
                    Investigation.source_filename.like(like, escape="\\"),
                    Investigation.id.in_(ind_match),
                    Investigation.id.in_(att_match),
                )
            )
        with self.sessions() as s:
            return list(s.scalars(stmt.limit(limit).offset(offset)))

    def get_by_reference(self, reference: str) -> dict[str, Any] | None:
        """Return the stored report dict plus row metadata, or None."""
        with self.sessions() as s:
            inv = s.scalar(select(Investigation).where(Investigation.reference == reference))
            if inv is None:
                return None
            report = json.loads(inv.parsed_json)
            report.setdefault("investigation", {})
            report["investigation"].update(
                {"id": inv.id, "reference": inv.reference, "created_at": inv.created_at.isoformat()}
            )
            return report

    def count(self) -> int:
        with self.sessions() as s:
            return s.scalar(select(func.count()).select_from(Investigation)) or 0

    # ------------------------------------------------------------------ delete
    def _inside_data_dir(self, path: Path) -> bool:
        try:
            path.resolve().relative_to(self.settings.data_dir.resolve())
            return True
        except ValueError:
            return False

    def _artifact_files(self, inv: Investigation) -> list[Path]:
        """Tracked artifacts plus any exports (PDF/JSON, redacted or raw) named after the reference."""
        found = {Path(p) for p in inv.artifact_paths()}
        s = self.settings
        for directory in (s.pdf_reports_dir, s.json_reports_dir, s.evidence_dir):
            if directory.is_dir():
                found.update(directory.glob(f"{inv.reference}.*"))
                found.update(directory.glob(f"{inv.reference}-*"))
        return sorted(found)

    def _delete_files(self, inv: Investigation, result: DeletionResult) -> bool:
        ok = True
        for path in self._artifact_files(inv):
            if not self._inside_data_dir(path):
                result.file_errors.append(f"{inv.reference}: refusing to delete file outside the data directory: {path.name}")
                ok = False
                continue
            try:
                path.unlink()
                result.files_removed += 1
            except FileNotFoundError:
                continue
            except OSError as exc:
                result.file_errors.append(f"{inv.reference}: could not delete {path.name}: {exc.strerror or exc}")
                ok = False
        return ok

    def delete(self, references: Iterable[str], compact: bool = True) -> DeletionResult:
        result = DeletionResult()
        refs = list(dict.fromkeys(references))
        with self.sessions() as s:
            invs = list(s.scalars(select(Investigation).where(Investigation.reference.in_(refs))))
            removable: list[Investigation] = []
            for inv in invs:
                if self._delete_files(inv, result):
                    removable.append(inv)
                else:
                    result.kept.append(inv.reference)
            for inv in removable:
                s.delete(inv)
                result.deleted.append(inv.reference)
            s.commit()
        if result.deleted and compact:
            self.compact()
        return result

    def delete_all(self) -> DeletionResult:
        with self.sessions() as s:
            refs = list(s.scalars(select(Investigation.reference)))
        result = self.delete(refs)
        self.clear_cache()
        return result

    def compact(self, vacuum: bool = True) -> None:
        """Checkpoint/truncate the WAL and optionally VACUUM. Not forensic erasure."""
        with self.engine.connect().execution_options(isolation_level="AUTOCOMMIT") as conn:
            conn.execute(text("PRAGMA wal_checkpoint(TRUNCATE)"))
            if vacuum:
                conn.execute(text("VACUUM"))
                conn.execute(text("PRAGMA wal_checkpoint(TRUNCATE)"))

    # ------------------------------------------------------------------ backup
    def backup(self, destination: Path) -> Path:
        destination.parent.mkdir(parents=True, exist_ok=True)
        if destination.exists():
            raise FileExistsError(f"{destination} already exists")
        self.compact(vacuum=False)
        src = sqlite3.connect(self.settings.db_path)
        try:
            dst = sqlite3.connect(destination)
            try:
                src.backup(dst)
            finally:
                dst.close()
        finally:
            src.close()
        return destination

    # --------------------------------------------------------- lookup cache
    @staticmethod
    def _cache_key(indicator_type: str, indicator: str) -> str:
        if indicator_type == "url":
            return hashlib.sha256(indicator.encode("utf-8", "replace")).hexdigest()
        return indicator.strip().lower()[:128]

    @staticmethod
    def _utc(dt: datetime) -> datetime:
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)

    def cache_get(self, provider: str, indicator_type: str, indicator: str, ttl_hours: int,
                  now: datetime | None = None) -> dict[str, Any] | None:
        """Return a cached observation dict only if it is within the freshness window."""
        now = now or datetime.now(timezone.utc)
        key = self._cache_key(indicator_type, indicator)
        with self.sessions() as s:
            row = s.scalar(select(ProviderCache).where(
                ProviderCache.provider == provider, ProviderCache.indicator_type == indicator_type,
                ProviderCache.indicator_key == key))
            if row is None or self._utc(row.checked_at) < now - timedelta(hours=ttl_hours):
                return None
            return json.loads(row.observation_json)

    def cache_put(self, provider: str, indicator_type: str, indicator: str, observation: dict[str, Any],
                  checked_at: datetime | None = None) -> None:
        key = self._cache_key(indicator_type, indicator)
        checked_at = checked_at or datetime.now(timezone.utc)
        with self.sessions() as s, s.begin():
            row = s.scalar(select(ProviderCache).where(
                ProviderCache.provider == provider, ProviderCache.indicator_type == indicator_type,
                ProviderCache.indicator_key == key))
            if row is None:
                s.add(ProviderCache(provider=provider, indicator_type=indicator_type, indicator_key=key,
                                    observation_json=json.dumps(observation), checked_at=checked_at))
            else:
                row.observation_json, row.checked_at = json.dumps(observation), checked_at

    def clear_cache(self) -> int:
        with self.sessions() as s, s.begin():
            return s.execute(delete(ProviderCache)).rowcount or 0

    # ----------------------------------------------------------- observations
    def save_observations(self, investigation_id: int, observations: list[dict[str, Any]]) -> None:
        """Keep only the newest observation per (provider, type, indicator) for this investigation."""
        with self.sessions() as s, s.begin():
            for o in observations:
                s.execute(delete(ProviderObservation).where(
                    ProviderObservation.investigation_id == investigation_id,
                    ProviderObservation.provider == o["provider"],
                    ProviderObservation.indicator_type == o["indicator_type"],
                    ProviderObservation.indicator == o["indicator"]))
                s.add(ProviderObservation(
                    investigation_id=investigation_id, provider=o["provider"], indicator_type=o["indicator_type"],
                    indicator=o["indicator"], verdict=o["verdict"], observation_json=json.dumps(o),
                    checked_at=datetime.fromisoformat(o["checked_at"])))

    def get_observations(self, investigation_id: int) -> list[dict[str, Any]]:
        with self.sessions() as s:
            rows = s.scalars(select(ProviderObservation).where(ProviderObservation.investigation_id == investigation_id)
                             .order_by(ProviderObservation.id))
            return [json.loads(r.observation_json) for r in rows]

    def update_assessment(self, investigation_id: int, report: dict[str, Any], findings: Iterable[FindingData],
                          band: str, score: int, confidence: str) -> None:
        """Replace stored findings/assessment after re-scoring (e.g. once provider results arrive)."""
        with self.sessions() as s, s.begin():
            inv = s.get(Investigation, investigation_id)
            if inv is None:
                raise KeyError(investigation_id)
            inv.parsed_json = json.dumps(report, ensure_ascii=False)
            inv.risk_band, inv.risk_score, inv.confidence = band, score, confidence
            inv.rules_version = str(report["investigation"].get("rules_version", inv.rules_version))[:32]
            s.execute(delete(Finding).where(Finding.investigation_id == investigation_id))
            for f in findings:
                s.add(Finding(investigation_id=investigation_id, rule_id=f.rule_id, category=f.category.value,
                              severity=f.severity.value, title=f.title[:200], rationale=f.rationale,
                              evidence_ref=f.evidence_ref, evidence_status=f.evidence_status.value,
                              evidence_json=json.dumps(f.evidence, ensure_ascii=False), signal_group=f.signal_group))

    def set_report_file(self, reference: str, path: str | None, report: dict[str, Any]) -> None:
        """Record a (re)written JSON report file and the report as stored."""
        with self.sessions() as s, s.begin():
            inv = s.scalar(select(Investigation).where(Investigation.reference == reference))
            if inv is None:
                raise KeyError(reference)
            inv.json_report_path = path
            inv.parsed_json = json.dumps(report, ensure_ascii=False)

    def get_report_by_id(self, investigation_id: int) -> dict[str, Any] | None:
        with self.sessions() as s:
            inv = s.get(Investigation, investigation_id)
            if inv is None:
                return None
            report = json.loads(inv.parsed_json)
            report.setdefault("investigation", {}).update(
                {"id": inv.id, "reference": inv.reference, "created_at": inv.created_at.isoformat()})
            return report

    def get_investigation_id(self, reference: str) -> int | None:
        with self.sessions() as s:
            return s.scalar(select(Investigation.id).where(Investigation.reference == reference))

    # -------------------------------------------------------------------- jobs
    ACTIVE = ("pending", "running")

    def create_job(self, investigation_id: int, plan: dict[str, Any]) -> int:
        with self.sessions() as s, s.begin():
            if s.get(Investigation, investigation_id) is None:
                raise KeyError(f"investigation {investigation_id} not found")
            active = s.scalar(select(EnrichmentJob.id).where(
                EnrichmentJob.investigation_id == investigation_id, EnrichmentJob.status.in_(self.ACTIVE)))
            if active is not None:
                raise ValueError("A lookup job is already pending or running for this investigation.")
            job = EnrichmentJob(investigation_id=investigation_id, plan_json=json.dumps(plan),
                                progress_total=len(plan.get("items", [])))
            s.add(job)
            s.flush()
            return job.id

    def claim_next_job(self) -> dict[str, Any] | None:
        """Atomically move the oldest pending job to running. Safe if several workers race."""
        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")   # same text form SQLAlchemy stores
        with self.sessions() as s, s.begin():
            row = s.execute(text(
                "UPDATE enrichment_jobs SET status='running', started_at=:now, attempts=attempts+1 "
                "WHERE id = (SELECT id FROM enrichment_jobs WHERE status='pending' ORDER BY id LIMIT 1) "
                "AND status='pending' RETURNING id, investigation_id, plan_json, attempts"), {"now": now}).first()
        if row is None:
            return None
        return {"id": row[0], "investigation_id": row[1], "plan": json.loads(row[2]), "attempts": row[3]}

    def update_progress(self, job_id: int, done: int, total: int | None = None) -> None:
        with self.sessions() as s, s.begin():
            vals: dict[str, Any] = {"progress_done": done}
            if total is not None:
                vals["progress_total"] = total
            s.execute(update(EnrichmentJob).where(EnrichmentJob.id == job_id).values(**vals))

    def finish_job(self, job_id: int, status: str, summary: dict[str, Any] | None = None, error: str | None = None) -> None:
        with self.sessions() as s, s.begin():
            s.execute(update(EnrichmentJob).where(EnrichmentJob.id == job_id).values(
                status=status, finished_at=datetime.now(timezone.utc),
                summary_json=json.dumps(summary) if summary is not None else None, error=error))

    def request_cancel(self, job_id: int) -> None:
        with self.sessions() as s, s.begin():
            job = s.get(EnrichmentJob, job_id)
            if job is None or job.status not in self.ACTIVE:
                return
            if job.status == "pending":
                job.status, job.finished_at = "cancelled", datetime.now(timezone.utc)
            else:
                job.cancel_requested = True

    def is_cancel_requested(self, job_id: int) -> bool:
        with self.sessions() as s:
            return bool(s.scalar(select(EnrichmentJob.cancel_requested).where(EnrichmentJob.id == job_id)))

    def get_job(self, job_id: int) -> dict[str, Any] | None:
        with self.sessions() as s:
            return self._job_dict(s.get(EnrichmentJob, job_id))

    def latest_job(self, investigation_id: int) -> dict[str, Any] | None:
        with self.sessions() as s:
            return self._job_dict(s.scalar(select(EnrichmentJob).where(EnrichmentJob.investigation_id == investigation_id)
                                           .order_by(EnrichmentJob.id.desc()).limit(1)))

    @staticmethod
    def _job_dict(j: EnrichmentJob | None) -> dict[str, Any] | None:
        if j is None:
            return None
        return {"id": j.id, "investigation_id": j.investigation_id, "status": j.status, "attempts": j.attempts,
                "progress_done": j.progress_done, "progress_total": j.progress_total, "error": j.error,
                "cancel_requested": j.cancel_requested, "summary": json.loads(j.summary_json) if j.summary_json else None,
                "created_at": j.created_at, "started_at": j.started_at, "finished_at": j.finished_at}

    def recover_interrupted_jobs(self, max_attempts: int = 3) -> tuple[int, int]:
        """After a crash or restart: jobs left 'running' are retried (lookups are idempotent thanks to the cache)."""
        requeued = failed = 0
        with self.sessions() as s, s.begin():
            for j in s.scalars(select(EnrichmentJob).where(EnrichmentJob.status == "running")):
                if j.attempts >= max_attempts:
                    j.status, j.error, j.finished_at = "failed", "Interrupted too many times.", datetime.now(timezone.utc)
                    failed += 1
                else:
                    j.status, j.progress_done = "pending", 0
                    requeued += 1
        return requeued, failed

    # ----------------------------------------------------------------- restore
    def restore(self, source: Path) -> dict[str, Any]:
        """Replace the database with a backup. A safety backup of the current database is made first.

        Report/evidence files are not part of a database backup; restored investigations can still be
        reopened (their evidence is stored in the database) and exports can be regenerated.
        """
        source = Path(source)
        if not source.is_file():
            raise RestoreError(f"Backup file not found: {source.name}")
        try:
            con = sqlite3.connect(f"file:{source}?mode=ro", uri=True)
            try:
                if con.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                    raise RestoreError("The backup failed SQLite's integrity check and was not restored.")
                tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                if not {"investigations", "schema_version"} <= tables:
                    raise RestoreError("This file is not a PhishTriage database.")
                version = con.execute("SELECT max(version) FROM schema_version").fetchone()[0] or 0
                count = con.execute("SELECT count(*) FROM investigations").fetchone()[0]
            finally:
                con.close()
        except sqlite3.DatabaseError as exc:
            raise RestoreError("The file is not a readable SQLite database.") from exc
        if version > max(v for v, _, _ in MIGRATIONS):
            raise RestoreError(f"The backup uses a newer schema (v{version}) than this version of PhishTriage supports.")

        stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        safety = self.backup(self.settings.data_dir / "backups" / f"pre-restore-{stamp}.db")
        self.engine.dispose()
        db = self.settings.db_path
        tmp = db.with_suffix(".restore.tmp")
        shutil.copyfile(source, tmp)
        for ext in ("-wal", "-shm"):
            Path(str(db) + ext).unlink(missing_ok=True)
        os.replace(tmp, db)
        self.engine = create_db_engine(db)
        self.schema_version = init_db(self.engine)
        self.sessions = make_session_factory(self.engine)
        return {"restored_investigations": count, "backup_schema_version": version,
                "pre_restore_backup": str(safety)}

    def close(self) -> None:
        self.engine.dispose()
