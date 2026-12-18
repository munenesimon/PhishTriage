"""SQLAlchemy models. Cascades remove child rows; files are removed by the repository."""
from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import Boolean, DateTime, ForeignKey, Index, Integer, String, Text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    pass


class SchemaVersion(Base):
    __tablename__ = "schema_version"
    version: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(100))
    applied_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class Investigation(Base):
    __tablename__ = "investigations"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    reference: Mapped[str] = mapped_column(String(32), unique=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    source_filename: Mapped[str] = mapped_column(String(255), default="")
    sha256: Mapped[str] = mapped_column(String(64), index=True)
    size: Mapped[int] = mapped_column(Integer)
    subject: Mapped[str] = mapped_column(Text, default="")
    from_address: Mapped[str] = mapped_column(String(320), default="", index=True)
    app_version: Mapped[str] = mapped_column(String(32))
    rules_version: Mapped[str] = mapped_column(String(32))
    status: Mapped[str] = mapped_column(String(32), default="parsed")
    risk_band: Mapped[str | None] = mapped_column(String(16), nullable=True)
    risk_score: Mapped[int | None] = mapped_column(Integer, nullable=True)
    confidence: Mapped[str | None] = mapped_column(String(16), nullable=True)
    incomplete: Mapped[bool] = mapped_column(Boolean, default=False)
    parsed_json: Mapped[str] = mapped_column(Text)  # full derived evidence; excludes raw bytes
    json_report_path: Mapped[str | None] = mapped_column(String(500), nullable=True)
    pdf_report_path: Mapped[str | None] = mapped_column(String(500), nullable=True)
    original_eml_path: Mapped[str | None] = mapped_column(String(500), nullable=True)

    findings: Mapped[list["Finding"]] = relationship(
        back_populates="investigation", cascade="all, delete-orphan", passive_deletes=True
    )
    indicators: Mapped[list["Indicator"]] = relationship(
        back_populates="investigation", cascade="all, delete-orphan", passive_deletes=True
    )
    attachments: Mapped[list["Attachment"]] = relationship(
        back_populates="investigation", cascade="all, delete-orphan", passive_deletes=True
    )

    def artifact_paths(self) -> list[str]:
        return [p for p in (self.json_report_path, self.pdf_report_path, self.original_eml_path) if p]


class Finding(Base):
    __tablename__ = "findings"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    investigation_id: Mapped[int] = mapped_column(
        ForeignKey("investigations.id", ondelete="CASCADE"), index=True
    )
    rule_id: Mapped[str] = mapped_column(String(64))
    category: Mapped[str] = mapped_column(String(32))
    severity: Mapped[str] = mapped_column(String(16))
    title: Mapped[str] = mapped_column(String(200))
    rationale: Mapped[str] = mapped_column(Text)
    evidence_ref: Mapped[str] = mapped_column(String(100))
    evidence_status: Mapped[str] = mapped_column(String(16))
    evidence_json: Mapped[str] = mapped_column(Text, default="{}")
    signal_group: Mapped[str | None] = mapped_column(String(100), nullable=True)
    investigation: Mapped[Investigation] = relationship(back_populates="findings")


class Indicator(Base):
    __tablename__ = "indicators"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    investigation_id: Mapped[int] = mapped_column(
        ForeignKey("investigations.id", ondelete="CASCADE"), index=True
    )
    type: Mapped[str] = mapped_column(String(16))  # url | domain | ip | file_hash | email
    value: Mapped[str] = mapped_column(Text)
    is_public: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    investigation: Mapped[Investigation] = relationship(back_populates="indicators")

    __table_args__ = (Index("ix_indicators_type_value", "type", "value"),)


class Attachment(Base):
    __tablename__ = "attachments"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    investigation_id: Mapped[int] = mapped_column(
        ForeignKey("investigations.id", ondelete="CASCADE"), index=True
    )
    filename: Mapped[str] = mapped_column(String(255))
    declared_mime: Mapped[str] = mapped_column(String(100))
    detected_type: Mapped[str] = mapped_column(String(100))
    size: Mapped[int] = mapped_column(Integer)
    sha256: Mapped[str] = mapped_column(String(64), index=True)
    scan_outcome: Mapped[str] = mapped_column(String(32), default="not_scanned")
    investigation: Mapped[Investigation] = relationship(back_populates="attachments")


class ProviderCache(Base):
    """Shared lookup cache. Cleared with delete-all or the Settings button; not tied to one investigation."""
    __tablename__ = "provider_cache"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    provider: Mapped[str] = mapped_column(String(32))
    indicator_type: Mapped[str] = mapped_column(String(16))
    indicator_key: Mapped[str] = mapped_column(String(128))      # indicator, or sha256(url) for URLs
    observation_json: Mapped[str] = mapped_column(Text)
    checked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    __table_args__ = (Index("ux_provider_cache", "provider", "indicator_type", "indicator_key", unique=True),)


class ProviderObservation(Base):
    __tablename__ = "provider_observations"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    investigation_id: Mapped[int] = mapped_column(ForeignKey("investigations.id", ondelete="CASCADE"), index=True)
    provider: Mapped[str] = mapped_column(String(32))
    indicator_type: Mapped[str] = mapped_column(String(16))
    indicator: Mapped[str] = mapped_column(Text)
    verdict: Mapped[str] = mapped_column(String(16))
    observation_json: Mapped[str] = mapped_column(Text)
    checked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class EnrichmentJob(Base):
    __tablename__ = "enrichment_jobs"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    investigation_id: Mapped[int] = mapped_column(ForeignKey("investigations.id", ondelete="CASCADE"), index=True)
    status: Mapped[str] = mapped_column(String(20), default="pending", index=True)  # pending|running|completed|partial|failed|cancelled
    plan_json: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    progress_done: Mapped[int] = mapped_column(Integer, default=0)
    progress_total: Mapped[int] = mapped_column(Integer, default=0)
    cancel_requested: Mapped[bool] = mapped_column(Boolean, default=False)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    summary_json: Mapped[str | None] = mapped_column(Text, nullable=True)
