"""SQLite connection setup and schema migrations."""
from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Callable

from sqlalchemy import Engine, create_engine, event, inspect, select, text
from sqlalchemy.orm import Session, sessionmaker

from database.models import (
    Attachment, Base, EnrichmentJob, Finding, Indicator, Investigation, ProviderCache, ProviderObservation, SchemaVersion,
)


def _apply_pragmas(dbapi_conn: sqlite3.Connection, _record: object) -> None:
    cur = dbapi_conn.cursor()
    cur.execute("PRAGMA foreign_keys=ON")
    cur.execute("PRAGMA journal_mode=WAL")
    cur.execute("PRAGMA synchronous=NORMAL")
    cur.execute("PRAGMA busy_timeout=5000")
    cur.close()


def create_db_engine(db_path: Path) -> Engine:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    engine = create_engine(f"sqlite:///{db_path}", connect_args={"check_same_thread": False})
    event.listen(engine, "connect", _apply_pragmas)
    return engine


# ---------------------------------------------------------------- migrations
def _m1_baseline(engine: Engine) -> None:
    Base.metadata.create_all(
        engine,
        tables=[
            t.__table__  # type: ignore[attr-defined]
            for t in (Investigation, Finding, Indicator, Attachment)
        ],
    )


def _m2_risk_score(engine: Engine) -> None:
    cols = {c["name"] for c in inspect(engine).get_columns("investigations")}
    if "risk_score" not in cols:
        with engine.begin() as conn:
            conn.execute(text("ALTER TABLE investigations ADD COLUMN risk_score INTEGER"))


def _m3_enrichment(engine: Engine) -> None:
    Base.metadata.create_all(
        engine, tables=[t.__table__ for t in (ProviderCache, ProviderObservation, EnrichmentJob)]  # type: ignore[attr-defined]
    )


# Append new (version, name, function) entries; never edit an applied migration.
# Each migration must be idempotent: a fresh database already has later columns from the baseline.
MIGRATIONS: list[tuple[int, str, Callable[[Engine], None]]] = [
    (1, "baseline", _m1_baseline),
    (2, "risk_score", _m2_risk_score),
    (3, "enrichment", _m3_enrichment),
]


def init_db(engine: Engine) -> int:
    """Create/upgrade the schema. Returns the current schema version."""
    SchemaVersion.__table__.create(engine, checkfirst=True)  # type: ignore[attr-defined]
    with Session(engine) as s:
        applied = {v for (v,) in s.execute(select(SchemaVersion.version))}
    for version, name, fn in MIGRATIONS:
        if version in applied:
            continue
        fn(engine)
        with Session(engine) as s, s.begin():
            s.add(SchemaVersion(version=version, name=name))
    return max(v for v, _, _ in MIGRATIONS)


def make_session_factory(engine: Engine) -> sessionmaker[Session]:
    return sessionmaker(engine, expire_on_commit=False)
