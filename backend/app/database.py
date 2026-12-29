"""SQLAlchemy 2.0 persistence models and session management for Sieve."""

from __future__ import annotations

import os
from collections.abc import Generator
from datetime import UTC, datetime

from sqlalchemy import Boolean, DateTime, Float, Integer, String, Text, create_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, sessionmaker


def get_database_url() -> str:
    return os.getenv("SIEVE_DATABASE_URL", "sqlite:///./sieve.db")


def _build_engine():
    url = get_database_url()
    connect_args = {"check_same_thread": False} if url.startswith("sqlite") else {}
    return create_engine(url, connect_args=connect_args, future=True)


engine = _build_engine()
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


class Base(DeclarativeBase):
    pass


class ScanRunRecord(Base):
    __tablename__ = "scan_runs"

    slug: Mapped[str] = mapped_column(String(64), primary_key=True)
    title: Mapped[str] = mapped_column(String(160), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    reference_time: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    raw_findings_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    deduped_findings_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    previous_scan_slug: Mapped[str | None] = mapped_column(String(64), nullable=True)


class AssetRecord(Base):
    __tablename__ = "assets"

    asset_id: Mapped[str] = mapped_column(String(80), primary_key=True)
    hostname: Mapped[str] = mapped_column(String(160), nullable=False)
    asset_group: Mapped[str] = mapped_column(String(64), nullable=False)
    environment: Mapped[str] = mapped_column(String(32), nullable=False)
    exposure: Mapped[str] = mapped_column(String(32), nullable=False)
    business_criticality: Mapped[str] = mapped_column(String(32), nullable=False)
    data_classification: Mapped[str] = mapped_column(String(32), nullable=False)
    owner_team: Mapped[str] = mapped_column(String(80), nullable=False)
    runtime_packages_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    compensating_controls_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")


class FindingRecord(Base):
    __tablename__ = "findings"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    scan_slug: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    dedupe_key: Mapped[str] = mapped_column(String(255), index=True, nullable=False)
    asset_id: Mapped[str] = mapped_column(String(80), index=True, nullable=False)
    cve_id: Mapped[str] = mapped_column(String(40), index=True, nullable=False)
    title: Mapped[str] = mapped_column(String(240), nullable=False)
    package: Mapped[str] = mapped_column(String(140), nullable=False)
    installed_version: Mapped[str] = mapped_column(String(80), nullable=False)
    fixed_version: Mapped[str | None] = mapped_column(String(80), nullable=True)
    raw_sightings: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    reported_by_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    runtime_loaded: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)

    # Threat context
    cvss_score: Mapped[float] = mapped_column(Float, nullable=False, default=5.0)
    cvss_vector: Mapped[str] = mapped_column(String(140), nullable=False, default="")
    epss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    epss_percentile: Mapped[float | None] = mapped_column(Float, nullable=True)
    epss_status: Mapped[str] = mapped_column(String(32), nullable=False, default="scored")
    in_kev: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    kev_date_added: Mapped[str | None] = mapped_column(String(32), nullable=True)
    kev_due_date: Mapped[str | None] = mapped_column(String(32), nullable=True)
    kev_ransomware_use: Mapped[str | None] = mapped_column(String(32), nullable=True)

    # SSVC & Policy output
    effective_exposure: Mapped[str] = mapped_column(String(32), nullable=False)
    exposure_assumed: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    ssvc_tier: Mapped[str] = mapped_column(String(16), index=True, nullable=False)
    base_ssvc_tier: Mapped[str] = mapped_column(String(16), nullable=False)
    why_summary: Mapped[str] = mapped_column(Text, nullable=False)
    decision_path_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    matched_policies_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    compensating_control_cited: Mapped[str | None] = mapped_column(Text, nullable=True)
    fix_group_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    sla_due_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    sla_days: Mapped[int] = mapped_column(Integer, nullable=False)
    remediation_cli: Mapped[str] = mapped_column(Text, nullable=False, default="")


class FixGroupStateRecord(Base):
    __tablename__ = "fix_group_states"

    fix_group_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    ticket_created: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    ticket_key: Mapped[str | None] = mapped_column(String(48), nullable=True)
    assigned_owner: Mapped[str | None] = mapped_column(String(80), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=lambda: datetime.now(UTC)
    )


class RiskExceptionRecord(Base):
    __tablename__ = "risk_exceptions"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    finding_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    dedupe_key: Mapped[str] = mapped_column(String(255), index=True, nullable=False)
    requester: Mapped[str] = mapped_column(String(120), nullable=False)
    justification: Mapped[str] = mapped_column(Text, nullable=False)
    compensating_note: Mapped[str] = mapped_column(Text, nullable=False, default="")
    expires_in_days: Mapped[int] = mapped_column(Integer, nullable=False)
    requested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="pending")
    approver: Mapped[str | None] = mapped_column(String(120), nullable=True)
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class PolicyStateRecord(Base):
    __tablename__ = "policy_states"

    policy_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)


def init_db() -> None:
    Base.metadata.create_all(bind=engine)


def get_db() -> Generator[Session, None, None]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
