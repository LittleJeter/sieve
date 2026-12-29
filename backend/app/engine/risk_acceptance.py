"""Risk acceptance governance: dual control, mandatory 1..180d expiry, and KEV+internet hard block."""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta

from app.database import FindingRecord, RiskExceptionRecord
from app.engine.sla import ensure_utc

MIN_EXCEPTION_DAYS = 1
MAX_EXCEPTION_DAYS = 180


class RiskAcceptanceError(ValueError):
    """Domain governance rejection for invalid or unsafe risk exceptions."""


def validate_exception_request(
    finding: FindingRecord,
    requester: str,
    justification: str,
    expires_in_days: int,
) -> None:
    if not requester or "@" not in requester and requester != "demo-console@localhost":
        raise RiskAcceptanceError("A valid requester identity is required.")
    if len(justification.strip()) < 15:
        raise RiskAcceptanceError("Justification must explain business rationale (at least 15 characters).")
    if expires_in_days < MIN_EXCEPTION_DAYS or expires_in_days > MAX_EXCEPTION_DAYS:
        raise RiskAcceptanceError(
            f"Risk acceptance expiry must be between {MIN_EXCEPTION_DAYS} and {MAX_EXCEPTION_DAYS} days."
        )
    if finding.in_kev and finding.effective_exposure == "internet_facing":
        raise RiskAcceptanceError(
            f"Policy hard-block: {finding.cve_id} is in CISA KEV on an internet-facing asset "
            f"({finding.asset_id}) and cannot be risk-accepted. Patch or deploy a verified compensating control."
        )


def create_risk_exception(
    finding: FindingRecord,
    requester: str,
    justification: str,
    compensating_note: str,
    expires_in_days: int,
    reference_time: datetime,
) -> RiskExceptionRecord:
    validate_exception_request(
        finding=finding,
        requester=requester,
        justification=justification,
        expires_in_days=expires_in_days,
    )
    ref = ensure_utc(reference_time)
    return RiskExceptionRecord(
        id=f"exc-{uuid.uuid4().hex[:12]}",
        finding_id=finding.id,
        dedupe_key=finding.dedupe_key,
        requester=requester.strip().lower(),
        justification=justification.strip(),
        compensating_note=compensating_note.strip(),
        expires_in_days=expires_in_days,
        requested_at=ref,
        expires_at=ref + timedelta(days=expires_in_days),
        status="pending",
    )


def approve_risk_exception(
    record: RiskExceptionRecord,
    approver_identity: str,
    reference_time: datetime,
) -> RiskExceptionRecord:
    """Enforce dual control using server-verified approver identity."""
    clean_approver = approver_identity.strip().lower()
    if not clean_approver:
        raise RiskAcceptanceError("Server-verified approver identity is required.")
    if clean_approver == record.requester.strip().lower():
        raise RiskAcceptanceError(
            f"Dual-control violation: requester ({record.requester}) cannot approve their own risk exception."
        )
    if record.status == "approved":
        return record
    ref = ensure_utc(reference_time)
    if ensure_utc(record.expires_at) <= ref:
        record.status = "expired"
        raise RiskAcceptanceError("Cannot approve an already-expired risk exception.")

    record.approver = clean_approver
    record.approved_at = ref
    record.status = "approved"
    return record


def is_exception_currently_active(record: RiskExceptionRecord, reference_time: datetime) -> bool:
    if record.status != "approved":
        return False
    return ensure_utc(record.expires_at) > ensure_utc(reference_time)
