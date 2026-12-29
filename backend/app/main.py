"""FastAPI application entrypoint for Sieve — Vulnerability & CISA KEV Exposure Console."""

from __future__ import annotations

import json
import os
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated, Any

from fastapi import Depends, FastAPI, File, Form, HTTPException, Query, Response, UploadFile
from fastapi.responses import FileResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.database import (
    AssetRecord,
    FindingRecord,
    RiskExceptionRecord,
    SessionLocal,
    get_db,
    init_db,
)
from app.engine.fix_groups import build_fix_groups
from app.engine.risk_acceptance import RiskAcceptanceError, is_exception_currently_active
from app.engine.sla import ensure_utc
from app.exporters import (
    render_cyclonedx_vex_json,
    render_jira_remediation_csv,
    render_json_report,
    render_markdown_executive_summary,
)
from app.scenarios import seed_all_scenarios
from app.security import (
    AppSecHardeningMiddleware,
    AuthenticatedCaller,
    is_production,
    load_api_key_registry,
    max_upload_bytes,
    read_upload_bounded,
    require_role,
)
from app.service import (
    _get_active_scan,
    _load_asset_map,
    _serialize_finding_row,
    _strip_internal_dts,
    activate_scan,
    add_asset_compensating_control,
    approve_exception_by_id,
    get_console_view,
    get_drift_comparison,
    get_finding_detail,
    ingest_custom_scan,
    list_assets_inventory,
    list_policies_with_state,
    remove_asset_compensating_control,
    revoke_exception_by_id,
    submit_exception,
    toggle_policy_state,
    update_asset_exposure_posture,
    update_fix_group_ticket,
)

DbSession = Annotated[Session, Depends(get_db)]
AnalystCaller = Annotated[AuthenticatedCaller, Depends(require_role("analyst", "approver", "admin"))]
ApproverCaller = Annotated[AuthenticatedCaller, Depends(require_role("approver", "admin"))]
AdminCaller = Annotated[AuthenticatedCaller, Depends(require_role("admin"))]


class IngestPasteRequest(BaseModel):
    raw_text: str = Field(..., min_length=10, max_length=1_500_000)
    scanner_format: str = Field(default="auto", pattern=r"^(auto|trivy|grype|nessus|nessus_csv|csv)$")
    scan_title: str = Field(default="Uploaded Triage Scan", min_length=3, max_length=120)
    default_asset_id: str = Field(default="uploaded-host-01", min_length=2, max_length=80)


class FixGroupPatchRequest(BaseModel):
    ticket_created: bool = True
    ticket_key: str | None = Field(default=None, max_length=40, pattern=r"^[A-Za-z0-9._-]*$")
    assigned_owner: str | None = Field(default=None, max_length=80)


class ExceptionCreateRequest(BaseModel):
    finding_id: str = Field(..., min_length=4, max_length=64)
    justification: str = Field(..., min_length=15, max_length=1000)
    compensating_note: str = Field(default="", max_length=600)
    expires_in_days: int = Field(..., ge=1, le=180)
    # Any client-supplied requester field is ignored in favor of server-bound caller.identity
    requester: str | None = Field(default=None, max_length=120)


class ExceptionApproveRequest(BaseModel):
    # Ignored for authorization: server always binds approver to caller.identity
    approver: str | None = Field(default=None, max_length=120)


class PolicyToggleRequest(BaseModel):
    enabled: bool


class AssetExposurePatchRequest(BaseModel):
    exposure: str = Field(..., pattern=r"^(internet_facing|internal|unknown)$")


class AssetControlCreateRequest(BaseModel):
    control_type: str = Field(
        default="waf_virtual_patch",
        pattern=r"^(waf_virtual_patch|network_segmentation|feature_disabled)$",
    )
    rule_id: str = Field(..., min_length=3, max_length=40, pattern=r"^[A-Za-z0-9._-]+$")
    description: str = Field(..., min_length=8, max_length=300)
    covered_cves: list[str] = Field(default_factory=list, max_length=20)


def create_app() -> FastAPI:
    prod = is_production()
    if prod:
        load_api_key_registry()

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncGenerator[None, None]:
        init_db()
        with SessionLocal() as db:
            seed_all_scenarios(db, force_reset=False)
        yield

    application = FastAPI(
        title="Sieve — Vulnerability & CISA KEV Exposure Console",
        version="1.0.0",
        lifespan=lifespan,
        docs_url=None if prod else "/docs",
        redoc_url=None if prod else "/redoc",
        openapi_url=None if prod else "/openapi.json",
    )
    application.add_middleware(AppSecHardeningMiddleware)

    @application.get("/api/v1/health")
    def healthcheck(db: DbSession) -> dict[str, Any]:
        asset_count = db.query(AssetRecord).count()
        return {
            "status": "ok",
            "service": "sieve",
            "environment": os.getenv("SIEVE_ENV", "development"),
            "assets_tracked": asset_count,
        }

    @application.get("/api/v1/console")
    def read_console(
        db: DbSession,
        stage: str = Query(default="all", max_length=24),
        asset_group: str = Query(default="all", max_length=64),
        search: str = Query(default="", max_length=120),
        owner_team: str = Query(default="all", max_length=80),
    ) -> dict[str, Any]:
        return get_console_view(
            db, stage=stage, asset_group=asset_group, search=search, owner_team=owner_team
        )

    @application.post("/api/v1/scans/{slug}/activate")
    def post_activate_scan(slug: str, db: DbSession, _caller: AnalystCaller) -> dict[str, Any]:
        try:
            return activate_scan(db, slug)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @application.post("/api/v1/reset")
    def post_reset_demo(db: DbSession, _caller: AdminCaller) -> dict[str, Any]:
        seed_all_scenarios(db, force_reset=True)
        return get_console_view(db)

    @application.post("/api/v1/ingest")
    def post_ingest_paste(
        payload: IngestPasteRequest,
        db: DbSession,
        _caller: AnalystCaller,
    ) -> dict[str, Any]:
        if len(payload.raw_text.encode("utf-8")) > max_upload_bytes():
            raise HTTPException(status_code=413, detail="Payload exceeds maximum upload limit.")
        try:
            return ingest_custom_scan(
                db=db,
                raw_text=payload.raw_text,
                scanner_format=payload.scanner_format,
                scan_title=payload.scan_title,
                default_asset_id=payload.default_asset_id,
            )
        except (ValueError, json.JSONDecodeError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @application.post("/api/v1/ingest/upload")
    async def post_ingest_upload(
        db: DbSession,
        _caller: AnalystCaller,
        file: Annotated[UploadFile, File(...)],
        scanner_format: Annotated[str, Form()] = "auto",
        scan_title: Annotated[str, Form()] = "Uploaded Scanner File",
        default_asset_id: Annotated[str, Form()] = "uploaded-host-01",
    ) -> dict[str, Any]:
        if len(scan_title) > 120 or len(default_asset_id) > 80:
            raise HTTPException(status_code=422, detail="Metadata field length out of bounds.")
        raw_bytes = await read_upload_bounded(file)
        try:
            raw_text = raw_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise HTTPException(status_code=400, detail="Scanner report must be valid UTF-8 text.") from exc
        try:
            return ingest_custom_scan(
                db=db,
                raw_text=raw_text,
                scanner_format=scanner_format,
                scan_title=scan_title,
                default_asset_id=default_asset_id,
            )
        except (ValueError, json.JSONDecodeError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @application.get("/api/v1/findings/{finding_id}")
    def read_finding(finding_id: str, db: DbSession) -> dict[str, Any]:
        detail = get_finding_detail(db, finding_id)
        if not detail:
            raise HTTPException(status_code=404, detail="Finding not found.")
        return detail

    @application.get("/api/v1/fix-groups")
    def read_fix_groups(
        db: DbSession,
        stage: str = Query(default="all", max_length=24),
        asset_group: str = Query(default="all", max_length=64),
    ) -> dict[str, Any]:
        console = get_console_view(db, stage=stage, asset_group=asset_group)
        groups: list[dict[str, Any]] = []
        for col in ("Act", "Attend", "Track*", "Accepted"):
            groups.extend(console["kanban"].get(col, []))
        return {"count": len(groups), "fix_groups": groups}

    @application.patch("/api/v1/fix-groups/{fix_group_id}")
    def patch_fix_group(
        fix_group_id: str,
        payload: FixGroupPatchRequest,
        db: DbSession,
        _caller: AnalystCaller,
    ) -> dict[str, Any]:
        return update_fix_group_ticket(
            db=db,
            fix_group_id=fix_group_id,
            ticket_created=payload.ticket_created,
            ticket_key=payload.ticket_key,
            assigned_owner=payload.assigned_owner,
        )

    @application.post("/api/v1/exceptions", status_code=201)
    def post_create_exception(
        payload: ExceptionCreateRequest,
        db: DbSession,
        caller: AnalystCaller,
    ) -> dict[str, Any]:
        try:
            return submit_exception(
                db=db,
                finding_id=payload.finding_id,
                requester_identity=caller.identity,
                justification=payload.justification,
                compensating_note=payload.compensating_note,
                expires_in_days=payload.expires_in_days,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except RiskAcceptanceError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @application.post("/api/v1/exceptions/{exception_id}/approve")
    def post_approve_exception(
        exception_id: str,
        db: DbSession,
        caller: ApproverCaller,
        _payload: ExceptionApproveRequest | None = None,
    ) -> dict[str, Any]:
        try:
            return approve_exception_by_id(
                db=db,
                exception_id=exception_id,
                approver_identity=caller.identity,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except RiskAcceptanceError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @application.delete("/api/v1/exceptions/{exception_id}")
    def delete_exception(
        exception_id: str,
        db: DbSession,
        _caller: ApproverCaller,
    ) -> dict[str, Any]:
        try:
            return revoke_exception_by_id(db, exception_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @application.get("/api/v1/drift")
    def read_drift(
        db: DbSession,
        from_scan: str = Query(default="quarter_close_scan", alias="from", max_length=64),
        to_scan: str = Query(default="after_patch_tuesday", alias="to", max_length=64),
    ) -> dict[str, Any]:
        try:
            return get_drift_comparison(db, from_slug=from_scan, to_slug=to_scan)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @application.get("/api/v1/policies")
    def read_policies(db: DbSession) -> dict[str, Any]:
        policies = list_policies_with_state(db)
        return {"count": len(policies), "policies": policies}

    @application.patch("/api/v1/policies/{policy_id}/toggle")
    def patch_policy_toggle(
        policy_id: str,
        payload: PolicyToggleRequest,
        db: DbSession,
        _caller: AdminCaller,
    ) -> dict[str, Any]:
        try:
            return toggle_policy_state(db, policy_id=policy_id, enabled=payload.enabled)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @application.get("/api/v1/assets")
    def read_assets(db: DbSession) -> dict[str, Any]:
        assets = list_assets_inventory(db)
        return {"count": len(assets), "assets": assets}

    @application.patch("/api/v1/assets/{asset_id}/exposure")
    def patch_asset_exposure(
        asset_id: str,
        payload: AssetExposurePatchRequest,
        db: DbSession,
        _caller: AnalystCaller,
    ) -> dict[str, Any]:
        try:
            return update_asset_exposure_posture(db, asset_id=asset_id, exposure=payload.exposure)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @application.post("/api/v1/assets/{asset_id}/controls", status_code=201)
    def post_asset_control(
        asset_id: str,
        payload: AssetControlCreateRequest,
        db: DbSession,
        _caller: AnalystCaller,
    ) -> dict[str, Any]:
        for cve in payload.covered_cves:
            if not cve.strip().upper().startswith("CVE-"):
                raise HTTPException(status_code=422, detail=f"Invalid CVE identifier: {cve!r}")
        try:
            return add_asset_compensating_control(
                db=db,
                asset_id=asset_id,
                control_type=payload.control_type,
                rule_id=payload.rule_id,
                description=payload.description,
                covered_cves=payload.covered_cves,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @application.delete("/api/v1/assets/{asset_id}/controls/{rule_id}")
    def delete_asset_control(
        asset_id: str,
        rule_id: str,
        db: DbSession,
        _caller: AnalystCaller,
    ) -> dict[str, Any]:
        try:
            return remove_asset_compensating_control(db, asset_id=asset_id, rule_id=rule_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @application.get("/api/v1/export")
    def export_report(
        db: DbSession,
        fmt: str = Query(
            default="markdown",
            alias="format",
            pattern=r"^(markdown|jira_csv|json|cyclonedx_vex)$",
        ),
        stage: str = Query(default="all", max_length=24),
        asset_group: str = Query(default="all", max_length=64),
        owner_team: str = Query(default="all", max_length=80),
    ) -> Response:
        console = get_console_view(
            db, stage=stage, asset_group=asset_group, owner_team=owner_team
        )
        if fmt == "markdown":
            md = render_markdown_executive_summary(console)
            return PlainTextResponse(
                content=md,
                media_type="text/markdown; charset=utf-8",
                headers={"Content-Disposition": 'attachment; filename="sieve-executive-summary.md"'},
            )
        if fmt == "jira_csv":
            all_cards: list[dict[str, Any]] = []
            for col in ("Act", "Attend", "Track*", "Accepted"):
                all_cards.extend(console["kanban"].get(col, []))
            csv_body = render_jira_remediation_csv(all_cards)
            return PlainTextResponse(
                content=csv_body,
                media_type="text/csv; charset=utf-8",
                headers={"Content-Disposition": 'attachment; filename="sieve-remediation-tickets.csv"'},
            )

        active_scan = _get_active_scan(db)
        ref_time = ensure_utc(active_scan.reference_time)
        assets = _load_asset_map(db)
        active_exc = {
            e.dedupe_key: e
            for e in db.query(RiskExceptionRecord).all()
            if is_exception_currently_active(e, ref_time)
        }
        rows = db.query(FindingRecord).filter(FindingRecord.scan_slug == active_scan.slug).all()
        findings = [
            _strip_internal_dts(
                _serialize_finding_row(r, assets.get(r.asset_id), ref_time, active_exc, {})
            )
            for r in rows
        ]
        _ = build_fix_groups
        if fmt == "cyclonedx_vex":
            return Response(
                content=render_cyclonedx_vex_json(console, findings),
                media_type="application/vnd.cyclonedx+json",
                headers={"Content-Disposition": 'attachment; filename="sieve-cyclonedx-vex.json"'},
            )
        return Response(
            content=render_json_report(console, findings),
            media_type="application/json",
            headers={"Content-Disposition": 'attachment; filename="sieve-findings-report.json"'},
        )

    frontend_dist = Path(__file__).resolve().parents[2] / "frontend" / "dist"
    if frontend_dist.exists():
        resolved_dist = frontend_dist.resolve()
        assets_dir = resolved_dist / "assets"
        if assets_dir.exists():
            application.mount("/assets", StaticFiles(directory=assets_dir), name="assets")

        reserved_prefixes = ("api/", "docs", "redoc", "openapi.json")

        @application.get("/{full_path:path}", include_in_schema=False)
        def serve_spa(full_path: str) -> FileResponse:
            # Never let the SPA fallback answer 200 for API or schema paths
            if full_path == "api" or full_path.startswith(reserved_prefixes):
                raise HTTPException(status_code=404, detail="Not found")
            if full_path:
                candidate = (resolved_dist / full_path).resolve()
                if (
                    candidate.is_relative_to(resolved_dist)
                    and candidate.is_file()
                    and not any(p.startswith(".") for p in candidate.relative_to(resolved_dist).parts)
                ):
                    return FileResponse(candidate)
            return FileResponse(resolved_dist / "index.html")

    return application


app = create_app()
