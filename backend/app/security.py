"""AppSec hardening controls: constant-time API-key RBAC, upload caps, rate limits, and CSP."""

from __future__ import annotations

import json
import os
import secrets
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from urllib.parse import unquote

from fastapi import Header, HTTPException, Request, UploadFile
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse, Response

ROLE_HIERARCHY: dict[str, set[str]] = {
    "viewer": {"viewer"},
    "analyst": {"viewer", "analyst"},
    "approver": {"viewer", "analyst", "approver"},
    "admin": {"viewer", "analyst", "approver", "admin"},
}

DEFAULT_DEV_KEYS: dict[str, tuple[str, str]] = {
    "sieve-dev-viewer-key": ("viewer@acme-fin.io", "viewer"),
    "sieve-dev-analyst-key": ("maya.patel@acme-fin.io", "analyst"),
    "sieve-dev-approver-key": ("derek.lin@acme-fin.io", "approver"),
    "sieve-dev-admin-key": ("secops-admin@acme-fin.io", "admin"),
}

BLOCKED_PATH_PREFIXES = (
    "/.env",
    "/.git",
    "/.aws",
    "/.ssh",
    "/.docker",
    "/.vscode",
    "/wp-admin",
    "/phpmyadmin",
)


@dataclass(frozen=True)
class AuthenticatedCaller:
    identity: str
    role: str


def is_production() -> bool:
    return os.getenv("SIEVE_ENV", "development").strip().lower() == "production"


def max_upload_bytes() -> int:
    return int(os.getenv("SIEVE_MAX_UPLOAD_BYTES", str(2 * 1024 * 1024)))


def load_api_key_registry() -> dict[str, AuthenticatedCaller]:
    raw_json = os.getenv("SIEVE_API_KEYS_JSON", "").strip()
    if is_production() and not raw_json:
        raise RuntimeError(
            "SIEVE_API_KEYS_JSON must be explicitly configured when SIEVE_ENV=production."
        )
    if raw_json:
        parsed = json.loads(raw_json)
        registry: dict[str, AuthenticatedCaller] = {}
        for api_key, meta in parsed.items():
            role = str(meta.get("role", "viewer")).lower()
            if role not in ROLE_HIERARCHY:
                raise RuntimeError(f"Invalid role {role!r} in SIEVE_API_KEYS_JSON.")
            registry[str(api_key)] = AuthenticatedCaller(
                identity=str(meta["identity"]).strip().lower(),
                role=role,
            )
        return registry

    return {
        k: AuthenticatedCaller(identity=ident, role=role)
        for k, (ident, role) in DEFAULT_DEV_KEYS.items()
    }


def _is_local_demo_bypass_allowed(request: Request) -> bool:
    if is_production():
        return False
    if os.getenv("SIEVE_REQUIRE_AUTH", "false").strip().lower() in ("1", "true", "yes"):
        return False
    host = (request.client.host if request.client else "") or ""
    return host in ("127.0.0.1", "::1", "localhost", "testclient")


def require_role(*allowed_roles: str):
    allowed = set(allowed_roles)

    def _dependency(
        request: Request,
        x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    ) -> AuthenticatedCaller:
        registry = load_api_key_registry()
        if x_api_key is not None:
            matched_caller: AuthenticatedCaller | None = None
            for expected_key, caller in registry.items():
                if secrets.compare_digest(x_api_key, expected_key):
                    matched_caller = caller
            if matched_caller is None:
                raise HTTPException(status_code=401, detail="Invalid X-API-Key credential.")
            effective_roles = ROLE_HIERARCHY.get(matched_caller.role, set())
            if not (effective_roles & allowed):
                raise HTTPException(
                    status_code=403,
                    detail=f"Role '{matched_caller.role}' is not authorized for this action.",
                )
            return matched_caller

        if _is_local_demo_bypass_allowed(request):
            return AuthenticatedCaller(identity="demo-console@localhost", role="admin")

        raise HTTPException(status_code=401, detail="Missing X-API-Key authentication header.")

    return _dependency


async def read_upload_bounded(upload: UploadFile, limit_bytes: int | None = None) -> bytes:
    cap = limit_bytes if limit_bytes is not None else max_upload_bytes()
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = await upload.read(65536)
        if not chunk:
            break
        total += len(chunk)
        if total > cap:
            raise HTTPException(
                status_code=413,
                detail=f"Uploaded file exceeds maximum allowed size of {cap} bytes.",
            )
        chunks.append(chunk)
    return b"".join(chunks)


class SlidingWindowRateLimiter:
    def __init__(self) -> None:
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    def reset(self) -> None:
        self._hits.clear()

    def allow(self, client_key: str, max_requests: int, window_seconds: float = 60.0) -> tuple[bool, int]:
        now = time.monotonic()
        q = self._hits[client_key]
        cutoff = now - window_seconds
        while q and q[0] <= cutoff:
            q.popleft()
        if len(q) >= max_requests:
            retry_after = max(1, int(window_seconds - (now - q[0])) + 1)
            return False, retry_after
        q.append(now)
        return True, 0


rate_limiter = SlidingWindowRateLimiter()


def _apply_security_headers(response: Response) -> Response:
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "font-src 'self' data:; "
        "connect-src 'self'; "
        "frame-ancestors 'none'; "
        "base-uri 'self'; "
        "form-action 'self'"
    )
    return response


class AppSecHardeningMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next) -> Response:
        raw_path = request.scope.get("raw_path", b"").decode("latin-1", errors="ignore")
        decoded_path = unquote(request.url.path)
        lowered = decoded_path.lower()
        raw_lower = unquote(raw_path).lower()

        if (
            ".." in decoded_path
            or ".." in raw_lower
            or any(lowered == p or lowered.startswith(f"{p}/") or lowered.startswith(f"{p}.") for p in BLOCKED_PATH_PREFIXES)
            or any(seg.startswith(".") and seg != ".well-known" for seg in lowered.split("/") if seg)
        ):
            return _apply_security_headers(JSONResponse(status_code=404, content={"detail": "Not found"}))

        content_length = request.headers.get("content-length")
        if content_length and content_length.isdigit() and int(content_length) > max_upload_bytes():
            return _apply_security_headers(
                JSONResponse(
                    status_code=413,
                    content={"detail": f"Request payload exceeds {max_upload_bytes()} byte limit."},
                )
            )

        if request.method in ("POST", "PUT", "PATCH", "DELETE"):
            limit = int(os.getenv("SIEVE_WRITE_RATE_LIMIT_PER_MIN", "90"))
            client_ip = (request.client.host if request.client else None) or "unknown"
            allowed, retry_after = rate_limiter.allow(f"{client_ip}:write", max_requests=limit)
            if not allowed:
                resp = JSONResponse(
                    status_code=429,
                    content={"detail": "Rate limit exceeded for write/ingestion endpoints."},
                    headers={"Retry-After": str(retry_after)},
                )
                return _apply_security_headers(resp)

        response = await call_next(request)
        return _apply_security_headers(response)
