"""FastAPI application factory for PolicyShield HTTP server."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import os
import time
import uuid
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import logging

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse
from starlette.middleware.cors import CORSMiddleware
from starlette.responses import JSONResponse

from policyshield import __version__
from policyshield.server.metrics import MetricsCollector

from policyshield.server.models import (
    ApprovalStatusRequest,
    ApprovalStatusResponse,
    CheckRequest,
    CheckResponse,
    ClearTaintRequest,
    ClearTaintResponse,
    CompileRequest,
    CompileResponse,
    CompileAndApplyResponse,
    ConstraintsResponse,
    HealthResponse,
    KillSwitchResponse,
    PendingApprovalItem,
    PendingApprovalsResponse,
    PostCheckRequest,
    PostCheckResponse,
    ReloadResponse,
    RespondApprovalRequest,
    RespondApprovalResponse,
    ResumeResponse,
    StatusResponse,
)
from policyshield.shield.async_engine import AsyncShieldEngine
from policyshield.trace.recorder import TraceRecorder


def _rules_hash(engine: AsyncShieldEngine) -> str:
    """Compute a stable hash of the current ruleset for change detection."""
    ruleset = engine.rules
    parts = [f"{ruleset.shield_name}:{ruleset.version}:{len(ruleset.rules)}"]
    for r in ruleset.rules:
        parts.append(f"|{r.id}:{r.then.value}:{r.severity}:{r.enabled}:{r.priority}:{r.when}")
    parts.append(f"|dv:{ruleset.default_verdict.value}")
    for orule in getattr(ruleset, "output_rules", None) or []:
        parts.append(f"|o:{getattr(orule, 'id', '')}")
    for hp in getattr(ruleset, "honeypots", None) or []:
        parts.append(f"|h:{getattr(hp, 'id', '')}")
    return hashlib.sha256("".join(parts).encode()).hexdigest()[:16]


def _get_api_token() -> str | None:
    """Read API token from environment. Returns None if not configured. Rejects empty string."""
    val = os.environ.get("POLICYSHIELD_API_TOKEN")
    if val == "":
        logging.getLogger("policyshield.server").warning(
            "POLICYSHIELD_API_TOKEN is set to empty string — this is misconfiguration; treating as unset"
        )
        return None
    return val or None


# Token cache with 5-second TTL so token rotation takes effect without restart
_TOKEN_CACHE_TTL = 5.0
_token_cache_ts: float = 0.0
_CACHED_API_TOKEN: str | None = None
_CACHED_ADMIN_TOKEN: str | None = None


def _get_cached_tokens() -> tuple[str | None, str | None]:
    """Return (api_token, admin_token) re-read from env at most every 5 seconds."""
    global _CACHED_API_TOKEN, _CACHED_ADMIN_TOKEN, _token_cache_ts
    now = time.monotonic()
    if now - _token_cache_ts >= _TOKEN_CACHE_TTL:
        _CACHED_API_TOKEN = _get_api_token()
        raw_admin = os.environ.get("POLICYSHIELD_ADMIN_TOKEN")
        _CACHED_ADMIN_TOKEN = None if raw_admin == "" else (raw_admin or None)
        _token_cache_ts = now
    return _CACHED_API_TOKEN, _CACHED_ADMIN_TOKEN


def _require_token(request: Request, required: str | None) -> None:
    if required is None:
        return  # No auth configured
    auth_header = request.headers.get("Authorization", "")
    if not auth_header.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing Bearer token")
    if not hmac.compare_digest(auth_header[7:].encode("utf-8"), required.encode("utf-8")):
        raise HTTPException(status_code=403, detail="Invalid token")


async def verify_token(request: Request) -> None:
    """Authenticate tool checks using the runtime token or the sole configured token."""
    api_token, admin_token = _get_cached_tokens()
    _require_token(request, api_token or admin_token)


async def verify_admin_token(request: Request) -> None:
    """Authenticate policy changes and human approval using the operator token."""
    api_token, admin_token = _get_cached_tokens()
    _require_token(request, admin_token or api_token)


def create_app(
    engine: AsyncShieldEngine,
    enable_watcher: bool = False,
    *,
    audit_recorder: TraceRecorder | None = None,
) -> FastAPI:
    """Create a FastAPI application wired to the given AsyncShieldEngine.

    Args:
        engine: A configured AsyncShieldEngine instance.
        enable_watcher: If True, start/stop rule file watcher with the app lifecycle.
        audit_recorder: Optional recorder for correlated HTTP lifecycle events.

    Returns:
        A FastAPI app with /check, /post-check, /health, /constraints, /reload endpoints.
    """

    _shutting_down = asyncio.Event()

    async def _startup_self_test() -> None:
        """Run a quick self-test to verify engine is operational."""
        try:
            result = await engine.check("__self_test__", {})
            # Issue #218: Log verdict level — BLOCK from wildcard rules is still a valid engine
            if result.verdict.value == "BLOCK":
                _logger.warning("Self-test returned BLOCK (likely wildcard rule) — engine is operational")
            else:
                _logger.info("Startup self-test passed: verdict=%s", result.verdict.value)
        except Exception as e:
            _logger.critical("Startup self-test FAILED: %s", e)
            raise RuntimeError(f"Engine self-test failed: {e}") from e

    _logger = logging.getLogger("policyshield.server")

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        """Manage engine lifecycle: self-test on startup, drain on shutdown."""
        if enable_watcher:
            engine.start_watching()
        await _startup_self_test()
        yield
        # Graceful shutdown
        _shutting_down.set()
        _logger.info("Shutting down — draining in-flight requests...")
        await asyncio.sleep(1)  # Brief drain window
        if engine._tracer:
            engine._tracer.flush()
        if audit_recorder:
            audit_recorder.flush()
        if (
            hasattr(engine, "_approval_backend")
            and engine._approval_backend
            and hasattr(engine._approval_backend, "stop")
        ):
            engine._approval_backend.stop()
        if enable_watcher:
            engine.stop_watching()
        # Issue #216: Close LLM Guard HTTP client to prevent connection leaks
        if hasattr(engine, "_llm_guard") and engine._llm_guard:
            try:
                await engine._llm_guard.close()
            except Exception:
                pass
        _logger.info("PolicyShield server stopped")

    app = FastAPI(
        title="PolicyShield",
        version=__version__,
        description="Declarative firewall for AI agent tool calls",
        lifespan=lifespan,
        openapi_tags=[
            {"name": "check", "description": "Tool call validation endpoints"},
            {
                "name": "admin",
                "description": "Kill switch, reload, approval management",
            },
            {
                "name": "observability",
                "description": "Health, metrics, readiness probes",
            },
        ],
    )

    # CORS middleware (env config, disabled by default)
    cors_origins = os.environ.get("POLICYSHIELD_CORS_ORIGINS", "").split(",")
    cors_origins = [o.strip() for o in cors_origins if o.strip()]
    _wildcard_origins = [o for o in cors_origins if o == "*"]
    if _wildcard_origins:
        _logger.warning(
            "POLICYSHIELD_CORS_ORIGINS contains '*' — wildcard CORS is not allowed; ignoring wildcard entries"
        )
        cors_origins = [o for o in cors_origins if o != "*"]
    if cors_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=cors_origins,
            allow_methods=["GET", "POST"],
            allow_headers=["Authorization", "Content-Type"],
            allow_credentials=False,
            max_age=3600,
        )

    # ── Middleware: Reject new requests during shutdown (331) ──
    _shutdown_allowed_paths = {"/api/v1/health", "/healthz", "/readyz", "/metrics"}

    @app.middleware("http")
    async def reject_during_shutdown(request: Request, call_next):
        if _shutting_down.is_set() and request.url.path not in _shutdown_allowed_paths:
            return JSONResponse(
                status_code=503,
                content={"error": "shutting_down", "verdict": "BLOCK"},
            )
        return await call_next(request)

    # Only validate Content-Type on endpoints that strictly expect JSON bodies
    _json_only_paths = {
        "/api/v1/check",
        "/api/v1/post-check",
        "/api/v1/check-approval",
        "/api/v1/clear-taint",
        "/api/v1/respond-approval",
        "/api/v1/compile",  # Issue #174
        "/api/v1/compile-and-apply",  # Issue #174
    }

    @app.middleware("http")
    async def content_type_check(request: Request, call_next):
        if request.method in ("POST", "PUT", "PATCH"):
            if request.url.path in _json_only_paths:
                ct = request.headers.get("content-type", "")
                if not ct or "application/json" not in ct:  # Issue #165: reject missing CT too
                    return JSONResponse(
                        status_code=415,
                        content={
                            "error": "unsupported_media_type",
                            "expected": "application/json",
                        },
                    )
        return await call_next(request)

    # ── Middleware: Payload size limit (305) ──
    _max_request_size = int(os.environ.get("POLICYSHIELD_MAX_REQUEST_SIZE", 1_048_576))

    @app.middleware("http")
    async def payload_size_limit(request: Request, call_next):
        if request.method in ("POST", "PUT", "PATCH"):
            accumulated = 0
            chunks: list[bytes] = []
            async for chunk in request.stream():
                accumulated += len(chunk)
                if accumulated > _max_request_size:
                    return JSONResponse(
                        status_code=413,
                        content={
                            "error": "payload_too_large",
                            "message": f"Request body exceeds {_max_request_size} bytes",
                            "max_bytes": _max_request_size,
                        },
                    )
                chunks.append(chunk)
            # Re-inject the fully-read body so downstream handlers can read it
            body = b"".join(chunks)
            request._body = body  # type: ignore[attr-defined]

            async def _receive():
                return {"type": "http.request", "body": body, "more_body": False}

            request._receive = _receive  # type: ignore[attr-defined]
        return await call_next(request)

    # ── Middleware: Backpressure (307) ──
    _max_concurrent = int(os.environ.get("POLICYSHIELD_MAX_CONCURRENT_CHECKS", 100))
    _semaphore = asyncio.Semaphore(_max_concurrent)

    @app.middleware("http")
    async def backpressure_middleware(request: Request, call_next):
        if request.url.path in (
            "/api/v1/check",
            "/api/v1/post-check",
            "/api/v1/check-approval",
            "/api/v1/compile-and-apply",
        ):  # Issue #175
            try:
                # Atomic try-acquire with tiny timeout (no TOCTOU race)
                await asyncio.wait_for(_semaphore.acquire(), timeout=0.01)
            except asyncio.TimeoutError:
                return JSONResponse(
                    status_code=503,
                    content={
                        "verdict": "BLOCK",
                        "error": "server_overloaded",
                        "message": "Too many concurrent requests",
                    },
                )
            try:
                return await call_next(request)
            finally:
                _semaphore.release()
        return await call_next(request)

    # ── Middleware: Request timeout (308) ──
    _request_timeout = float(os.environ.get("POLICYSHIELD_REQUEST_TIMEOUT", 30))

    @app.middleware("http")
    async def timeout_middleware(request: Request, call_next):
        # NOTE: asyncio.wait_for wraps the initial response construction only.
        # For streaming responses, the timeout does NOT cover the body streaming
        # phase. Use per-endpoint timeouts for streaming endpoints.
        if request.url.path.startswith("/api/"):
            try:
                return await asyncio.wait_for(call_next(request), timeout=_request_timeout)
            except asyncio.TimeoutError:
                _logger.error(
                    "Request timeout (%.1fs) for %s",
                    _request_timeout,
                    request.url.path,
                )
                return JSONResponse(
                    status_code=504,
                    content={
                        "verdict": "BLOCK",
                        "error": "request_timeout",
                        "message": f"Request exceeded {_request_timeout}s",
                    },
                )
        return await call_next(request)

    # ── Middleware: Admin rate limiting (326) ──
    from policyshield.server.rate_limiter import InMemoryRateLimiter as _AdminRL

    _admin_limiter = _AdminRL(max_requests=10, window_seconds=60)
    _trusted_proxies: set[str] = {
        h.strip() for h in os.environ.get("POLICYSHIELD_TRUSTED_PROXIES", "").split(",") if h.strip()
    }

    @app.middleware("http")
    async def rate_limit_admin(request: Request, call_next):
        admin_paths = ("/api/v1/reload", "/api/v1/kill")
        if any(request.url.path.startswith(p) for p in admin_paths):
            direct_ip = request.client.host if request.client else "unknown"
            if _trusted_proxies and direct_ip in _trusted_proxies:
                xff = request.headers.get("x-forwarded-for", "").split(",")[0].strip()
                client_ip = xff if xff else direct_ip
            else:
                client_ip = direct_ip
            if not request.client:
                _logger.warning("Admin rate-limit: request.client is None (proxy misconfiguration?)")
            if not _admin_limiter.is_allowed(client_ip):
                return JSONResponse(
                    status_code=429,
                    content={"error": "rate_limited", "message": "Too many requests"},
                )
        return await call_next(request)

    # ── Middleware: API rate limiting (406) ──
    from policyshield.server.rate_limiter import APIRateLimiter as _APIRL

    _api_rate_limit = int(os.environ.get("POLICYSHIELD_API_RATE_LIMIT", "100"))
    _api_rate_window = float(os.environ.get("POLICYSHIELD_API_RATE_WINDOW", "60"))
    _api_limiter = _APIRL(max_requests=_api_rate_limit, window_seconds=_api_rate_window)

    @app.middleware("http")
    async def api_rate_limit(request: Request, call_next):
        check_paths = ("/api/v1/check", "/api/v1/post-check")
        if request.url.path in check_paths:
            client_key = request.client.host if request.client else "unknown"
            if not request.client:
                _logger.warning("API rate-limit: request.client is None (proxy misconfiguration?)")
            # Use hash of API token as key if available (prevents prefix-rotation bypass)
            auth = request.headers.get("Authorization", "")
            if auth.startswith("Bearer ") and len(auth) > 7:
                client_key = f"token:{hashlib.sha256(auth[7:].encode()).hexdigest()[:16]}"
            if not _api_limiter.is_allowed(client_key):
                return JSONResponse(
                    status_code=429,
                    content={
                        "verdict": "BLOCK",
                        "error": "rate_limited",
                        "message": f"Rate limit exceeded ({_api_rate_limit}/{_api_rate_window}s)",
                    },
                    headers={"Retry-After": str(int(_api_rate_window))},
                )
        return await call_next(request)

    # ── Debug mode (323) ──
    _debug = os.environ.get("POLICYSHIELD_DEBUG", "").lower() in ("1", "true", "yes")

    @app.exception_handler(Exception)
    async def shield_error_handler(request: Request, exc: Exception):
        """Return machine-readable verdict even on internal errors."""
        _logger.error("Unhandled exception in %s: %s", request.url.path, exc, exc_info=True)
        verdict = "ALLOW" if getattr(engine, "_fail_open", False) else "BLOCK"
        detail: dict = {
            "verdict": verdict,
            "error": "internal_error",
            "message": "Internal server error",
        }
        if _debug:
            detail["debug"] = {"type": type(exc).__name__, "detail": str(exc)}
        return JSONResponse(status_code=500, content=detail)

    @app.exception_handler(RequestValidationError)
    async def validation_error_handler(request: Request, exc: RequestValidationError):
        """Return clean validation error without leaking internals."""
        detail: dict = {
            "error": "validation_error",
            "message": "Invalid request format",
        }
        if _debug:
            detail["debug"] = {"errors": exc.errors()}
        return JSONResponse(status_code=422, content=detail)

    auth = [Depends(verify_token)]
    admin_auth = [Depends(verify_admin_token)]

    @app.post("/api/v1/check", response_model=CheckResponse, dependencies=auth)
    async def check(req: CheckRequest) -> CheckResponse:
        req_id = req.request_id or str(uuid.uuid4())
        result = await engine.check(
            tool_name=req.tool_name,
            args=req.args,
            session_id=req.session_id,
            sender=req.sender,
            context=req.context,
        )
        _logger.info(
            "Check request_id=%s tool=%s verdict=%s",
            req_id,
            req.tool_name,
            result.verdict.value,
        )
        if audit_recorder:
            await asyncio.to_thread(
                audit_recorder.record_event,
                "policy_decision",
                request_id=req_id,
                session_id=req.session_id,
                tool=req.tool_name,
                verdict=result.verdict.value,
                rule_id=result.rule_id,
                approval_id=result.approval_id,
            )
        return CheckResponse(
            verdict=result.verdict.value,
            message=result.message,
            rule_id=result.rule_id,
            modified_args=result.modified_args,
            pii_types=[m.pii_type.value for m in result.pii_matches],
            approval_id=result.approval_id,
            shield_version=__version__,
            request_id=req_id,
        )

    @app.post("/api/v1/post-check", response_model=PostCheckResponse, dependencies=auth)
    async def post_check(req: PostCheckRequest) -> PostCheckResponse:
        if audit_recorder and req.request_id and req.execution_status:
            await asyncio.to_thread(
                audit_recorder.record_event,
                "execution_observed",
                request_id=req.request_id,
                session_id=req.session_id,
                tool=req.tool_name,
                status=req.execution_status,
            )
        result = await engine.post_check(
            tool_name=req.tool_name,
            result=req.result,
            session_id=req.session_id,
        )
        return PostCheckResponse(
            pii_types=[m.pii_type.value for m in result.pii_matches],
            redacted_output=result.redacted_output,
        )

    @app.get("/api/v1/constraints", response_model=ConstraintsResponse, dependencies=auth)
    async def constraints() -> ConstraintsResponse:
        return ConstraintsResponse(summary=engine.get_policy_summary())

    @app.get("/api/v1/health", response_model=HealthResponse)
    async def health() -> HealthResponse:
        ruleset = engine.rules
        return HealthResponse(
            shield_name=ruleset.shield_name,
            version=ruleset.version,
            rules_count=engine.rule_count,
            mode=engine.mode.value,
            rules_hash=_rules_hash(engine),
        )

    # K8s probes (no auth required)
    @app.get("/healthz")
    async def liveness():
        """Kubernetes liveness probe — always OK if process is running."""
        return {"status": "alive"}

    @app.get("/readyz")
    async def readiness():
        """Kubernetes readiness probe — OK if engine is loaded and not shutting down."""
        if _shutting_down.is_set():
            return JSONResponse(status_code=503, content={"status": "shutting_down"})
        if engine.rule_count == 0:
            return JSONResponse(status_code=503, content={"status": "no_rules_loaded"})

        result: dict = {"status": "ready", "rules": engine.rule_count}
        # Check approval backend health
        backend = engine.approval_backend
        if backend is not None:
            health = backend.health()
            result["approval_backend"] = health
            if not health["healthy"]:
                return JSONResponse(
                    status_code=503,
                    content={**result, "status": "approval_backend_unhealthy"},
                )
        return result

    # Aliases under /api/v1/ prefix for consistency
    @app.get("/api/v1/livez")
    async def api_livez():
        return await liveness()

    @app.get("/api/v1/readyz")
    async def api_readyz():
        return await readiness()

    _metrics_collector = MetricsCollector()

    @app.get("/metrics")
    async def metrics():
        """Prometheus-format metrics endpoint."""
        from starlette.responses import PlainTextResponse as _PT

        return _PT(_metrics_collector.to_prometheus(), media_type="text/plain")

    @app.post("/api/v1/reload", response_model=ReloadResponse, dependencies=admin_auth)
    async def reload() -> ReloadResponse:
        """Reload rules from disk."""
        # Issue #204/#215: Use _compile_lock + to_thread to avoid blocking event loop
        async with _compile_lock:
            await asyncio.to_thread(engine.reload_rules)
        return ReloadResponse(
            rules_count=engine.rule_count,
            rules_hash=_rules_hash(engine),
        )

    # ── Approval poll timeout (316) ──
    _approval_poll_timeout = float(os.environ.get("POLICYSHIELD_APPROVAL_POLL_TIMEOUT", 30))

    @app.post(
        "/api/v1/check-approval",
        response_model=ApprovalStatusResponse,
        dependencies=auth,
    )
    async def check_approval(req: ApprovalStatusRequest) -> ApprovalStatusResponse:
        """Check the status of a pending approval request."""
        try:
            result = await asyncio.wait_for(
                asyncio.to_thread(engine.get_approval_status, req.approval_id),
                timeout=_approval_poll_timeout,
            )
        except asyncio.TimeoutError:
            return ApprovalStatusResponse(approval_id=req.approval_id, status="timeout")
        if audit_recorder and result["status"] in ("approved", "denied"):
            await asyncio.to_thread(
                audit_recorder.record_event,
                "approval_observed",
                approval_id=req.approval_id,
                status=result["status"],
            )
        return ApprovalStatusResponse(
            approval_id=req.approval_id,
            status=result["status"],
            responder=result.get("responder"),
        )

    @app.post("/api/v1/clear-taint", response_model=ClearTaintResponse, dependencies=admin_auth)
    async def clear_taint(req: ClearTaintRequest) -> ClearTaintResponse:
        """Clear PII taint from a session, re-enabling outgoing calls."""
        # Issue #199: Use SessionManager.clear_taint() for atomic get+clear
        engine.session_manager.clear_taint(req.session_id)
        return ClearTaintResponse(session_id=req.session_id)

    @app.post(
        "/api/v1/respond-approval",
        response_model=RespondApprovalResponse,
        dependencies=admin_auth,
    )
    async def respond_approval(req: RespondApprovalRequest) -> RespondApprovalResponse:
        """Respond to a pending approval request (approve or deny)."""
        backend = engine.approval_backend
        if backend is None:
            raise HTTPException(status_code=500, detail="No approval backend configured")
        # Issue #217: Run sync backend.respond() in thread to avoid blocking event loop
        await asyncio.to_thread(
            backend.respond,
            request_id=req.approval_id,
            approved=req.approved,
            responder=req.responder,
            comment=req.comment,
        )
        return RespondApprovalResponse(approval_id=req.approval_id)

    @app.get(
        "/api/v1/pending-approvals",
        response_model=PendingApprovalsResponse,
        dependencies=admin_auth,
    )
    async def pending_approvals() -> PendingApprovalsResponse:
        """List all pending approval requests."""
        from policyshield.approval.sanitizer import sanitize_args

        backend = engine.approval_backend
        if backend is None:
            return PendingApprovalsResponse()
        pending = backend.pending()
        items = [
            PendingApprovalItem(
                approval_id=r.request_id,
                tool_name=r.tool_name,
                rule_id=r.rule_id,
                message=r.message,
                args=sanitize_args(r.args),
            )
            for r in pending
        ]
        return PendingApprovalsResponse(approvals=items)

    # ── Kill switch endpoints ─────────────────────────────────────

    @app.post("/api/v1/kill", response_model=KillSwitchResponse, dependencies=admin_auth)
    async def kill_switch(request: Request) -> KillSwitchResponse:
        """Activate kill switch — block all tool calls."""
        reason = "Kill switch activated via API"
        try:
            body = await request.json()
            if isinstance(body, dict) and "reason" in body:
                import re as _re

                raw_reason = str(body["reason"])[:500]
                reason = _re.sub(r"[^\x20-\x7e]", "", raw_reason)
        except Exception:
            pass  # No body or invalid JSON — use default reason
        engine.kill(reason)
        return KillSwitchResponse(status="killed", reason=reason)

    @app.post("/api/v1/resume", response_model=ResumeResponse, dependencies=admin_auth)
    async def resume_switch() -> ResumeResponse:
        """Deactivate kill switch — resume normal operation."""
        engine.resume()
        return ResumeResponse(status="resumed")

    # ── Rules listing endpoint ──
    @app.get("/api/v1/rules", dependencies=auth)
    async def list_rules():
        """Return all active rules as JSON."""
        ruleset = engine.rules
        rules_list = []
        for r in ruleset.rules:
            rd: dict[str, Any] = {
                "id": r.id,
                "then": r.then.value,
                "severity": r.severity,
            }
            if hasattr(r, "enabled"):
                rd["enabled"] = r.enabled
            if hasattr(r, "priority"):
                rd["priority"] = r.priority
            if hasattr(r, "message") and r.message:
                rd["message"] = r.message
            when = r.when
            if hasattr(when, "tool"):
                rd["tool"] = when.tool
            if hasattr(when, "args_match") and when.args_match:
                rd["args_match"] = str(when.args_match)
            rules_list.append(rd)
        return {"rules": rules_list, "count": len(rules_list)}

    @app.get("/api/v1/status", response_model=StatusResponse, dependencies=auth)
    async def server_status() -> StatusResponse:
        """Get server and engine status."""
        return StatusResponse(
            status="running",
            killed=engine.is_killed,
            mode=engine.mode.value,
            rules_count=engine.rule_count,
            version=__version__,
        )

    # ── Compile endpoint ──────────────────────────────────────────

    @app.post("/api/v1/compile", response_model=CompileResponse, dependencies=admin_auth)
    async def compile_rule(req: CompileRequest) -> CompileResponse:
        """Compile natural language description into PolicyShield YAML rules."""
        from policyshield.ai.compiler import PolicyCompiler

        compiler = PolicyCompiler()
        result = await compiler.compile(req.description)
        return CompileResponse(
            yaml_text=result.yaml_text,
            is_valid=result.is_valid,
            errors=result.errors,
        )

    # Issue #6: Prevent data race on concurrent compile-and-apply
    _compile_lock = asyncio.Lock()

    @app.post(
        "/api/v1/compile-and-apply",
        response_model=CompileAndApplyResponse,
        dependencies=admin_auth,
    )
    async def compile_and_apply(req: CompileRequest) -> CompileAndApplyResponse:
        """Compile natural language description, merge into rules file, and reload."""
        from policyshield.ai.compiler import PolicyCompiler
        import yaml

        compiler = PolicyCompiler()
        result = await compiler.compile(req.description)
        if not result.is_valid:
            return CompileAndApplyResponse(
                yaml_text=result.yaml_text,
                is_valid=False,
                errors=result.errors,
            )

        # Merge new rules into existing rules file
        rules_path = engine._rules_path
        if rules_path is None:
            return CompileAndApplyResponse(
                yaml_text=result.yaml_text,
                is_valid=True,
                errors=["No rules file path configured — cannot save"],
            )

        # Issue #6: Lock around read-modify-write to prevent data race
        async with _compile_lock:
            try:
                new_data = yaml.safe_load(result.yaml_text)
                new_rules = new_data.get("rules", [])

                # Issue #161: Handle directory rules_path
                if rules_path.is_dir():
                    rules_path = rules_path / "rules.yaml"

                # Read existing rules
                existing_data = yaml.safe_load(rules_path.read_text(encoding="utf-8"))
                existing_rules = existing_data.get("rules", [])

                # Issue #29: Remove only rules with the same ID, not by tool match
                new_ids = {r["id"] for r in new_rules if isinstance(r, dict)}
                merged_rules = [r for r in existing_rules if r.get("id") not in new_ids]
                merged_rules.extend(new_rules)

                existing_data["rules"] = merged_rules

                # Issue #154: Atomic write via tempfile + rename
                import tempfile

                tmp_fd = tempfile.NamedTemporaryFile(
                    mode="w",
                    dir=rules_path.parent,
                    suffix=".tmp",
                    delete=False,
                    encoding="utf-8",
                )
                try:
                    tmp_fd.write(
                        yaml.dump(
                            existing_data,
                            default_flow_style=False,
                            allow_unicode=True,
                            sort_keys=False,
                        )
                    )
                    tmp_fd.flush()
                    os.fsync(tmp_fd.fileno())
                    tmp_fd.close()
                    os.replace(tmp_fd.name, str(rules_path))
                except Exception:
                    tmp_fd.close()
                    try:
                        os.unlink(tmp_fd.name)
                    except OSError:
                        pass
                    raise

                # Reload engine
                engine.reload_rules()

                return CompileAndApplyResponse(
                    yaml_text=result.yaml_text,
                    is_valid=True,
                    applied=True,
                    rules_count=engine.rule_count,
                )
            except Exception as e:
                _logger.error("compile-and-apply save/reload failed: %s", e)
                return CompileAndApplyResponse(
                    yaml_text=result.yaml_text,
                    is_valid=True,
                    errors=[f"Save/reload failed: {e}"],
                )

    # ── Dashboard static files ──
    _dashboard_static = (Path(__file__).parent.parent / "dashboard" / "static").resolve()

    @app.get("/dashboard")
    @app.get("/dashboard/")
    async def dashboard_index():
        """Serve the PolicyShield Dashboard SPA."""
        index_path = _dashboard_static / "index.html"
        if index_path.exists():
            return FileResponse(index_path, media_type="text/html")
        return JSONResponse({"error": "Dashboard frontend not found"}, status_code=404)

    @app.get("/dashboard/{path:path}")
    async def dashboard_static(path: str):
        """Serve dashboard static assets."""
        file_path = (_dashboard_static / path).resolve()
        if not file_path.is_relative_to(_dashboard_static):
            return JSONResponse({"error": "Not found"}, status_code=404)
        if file_path.exists() and file_path.is_file():
            return FileResponse(file_path)
        return JSONResponse({"error": "Not found"}, status_code=404)

    return app
