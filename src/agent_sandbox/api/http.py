"""HTTP API (FastAPI)."""

from __future__ import annotations

import json
import os
from contextlib import contextmanager
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, RedirectResponse
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest

from ..audit.falco import parse_falco
from ..audit.hubble import parse_flow
from ..audit.tetragon import parse_event
from ..executor import Busy, RequestError, coverage_for
from ..guard import Forbidden, Quarantined, RateLimited
from ..models import (
    AuditEvent,
    CallSummary,
    ExecuteRequest,
    ExecuteResult,
    ProfileInfo,
    RuntimeInfo,
    SessionCreate,
    SessionInfo,
)
from ..receipts import verify as verify_receipt
from ..sessions import SessionClosed, SessionNotFound

UI_DIR = Path(__file__).resolve().parent.parent / "ui"


@contextmanager
def errors():
    """One place that maps domain errors to HTTP status codes."""
    try:
        yield
    except RequestError as e:
        raise HTTPException(400, str(e)) from None
    except Forbidden as e:
        raise HTTPException(403, str(e)) from None
    except (SessionNotFound, KeyError):
        raise HTTPException(404, "not found") from None
    except SessionClosed as e:
        raise HTTPException(409, {"message": str(e), "session": e.info.model_dump()}) from None
    except Quarantined as e:
        raise HTTPException(423, {"message": str(e), "quarantine": e.entry.as_dict()}) from None
    except (Busy, RateLimited) as e:
        raise HTTPException(429, str(e), headers={"Retry-After": "2"}) from None


def create_app(app_state) -> FastAPI:
    cfg = app_state.cfg
    executor = app_state.executor
    hub = app_state.hub
    auth = app_state.auth

    sessions = app_state.sessions
    guard = app_state.guard
    signer = app_state.signer

    app = FastAPI(title="agent-sandbox", version="0.2.0",
                  description="Run AI agent code in short-lived, isolated Kubernetes pods with a kernel-level audit trail.")

    def principal(authorization: str | None = Header(None)) -> str:
        p = auth.principal(authorization)
        if p is None:
            raise HTTPException(401, "missing or invalid API key", headers={"WWW-Authenticate": "Bearer"})
        return p

    @app.middleware("http")
    async def limit_body(request: Request, call_next):
        cl = request.headers.get("content-length")
        # base64 inflates payloads by 4/3; allow some JSON overhead on top
        if cl and cl.isdigit() and int(cl) > cfg.limits.max_request_bytes * 1.5 + 65536:
            return JSONResponse({"detail": "request too large"}, status_code=413)
        return await call_next(request)

    def admin(who: str = Depends(principal)) -> str:
        if not guard.is_admin(who):
            raise HTTPException(403, "admin key required")
        return who

    @app.post("/v1/execute", response_model=ExecuteResult)
    def execute(req: ExecuteRequest, who: str = Depends(principal)) -> ExecuteResult:
        with errors():
            return executor.execute(req, principal=who)

    # ---------------------------------------------------------------- sessions

    @app.post("/v1/sessions", response_model=SessionInfo, status_code=201)
    def create_session(req: SessionCreate, who: str = Depends(principal)):
        with errors():
            return sessions.create(req, who)

    @app.get("/v1/sessions", response_model=list[SessionInfo])
    def list_sessions(who: str = Depends(principal)):
        return sessions.list(who)

    @app.get("/v1/sessions/{sid}", response_model=SessionInfo)
    def get_session(sid: str, who: str = Depends(principal)):
        with errors():
            return sessions.get(sid, who)

    @app.post("/v1/sessions/{sid}/execute", response_model=ExecuteResult)
    def session_execute(sid: str, req: ExecuteRequest, who: str = Depends(principal)):
        with errors():
            return sessions.execute(sid, req, who)

    @app.delete("/v1/sessions/{sid}", response_model=SessionInfo)
    def delete_session(sid: str, who: str = Depends(principal)):
        with errors():
            return sessions.delete(sid, who)

    # ------------------------------------------------------------------ calls

    @app.get("/v1/calls", response_model=list[CallSummary])
    def list_calls(min_risk: str | None = None, session_id: str | None = None, limit: int = 100,
                   who: str = Depends(principal)):
        if min_risk and min_risk not in ("info", "low", "medium", "high", "critical"):
            raise HTTPException(400, "min_risk must be info, low, medium, high or critical")
        return executor.recent_calls(who, min_risk=min_risk, limit=max(1, min(limit, 500)), session_id=session_id)

    @app.get("/v1/calls/{call_id}")
    def get_call(call_id: str, who: str = Depends(principal)):
        item = executor.get_call(who, call_id)
        if item is None:
            raise HTTPException(404, "unknown or expired call id")
        summary, result, code = item
        late = hub.call_events(call_id)
        body = result.model_dump(mode="json")
        if late is not None:  # include events that arrived after the response
            body["audit"] = [e.model_dump() for e in late[0]]
            body["audit_dropped"] = late[1]
        return {"summary": summary.model_dump(), "code": code, "result": body}

    # ------------------------------------------------------- receipts, quarantine

    @app.get("/v1/receipts/keys")
    def receipt_keys():
        return [signer.public_info()] if signer else []

    @app.post("/v1/receipts/verify")
    def receipts_verify(receipt: dict):
        if not signer:
            raise HTTPException(404, "receipts are disabled")
        info = signer.public_info()
        if receipt.get("key_id") != info["key_id"]:
            return {"valid": False, "reason": f"signed by key {receipt.get('key_id')}, this server uses {info['key_id']}"}
        ok = verify_receipt(receipt, info["public_key"])
        return {"valid": ok, "key_id": info["key_id"], "reason": None if ok else "signature does not match payload"}

    @app.get("/v1/quarantine")
    def list_quarantine(who: str = Depends(principal)):
        items = guard.quarantined()
        if not guard.is_admin(who):
            items = [q for q in items if q["scope"].startswith(f"{who}/") or q["scope"] == f"principal:{who}"
                     or q["scope"].startswith("session:") and q["call_id"] in
                     {c.call_id for c in executor.recent_calls(who, limit=500)}]
        return items

    @app.delete("/v1/quarantine/{scope:path}")
    def release_quarantine(scope: str, _: str = Depends(admin)):
        if not guard.release(scope):
            raise HTTPException(404, "no such quarantine")
        return {"released": scope}

    # ---------------------------------------------------------------------- UI

    @app.get("/", include_in_schema=False)
    def root():
        return RedirectResponse("/ui/")

    @app.get("/ui/", include_in_schema=False)
    def ui():
        return FileResponse(UI_DIR / "index.html", media_type="text/html",
                            headers={"Content-Security-Policy": "default-src 'self'; style-src 'self' 'unsafe-inline'; "
                                     "script-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; "
                                     "frame-ancestors 'none'", "Cache-Control": "no-store"})

    @app.get("/v1/runtimes", response_model=list[RuntimeInfo])
    def runtimes(_: str = Depends(principal)):
        pools = app_state.backend.pool_keys()
        return [RuntimeInfo(name=r.name, runtime_class=r.runtime_class, description=r.description,
                            audit_coverage=coverage_for(r, hub.active_sources),
                            warm_pools=[k for k in pools if k.startswith(r.name + ".")]) for r in cfg.runtimes]

    @app.get("/v1/profiles", response_model=list[ProfileInfo])
    def profiles(_: str = Depends(principal)):
        return [ProfileInfo(name=p.name, description=p.description, dns=p.dns, allowed_fqdns=p.allowed_fqdns)
                for p in cfg.network_profiles]

    @app.get("/v1/calls/{call_id}/audit")
    def call_audit(call_id: str, who: str = Depends(principal)):
        if executor.get_call(who, call_id) is None:
            raise HTTPException(404, "unknown or expired call id")
        got = hub.call_events(call_id)
        if got is None:
            raise HTTPException(404, "unknown or expired call id")
        events, dropped = got
        return {"call_id": call_id, "audit": [e.model_dump() for e in events], "audit_dropped": dropped}

    # Ingest endpoints, for setups that ship events through a log pipeline
    # (Tetragon export -> Vector/Fluent Bit -> here) or for Falco http_output.
    def ingest_token(token: str | None) -> None:
        expected = os.environ.get(cfg.audit.falco.token_env)
        import hmac
        if not expected or not token or not hmac.compare_digest(expected, token):
            raise HTTPException(401, "bad ingest token")

    @app.post("/v1/audit/falco")
    async def falco(request: Request, token: str | None = None):
        ingest_token(token)
        body = await request.body()
        n = 0
        for line in body.splitlines():
            try:
                ev = parse_falco(json.loads(line), cfg.sandbox_namespace)
            except ValueError:
                continue
            if ev:
                hub.ingest(ev)
                n += 1
        return {"ingested": n}

    @app.post("/v1/audit/events")
    async def events(request: Request, source: str, token: str | None = None):
        ingest_token(token)
        body = await request.body()
        parsers = {
            "tetragon": lambda o: parse_event(o, cfg.sandbox_namespace, cfg.audit.file_noise_prefixes),
            "hubble": lambda o: parse_flow(o, cfg.sandbox_namespace),
            "falco": lambda o: parse_falco(o, cfg.sandbox_namespace),
            "normalized": lambda o: AuditEvent.model_validate(o),
        }
        if source not in parsers:
            raise HTTPException(400, f"source must be one of {sorted(parsers)}")
        n = 0
        for line in body.splitlines():
            try:
                ev = parsers[source](json.loads(line))
            except Exception:
                continue
            if ev:
                hub.ingest(ev)
                n += 1
        return {"ingested": n}

    @app.get("/healthz", response_class=PlainTextResponse)
    def healthz():
        return "ok"

    @app.get("/readyz")
    def readyz():
        return {"backend": cfg.backend, "audit_sources": hub.active_sources}

    @app.get("/metrics")
    def metrics_endpoint():
        return PlainTextResponse(generate_latest(), media_type=CONTENT_TYPE_LATEST)

    return app
