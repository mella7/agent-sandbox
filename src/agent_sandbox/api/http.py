"""HTTP API (FastAPI)."""

from __future__ import annotations

import json
import os

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse, PlainTextResponse
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest

from ..audit.falco import parse_falco
from ..audit.hubble import parse_flow
from ..audit.tetragon import parse_event
from ..executor import Busy, RequestError, coverage_for
from ..models import AuditEvent, ExecuteRequest, ExecuteResult, ProfileInfo, RuntimeInfo


def create_app(app_state) -> FastAPI:
    cfg = app_state.cfg
    executor = app_state.executor
    hub = app_state.hub
    auth = app_state.auth

    app = FastAPI(title="agent-sandbox", version="0.1.0",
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

    @app.post("/v1/execute", response_model=ExecuteResult)
    def execute(req: ExecuteRequest, who: str = Depends(principal)) -> ExecuteResult:
        try:
            return executor.execute(req, principal=who)
        except RequestError as e:
            raise HTTPException(400, str(e)) from None
        except Busy as e:
            raise HTTPException(429, str(e), headers={"Retry-After": "2"}) from None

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
    def call_audit(call_id: str, _: str = Depends(principal)):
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
