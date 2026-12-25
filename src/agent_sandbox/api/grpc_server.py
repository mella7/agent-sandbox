"""gRPC API. Same semantics as HTTP, raw bytes instead of base64 for files."""

from __future__ import annotations

import base64
import json
from concurrent import futures

import grpc

from ..executor import Busy, RequestError, coverage_for
from ..guard import Forbidden, Quarantined, RateLimited
from ..models import AuditCoverage, AuditEvent, ExecuteRequest, ExecuteResult, SessionCreate, SessionInfo
from ..receipts import canonical
from ..sessions import SessionClosed, SessionNotFound
from .v1 import sandbox_pb2 as pb
from .v1 import sandbox_pb2_grpc as pbg


def event_to_pb(e: AuditEvent) -> pb.AuditEvent:
    return pb.AuditEvent(
        time=e.time, source=e.source, kind=e.kind, pod=e.pod or "", pid=e.pid or 0, uid=e.uid or 0,
        binary=e.binary or "", args=e.args or "", path=e.path or "", flags=e.flags or "",
        dest_ip=e.dest_ip or "", dest_port=e.dest_port or 0, dest_name=e.dest_name or "",
        protocol=e.protocol or "", verdict=e.verdict, signal=e.signal or "", syscall=e.syscall or "",
        retval=e.retval or 0, has_retval=e.retval is not None, errno=e.errno or "", policy=e.policy or "",
        detail=e.detail or "",
    )


def coverage_to_pb(c: AuditCoverage) -> pb.AuditCoverage:
    return pb.AuditCoverage(sources=c.sources, process=c.process, file=c.file, network=c.network, note=c.note or "")


def result_to_pb(r: ExecuteResult) -> pb.ExecuteResponse:
    t = r.timings
    return pb.ExecuteResponse(
        call_id=r.call_id, status=r.status, exit_code=r.exit_code or 0, has_exit_code=r.exit_code is not None,
        signal=r.signal or "", stdout=r.stdout, stderr=r.stderr, stdout_truncated=r.stdout_truncated,
        stderr_truncated=r.stderr_truncated,
        output_files={k: base64.b64decode(v) for k, v in r.output_files.items()},
        skipped_outputs=[pb.SkippedOutput(path=str(s.get("path", "")), reason=str(s.get("reason", "")))
                         for s in r.skipped_outputs],
        audit=[event_to_pb(e) for e in r.audit], audit_dropped=r.audit_dropped,
        audit_coverage=coverage_to_pb(r.audit_coverage),
        findings=[pb.Finding(rule=f.rule, severity=f.severity, summary=f.summary, events=f.events) for f in r.findings],
        risk=r.risk,
        timings=pb.Timings(queue_ms=t.queue_ms, acquire_ms=t.acquire_ms, pod_ready_ms=t.pod_ready_ms or 0,
                           exec_ms=t.exec_ms, in_pod_exec_ms=t.in_pod_exec_ms or 0, cleanup_ms=t.cleanup_ms,
                           audit_settle_ms=t.audit_settle_ms, total_ms=t.total_ms),
        runtime=r.runtime, network_profile=r.network_profile, pod=r.pod or "", warm=r.warm, error=r.error or "",
        session_id=r.session_id or "", quarantined=list(r.quarantined),
        receipt_json=canonical(r.receipt).decode() if r.receipt else "",
    )


def session_to_pb(i: SessionInfo) -> pb.SessionInfo:
    return pb.SessionInfo(
        session_id=i.session_id, runtime=i.runtime, network_profile=i.network_profile, image=i.image,
        pod=i.pod or "", created_at=i.created_at, expires_at=i.expires_at, calls=i.calls, state=i.state,
        closed_reason=i.closed_reason or "", labels=i.labels, last_used_at=i.last_used_at,
    )


def request_from_pb(request: pb.ExecuteRequest) -> ExecuteRequest:
    return ExecuteRequest(
        language=request.language or "python", code=request.code,
        files={k: base64.b64encode(v).decode() for k, v in request.files.items()},
        stdin=base64.b64encode(request.stdin).decode() if request.stdin else None,
        env=dict(request.env), timeout_seconds=request.timeout_seconds or None,
        network_profile=request.network_profile or None, runtime=request.runtime or None,
        image=request.image or None, warm=False if request.warm == pb.WARM_ALWAYS_COLD else None,
        labels=dict(request.labels),
    )


ERROR_KEY = "x-agent-sandbox-error"


def _abort(context, code: grpc.StatusCode, reason: str, message: str, **extra) -> None:
    """Abort with a status code, plus the details as JSON in trailing metadata
    (the same information the HTTP API puts in its error body)."""
    context.set_trailing_metadata(((ERROR_KEY, json.dumps({"reason": reason, "message": message, **extra})),))
    context.abort(code, message)


def call(context, fn):
    """Run fn, mapping domain errors to gRPC status codes (HTTP: api/http.py errors())."""
    try:
        return fn()
    except RequestError as e:
        _abort(context, grpc.StatusCode.INVALID_ARGUMENT, "invalid", str(e))
    except ValueError as e:  # pydantic validation
        _abort(context, grpc.StatusCode.INVALID_ARGUMENT, "invalid", str(e))
    except Forbidden as e:
        _abort(context, grpc.StatusCode.PERMISSION_DENIED, "forbidden", str(e))
    except Quarantined as e:
        _abort(context, grpc.StatusCode.PERMISSION_DENIED, "quarantined", str(e), quarantine=e.entry.as_dict())
    except SessionNotFound:
        _abort(context, grpc.StatusCode.NOT_FOUND, "not_found", "unknown or closed session")
    except SessionClosed as e:
        _abort(context, grpc.StatusCode.FAILED_PRECONDITION, "session_closed", str(e),
               session=e.info.model_dump())
    except Busy as e:
        _abort(context, grpc.StatusCode.RESOURCE_EXHAUSTED, "busy", str(e))
    except RateLimited as e:
        _abort(context, grpc.StatusCode.RESOURCE_EXHAUSTED, "rate_limited", str(e))


class SandboxServicer(pbg.SandboxServicer):
    def __init__(self, state):
        self.state = state

    def _auth(self, context) -> str:
        md = dict(context.invocation_metadata())
        who = self.state.auth.principal(md.get("authorization"))
        if who is None:
            context.abort(grpc.StatusCode.UNAUTHENTICATED, "missing or invalid API key")
        return who

    def Execute(self, request, context):
        who = self._auth(context)
        return call(context, lambda: result_to_pb(self.state.executor.execute(request_from_pb(request), principal=who)))

    # ------------------------------------------------------------ sessions
    def CreateSession(self, request, context):
        who = self._auth(context)
        req = SessionCreate(runtime=request.runtime or None, network_profile=request.network_profile or None,
                            image=request.image or None, ttl_seconds=request.ttl_seconds or None,
                            labels=dict(request.labels))
        return call(context, lambda: session_to_pb(self.state.sessions.create(req, who)))

    def ExecuteInSession(self, request, context):
        who = self._auth(context)
        return call(context, lambda: result_to_pb(
            self.state.sessions.execute(request.session_id, request_from_pb(request.request), who)))

    def DeleteSession(self, request, context):
        who = self._auth(context)
        return call(context, lambda: session_to_pb(self.state.sessions.delete(request.session_id, who)))

    def GetSession(self, request, context):
        who = self._auth(context)
        return call(context, lambda: session_to_pb(self.state.sessions.get(request.session_id, who)))

    def ListSessions(self, request, context):
        who = self._auth(context)
        return pb.ListSessionsResponse(sessions=[session_to_pb(i) for i in self.state.sessions.list(who)])

    def ListRuntimes(self, request, context):
        self._auth(context)
        cfg, hub = self.state.cfg, self.state.hub
        pools = self.state.backend.pool_keys()
        return pb.ListRuntimesResponse(runtimes=[
            pb.RuntimeInfo(name=r.name, runtime_class=r.runtime_class or "", description=r.description,
                           audit_coverage=coverage_to_pb(coverage_for(r, hub.active_sources)),
                           warm_pools=[k for k in pools if k.startswith(r.name + ".")])
            for r in cfg.runtimes])

    def ListNetworkProfiles(self, request, context):
        self._auth(context)
        return pb.ListNetworkProfilesResponse(profiles=[
            pb.NetworkProfile(name=p.name, description=p.description, dns=p.dns, allowed_fqdns=p.allowed_fqdns)
            for p in self.state.cfg.network_profiles])

    def GetCallAudit(self, request, context):
        who = self._auth(context)
        # Same rule as HTTP: only the key that made the call (or an admin) sees
        # its audit trail.
        got = self.state.hub.call_events(request.call_id) if self.state.executor.get_call(who, request.call_id) else None
        if got is None:
            _abort(context, grpc.StatusCode.NOT_FOUND, "not_found", "unknown or expired call id")
        events, dropped = got
        return pb.GetCallAuditResponse(audit=[event_to_pb(e) for e in events], audit_dropped=dropped)


def serve(state, port: int) -> grpc.Server:
    limit = int(state.cfg.limits.max_request_bytes * 1.2) + (1 << 20)
    server = grpc.server(
        futures.ThreadPoolExecutor(max_workers=state.cfg.limits.max_concurrency + 4),
        options=[("grpc.max_receive_message_length", limit), ("grpc.max_send_message_length", 64 << 20)],
    )
    pbg.add_SandboxServicer_to_server(SandboxServicer(state), server)
    server.add_insecure_port(f"[::]:{port}")
    server.start()
    return server
