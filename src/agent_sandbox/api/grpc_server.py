"""gRPC API. Same semantics as HTTP, raw bytes instead of base64 for files."""

from __future__ import annotations

import base64
from concurrent import futures

import grpc

from ..executor import Busy, RequestError, coverage_for
from ..models import AuditCoverage, AuditEvent, ExecuteRequest, ExecuteResult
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
    )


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
        try:
            req = ExecuteRequest(
                language=request.language or "python", code=request.code,
                files={k: base64.b64encode(v).decode() for k, v in request.files.items()},
                stdin=base64.b64encode(request.stdin).decode() if request.stdin else None,
                env=dict(request.env), timeout_seconds=request.timeout_seconds or None,
                network_profile=request.network_profile or None, runtime=request.runtime or None,
                image=request.image or None, warm=False if request.warm == pb.WARM_ALWAYS_COLD else None,
                labels=dict(request.labels),
            )
            return result_to_pb(self.state.executor.execute(req, principal=who))
        except RequestError as e:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, str(e))
        except Busy as e:
            context.abort(grpc.StatusCode.RESOURCE_EXHAUSTED, str(e))
        except ValueError as e:  # pydantic validation
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, str(e))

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
        self._auth(context)
        got = self.state.hub.call_events(request.call_id)
        if got is None:
            context.abort(grpc.StatusCode.NOT_FOUND, "unknown or expired call id")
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
