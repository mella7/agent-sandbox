"""The execute() path shared by every front end."""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import logging
import re
import secrets
import threading
import time
from datetime import UTC, datetime

from . import metrics
from .audit.detections import detect
from .audit.hub import AuditHub
from .backends.base import Backend, BackendError
from .config import Config
from .models import AuditCoverage, AuditEvent, ExecuteRequest, ExecuteResult, Timings
from .podspec import runner_argv

log = logging.getLogger(__name__)
audit_log = logging.getLogger("agent_sandbox.calls")

RESULT_MARKER = b"AGENT-SANDBOX-RESULT-V1 "
ENV_KEY = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
LABEL_KEY = re.compile(r"^[A-Za-z0-9_.\-/]{1,63}$")


class RequestError(Exception):
    """Bad request: maps to HTTP 400 / gRPC INVALID_ARGUMENT."""


class Busy(Exception):
    """Concurrency limit reached: maps to HTTP 429 / gRPC RESOURCE_EXHAUSTED."""


def now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def valid_rel_path(p: str) -> bool:
    if not p or len(p) > 255 or "\x00" in p or "\\" in p or p.startswith("/"):
        return False
    parts = [x for x in p.split("/") if x not in ("", ".")]
    return bool(parts) and ".." not in parts


def coverage_for(runtime, active_sources: list[str]) -> AuditCoverage:
    from .config import SOURCE_CAPABILITIES
    srcs = [s for s in runtime.audit_sources if s in active_sources]
    caps: set[str] = set()
    for s in srcs:
        caps |= SOURCE_CAPABILITIES.get(s, set())
    missing = [c for c in ("process", "file", "network") if c not in caps]
    note = None
    if missing:
        note = (f"{runtime.name}: no audit source here can see {', '.join(missing)} activity. "
                "See docs/audit.md for why the host can't see inside gVisor or Kata.")
    return AuditCoverage(sources=srcs, process="process" in caps, file="file" in caps,
                         network="network" in caps, note=note)


def parse_runner_output(stdout: bytes, nonce: str) -> dict | None:
    """Find the result frame carrying this call's nonce; ignore anything else."""
    tag = RESULT_MARKER + nonce.encode() + b" "
    i = stdout.find(tag)
    if i < 0:
        return None
    header, _, body = stdout[i + len(tag):].partition(b"\n")
    try:
        n = int(header)
        return json.loads(body[:n])
    except ValueError:
        return None


class Executor:
    def __init__(self, cfg: Config, backend: Backend, hub: AuditHub, api_server_ips: set[str] | None = None):
        self.cfg = cfg
        self.backend = backend
        self.hub = hub
        self.api_server_ips = api_server_ips or set()
        self._sem = threading.BoundedSemaphore(cfg.limits.max_concurrency)

    # ---------------------------------------------------------- validation

    def _validate(self, req: ExecuteRequest):
        cfg, lim = self.cfg, self.cfg.limits
        try:
            runtime = cfg.runtime(req.runtime)
        except KeyError:
            raise RequestError(f"unknown runtime {req.runtime!r}; available: {[r.name for r in cfg.runtimes]}") from None
        try:
            profile = cfg.profile(req.network_profile)
        except KeyError:
            names = [p.name for p in cfg.network_profiles]
            raise RequestError(f"unknown network profile {req.network_profile!r}; available: {names}") from None
        image_key = req.image or "default"
        image = cfg.images.get(image_key)
        if image is None:
            raise RequestError(f"unknown image {image_key!r}; available: {sorted(cfg.images)}")
        if req.language not in image.languages:
            raise RequestError(f"language {req.language!r} not available in image {image_key!r}: {image.languages}")

        timeout = req.timeout_seconds if req.timeout_seconds is not None else lim.default_timeout_seconds
        if not (0 < timeout <= lim.max_timeout_seconds):
            raise RequestError(f"timeout_seconds must be in (0, {lim.max_timeout_seconds}]")

        if len(req.files) > lim.max_input_files:
            raise RequestError(f"at most {lim.max_input_files} input files")
        total = len(req.code.encode())
        for path, b64 in req.files.items():
            if not valid_rel_path(path):
                raise RequestError(f"invalid file path {path!r}: must be relative, no '..'")
            try:
                total += len(base64.b64decode(b64, validate=True))
            except (binascii.Error, ValueError):
                raise RequestError(f"file {path!r} is not valid base64") from None
        if req.stdin:
            try:
                total += len(base64.b64decode(req.stdin, validate=True))
            except (binascii.Error, ValueError):
                raise RequestError("stdin is not valid base64") from None
        if total > lim.max_request_bytes:
            raise RequestError(f"request payload {total} bytes exceeds {lim.max_request_bytes}")

        if len(req.env) > 64 or any(not ENV_KEY.match(k) or len(v) > 4096 for k, v in req.env.items()):
            raise RequestError("env: at most 64 variables, names [A-Za-z_][A-Za-z0-9_]*, values up to 4KiB")
        if len(req.labels) > 16 or any(not LABEL_KEY.match(k) or len(v) > 128 for k, v in req.labels.items()):
            raise RequestError("labels: at most 16, short keys and values")
        return runtime, profile, image_key, image, timeout

    # ------------------------------------------------------------- execute

    def execute(self, req: ExecuteRequest, principal: str = "anonymous") -> ExecuteResult:
        runtime, profile, image_key, image, timeout = self._validate(req)
        call_id = secrets.token_hex(6)
        t_start = time.monotonic()
        if not self._sem.acquire(timeout=30):
            raise Busy("too many concurrent calls")
        metrics.INFLIGHT.inc()
        timings = Timings(queue_ms=round((time.monotonic() - t_start) * 1000, 2))
        lease = None
        pod_name, warm = None, False
        outcome = None
        error = None
        result: dict = {}
        nonce = ""
        try:
            lim = self.cfg.limits
            nonce = secrets.token_hex(16)
            payload = json.dumps({
                "v": 1, "nonce": nonce, "language": req.language, "code": req.code, "files": req.files, "stdin": req.stdin,
                "env": req.env, "timeout": timeout,
                "limits": {
                    "max_output_bytes": lim.max_output_bytes, "max_procs": lim.max_procs,
                    "max_open_files": lim.max_open_files, "max_output_files": lim.max_output_files,
                    "max_output_files_bytes": lim.max_output_files_bytes,
                    "max_file_size": _tmp_bytes(lim.tmp_size),
                },
            }, separators=(",", ":")).encode()

            t = time.monotonic()
            allow_warm = req.warm is not False
            try:
                lease = self.backend.acquire(call_id, runtime, profile, image_key, image, timeout, allow_warm)
            except BackendError as e:
                error = str(e)
            timings.acquire_ms = round((time.monotonic() - t) * 1000, 2)

            if lease is not None:
                pod_name, warm = lease.pod, lease.warm
                timings.pod_ready_ms = round(lease.pod_ready_ms, 2) if lease.pod_ready_ms is not None else None
                metrics.ACQUIRE.labels(runtime.name, str(lease.warm).lower()).observe(timings.acquire_ms / 1000)
                self.hub.begin(lease.pod, call_id, since=lease.claimed_at if lease.warm else None)
                self._life(call_id, lease.pod, "sandbox_ready", "warm pod claimed" if lease.warm else "cold start")

                t = time.monotonic()
                try:
                    outcome = self.backend.run(lease, runner_argv(self.cfg, len(payload)), payload,
                                               timeout + lim.kill_grace_seconds)
                except BackendError as e:
                    error = str(e)
                timings.exec_ms = round((time.monotonic() - t) * 1000, 2)
                if outcome is not None and outcome.timed_out:
                    self._life(call_id, lease.pod, "deadline_kill",
                               f"no result {timeout + lim.kill_grace_seconds:.0f}s after start; pod deleted")

                t = time.monotonic()
                self.backend.release(lease)
                timings.cleanup_ms = round((time.monotonic() - t) * 1000, 2)
                self._life(call_id, lease.pod, "pod_deleted", None)
                lease = None
        finally:
            if lease is not None:  # exception path: never leave a pod behind
                try:
                    self.backend.release(lease)
                except Exception:
                    log.exception("release after failure")
            self._sem.release()
            metrics.INFLIGHT.dec()

        if outcome is not None and error is None:
            result = parse_runner_output(outcome.stdout, nonce) or {}
            if not result and not outcome.timed_out:
                tail = outcome.stderr[-400:].decode(errors="replace")
                error = f"runner produced no result (it was killed or crashed). exec rc={outcome.returncode} {tail}".strip()
            elif result.get("error"):
                error = result["error"]

        return self._finish(req, principal, call_id, runtime, profile, timings, t_start, outcome, result, error,
                            pod_name, warm)

    def _life(self, call_id: str, pod: str, what: str, detail: str | None) -> None:
        self.hub.add(call_id, AuditEvent(time=now_iso(), source="server", kind="lifecycle", pod=pod,
                                         detail=what, args=detail))

    def _finish(self, req, principal, call_id, runtime, profile, timings, t_start, outcome, result, error,
                pod_name, warm):
        caps = coverage_for(runtime, self.hub.active_sources)
        events, dropped, settle_ms = self.hub.finish(call_id, self.cfg.audit.settle_seconds,
                                                     wait_for_runner_exit=caps.process)
        timings.audit_settle_ms = round(settle_ms, 2)
        if result.get("oom_killed"):
            events.append(AuditEvent(time=now_iso(), source="runner", kind="lifecycle", detail="oom_killed",
                                     args="cgroup oom_kill counter increased during the call (reported by the pod, unverified)"))
        findings, risk = detect(events, self.api_server_ips)

        timed_out = bool((outcome and outcome.timed_out) or result.get("timed_out"))
        if error and not timed_out:
            status = "error"
        elif timed_out:
            status = "timeout"
        elif result.get("oom_killed"):
            status = "oom"
        else:
            status = "ok"

        files, skipped = self._check_outputs(result.get("output_files") or {}, list(result.get("skipped_outputs") or []))
        timings.in_pod_exec_ms = (result.get("timings") or {}).get("exec_ms")
        timings.total_ms = round((time.monotonic() - t_start) * 1000, 2)

        res = ExecuteResult(
            call_id=call_id, status=status, exit_code=result.get("exit_code"), signal=result.get("signal"),
            stdout=_b64text(result.get("stdout")), stderr=_b64text(result.get("stderr")),
            stdout_truncated=bool(result.get("stdout_truncated")), stderr_truncated=bool(result.get("stderr_truncated")),
            output_files=files, skipped_outputs=skipped, audit=events, audit_dropped=dropped, audit_coverage=caps,
            findings=findings, risk=risk, timings=timings, usage=result.get("usage") or {},
            runtime=runtime.name, network_profile=profile.name, pod=pod_name, warm=warm, error=error,
        )
        self._record(res, req, principal)
        return res

    def _check_outputs(self, files: dict, skipped: list) -> tuple[dict[str, str], list]:
        """The pod is untrusted, so re-check everything it sent back."""
        lim = self.cfg.limits
        ok: dict[str, str] = {}
        total = 0
        for path, b64 in files.items():
            if not isinstance(path, str) or not valid_rel_path(path) or not isinstance(b64, str):
                skipped.append({"path": str(path)[:200], "reason": "rejected by server: unsafe path"})
                continue
            try:
                size = len(base64.b64decode(b64, validate=True))
            except (binascii.Error, ValueError):
                skipped.append({"path": path, "reason": "rejected by server: bad encoding"})
                continue
            if len(ok) >= lim.max_output_files or total + size > lim.max_output_files_bytes:
                skipped.append({"path": path, "reason": "rejected by server: output limit"})
                continue
            total += size
            ok[path] = b64
        return ok, skipped[:200]

    def _record(self, res: ExecuteResult, req: ExecuteRequest, principal: str) -> None:
        metrics.CALLS.labels(res.runtime, res.network_profile, res.status, str(res.warm).lower()).inc()
        metrics.RISK.labels(res.runtime, res.risk).inc()
        metrics.DURATION.labels(res.runtime).observe(res.timings.total_ms / 1000)
        for f in res.findings:
            metrics.FINDINGS.labels(f.rule, f.severity).inc()
        for e in res.audit:
            metrics.AUDIT_EVENTS.labels(e.source, e.kind).inc()
        line = {
            "msg": "sandbox call", "call_id": res.call_id, "principal": principal, "labels": req.labels,
            "runtime": res.runtime, "network_profile": res.network_profile, "language": req.language,
            "code_sha256": hashlib.sha256(req.code.encode()).hexdigest(), "status": res.status,
            "exit_code": res.exit_code, "risk": res.risk, "findings": [f.rule for f in res.findings],
            "audit_events": len(res.audit), "warm": res.warm, "total_ms": res.timings.total_ms, "pod": res.pod,
        }
        if self.cfg.log_code:
            line["code"] = req.code
        audit_log.info(json.dumps(line))


def _b64text(v) -> str:
    if not v:
        return ""
    try:
        return base64.b64decode(v).decode("utf-8", errors="replace")
    except (binascii.Error, ValueError):
        return ""


def _tmp_bytes(q: str) -> int:
    from .podspec import parse_quantity
    return parse_quantity(q)
