"""Request/response models shared by the HTTP, gRPC and MCP front ends."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

Severity = Literal["info", "low", "medium", "high", "critical"]
SEVERITY_ORDER = {"none": 0, "info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}


class ExecuteRequest(BaseModel):
    language: str = "python"
    code: str = Field(..., max_length=2_000_000)
    # path -> base64 content. Written under the working directory before the
    # code runs. Anything the code writes to ./out/ comes back in output_files.
    files: dict[str, str] = {}
    stdin: str | None = Field(None, description="base64 encoded stdin")
    env: dict[str, str] = {}
    timeout_seconds: float | None = None
    network_profile: str | None = None
    runtime: str | None = None
    image: str | None = None
    # None: use a warm pod if a matching pool exists. False: always cold start.
    warm: bool | None = None
    # Free-form labels the caller wants echoed into the audit log (agent id,
    # session id, ...). Never used for policy decisions.
    labels: dict[str, str] = {}


class AuditEvent(BaseModel):
    time: str
    source: str
    kind: str  # exec | exit | file | connect | dns | flow | seccomp | syscall | lifecycle
    pod: str | None = None
    pid: int | None = None
    uid: int | None = None
    binary: str | None = None
    args: str | None = None
    path: str | None = None
    flags: str | None = None
    dest_ip: str | None = None
    dest_port: int | None = None
    dest_name: str | None = None
    protocol: str | None = None
    verdict: str = "observed"  # observed | allowed | denied | failed | killed
    signal: str | None = None
    syscall: str | None = None
    retval: int | None = None
    errno: str | None = None
    policy: str | None = None
    detail: str | None = None


class Finding(BaseModel):
    rule: str
    severity: Severity
    summary: str
    events: list[int] = []  # indexes into the audit list


class Timings(BaseModel):
    queue_ms: float = 0
    acquire_ms: float = 0
    pod_ready_ms: float | None = None
    exec_ms: float = 0
    in_pod_exec_ms: float | None = None
    cleanup_ms: float = 0
    audit_settle_ms: float = 0
    total_ms: float = 0


class AuditCoverage(BaseModel):
    sources: list[str]
    process: bool
    file: bool
    network: bool
    note: str | None = None


class ExecuteResult(BaseModel):
    call_id: str
    status: Literal["ok", "timeout", "oom", "error"]
    exit_code: int | None = None
    signal: str | None = None
    stdout: str = ""
    stderr: str = ""
    stdout_truncated: bool = False
    stderr_truncated: bool = False
    output_files: dict[str, str] = {}
    skipped_outputs: list[dict] = []
    audit: list[AuditEvent] = []
    audit_dropped: int = 0
    audit_coverage: AuditCoverage
    findings: list[Finding] = []
    risk: Literal["none", "info", "low", "medium", "high", "critical"] = "none"
    timings: Timings = Timings()
    usage: dict = {}
    runtime: str
    network_profile: str
    pod: str | None = None
    warm: bool = False
    error: str | None = None
    session_id: str | None = None
    # Scopes this call put into quarantine (see THREAT_MODEL.md).
    quarantined: list[str] = []
    # Ed25519-signed record of the call; verify with GET /v1/receipts/keys.
    receipt: dict | None = None


class SessionCreate(BaseModel):
    runtime: str | None = None
    network_profile: str | None = None
    image: str | None = None
    ttl_seconds: int | None = None
    labels: dict[str, str] = {}


class SessionInfo(BaseModel):
    session_id: str
    runtime: str
    network_profile: str
    image: str
    pod: str | None
    created_at: float
    expires_at: float
    last_used_at: float
    calls: int
    state: Literal["ready", "busy", "closed", "quarantined"]
    labels: dict[str, str] = {}
    closed_reason: str | None = None


class CallSummary(BaseModel):
    call_id: str
    time: str
    principal: str
    session_id: str | None
    labels: dict[str, str]
    language: str
    code_preview: str
    runtime: str
    network_profile: str
    status: str
    exit_code: int | None
    risk: str
    findings: list[str]
    audit_events: int
    total_ms: float
    quarantined: list[str] = []


class RuntimeInfo(BaseModel):
    name: str
    runtime_class: str | None
    description: str
    audit_coverage: AuditCoverage
    warm_pools: list[str]


class ProfileInfo(BaseModel):
    name: str
    description: str
    dns: bool
    allowed_fqdns: list[str]
