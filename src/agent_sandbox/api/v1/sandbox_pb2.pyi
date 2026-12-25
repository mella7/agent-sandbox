from google.protobuf.internal import containers as _containers
from google.protobuf.internal import enum_type_wrapper as _enum_type_wrapper
from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from collections.abc import Iterable as _Iterable, Mapping as _Mapping
from typing import ClassVar as _ClassVar, Optional as _Optional, Union as _Union

DESCRIPTOR: _descriptor.FileDescriptor

class WarmMode(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    WARM_AUTO: _ClassVar[WarmMode]
    WARM_ALWAYS_COLD: _ClassVar[WarmMode]
WARM_AUTO: WarmMode
WARM_ALWAYS_COLD: WarmMode

class ExecuteRequest(_message.Message):
    __slots__ = ("language", "code", "files", "stdin", "env", "timeout_seconds", "network_profile", "runtime", "image", "warm", "labels")
    class FilesEntry(_message.Message):
        __slots__ = ("key", "value")
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: bytes
        def __init__(self, key: _Optional[str] = ..., value: _Optional[bytes] = ...) -> None: ...
    class EnvEntry(_message.Message):
        __slots__ = ("key", "value")
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: str
        def __init__(self, key: _Optional[str] = ..., value: _Optional[str] = ...) -> None: ...
    class LabelsEntry(_message.Message):
        __slots__ = ("key", "value")
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: str
        def __init__(self, key: _Optional[str] = ..., value: _Optional[str] = ...) -> None: ...
    LANGUAGE_FIELD_NUMBER: _ClassVar[int]
    CODE_FIELD_NUMBER: _ClassVar[int]
    FILES_FIELD_NUMBER: _ClassVar[int]
    STDIN_FIELD_NUMBER: _ClassVar[int]
    ENV_FIELD_NUMBER: _ClassVar[int]
    TIMEOUT_SECONDS_FIELD_NUMBER: _ClassVar[int]
    NETWORK_PROFILE_FIELD_NUMBER: _ClassVar[int]
    RUNTIME_FIELD_NUMBER: _ClassVar[int]
    IMAGE_FIELD_NUMBER: _ClassVar[int]
    WARM_FIELD_NUMBER: _ClassVar[int]
    LABELS_FIELD_NUMBER: _ClassVar[int]
    language: str
    code: str
    files: _containers.ScalarMap[str, bytes]
    stdin: bytes
    env: _containers.ScalarMap[str, str]
    timeout_seconds: float
    network_profile: str
    runtime: str
    image: str
    warm: WarmMode
    labels: _containers.ScalarMap[str, str]
    def __init__(self, language: _Optional[str] = ..., code: _Optional[str] = ..., files: _Optional[_Mapping[str, bytes]] = ..., stdin: _Optional[bytes] = ..., env: _Optional[_Mapping[str, str]] = ..., timeout_seconds: _Optional[float] = ..., network_profile: _Optional[str] = ..., runtime: _Optional[str] = ..., image: _Optional[str] = ..., warm: _Optional[_Union[WarmMode, str]] = ..., labels: _Optional[_Mapping[str, str]] = ...) -> None: ...

class AuditEvent(_message.Message):
    __slots__ = ("time", "source", "kind", "pod", "pid", "uid", "binary", "args", "path", "flags", "dest_ip", "dest_port", "dest_name", "protocol", "verdict", "signal", "syscall", "retval", "has_retval", "errno", "policy", "detail")
    TIME_FIELD_NUMBER: _ClassVar[int]
    SOURCE_FIELD_NUMBER: _ClassVar[int]
    KIND_FIELD_NUMBER: _ClassVar[int]
    POD_FIELD_NUMBER: _ClassVar[int]
    PID_FIELD_NUMBER: _ClassVar[int]
    UID_FIELD_NUMBER: _ClassVar[int]
    BINARY_FIELD_NUMBER: _ClassVar[int]
    ARGS_FIELD_NUMBER: _ClassVar[int]
    PATH_FIELD_NUMBER: _ClassVar[int]
    FLAGS_FIELD_NUMBER: _ClassVar[int]
    DEST_IP_FIELD_NUMBER: _ClassVar[int]
    DEST_PORT_FIELD_NUMBER: _ClassVar[int]
    DEST_NAME_FIELD_NUMBER: _ClassVar[int]
    PROTOCOL_FIELD_NUMBER: _ClassVar[int]
    VERDICT_FIELD_NUMBER: _ClassVar[int]
    SIGNAL_FIELD_NUMBER: _ClassVar[int]
    SYSCALL_FIELD_NUMBER: _ClassVar[int]
    RETVAL_FIELD_NUMBER: _ClassVar[int]
    HAS_RETVAL_FIELD_NUMBER: _ClassVar[int]
    ERRNO_FIELD_NUMBER: _ClassVar[int]
    POLICY_FIELD_NUMBER: _ClassVar[int]
    DETAIL_FIELD_NUMBER: _ClassVar[int]
    time: str
    source: str
    kind: str
    pod: str
    pid: int
    uid: int
    binary: str
    args: str
    path: str
    flags: str
    dest_ip: str
    dest_port: int
    dest_name: str
    protocol: str
    verdict: str
    signal: str
    syscall: str
    retval: int
    has_retval: bool
    errno: str
    policy: str
    detail: str
    def __init__(self, time: _Optional[str] = ..., source: _Optional[str] = ..., kind: _Optional[str] = ..., pod: _Optional[str] = ..., pid: _Optional[int] = ..., uid: _Optional[int] = ..., binary: _Optional[str] = ..., args: _Optional[str] = ..., path: _Optional[str] = ..., flags: _Optional[str] = ..., dest_ip: _Optional[str] = ..., dest_port: _Optional[int] = ..., dest_name: _Optional[str] = ..., protocol: _Optional[str] = ..., verdict: _Optional[str] = ..., signal: _Optional[str] = ..., syscall: _Optional[str] = ..., retval: _Optional[int] = ..., has_retval: _Optional[bool] = ..., errno: _Optional[str] = ..., policy: _Optional[str] = ..., detail: _Optional[str] = ...) -> None: ...

class Finding(_message.Message):
    __slots__ = ("rule", "severity", "summary", "events")
    RULE_FIELD_NUMBER: _ClassVar[int]
    SEVERITY_FIELD_NUMBER: _ClassVar[int]
    SUMMARY_FIELD_NUMBER: _ClassVar[int]
    EVENTS_FIELD_NUMBER: _ClassVar[int]
    rule: str
    severity: str
    summary: str
    events: _containers.RepeatedScalarFieldContainer[int]
    def __init__(self, rule: _Optional[str] = ..., severity: _Optional[str] = ..., summary: _Optional[str] = ..., events: _Optional[_Iterable[int]] = ...) -> None: ...

class Timings(_message.Message):
    __slots__ = ("queue_ms", "acquire_ms", "pod_ready_ms", "exec_ms", "in_pod_exec_ms", "cleanup_ms", "audit_settle_ms", "total_ms")
    QUEUE_MS_FIELD_NUMBER: _ClassVar[int]
    ACQUIRE_MS_FIELD_NUMBER: _ClassVar[int]
    POD_READY_MS_FIELD_NUMBER: _ClassVar[int]
    EXEC_MS_FIELD_NUMBER: _ClassVar[int]
    IN_POD_EXEC_MS_FIELD_NUMBER: _ClassVar[int]
    CLEANUP_MS_FIELD_NUMBER: _ClassVar[int]
    AUDIT_SETTLE_MS_FIELD_NUMBER: _ClassVar[int]
    TOTAL_MS_FIELD_NUMBER: _ClassVar[int]
    queue_ms: float
    acquire_ms: float
    pod_ready_ms: float
    exec_ms: float
    in_pod_exec_ms: float
    cleanup_ms: float
    audit_settle_ms: float
    total_ms: float
    def __init__(self, queue_ms: _Optional[float] = ..., acquire_ms: _Optional[float] = ..., pod_ready_ms: _Optional[float] = ..., exec_ms: _Optional[float] = ..., in_pod_exec_ms: _Optional[float] = ..., cleanup_ms: _Optional[float] = ..., audit_settle_ms: _Optional[float] = ..., total_ms: _Optional[float] = ...) -> None: ...

class AuditCoverage(_message.Message):
    __slots__ = ("sources", "process", "file", "network", "note")
    SOURCES_FIELD_NUMBER: _ClassVar[int]
    PROCESS_FIELD_NUMBER: _ClassVar[int]
    FILE_FIELD_NUMBER: _ClassVar[int]
    NETWORK_FIELD_NUMBER: _ClassVar[int]
    NOTE_FIELD_NUMBER: _ClassVar[int]
    sources: _containers.RepeatedScalarFieldContainer[str]
    process: bool
    file: bool
    network: bool
    note: str
    def __init__(self, sources: _Optional[_Iterable[str]] = ..., process: _Optional[bool] = ..., file: _Optional[bool] = ..., network: _Optional[bool] = ..., note: _Optional[str] = ...) -> None: ...

class SkippedOutput(_message.Message):
    __slots__ = ("path", "reason")
    PATH_FIELD_NUMBER: _ClassVar[int]
    REASON_FIELD_NUMBER: _ClassVar[int]
    path: str
    reason: str
    def __init__(self, path: _Optional[str] = ..., reason: _Optional[str] = ...) -> None: ...

class ExecuteResponse(_message.Message):
    __slots__ = ("call_id", "status", "exit_code", "has_exit_code", "signal", "stdout", "stderr", "stdout_truncated", "stderr_truncated", "output_files", "skipped_outputs", "audit", "audit_dropped", "audit_coverage", "findings", "risk", "timings", "runtime", "network_profile", "pod", "warm", "error", "session_id", "quarantined", "receipt_json")
    class OutputFilesEntry(_message.Message):
        __slots__ = ("key", "value")
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: bytes
        def __init__(self, key: _Optional[str] = ..., value: _Optional[bytes] = ...) -> None: ...
    CALL_ID_FIELD_NUMBER: _ClassVar[int]
    STATUS_FIELD_NUMBER: _ClassVar[int]
    EXIT_CODE_FIELD_NUMBER: _ClassVar[int]
    HAS_EXIT_CODE_FIELD_NUMBER: _ClassVar[int]
    SIGNAL_FIELD_NUMBER: _ClassVar[int]
    STDOUT_FIELD_NUMBER: _ClassVar[int]
    STDERR_FIELD_NUMBER: _ClassVar[int]
    STDOUT_TRUNCATED_FIELD_NUMBER: _ClassVar[int]
    STDERR_TRUNCATED_FIELD_NUMBER: _ClassVar[int]
    OUTPUT_FILES_FIELD_NUMBER: _ClassVar[int]
    SKIPPED_OUTPUTS_FIELD_NUMBER: _ClassVar[int]
    AUDIT_FIELD_NUMBER: _ClassVar[int]
    AUDIT_DROPPED_FIELD_NUMBER: _ClassVar[int]
    AUDIT_COVERAGE_FIELD_NUMBER: _ClassVar[int]
    FINDINGS_FIELD_NUMBER: _ClassVar[int]
    RISK_FIELD_NUMBER: _ClassVar[int]
    TIMINGS_FIELD_NUMBER: _ClassVar[int]
    RUNTIME_FIELD_NUMBER: _ClassVar[int]
    NETWORK_PROFILE_FIELD_NUMBER: _ClassVar[int]
    POD_FIELD_NUMBER: _ClassVar[int]
    WARM_FIELD_NUMBER: _ClassVar[int]
    ERROR_FIELD_NUMBER: _ClassVar[int]
    SESSION_ID_FIELD_NUMBER: _ClassVar[int]
    QUARANTINED_FIELD_NUMBER: _ClassVar[int]
    RECEIPT_JSON_FIELD_NUMBER: _ClassVar[int]
    call_id: str
    status: str
    exit_code: int
    has_exit_code: bool
    signal: str
    stdout: str
    stderr: str
    stdout_truncated: bool
    stderr_truncated: bool
    output_files: _containers.ScalarMap[str, bytes]
    skipped_outputs: _containers.RepeatedCompositeFieldContainer[SkippedOutput]
    audit: _containers.RepeatedCompositeFieldContainer[AuditEvent]
    audit_dropped: int
    audit_coverage: AuditCoverage
    findings: _containers.RepeatedCompositeFieldContainer[Finding]
    risk: str
    timings: Timings
    runtime: str
    network_profile: str
    pod: str
    warm: bool
    error: str
    session_id: str
    quarantined: _containers.RepeatedScalarFieldContainer[str]
    receipt_json: str
    def __init__(self, call_id: _Optional[str] = ..., status: _Optional[str] = ..., exit_code: _Optional[int] = ..., has_exit_code: _Optional[bool] = ..., signal: _Optional[str] = ..., stdout: _Optional[str] = ..., stderr: _Optional[str] = ..., stdout_truncated: _Optional[bool] = ..., stderr_truncated: _Optional[bool] = ..., output_files: _Optional[_Mapping[str, bytes]] = ..., skipped_outputs: _Optional[_Iterable[_Union[SkippedOutput, _Mapping]]] = ..., audit: _Optional[_Iterable[_Union[AuditEvent, _Mapping]]] = ..., audit_dropped: _Optional[int] = ..., audit_coverage: _Optional[_Union[AuditCoverage, _Mapping]] = ..., findings: _Optional[_Iterable[_Union[Finding, _Mapping]]] = ..., risk: _Optional[str] = ..., timings: _Optional[_Union[Timings, _Mapping]] = ..., runtime: _Optional[str] = ..., network_profile: _Optional[str] = ..., pod: _Optional[str] = ..., warm: _Optional[bool] = ..., error: _Optional[str] = ..., session_id: _Optional[str] = ..., quarantined: _Optional[_Iterable[str]] = ..., receipt_json: _Optional[str] = ...) -> None: ...

class CreateSessionRequest(_message.Message):
    __slots__ = ("runtime", "network_profile", "image", "ttl_seconds", "labels")
    class LabelsEntry(_message.Message):
        __slots__ = ("key", "value")
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: str
        def __init__(self, key: _Optional[str] = ..., value: _Optional[str] = ...) -> None: ...
    RUNTIME_FIELD_NUMBER: _ClassVar[int]
    NETWORK_PROFILE_FIELD_NUMBER: _ClassVar[int]
    IMAGE_FIELD_NUMBER: _ClassVar[int]
    TTL_SECONDS_FIELD_NUMBER: _ClassVar[int]
    LABELS_FIELD_NUMBER: _ClassVar[int]
    runtime: str
    network_profile: str
    image: str
    ttl_seconds: int
    labels: _containers.ScalarMap[str, str]
    def __init__(self, runtime: _Optional[str] = ..., network_profile: _Optional[str] = ..., image: _Optional[str] = ..., ttl_seconds: _Optional[int] = ..., labels: _Optional[_Mapping[str, str]] = ...) -> None: ...

class SessionInfo(_message.Message):
    __slots__ = ("session_id", "runtime", "network_profile", "image", "pod", "created_at", "expires_at", "calls", "state", "closed_reason", "labels", "last_used_at")
    class LabelsEntry(_message.Message):
        __slots__ = ("key", "value")
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: str
        def __init__(self, key: _Optional[str] = ..., value: _Optional[str] = ...) -> None: ...
    SESSION_ID_FIELD_NUMBER: _ClassVar[int]
    RUNTIME_FIELD_NUMBER: _ClassVar[int]
    NETWORK_PROFILE_FIELD_NUMBER: _ClassVar[int]
    IMAGE_FIELD_NUMBER: _ClassVar[int]
    POD_FIELD_NUMBER: _ClassVar[int]
    CREATED_AT_FIELD_NUMBER: _ClassVar[int]
    EXPIRES_AT_FIELD_NUMBER: _ClassVar[int]
    CALLS_FIELD_NUMBER: _ClassVar[int]
    STATE_FIELD_NUMBER: _ClassVar[int]
    CLOSED_REASON_FIELD_NUMBER: _ClassVar[int]
    LABELS_FIELD_NUMBER: _ClassVar[int]
    LAST_USED_AT_FIELD_NUMBER: _ClassVar[int]
    session_id: str
    runtime: str
    network_profile: str
    image: str
    pod: str
    created_at: float
    expires_at: float
    calls: int
    state: str
    closed_reason: str
    labels: _containers.ScalarMap[str, str]
    last_used_at: float
    def __init__(self, session_id: _Optional[str] = ..., runtime: _Optional[str] = ..., network_profile: _Optional[str] = ..., image: _Optional[str] = ..., pod: _Optional[str] = ..., created_at: _Optional[float] = ..., expires_at: _Optional[float] = ..., calls: _Optional[int] = ..., state: _Optional[str] = ..., closed_reason: _Optional[str] = ..., labels: _Optional[_Mapping[str, str]] = ..., last_used_at: _Optional[float] = ...) -> None: ...

class ExecuteInSessionRequest(_message.Message):
    __slots__ = ("session_id", "request")
    SESSION_ID_FIELD_NUMBER: _ClassVar[int]
    REQUEST_FIELD_NUMBER: _ClassVar[int]
    session_id: str
    request: ExecuteRequest
    def __init__(self, session_id: _Optional[str] = ..., request: _Optional[_Union[ExecuteRequest, _Mapping]] = ...) -> None: ...

class DeleteSessionRequest(_message.Message):
    __slots__ = ("session_id",)
    SESSION_ID_FIELD_NUMBER: _ClassVar[int]
    session_id: str
    def __init__(self, session_id: _Optional[str] = ...) -> None: ...

class GetSessionRequest(_message.Message):
    __slots__ = ("session_id",)
    SESSION_ID_FIELD_NUMBER: _ClassVar[int]
    session_id: str
    def __init__(self, session_id: _Optional[str] = ...) -> None: ...

class ListSessionsRequest(_message.Message):
    __slots__ = ()
    def __init__(self) -> None: ...

class ListSessionsResponse(_message.Message):
    __slots__ = ("sessions",)
    SESSIONS_FIELD_NUMBER: _ClassVar[int]
    sessions: _containers.RepeatedCompositeFieldContainer[SessionInfo]
    def __init__(self, sessions: _Optional[_Iterable[_Union[SessionInfo, _Mapping]]] = ...) -> None: ...

class ListRuntimesRequest(_message.Message):
    __slots__ = ()
    def __init__(self) -> None: ...

class RuntimeInfo(_message.Message):
    __slots__ = ("name", "runtime_class", "description", "audit_coverage", "warm_pools")
    NAME_FIELD_NUMBER: _ClassVar[int]
    RUNTIME_CLASS_FIELD_NUMBER: _ClassVar[int]
    DESCRIPTION_FIELD_NUMBER: _ClassVar[int]
    AUDIT_COVERAGE_FIELD_NUMBER: _ClassVar[int]
    WARM_POOLS_FIELD_NUMBER: _ClassVar[int]
    name: str
    runtime_class: str
    description: str
    audit_coverage: AuditCoverage
    warm_pools: _containers.RepeatedScalarFieldContainer[str]
    def __init__(self, name: _Optional[str] = ..., runtime_class: _Optional[str] = ..., description: _Optional[str] = ..., audit_coverage: _Optional[_Union[AuditCoverage, _Mapping]] = ..., warm_pools: _Optional[_Iterable[str]] = ...) -> None: ...

class ListRuntimesResponse(_message.Message):
    __slots__ = ("runtimes",)
    RUNTIMES_FIELD_NUMBER: _ClassVar[int]
    runtimes: _containers.RepeatedCompositeFieldContainer[RuntimeInfo]
    def __init__(self, runtimes: _Optional[_Iterable[_Union[RuntimeInfo, _Mapping]]] = ...) -> None: ...

class ListNetworkProfilesRequest(_message.Message):
    __slots__ = ()
    def __init__(self) -> None: ...

class NetworkProfile(_message.Message):
    __slots__ = ("name", "description", "dns", "allowed_fqdns")
    NAME_FIELD_NUMBER: _ClassVar[int]
    DESCRIPTION_FIELD_NUMBER: _ClassVar[int]
    DNS_FIELD_NUMBER: _ClassVar[int]
    ALLOWED_FQDNS_FIELD_NUMBER: _ClassVar[int]
    name: str
    description: str
    dns: bool
    allowed_fqdns: _containers.RepeatedScalarFieldContainer[str]
    def __init__(self, name: _Optional[str] = ..., description: _Optional[str] = ..., dns: _Optional[bool] = ..., allowed_fqdns: _Optional[_Iterable[str]] = ...) -> None: ...

class ListNetworkProfilesResponse(_message.Message):
    __slots__ = ("profiles",)
    PROFILES_FIELD_NUMBER: _ClassVar[int]
    profiles: _containers.RepeatedCompositeFieldContainer[NetworkProfile]
    def __init__(self, profiles: _Optional[_Iterable[_Union[NetworkProfile, _Mapping]]] = ...) -> None: ...

class GetCallAuditRequest(_message.Message):
    __slots__ = ("call_id",)
    CALL_ID_FIELD_NUMBER: _ClassVar[int]
    call_id: str
    def __init__(self, call_id: _Optional[str] = ...) -> None: ...

class GetCallAuditResponse(_message.Message):
    __slots__ = ("audit", "audit_dropped")
    AUDIT_FIELD_NUMBER: _ClassVar[int]
    AUDIT_DROPPED_FIELD_NUMBER: _ClassVar[int]
    audit: _containers.RepeatedCompositeFieldContainer[AuditEvent]
    audit_dropped: int
    def __init__(self, audit: _Optional[_Iterable[_Union[AuditEvent, _Mapping]]] = ..., audit_dropped: _Optional[int] = ...) -> None: ...
