from collections.abc import Iterable as _Iterable
from collections.abc import Mapping as _Mapping
from typing import ClassVar as _ClassVar

from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from google.protobuf.internal import containers as _containers
from google.protobuf.internal import enum_type_wrapper as _enum_type_wrapper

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
        def __init__(self, key: str | None = ..., value: bytes | None = ...) -> None: ...
    class EnvEntry(_message.Message):
        __slots__ = ("key", "value")
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: str
        def __init__(self, key: str | None = ..., value: str | None = ...) -> None: ...
    class LabelsEntry(_message.Message):
        __slots__ = ("key", "value")
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: str
        def __init__(self, key: str | None = ..., value: str | None = ...) -> None: ...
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
    def __init__(self, language: str | None = ..., code: str | None = ..., files: _Mapping[str, bytes] | None = ..., stdin: bytes | None = ..., env: _Mapping[str, str] | None = ..., timeout_seconds: float | None = ..., network_profile: str | None = ..., runtime: str | None = ..., image: str | None = ..., warm: WarmMode | str | None = ..., labels: _Mapping[str, str] | None = ...) -> None: ...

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
    def __init__(self, time: str | None = ..., source: str | None = ..., kind: str | None = ..., pod: str | None = ..., pid: int | None = ..., uid: int | None = ..., binary: str | None = ..., args: str | None = ..., path: str | None = ..., flags: str | None = ..., dest_ip: str | None = ..., dest_port: int | None = ..., dest_name: str | None = ..., protocol: str | None = ..., verdict: str | None = ..., signal: str | None = ..., syscall: str | None = ..., retval: int | None = ..., has_retval: bool | None = ..., errno: str | None = ..., policy: str | None = ..., detail: str | None = ...) -> None: ...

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
    def __init__(self, rule: str | None = ..., severity: str | None = ..., summary: str | None = ..., events: _Iterable[int] | None = ...) -> None: ...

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
    def __init__(self, queue_ms: float | None = ..., acquire_ms: float | None = ..., pod_ready_ms: float | None = ..., exec_ms: float | None = ..., in_pod_exec_ms: float | None = ..., cleanup_ms: float | None = ..., audit_settle_ms: float | None = ..., total_ms: float | None = ...) -> None: ...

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
    def __init__(self, sources: _Iterable[str] | None = ..., process: bool | None = ..., file: bool | None = ..., network: bool | None = ..., note: str | None = ...) -> None: ...

class SkippedOutput(_message.Message):
    __slots__ = ("path", "reason")
    PATH_FIELD_NUMBER: _ClassVar[int]
    REASON_FIELD_NUMBER: _ClassVar[int]
    path: str
    reason: str
    def __init__(self, path: str | None = ..., reason: str | None = ...) -> None: ...

class ExecuteResponse(_message.Message):
    __slots__ = ("call_id", "status", "exit_code", "has_exit_code", "signal", "stdout", "stderr", "stdout_truncated", "stderr_truncated", "output_files", "skipped_outputs", "audit", "audit_dropped", "audit_coverage", "findings", "risk", "timings", "runtime", "network_profile", "pod", "warm", "error")
    class OutputFilesEntry(_message.Message):
        __slots__ = ("key", "value")
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: bytes
        def __init__(self, key: str | None = ..., value: bytes | None = ...) -> None: ...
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
    def __init__(self, call_id: str | None = ..., status: str | None = ..., exit_code: int | None = ..., has_exit_code: bool | None = ..., signal: str | None = ..., stdout: str | None = ..., stderr: str | None = ..., stdout_truncated: bool | None = ..., stderr_truncated: bool | None = ..., output_files: _Mapping[str, bytes] | None = ..., skipped_outputs: _Iterable[SkippedOutput | _Mapping] | None = ..., audit: _Iterable[AuditEvent | _Mapping] | None = ..., audit_dropped: int | None = ..., audit_coverage: AuditCoverage | _Mapping | None = ..., findings: _Iterable[Finding | _Mapping] | None = ..., risk: str | None = ..., timings: Timings | _Mapping | None = ..., runtime: str | None = ..., network_profile: str | None = ..., pod: str | None = ..., warm: bool | None = ..., error: str | None = ...) -> None: ...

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
    def __init__(self, name: str | None = ..., runtime_class: str | None = ..., description: str | None = ..., audit_coverage: AuditCoverage | _Mapping | None = ..., warm_pools: _Iterable[str] | None = ...) -> None: ...

class ListRuntimesResponse(_message.Message):
    __slots__ = ("runtimes",)
    RUNTIMES_FIELD_NUMBER: _ClassVar[int]
    runtimes: _containers.RepeatedCompositeFieldContainer[RuntimeInfo]
    def __init__(self, runtimes: _Iterable[RuntimeInfo | _Mapping] | None = ...) -> None: ...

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
    def __init__(self, name: str | None = ..., description: str | None = ..., dns: bool | None = ..., allowed_fqdns: _Iterable[str] | None = ...) -> None: ...

class ListNetworkProfilesResponse(_message.Message):
    __slots__ = ("profiles",)
    PROFILES_FIELD_NUMBER: _ClassVar[int]
    profiles: _containers.RepeatedCompositeFieldContainer[NetworkProfile]
    def __init__(self, profiles: _Iterable[NetworkProfile | _Mapping] | None = ...) -> None: ...

class GetCallAuditRequest(_message.Message):
    __slots__ = ("call_id",)
    CALL_ID_FIELD_NUMBER: _ClassVar[int]
    call_id: str
    def __init__(self, call_id: str | None = ...) -> None: ...

class GetCallAuditResponse(_message.Message):
    __slots__ = ("audit", "audit_dropped")
    AUDIT_FIELD_NUMBER: _ClassVar[int]
    AUDIT_DROPPED_FIELD_NUMBER: _ClassVar[int]
    audit: _containers.RepeatedCompositeFieldContainer[AuditEvent]
    audit_dropped: int
    def __init__(self, audit: _Iterable[AuditEvent | _Mapping] | None = ..., audit_dropped: int | None = ...) -> None: ...
