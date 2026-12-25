from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol

from ..config import ImageConfig, NetworkProfile, RuntimeConfig


class BackendError(Exception):
    """Infrastructure failure: pod could not be created, scheduled or reached."""


@dataclass
class Lease:
    pod: str
    warm: bool
    runtime: RuntimeConfig
    profile: NetworkProfile
    claimed_at: float  # wall clock, used to cut idle-time audit events from warm pods
    pod_ready_ms: float | None = None
    extra: dict = field(default_factory=dict)


@dataclass
class ExecOutcome:
    stdout: bytes
    stderr: bytes
    returncode: int | None
    timed_out: bool  # the server-side deadline fired


class Backend(Protocol):
    def acquire(
        self,
        call_id: str,
        runtime: RuntimeConfig,
        profile: NetworkProfile,
        image_key: str,
        image: ImageConfig,
        timeout_s: float,
        allow_warm: bool,
        session_id: str | None = None,
    ) -> Lease: ...

    def run(self, lease: Lease, argv: list[str], stdin: bytes, timeout_s: float) -> ExecOutcome: ...

    def release(self, lease: Lease) -> None: ...

    def start(self) -> None: ...

    def stop(self) -> None: ...

    def pool_keys(self) -> list[str]: ...
