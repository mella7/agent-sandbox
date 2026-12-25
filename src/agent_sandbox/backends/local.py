"""Development backend: runs the runner as a plain subprocess on this machine.

There is NO isolation here. It exists so the API, SDK, MCP server and the
escape-test harness can be exercised without a cluster. Running the escape
suite against it is a useful sanity check: the attacks succeed and the suite
fails, which shows the tests are not passing vacuously.
"""

from __future__ import annotations

import json
import logging
import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

from ..config import Config, ImageConfig, NetworkProfile, RuntimeConfig
from .base import BackendError, ExecOutcome, Lease

log = logging.getLogger(__name__)


def find_runner() -> str:
    env = os.environ.get("AGENT_SANDBOX_LOCAL_RUNNER")
    candidates = [env] if env else []
    candidates += [
        str(Path(__file__).resolve().parents[3] / "runner" / "runner.py"),
        "/opt/agent-sandbox/runner.py",
    ]
    for c in candidates:
        if c and os.path.exists(c):
            return c
    raise BackendError("runner.py not found; set AGENT_SANDBOX_LOCAL_RUNNER")


class LocalBackend:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.runner = find_runner()
        log.warning("LOCAL BACKEND: code runs unsandboxed on this host. Development only.")

    def start(self) -> None:
        pass

    def stop(self) -> None:
        pass

    def pool_keys(self) -> list[str]:
        return []

    def acquire(self, call_id: str, runtime: RuntimeConfig, profile: NetworkProfile, image_key: str,
                image: ImageConfig, timeout_s: float, allow_warm: bool, session_id: str | None = None) -> Lease:
        root = tempfile.mkdtemp(prefix=f"agent-sandbox-{call_id}-")
        return Lease(pod=f"local-{call_id}", warm=False, runtime=runtime, profile=profile,
                     claimed_at=time.time(), pod_ready_ms=0.0, extra={"root": root})

    def run(self, lease: Lease, argv: list[str], stdin: bytes, timeout_s: float) -> ExecOutcome:
        workdir = os.path.join(lease.extra["root"], "work")
        args = list(argv)
        # Swap the in-pod runner path and workdir for local ones.
        args[2] = self.runner
        if "--workdir" in args:
            args[args.index("--workdir") + 1] = workdir
        # Never sweep here: kill(-1) on the host would kill the developer's
        # own processes. The local backend gives no isolation anyway.
        args = [a for a in args if a != "--sweep"]
        # Nor the per-UID process limit: the developer's desktop already has
        # more processes than a sandbox is allowed, so every fork would fail.
        payload = json.loads(stdin)
        payload.setdefault("limits", {})["max_procs"] = 0
        stdin = json.dumps(payload, separators=(",", ":")).encode()
        if "--nbytes" in args:
            args[args.index("--nbytes") + 1] = str(len(stdin))
        try:
            p = subprocess.run(args, input=stdin, capture_output=True, timeout=timeout_s)
            return ExecOutcome(p.stdout, p.stderr, p.returncode, False)
        except subprocess.TimeoutExpired as e:
            return ExecOutcome(e.stdout or b"", e.stderr or b"", None, True)

    def release(self, lease: Lease) -> None:
        shutil.rmtree(lease.extra["root"], ignore_errors=True)
