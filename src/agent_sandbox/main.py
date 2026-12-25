"""Entry point: wires config, backend, audit sources and both APIs together."""

from __future__ import annotations

import logging
import os
import socket
import sys
from dataclasses import dataclass

import uvicorn

from .api.auth import Authenticator
from .api.grpc_server import serve as serve_grpc
from .api.http import create_app
from .audit.hub import AuditHub
from .config import Config, load_config
from .executor import Executor
from .guard import Guard
from .receipts import Signer
from .sessions import SessionManager


@dataclass
class AppState:
    cfg: Config
    backend: object
    hub: AuditHub
    executor: Executor
    auth: Authenticator
    guard: Guard
    sessions: SessionManager
    signer: Signer | None


def _api_server_ips() -> set[str]:
    ips = set()
    host = os.environ.get("KUBERNETES_SERVICE_HOST")
    if host:
        ips.add(host)
        try:
            ips |= {ai[4][0] for ai in socket.getaddrinfo("kubernetes.default.svc", 443)}
        except OSError:
            pass
    return ips


def build_state(cfg: Config) -> AppState:
    hub = AuditHub(cfg.audit.max_events_per_call, cfg.recent_calls, exit_grace=cfg.audit.exit_grace_seconds)
    if cfg.backend == "local":
        from .backends.local import LocalBackend
        backend = LocalBackend(cfg)
    else:
        from .backends.kube import KubeBackend
        backend = KubeBackend(cfg)
        if cfg.audit.tetragon.enabled:
            from .audit.tetragon import TetragonSource
            t = cfg.audit.tetragon
            hub.add_source(TetragonSource(backend.core, t.namespace, t.pod_selector, t.container,
                                          cfg.sandbox_namespace, cfg.audit.file_noise_prefixes))
        if cfg.audit.hubble.enabled:
            from .audit.hubble import HubbleSource
            hub.add_source(HubbleSource(cfg.audit.hubble.binary, cfg.audit.hubble.server, cfg.sandbox_namespace))
    if cfg.audit.falco.enabled:
        class _Falco:  # push-based: events arrive on /v1/audit/falco
            name = "falco"
            healthy = True

            def start(self, hub):
                pass
        hub.add_source(_Falco())
    guard = Guard(cfg)
    signer = Signer(cfg.receipts.key_file) if cfg.receipts.enabled else None
    from .alerts import AlertDispatcher
    executor = Executor(cfg, backend, hub, _api_server_ips(), guard=guard, signer=signer,
                        alerts=AlertDispatcher(cfg.alerts))
    auth = Authenticator(cfg.api_keys_file, cfg.auth_disabled)
    sessions = SessionManager(cfg, executor)
    return AppState(cfg=cfg, backend=backend, hub=hub, executor=executor, auth=auth, guard=guard,
                    sessions=sessions, signer=signer)


def main() -> int:
    logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"), stream=sys.stdout,
                        format="%(asctime)s %(levelname)s %(name)s %(message)s")
    cfg = load_config()
    state = build_state(cfg)
    state.backend.start()
    state.hub.start()
    state.sessions.start()
    grpc_server = serve_grpc(state, cfg.grpc_port)
    logging.getLogger(__name__).info("gRPC on :%d, HTTP on :%d, backend=%s", cfg.grpc_port, cfg.http_port, cfg.backend)
    try:
        uvicorn.run(create_app(state), host="0.0.0.0", port=cfg.http_port, log_level="warning",
                    timeout_graceful_shutdown=int(cfg.limits.max_timeout_seconds))
    finally:
        grpc_server.stop(grace=5)
        state.sessions.stop()
        state.backend.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
