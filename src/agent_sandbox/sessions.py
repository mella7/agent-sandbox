"""Sessions: one sandbox pod kept for several calls.

Agents often work in steps: install a package, write a file, run it, look at
the result. A session keeps the pod (and its /tmp) between those calls while
keeping everything else per call: each call has its own call id, its own
audit slice, its own findings and receipt. Between calls the runner kills
every leftover process, so nothing started by one call runs into the next.

A session ends when it is deleted, expires (TTL), sits idle too long, hits
its call limit, has a call killed by the server-side deadline (the pod is in
an unknown state then), or has a call at or above sessions.terminate_on_risk.
State is in memory on the replica that created the session.
"""

from __future__ import annotations

import logging
import secrets
import threading
import time
from dataclasses import dataclass, field

from .backends.base import BackendError, Lease
from .config import Config
from .executor import Executor, RequestError
from .guard import Forbidden, RateLimited
from .models import SEVERITY_ORDER, ExecuteRequest, ExecuteResult, SessionCreate, SessionInfo

log = logging.getLogger(__name__)


class SessionNotFound(Exception):
    pass


class SessionClosed(Exception):
    def __init__(self, info: SessionInfo):
        super().__init__(f"session {info.session_id} is {info.state}: {info.closed_reason}")
        self.info = info


@dataclass
class Session:
    id: str
    principal: str
    runtime: object
    profile: object
    image_key: str
    lease: Lease | None
    created_at: float
    expires_at: float
    labels: dict[str, str]
    last_used_at: float = 0.0
    calls: int = 0
    state: str = "ready"
    closed_reason: str | None = None
    lock: threading.Lock = field(default_factory=threading.Lock)

    def info(self) -> SessionInfo:
        state = "busy" if self.state == "ready" and self.lock.locked() else self.state
        return SessionInfo(session_id=self.id, runtime=self.runtime.name, network_profile=self.profile.name,
                           image=self.image_key, pod=self.lease.pod if self.lease else None,
                           created_at=self.created_at, expires_at=self.expires_at,
                           last_used_at=self.last_used_at or self.created_at, calls=self.calls, state=state,
                           labels=self.labels, closed_reason=self.closed_reason)


class SessionManager:
    def __init__(self, cfg: Config, executor: Executor):
        self.cfg = cfg
        self.ex = executor
        self._lock = threading.Lock()
        self._sessions: dict[str, Session] = {}
        self._stop = threading.Event()

    def start(self) -> None:
        threading.Thread(target=self._reaper, name="session-reaper", daemon=True).start()

    def stop(self) -> None:
        self._stop.set()
        for s in list(self._sessions.values()):
            self._close(s, "server shutdown")

    # ----------------------------------------------------------------- api

    def create(self, req: SessionCreate, principal: str) -> SessionInfo:
        sc = self.cfg.sessions
        if not sc.enabled:
            raise Forbidden("sessions are disabled on this server")
        ttl = req.ttl_seconds or sc.default_ttl_seconds
        if not (30 <= ttl <= sc.max_ttl_seconds):
            raise RequestError(f"ttl_seconds must be in [30, {sc.max_ttl_seconds}]")
        probe = ExecuteRequest(code="", runtime=req.runtime, network_profile=req.network_profile, image=req.image,
                               labels=req.labels, timeout_seconds=min(self.cfg.limits.default_timeout_seconds,
                                                                      self.cfg.limits.max_timeout_seconds))
        runtime, profile, image_key, image, _ = self.ex._validate(probe, principal, session=True)
        self.ex.guard.check_quarantine(self.ex.guard.scopes_for(principal, None, req.labels))
        with self._lock:
            mine = [s for s in self._sessions.values() if s.principal == principal and s.state in ("ready", "busy")]
            if len(mine) >= sc.max_per_principal:
                raise RateLimited(f"key {principal!r} already has {len(mine)} open sessions")
        sid = secrets.token_hex(6)
        try:
            lease = self.ex.backend.acquire(f"s{sid}", runtime, profile, image_key, image, ttl, False,
                                            session_id=sid)
        except BackendError as e:
            raise RequestError(f"could not start the session sandbox: {e}") from None
        now = time.time()
        s = Session(id=sid, principal=principal, runtime=runtime, profile=profile, image_key=image_key, lease=lease,
                    created_at=now, expires_at=now + ttl, labels=dict(req.labels))
        with self._lock:
            self._sessions[sid] = s
        log.info("session %s opened by %s on %s/%s (pod %s)", sid, principal, runtime.name, profile.name, lease.pod)
        return s.info()

    def get(self, sid: str, principal: str) -> SessionInfo:
        return self._owned(sid, principal).info()

    def list(self, principal: str) -> list[SessionInfo]:
        admin = self.ex.guard.is_admin(principal)
        with self._lock:
            items = list(self._sessions.values())
        return [s.info() for s in items if admin or s.principal == principal]

    def execute(self, sid: str, req: ExecuteRequest, principal: str) -> ExecuteResult:
        s = self._owned(sid, principal)
        for field_name, fixed in (("runtime", s.runtime.name), ("network_profile", s.profile.name),
                                  ("image", s.image_key)):
            asked = getattr(req, field_name)
            if asked not in (None, fixed):
                raise RequestError(f"{field_name} is fixed for a session ({fixed!r}); open another session")
        req = req.model_copy(update={"runtime": s.runtime.name, "network_profile": s.profile.name,
                                     "image": s.image_key, "labels": {**s.labels, **req.labels}})
        _, _, _, _, timeout = self.ex._validate(req, principal, session=True)
        if not s.lock.acquire(timeout=timeout + 30):
            raise RateLimited(f"session {sid} is busy with another call")
        try:
            if s.state != "ready":
                raise SessionClosed(s.info())
            if time.time() + timeout > s.expires_at:
                raise RequestError(f"session {sid} expires before this call could finish; open a new session")
            res = self.ex.execute_in_lease(s.lease, req, principal, sid, s.runtime, s.profile, timeout)
            s.calls += 1
            s.last_used_at = time.time()
        finally:
            s.lock.release()

        reason = None
        on = self.cfg.sessions.terminate_on_risk
        if res.status == "timeout":
            reason = "a call hit the server-side deadline; the pod's state is unknown"
        elif on and SEVERITY_ORDER.get(res.risk, 0) >= SEVERITY_ORDER[on]:
            reason = f"call {res.call_id} scored {res.risk}"
        elif s.calls >= self.cfg.sessions.max_calls:
            reason = "call limit reached"
        if reason:
            self._close(s, reason, state="quarantined" if "scored" in reason else "closed")
        return res

    def delete(self, sid: str, principal: str) -> SessionInfo:
        s = self._owned(sid, principal)
        self._close(s, "deleted by client")
        return s.info()

    # ------------------------------------------------------------ internals

    def _owned(self, sid: str, principal: str) -> Session:
        with self._lock:
            s = self._sessions.get(sid)
        # Someone else's session is reported as missing, not forbidden, so
        # session ids can't be probed.
        if s is None or (s.principal != principal and not self.ex.guard.is_admin(principal)):
            raise SessionNotFound(sid)
        return s

    def _close(self, s: Session, reason: str, state: str = "closed") -> None:
        with self._lock:
            if s.state not in ("ready", "busy"):
                return
            s.state = state
            s.closed_reason = reason
            lease, s.lease = s.lease, None
        if lease is not None:
            try:
                self.ex.backend.release(lease)
            except Exception:
                log.exception("releasing session %s", s.id)
        log.info("session %s %s: %s", s.id, state, reason)

    def _reaper(self) -> None:
        sc = self.cfg.sessions
        while not self._stop.wait(5):
            now = time.time()
            with self._lock:
                items = list(self._sessions.values())
            for s in items:
                if s.state == "ready" and not s.lock.locked():
                    if now >= s.expires_at:
                        self._close(s, "expired")
                    elif now - (s.last_used_at or s.created_at) > sc.idle_timeout_seconds:
                        self._close(s, "idle timeout")
                # forget closed sessions after a while
                if s.state not in ("ready", "busy") and now - s.expires_at > 3600:
                    with self._lock:
                        self._sessions.pop(s.id, None)
