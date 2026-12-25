"""Per-key policy, rate limits and quarantine.

Policy answers "may this key do this at all". Quarantine answers "has this
agent already tried something it shouldn't have". A quarantined scope is
refused until it expires or an admin key releases it.
"""

from __future__ import annotations

import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass

from .config import Config, Policy
from .models import SEVERITY_ORDER


class Forbidden(Exception):
    """The key's policy doesn't allow this. HTTP 403 / gRPC PERMISSION_DENIED."""


class RateLimited(Exception):
    """Per-key rate or concurrency limit. HTTP 429 / gRPC RESOURCE_EXHAUSTED."""


class Quarantined(Exception):
    """HTTP 423 / gRPC PERMISSION_DENIED (reason "quarantined")."""

    def __init__(self, scope: str, entry: QuarantineEntry):
        super().__init__(f"quarantined ({scope}): {entry.reason}")
        self.scope = scope
        self.entry = entry


@dataclass
class QuarantineEntry:
    scope: str
    reason: str
    call_id: str
    risk: str
    since: float
    until: float

    def as_dict(self) -> dict:
        return {"scope": self.scope, "reason": self.reason, "call_id": self.call_id, "risk": self.risk,
                "since": self.since, "until": self.until}


class Guard:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        self._lock = threading.Lock()
        self._buckets: dict[str, tuple[float, float]] = {}  # principal -> (tokens, last refill)
        self._inflight: dict[str, int] = {}
        self._quarantine: dict[str, QuarantineEntry] = {}

    # -------------------------------------------------------------- policy

    def policy(self, principal: str) -> Policy:
        return self.cfg.policy(principal)

    def check(self, principal: str, *, runtime: str, profile: str, image: str, timeout: float,
              session: bool = False) -> None:
        p = self.policy(principal)
        if p.runtimes is not None and runtime not in p.runtimes:
            raise Forbidden(f"key {principal!r} may not use runtime {runtime!r} (allowed: {p.runtimes})")
        if p.network_profiles is not None and profile not in p.network_profiles:
            raise Forbidden(f"key {principal!r} may not use network profile {profile!r} (allowed: {p.network_profiles})")
        if p.images is not None and image not in p.images:
            raise Forbidden(f"key {principal!r} may not use image {image!r} (allowed: {p.images})")
        if p.max_timeout_seconds is not None and timeout > p.max_timeout_seconds:
            raise Forbidden(f"key {principal!r}: timeout above {p.max_timeout_seconds}s")
        if session and not p.sessions:
            raise Forbidden(f"key {principal!r} may not open sessions")

    def is_admin(self, principal: str) -> bool:
        return self.policy(principal).admin or principal == "anonymous" and self.cfg.auth_disabled

    def take_token(self, principal: str) -> None:
        rate = self.policy(principal).rate_per_minute
        if not rate:
            return
        now = time.monotonic()
        with self._lock:
            tokens, last = self._buckets.get(principal, (float(rate), now))
            tokens = min(float(rate), tokens + (now - last) * rate / 60.0)
            if tokens < 1.0:
                self._buckets[principal] = (tokens, now)
                raise RateLimited(f"key {principal!r}: more than {rate} calls per minute")
            self._buckets[principal] = (tokens - 1.0, now)

    @contextmanager
    def slot(self, principal: str):
        limit = self.policy(principal).max_concurrency
        with self._lock:
            n = self._inflight.get(principal, 0)
            if limit is not None and n >= limit:
                raise RateLimited(f"key {principal!r}: {limit} calls already running")
            self._inflight[principal] = n + 1
        try:
            yield
        finally:
            with self._lock:
                self._inflight[principal] -= 1

    # ---------------------------------------------------------- quarantine

    def scopes_for(self, principal: str, session_id: str | None, labels: dict[str, str]) -> list[str]:
        out = []
        for scope in self.cfg.quarantine.scopes:
            if scope == "session" and session_id:
                out.append(f"session:{session_id}")
            elif scope == "principal":
                out.append(f"principal:{principal}")
            elif scope.startswith("label:"):
                key = scope[6:]
                if labels.get(key):
                    out.append(f"{principal}/{key}={labels[key]}")
        return out

    def check_quarantine(self, scopes: list[str]) -> None:
        now = time.time()
        with self._lock:
            for s in scopes:
                e = self._quarantine.get(s)
                if e and e.until > now:
                    raise Quarantined(s, e)
                if e:
                    del self._quarantine[s]

    def maybe_quarantine(self, scopes: list[str], risk: str, call_id: str, summary: str) -> list[str]:
        on = self.cfg.quarantine.on
        if not on or not scopes or SEVERITY_ORDER.get(risk, 0) < SEVERITY_ORDER[on]:
            return []
        now = time.time()
        with self._lock:
            for s in scopes:
                self._quarantine[s] = QuarantineEntry(scope=s, reason=summary, call_id=call_id, risk=risk, since=now,
                                                      until=now + self.cfg.quarantine.duration_seconds)
        return scopes

    def quarantined(self) -> list[dict]:
        now = time.time()
        with self._lock:
            return [e.as_dict() for e in self._quarantine.values() if e.until > now]

    def release(self, scope: str) -> bool:
        with self._lock:
            return self._quarantine.pop(scope, None) is not None
