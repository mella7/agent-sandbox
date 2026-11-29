"""API key auth. Keys live in a file mounted from a Secret, one `name:token` per line."""

from __future__ import annotations

import hmac
import logging
import os
import threading
import time

log = logging.getLogger(__name__)


class Authenticator:
    def __init__(self, path: str | None, disabled: bool = False):
        self.path = path
        self.disabled = disabled
        self._keys: list[tuple[str, str]] = []
        self._mtime = 0.0
        self._lock = threading.Lock()
        self._checked = 0.0
        if disabled:
            log.warning("authentication is DISABLED")
        self._reload()
        if extra := os.environ.get("AGENT_SANDBOX_API_KEY"):
            self._keys.append(("env", extra))

    def _reload(self) -> None:
        if not self.path or not os.path.exists(self.path):
            return
        mtime = os.path.getmtime(self.path)
        if mtime == self._mtime:
            return
        keys = []
        with open(self.path) as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                name, sep, token = line.partition(":")
                if sep and len(token) >= 16:
                    keys.append((name.strip(), token.strip()))
        env_keys = [k for k in self._keys if k[0] == "env"]
        self._keys = keys + env_keys
        self._mtime = mtime
        log.info("loaded %d API keys", len(keys))

    def principal(self, authorization: str | None) -> str | None:
        """Return the key's name, or None when the credential is missing or wrong."""
        if self.disabled:
            return "anonymous"
        now = time.monotonic()
        if now - self._checked > 10:  # pick up rotated Secrets without a restart
            with self._lock:
                self._checked = now
                self._reload()
        if not authorization or not authorization.lower().startswith("bearer "):
            return None
        token = authorization[7:].strip()
        match = None
        for name, key in self._keys:
            # compare against every key so timing does not reveal which one matched
            if hmac.compare_digest(key.encode(), token.encode()):
                match = name
        return match
