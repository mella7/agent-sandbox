"""Python client for agent-sandbox."""

from __future__ import annotations

import base64
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx

SEVERITY = {"none": 0, "info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}


class SandboxError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(f"{status}: {message}")
        self.status = status
        self.message = message


@dataclass
class Finding:
    rule: str
    severity: str
    summary: str
    events: list[int] = field(default_factory=list)


@dataclass
class Result:
    call_id: str
    status: str
    exit_code: int | None
    signal: str | None
    stdout: str
    stderr: str
    stdout_truncated: bool
    stderr_truncated: bool
    files: dict[str, bytes]
    skipped_outputs: list[dict]
    audit: list[dict]
    audit_coverage: dict
    findings: list[Finding]
    risk: str
    timings: dict
    runtime: str
    network_profile: str
    pod: str | None
    warm: bool
    error: str | None
    raw: dict = field(repr=False, default_factory=dict)

    @classmethod
    def from_json(cls, d: dict) -> Result:
        return cls(
            call_id=d["call_id"], status=d["status"], exit_code=d.get("exit_code"), signal=d.get("signal"),
            stdout=d.get("stdout", ""), stderr=d.get("stderr", ""),
            stdout_truncated=d.get("stdout_truncated", False), stderr_truncated=d.get("stderr_truncated", False),
            files={k: base64.b64decode(v) for k, v in (d.get("output_files") or {}).items()},
            skipped_outputs=d.get("skipped_outputs") or [], audit=d.get("audit") or [],
            audit_coverage=d.get("audit_coverage") or {},
            findings=[Finding(**f) for f in d.get("findings") or []], risk=d.get("risk", "none"),
            timings=d.get("timings") or {}, runtime=d.get("runtime", ""), network_profile=d.get("network_profile", ""),
            pod=d.get("pod"), warm=d.get("warm", False), error=d.get("error"), raw=d,
        )

    @property
    def ok(self) -> bool:
        return self.status == "ok" and self.exit_code == 0

    def risk_at_least(self, level: str) -> bool:
        return SEVERITY.get(self.risk, 0) >= SEVERITY[level]

    def events(self, kind: str | None = None, **match: Any) -> list[dict]:
        """Filter the audit trail, e.g. result.events("connect", dest_ip="169.254.169.254")."""
        out = []
        for e in self.audit:
            if kind and e.get("kind") != kind:
                continue
            if all(e.get(k) == v for k, v in match.items()):
                out.append(e)
        return out

    def audit_table(self, limit: int = 40) -> str:
        """Plain text view of the audit trail, handy in notebooks and logs."""
        rows = []
        for e in self.audit[:limit]:
            what = (e.get("path") or e.get("dest_name")
                    or (f"{e.get('dest_ip')}:{e.get('dest_port')}" if e.get("dest_ip") else None)
                    or e.get("syscall") or e.get("args") or e.get("detail") or "")
            rows.append(f"{e.get('source', ''):8} {e.get('kind', ''):9} {e.get('verdict', ''):8} {what}")
        if len(self.audit) > limit:
            rows.append(f"... {len(self.audit) - limit} more")
        return "\n".join(rows)


def _encode_files(files: dict[str, bytes | str | Path] | None) -> dict[str, str]:
    out = {}
    for path, content in (files or {}).items():
        if isinstance(content, Path):
            content = content.read_bytes()
        if isinstance(content, str):
            content = content.encode()
        out[path] = base64.b64encode(content).decode()
    return out


def _body(code, language, files, stdin, env, timeout, network, runtime, image, warm, labels) -> dict:
    body: dict[str, Any] = {"code": code, "language": language, "files": _encode_files(files),
                            "env": env or {}, "labels": labels or {}}
    if stdin is not None:
        body["stdin"] = base64.b64encode(stdin.encode() if isinstance(stdin, str) else stdin).decode()
    for k, v in (("timeout_seconds", timeout), ("network_profile", network), ("runtime", runtime),
                 ("image", image), ("warm", warm)):
        if v is not None:
            body[k] = v
    return body


def _raise(resp: httpx.Response) -> None:
    if resp.status_code >= 400:
        try:
            msg = resp.json().get("detail", resp.text)
        except ValueError:
            msg = resp.text
        raise SandboxError(resp.status_code, str(msg))


class Client:
    """Synchronous client.

    >>> sb = Client("http://localhost:8080", token="...")
    >>> r = sb.run("print(2 + 2)")
    >>> r.stdout
    '4\\n'
    """

    def __init__(self, url: str | None = None, token: str | None = None, timeout: float = 360):
        self.url = (url or os.environ.get("AGENT_SANDBOX_URL", "http://localhost:8080")).rstrip("/")
        token = token or os.environ.get("AGENT_SANDBOX_TOKEN")
        headers = {"authorization": f"Bearer {token}"} if token else {}
        self._http = httpx.Client(base_url=self.url, headers=headers, timeout=timeout)

    def run(self, code: str, language: str = "python", *, files=None, stdin=None, env=None,
            timeout: float | None = None, network: str | None = None, runtime: str | None = None,
            image: str | None = None, warm: bool | None = None, labels: dict | None = None) -> Result:
        body = _body(code, language, files, stdin, env, timeout, network, runtime, image, warm, labels)
        resp = self._http.post("/v1/execute", json=body)
        _raise(resp)
        return Result.from_json(resp.json())

    def shell(self, command: str, **kw) -> Result:
        return self.run(command, language="bash", **kw)

    def runtimes(self) -> list[dict]:
        resp = self._http.get("/v1/runtimes")
        _raise(resp)
        return resp.json()

    def profiles(self) -> list[dict]:
        resp = self._http.get("/v1/profiles")
        _raise(resp)
        return resp.json()

    def call_audit(self, call_id: str) -> list[dict]:
        resp = self._http.get(f"/v1/calls/{call_id}/audit")
        _raise(resp)
        return resp.json()["audit"]

    def close(self) -> None:
        self._http.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


class AsyncClient:
    def __init__(self, url: str | None = None, token: str | None = None, timeout: float = 360):
        self.url = (url or os.environ.get("AGENT_SANDBOX_URL", "http://localhost:8080")).rstrip("/")
        token = token or os.environ.get("AGENT_SANDBOX_TOKEN")
        headers = {"authorization": f"Bearer {token}"} if token else {}
        self._http = httpx.AsyncClient(base_url=self.url, headers=headers, timeout=timeout)

    async def run(self, code: str, language: str = "python", *, files=None, stdin=None, env=None,
                  timeout: float | None = None, network: str | None = None, runtime: str | None = None,
                  image: str | None = None, warm: bool | None = None, labels: dict | None = None) -> Result:
        body = _body(code, language, files, stdin, env, timeout, network, runtime, image, warm, labels)
        resp = await self._http.post("/v1/execute", json=body)
        _raise(resp)
        return Result.from_json(resp.json())

    async def profiles(self) -> list[dict]:
        resp = await self._http.get("/v1/profiles")
        _raise(resp)
        return resp.json()

    async def runtimes(self) -> list[dict]:
        resp = await self._http.get("/v1/runtimes")
        _raise(resp)
        return resp.json()

    async def call_audit(self, call_id: str) -> list[dict]:
        resp = await self._http.get(f"/v1/calls/{call_id}/audit")
        _raise(resp)
        return resp.json()["audit"]

    async def aclose(self) -> None:
        await self._http.aclose()
