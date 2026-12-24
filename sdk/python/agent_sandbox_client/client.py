"""Python client for agent-sandbox."""

from __future__ import annotations

import base64
import hashlib
import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx

SEVERITY = {"none": 0, "info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}


class SandboxError(Exception):
    def __init__(self, status: int, message: str, detail: Any = None):
        super().__init__(f"{status}: {message}")
        self.status = status
        self.message = message
        self.detail = detail

    @property
    def quarantined(self) -> bool:
        return self.status == 423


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
    session_id: str | None = None
    quarantined: list[str] = field(default_factory=list)
    receipt: dict | None = None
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
            pod=d.get("pod"), warm=d.get("warm", False), error=d.get("error"), session_id=d.get("session_id"),
            quarantined=d.get("quarantined") or [], receipt=d.get("receipt"), raw=d,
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
            detail = resp.json().get("detail", resp.text)
        except ValueError:
            detail = resp.text
        msg = detail.get("message", str(detail)) if isinstance(detail, dict) else str(detail)
        raise SandboxError(resp.status_code, msg, detail)


# ------------------------------------------------------------------- receipts

def _canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def _sha(data: bytes | str) -> str:
    return hashlib.sha256(data.encode() if isinstance(data, str) else data).hexdigest()


def verify_receipt(receipt: dict, public_key: str) -> bool:
    """Check an Ed25519 receipt signature offline. public_key: base64 raw key from /v1/receipts/keys."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(public_key))
    try:
        pub.verify(base64.b64decode(receipt["signature"]), _canonical(receipt["payload"]))
        return True
    except Exception:
        return False


def receipt_mismatches(result: Result) -> list[str]:
    """Fields of a result that don't match what its receipt says (empty list = consistent)."""
    if not result.receipt:
        return ["no receipt"]
    p = result.receipt["payload"]
    bad = []
    checks = {
        "call_id": result.call_id, "status": result.status, "exit_code": result.exit_code, "risk": result.risk,
        "stdout_sha256": _sha(result.stdout), "stderr_sha256": _sha(result.stderr),
        "audit_sha256": _sha(_canonical(result.audit)),
        "outputs_sha256": {k: _sha(v) for k, v in sorted(result.files.items())},
    }
    for k, v in checks.items():
        if p.get(k) != v:
            bad.append(k)
    return bad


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

    def session(self, *, runtime: str | None = None, network: str | None = None, image: str | None = None,
                ttl: int | None = None, labels: dict | None = None) -> Session:
        """Open a sandbox that keeps its /tmp across calls. Use as a context manager."""
        body = {"labels": labels or {}}
        for k, v in (("runtime", runtime), ("network_profile", network), ("image", image), ("ttl_seconds", ttl)):
            if v is not None:
                body[k] = v
        resp = self._http.post("/v1/sessions", json=body)
        _raise(resp)
        return Session(self, resp.json())

    def calls(self, min_risk: str | None = None, limit: int = 50, session_id: str | None = None) -> list[dict]:
        params = {"limit": limit, **({"min_risk": min_risk} if min_risk else {}),
                  **({"session_id": session_id} if session_id else {})}
        resp = self._http.get("/v1/calls", params=params)
        _raise(resp)
        return resp.json()

    def call(self, call_id: str) -> dict:
        resp = self._http.get(f"/v1/calls/{call_id}")
        _raise(resp)
        return resp.json()

    def receipt_keys(self) -> list[dict]:
        resp = self._http.get("/v1/receipts/keys")
        _raise(resp)
        return resp.json()

    def verify(self, result: Result | dict) -> tuple[bool, list[str]]:
        """Verify a result's receipt locally: signature with the server's public key, and contents."""
        r = result if isinstance(result, Result) else Result.from_json(result)
        if not r.receipt:
            return False, ["no receipt"]
        keys = {k["key_id"]: k for k in self.receipt_keys()}
        key = keys.get(r.receipt.get("key_id"))
        if key is None:
            return False, [f"unknown signing key {r.receipt.get('key_id')}"]
        problems = receipt_mismatches(r)
        if not verify_receipt(r.receipt, key["public_key"]):
            problems.insert(0, "signature")
        return not problems, problems

    def _post_session(self, sid: str, body: dict) -> Result:
        resp = self._http.post(f"/v1/sessions/{sid}/execute", json=body)
        _raise(resp)
        return Result.from_json(resp.json())

    def _delete_session(self, sid: str) -> dict:
        resp = self._http.delete(f"/v1/sessions/{sid}")
        if resp.status_code == 404:
            return {}
        _raise(resp)
        return resp.json()

    def close(self) -> None:
        self._http.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


class Session:
    """A sandbox kept across calls. Files in the working directory persist; processes don't."""

    def __init__(self, client: Client, info: dict):
        self._c = client
        self.info = info
        self.id = info["session_id"]

    def run(self, code: str, language: str = "python", *, files=None, stdin=None, env=None,
            timeout: float | None = None, labels: dict | None = None) -> Result:
        body = _body(code, language, files, stdin, env, timeout, None, None, None, None, labels)
        return self._c._post_session(self.id, body)

    def shell(self, command: str, **kw) -> Result:
        return self.run(command, language="bash", **kw)

    def close(self) -> dict:
        return self._c._delete_session(self.id)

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

    async def open_session(self, *, runtime: str | None = None, network: str | None = None,
                           ttl: int | None = None, labels: dict | None = None) -> str:
        body = {"labels": labels or {}}
        for k, v in (("runtime", runtime), ("network_profile", network), ("ttl_seconds", ttl)):
            if v is not None:
                body[k] = v
        resp = await self._http.post("/v1/sessions", json=body)
        _raise(resp)
        return resp.json()["session_id"]

    async def run_in_session(self, session_id: str, code: str, language: str = "python", *, files=None,
                             timeout: float | None = None, labels: dict | None = None) -> Result:
        body = _body(code, language, files, None, None, timeout, None, None, None, None, labels)
        resp = await self._http.post(f"/v1/sessions/{session_id}/execute", json=body)
        _raise(resp)
        return Result.from_json(resp.json())

    async def close_session(self, session_id: str) -> None:
        resp = await self._http.delete(f"/v1/sessions/{session_id}")
        if resp.status_code not in (200, 404):
            _raise(resp)

    async def aclose(self) -> None:
        await self._http.aclose()
