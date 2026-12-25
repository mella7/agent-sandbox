"""Signed execution receipts.

A receipt is a small, canonical JSON document that says what the server ran
and what it saw: which code (by hash), on which runtime and network profile,
under which key, with which outcome, and the hash of the full audit trail.
It is signed with Ed25519 so it can be checked later, by someone who wasn't
there, without trusting whoever kept the copy.

What it proves: this server, holding this key, issued this record. What it
doesn't: that stdout is true. stdout comes from the untrusted pod; the receipt
pins it to what was returned, nothing more. The audit hash pins the
out-of-band evidence.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
from datetime import UTC, datetime

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

log = logging.getLogger(__name__)
RECEIPT_VERSION = 1


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def sha256(data: bytes | str) -> str:
    if isinstance(data, str):
        data = data.encode()
    return hashlib.sha256(data).hexdigest()


def audit_digest(events: list[dict]) -> str:
    return sha256(canonical(events))


def key_id(pub: Ed25519PublicKey) -> str:
    raw = pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return sha256(raw)[:16]


def load_key(path: str) -> Ed25519PrivateKey:
    """A PEM Ed25519 private key, or the 32-byte seed in base64 (what the Helm
    chart generates with randBytes, since Helm can't make Ed25519 PEM keys)."""
    with open(path, "rb") as f:
        data = f.read().strip()
    if data.startswith(b"-----BEGIN"):
        key = serialization.load_pem_private_key(data, password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError(f"{path}: not an Ed25519 private key")
        return key
    try:
        seed = base64.b64decode(data, validate=True)
    except ValueError:
        seed = b""
    if len(seed) != 32:
        raise ValueError(f"{path}: neither a PEM Ed25519 key nor a base64 32-byte seed")
    return Ed25519PrivateKey.from_private_bytes(seed)


class Signer:
    def __init__(self, key_file: str | None):
        self.ephemeral = False
        key = None
        if key_file and os.path.exists(key_file):
            key = load_key(key_file)
        if key is None:
            log.warning("receipts: no signing key at %s, using an ephemeral key (receipts won't verify "
                        "after a restart)", key_file)
            key = Ed25519PrivateKey.generate()
            self.ephemeral = True
        self._key = key
        self.public = key.public_key()
        self.key_id = key_id(self.public)

    def public_info(self) -> dict:
        raw = self.public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        pem = self.public.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        return {"key_id": self.key_id, "alg": "ed25519", "public_key": base64.b64encode(raw).decode(),
                "public_key_pem": pem.decode(), "ephemeral": self.ephemeral}

    def sign(self, payload: dict) -> dict:
        body = canonical(payload)
        sig = self._key.sign(body)
        return {"payload": payload, "alg": "ed25519", "key_id": self.key_id,
                "signature": base64.b64encode(sig).decode()}


def build_payload(*, result: dict, request: dict, principal: str, session_id: str | None) -> dict:
    """result and request are the JSON forms of ExecuteResult and ExecuteRequest."""
    files = request.get("files") or {}
    inputs = {"files": {p: sha256(base64.b64decode(b)) for p, b in sorted(files.items())},
              "stdin": sha256(base64.b64decode(request["stdin"])) if request.get("stdin") else None,
              "env_keys": sorted((request.get("env") or {}).keys())}
    return {
        "v": RECEIPT_VERSION,
        "issued_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        "call_id": result["call_id"],
        "session_id": session_id,
        "principal": principal,
        "labels": request.get("labels") or {},
        "runtime": result["runtime"],
        "network_profile": result["network_profile"],
        "image": request.get("image") or "default",
        "pod": result.get("pod"),
        "language": request.get("language"),
        "code_sha256": sha256(request.get("code") or ""),
        "inputs_sha256": sha256(canonical(inputs)),
        "status": result["status"],
        "exit_code": result.get("exit_code"),
        "signal": result.get("signal"),
        "stdout_sha256": sha256(result.get("stdout") or ""),
        "stderr_sha256": sha256(result.get("stderr") or ""),
        "outputs_sha256": {p: sha256(base64.b64decode(b)) for p, b in sorted((result.get("output_files") or {}).items())},
        "audit_sha256": audit_digest(result.get("audit") or []),
        "audit_events": len(result.get("audit") or []),
        "audit_coverage": result.get("audit_coverage"),
        "risk": result.get("risk"),
        "findings": sorted(f["rule"] for f in result.get("findings") or []),
    }


def verify(receipt: dict, public_key_b64: str) -> bool:
    pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(public_key_b64))
    try:
        pub.verify(base64.b64decode(receipt["signature"]), canonical(receipt["payload"]))
        return True
    except Exception:
        return False
