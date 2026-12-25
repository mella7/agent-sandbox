"""v2 features against the local backend: sessions, per-key policy, rate
limits, quarantine, signed receipts, alerts, the calls API, and the same
things over gRPC.

The local backend has no audit source, so nothing it runs is ever risky. The
quarantine tests swap the detector for one that reports a critical finding
when told to; everything after detection (quarantine, session termination,
receipts, alerts) is the real code.
"""

import base64
import hashlib
import hmac
import json
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

import grpc
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ec import SECP256R1, generate_private_key
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

import agent_sandbox.executor as executor_mod
from agent_sandbox.alerts import AlertDispatcher, slack_body
from agent_sandbox.api.http import create_app
from agent_sandbox.config import AlertSink, Config, Policy, RuntimeConfig
from agent_sandbox.guard import Guard, RateLimited
from agent_sandbox.main import build_state
from agent_sandbox.models import Finding
from agent_sandbox.receipts import Signer, verify

KEYS = {"alice": "alice-token-0123456789abcdef", "bob": "bob-token-0123456789abcdef00",
        "root": "root-token-0123456789abcdef0"}


def hdr(who):
    return {"authorization": f"Bearer {KEYS[who]}"}


@pytest.fixture
def make(tmp_path):
    """Build a server state with config overrides; returns (state, client)."""
    def _make(**over):
        keys = tmp_path / "keys"
        keys.write_text("".join(f"{k}:{v}\n" for k, v in KEYS.items()))
        cfg = Config(backend="local", api_keys_file=str(keys), default_runtime="runc",
                     runtimes=[RuntimeConfig(name="runc", audit_sources=[]),
                               RuntimeConfig(name="gvisor", audit_sources=[])],
                     policies={"root": Policy(admin=True), **over.pop("policies", {})})
        cfg.receipts.key_file = None
        cfg.audit.settle_seconds = 0.05
        for k, v in over.items():
            target, _, attr = k.partition("__")
            if attr:
                setattr(getattr(cfg, target), attr, v)
            else:
                setattr(cfg, k, v)
        state = build_state(cfg)
        return state, TestClient(create_app(state))
    return _make


class FakeDetector:
    """Stands in for audit.detections.detect. Critical while .hot is set."""

    def __init__(self):
        self.hot = False

    def __call__(self, events, api_server_ips=None):
        if not self.hot:
            return [], "none"
        return [Finding(rule="cloud-metadata", severity="critical",
                        summary="Code tried to reach the cloud metadata endpoint (test)")], "critical"


@pytest.fixture
def detector(monkeypatch):
    d = FakeDetector()
    monkeypatch.setattr(executor_mod, "detect", d)
    return d


def run(client, who, code, **body):
    return client.post("/v1/execute", json={"code": code, **body}, headers=hdr(who))


# --------------------------------------------------------------------- sessions

def test_session_keeps_state_between_calls(make):
    _, c = make()
    s = c.post("/v1/sessions", json={"labels": {"task": "t1"}}, headers=hdr("alice"))
    assert s.status_code == 201, s.text
    sid = s.json()["session_id"]
    r1 = c.post(f"/v1/sessions/{sid}/execute", json={"code": "open('state.txt','w').write('kept')"},
                headers=hdr("alice")).json()
    r2 = c.post(f"/v1/sessions/{sid}/execute", json={"code": "print(open('state.txt').read())"},
                headers=hdr("alice")).json()
    assert r2["stdout"] == "kept\n"
    assert r1["session_id"] == r2["session_id"] == sid and r1["call_id"] != r2["call_id"]
    info = c.get(f"/v1/sessions/{sid}", headers=hdr("alice")).json()
    assert info["calls"] == 2 and info["state"] == "ready" and info["labels"] == {"task": "t1"}
    assert c.delete(f"/v1/sessions/{sid}", headers=hdr("alice")).json()["state"] == "closed"
    after = c.post(f"/v1/sessions/{sid}/execute", json={"code": "1"}, headers=hdr("alice"))
    assert after.status_code == 409 and after.json()["detail"]["session"]["closed_reason"] == "deleted by client"


def test_session_is_invisible_to_other_keys(make):
    _, c = make()
    sid = c.post("/v1/sessions", json={}, headers=hdr("alice")).json()["session_id"]
    for req in (c.get(f"/v1/sessions/{sid}", headers=hdr("bob")),
                c.post(f"/v1/sessions/{sid}/execute", json={"code": "1"}, headers=hdr("bob")),
                c.delete(f"/v1/sessions/{sid}", headers=hdr("bob"))):
        assert req.status_code == 404
    assert c.get("/v1/sessions", headers=hdr("bob")).json() == []
    assert [s["session_id"] for s in c.get("/v1/sessions", headers=hdr("root")).json()] == [sid]


def test_session_settings_are_fixed(make):
    _, c = make()
    sid = c.post("/v1/sessions", json={"runtime": "runc"}, headers=hdr("alice")).json()["session_id"]
    r = c.post(f"/v1/sessions/{sid}/execute", json={"code": "1", "runtime": "gvisor"}, headers=hdr("alice"))
    assert r.status_code == 400 and "fixed for a session" in r.json()["detail"]


def test_session_limits(make):
    _, c = make(sessions__max_calls=2, sessions__max_per_principal=1)
    sid = c.post("/v1/sessions", json={}, headers=hdr("alice")).json()["session_id"]
    assert c.post("/v1/sessions", json={}, headers=hdr("alice")).status_code == 429
    for _ in range(2):
        assert c.post(f"/v1/sessions/{sid}/execute", json={"code": "1"}, headers=hdr("alice")).status_code == 200
    info = c.get(f"/v1/sessions/{sid}", headers=hdr("alice")).json()
    assert info["state"] == "closed" and info["closed_reason"] == "call limit reached"
    assert c.post("/v1/sessions", json={"ttl_seconds": 5}, headers=hdr("bob")).status_code == 400


def test_sessions_can_be_disabled(make):
    _, c = make(sessions__enabled=False)
    assert c.post("/v1/sessions", json={}, headers=hdr("alice")).status_code == 403


# ---------------------------------------------------------- policy and limits

def test_policy_refuses_what_the_key_may_not_use(make):
    _, c = make(policies={"bob": Policy(runtimes=["gvisor"], network_profiles=["none"], sessions=False,
                                        max_timeout_seconds=5)})
    assert run(c, "bob", "1", runtime="runc").status_code == 403
    assert run(c, "bob", "1", runtime="gvisor", timeout_seconds=10).status_code == 403
    assert run(c, "bob", "1", runtime="gvisor").status_code == 200
    assert c.post("/v1/sessions", json={"runtime": "gvisor"}, headers=hdr("bob")).status_code == 403
    assert run(c, "alice", "1", runtime="runc").status_code == 200, "other keys keep the default policy"


def test_default_policy_applies_to_unlisted_keys(make):
    _, c = make(policies={"*": Policy(runtimes=["gvisor"])})
    assert run(c, "alice", "1", runtime="runc").status_code == 403
    assert run(c, "root", "1", runtime="runc").status_code == 200, "a key's own policy replaces '*'"


def test_rate_limit(make):
    _, c = make(policies={"bob": Policy(rate_per_minute=2)})
    codes = [run(c, "bob", "1").status_code for _ in range(3)]
    assert codes == [200, 200, 429]
    assert run(c, "alice", "1").status_code == 200


def test_concurrency_slot():
    g = Guard(Config(policies={"bob": Policy(max_concurrency=1)}))
    with g.slot("bob"):
        with pytest.raises(RateLimited):
            with g.slot("bob"):
                pass
        with g.slot("alice"):
            pass
    with g.slot("bob"):
        pass


# ------------------------------------------------------------------ quarantine

def test_quarantine_by_agent_session_label(make, detector):
    _, c = make()
    lab = {"agent_session": "a1"}
    detector.hot = True
    r = run(c, "alice", "print('x')", labels=lab).json()
    assert r["risk"] == "critical" and r["quarantined"] == ["alice/agent_session=a1"]
    detector.hot = False
    blocked = run(c, "alice", "1", labels=lab)
    assert blocked.status_code == 423
    assert blocked.json()["detail"]["quarantine"]["call_id"] == r["call_id"]
    assert run(c, "alice", "1", labels={"agent_session": "a2"}).status_code == 200, "other agents keep working"
    assert run(c, "bob", "1", labels=lab).status_code == 200, "same label value under another key is another agent"
    mine = c.get("/v1/quarantine", headers=hdr("alice")).json()
    assert [q["scope"] for q in mine] == ["alice/agent_session=a1"]
    assert c.get("/v1/quarantine", headers=hdr("bob")).json() == []
    assert c.delete("/v1/quarantine/alice/agent_session=a1", headers=hdr("alice")).status_code == 403
    assert c.delete("/v1/quarantine/alice/agent_session=a1", headers=hdr("root")).status_code == 200
    assert run(c, "alice", "1", labels=lab).status_code == 200


def test_risky_call_ends_its_session(make, detector):
    _, c = make()
    sid = c.post("/v1/sessions", json={}, headers=hdr("alice")).json()["session_id"]
    detector.hot = True
    r = c.post(f"/v1/sessions/{sid}/execute", json={"code": "1"}, headers=hdr("alice")).json()
    assert f"session:{sid}" in r["quarantined"]
    info = c.get(f"/v1/sessions/{sid}", headers=hdr("alice")).json()
    assert info["state"] == "quarantined" and r["call_id"] in info["closed_reason"]
    assert c.post(f"/v1/sessions/{sid}/execute", json={"code": "1"}, headers=hdr("alice")).status_code == 409


def test_quarantine_can_be_switched_off(make, detector):
    _, c = make(quarantine__on=None)
    detector.hot = True
    r = run(c, "alice", "1", labels={"agent_session": "a1"}).json()
    assert r["risk"] == "critical" and r["quarantined"] == []
    assert run(c, "alice", "1", labels={"agent_session": "a1"}).status_code == 200


# -------------------------------------------------------------------- receipts

def test_receipt_is_signed_and_tamper_evident(make):
    _, c = make()
    r = run(c, "alice", "import sys; print(sys.stdin.read())", stdin=base64.b64encode(b"in").decode(),
            labels={"task": "x"}).json()
    rec = r["receipt"]
    p = rec["payload"]
    assert p["call_id"] == r["call_id"] and p["principal"] == "alice" and p["labels"] == {"task": "x"}
    assert p["code_sha256"] == hashlib.sha256(b"import sys; print(sys.stdin.read())").hexdigest()
    assert p["stdout_sha256"] == hashlib.sha256(b"in\n").hexdigest()
    keys = c.get("/v1/receipts/keys").json()[0]
    assert keys["key_id"] == rec["key_id"] and keys["ephemeral"] is True
    assert verify(rec, keys["public_key"])
    assert c.post("/v1/receipts/verify", json=rec).json()["valid"] is True
    forged = json.loads(json.dumps(rec))
    forged["payload"]["risk"] = "none" if p["risk"] != "none" else "critical"
    assert not verify(forged, keys["public_key"])
    assert c.post("/v1/receipts/verify", json=forged).json()["valid"] is False


def test_receipt_survives_restart_with_a_key_file(tmp_path):
    key_file = tmp_path / "private.pem"
    key_file.write_bytes(Ed25519PrivateKey.generate().private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    a, b = Signer(str(key_file)), Signer(str(key_file))
    assert a.key_id == b.key_id and not a.ephemeral
    rec = a.sign({"call_id": "x"})
    assert verify(rec, b.public_info()["public_key"])
    ec = tmp_path / "ec.pem"
    ec.write_bytes(generate_private_key(SECP256R1()).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    with pytest.raises(ValueError):
        Signer(str(ec))


def test_receipts_can_be_switched_off(make):
    _, c = make(receipts__enabled=False)
    assert run(c, "alice", "1").json()["receipt"] is None
    assert c.get("/v1/receipts/keys").json() == []
    assert c.post("/v1/receipts/verify", json={}).status_code == 404


# ---------------------------------------------------------------------- alerts

class _Sink(BaseHTTPRequestHandler):
    got: list = []

    def do_POST(self):
        body = self.rfile.read(int(self.headers["content-length"]))
        _Sink.got.append((self.path, dict(self.headers), body))
        self.send_response(204)
        self.end_headers()

    def log_message(self, *a):
        pass


def test_alerts_json_and_slack(monkeypatch):
    _Sink.got = []
    srv = HTTPServer(("127.0.0.1", 0), _Sink)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{srv.server_port}"
    monkeypatch.setenv("ALERT_SECRET", "s3cret")
    d = AlertDispatcher([AlertSink(name="hook", url=url + "/json", min_risk="high", secret_env="ALERT_SECRET"),
                         AlertSink(name="slack", url=url + "/slack", format="slack", min_risk="critical")])
    event = {"call_id": "c1", "principal": "alice", "labels": {"agent_session": "a1"}, "risk": "high",
             "runtime": "runc", "network_profile": "none", "pod": "p",
             "findings": [{"rule": "sa-token", "severity": "high", "summary": "read the token", "events": []}],
             "quarantined": ["alice/agent_session=a1"], "url": None}
    d.publish({**event, "risk": "medium"})  # below both thresholds
    d.publish(event)                         # json only
    d.publish({**event, "call_id": "c2", "risk": "critical"})  # both
    for _ in range(100):
        if len(_Sink.got) >= 3:
            break
        time.sleep(0.05)
    srv.shutdown()
    paths = sorted(p for p, _, _ in _Sink.got)
    assert paths == ["/json", "/json", "/slack"]
    for path, headers, body in _Sink.got:
        headers = {k.lower(): v for k, v in headers.items()}
        if path == "/json":
            want = "sha256=" + hmac.new(b"s3cret", body, hashlib.sha256).hexdigest()
            assert headers["x-agent-sandbox-signature"] == want
            assert json.loads(body)["type"] == "agent_sandbox.finding"
        else:
            assert "x-agent-sandbox-signature" not in headers
            assert "critical risk" in json.loads(body)["text"] and "c2" in json.loads(body)["text"]
    text = slack_body(event)["text"]
    assert "read the token" in text and "Quarantined: alice/agent_session=a1" in text


# ------------------------------------------------------------------- calls API

def test_calls_api_is_per_key(make):
    _, c = make()
    mine = run(c, "alice", "print('alice')").json()["call_id"]
    theirs = run(c, "bob", "print('bob')").json()["call_id"]
    assert [x["call_id"] for x in c.get("/v1/calls", headers=hdr("alice")).json()] == [mine]
    assert {x["call_id"] for x in c.get("/v1/calls", headers=hdr("root")).json()} == {mine, theirs}
    one = c.get(f"/v1/calls/{mine}", headers=hdr("alice")).json()
    assert one["code"] == "print('alice')" and one["result"]["stdout"] == "alice\n"
    assert c.get(f"/v1/calls/{mine}", headers=hdr("bob")).status_code == 404
    assert c.get(f"/v1/calls/{mine}/audit", headers=hdr("bob")).status_code == 404
    assert c.get(f"/v1/calls/{mine}/audit", headers=hdr("alice")).status_code == 200


def test_ui_is_served_with_a_csp(make):
    _, c = make()
    r = c.get("/ui/")
    csp = r.headers["content-security-policy"]
    assert r.status_code == 200 and "connect-src 'self'" in csp and "frame-ancestors 'none'" in csp
    assert c.get("/", follow_redirects=False).headers["location"] == "/ui/"


# ------------------------------------------------------------------------ gRPC

@pytest.fixture
def grpc_stub(make):
    from agent_sandbox.api.grpc_server import serve
    from agent_sandbox.api.v1 import sandbox_pb2_grpc as pbg
    servers = []

    def _start(**over):
        state, client = make(**over)
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        servers.append(serve(state, port))
        return pbg.SandboxStub(grpc.insecure_channel(f"127.0.0.1:{port}")), client
    yield _start
    for s in servers:
        s.stop(0)


def md(who):
    return [("authorization", f"Bearer {KEYS[who]}")]


def error_detail(e: grpc.RpcError) -> dict:
    return json.loads(dict(e.trailing_metadata())["x-agent-sandbox-error"])


def test_grpc_sessions(grpc_stub):
    from agent_sandbox.api.v1 import sandbox_pb2 as pb
    stub, _ = grpc_stub()
    info = stub.CreateSession(pb.CreateSessionRequest(labels={"task": "g"}), metadata=md("alice"), timeout=30)
    assert info.state == "ready" and info.labels["task"] == "g" and info.last_used_at > 0
    sid = info.session_id
    stub.ExecuteInSession(pb.ExecuteInSessionRequest(
        session_id=sid, request=pb.ExecuteRequest(code="open('f','w').write('grpc')")), metadata=md("alice"), timeout=30)
    r = stub.ExecuteInSession(pb.ExecuteInSessionRequest(
        session_id=sid, request=pb.ExecuteRequest(code="print(open('f').read())")), metadata=md("alice"), timeout=30)
    assert r.stdout == "grpc\n" and r.session_id == sid
    assert stub.GetSession(pb.GetSessionRequest(session_id=sid), metadata=md("alice")).calls == 2
    assert [s.session_id for s in stub.ListSessions(pb.ListSessionsRequest(), metadata=md("alice")).sessions] == [sid]
    assert stub.ListSessions(pb.ListSessionsRequest(), metadata=md("bob")).sessions == []
    with pytest.raises(grpc.RpcError) as e:
        stub.GetSession(pb.GetSessionRequest(session_id=sid), metadata=md("bob"))
    assert e.value.code() == grpc.StatusCode.NOT_FOUND
    assert stub.DeleteSession(pb.DeleteSessionRequest(session_id=sid), metadata=md("alice")).state == "closed"
    with pytest.raises(grpc.RpcError) as e:
        stub.ExecuteInSession(pb.ExecuteInSessionRequest(session_id=sid, request=pb.ExecuteRequest(code="1")),
                              metadata=md("alice"))
    assert e.value.code() == grpc.StatusCode.FAILED_PRECONDITION
    assert error_detail(e.value)["reason"] == "session_closed"


def test_grpc_receipt_and_audit_owner(grpc_stub):
    from agent_sandbox.api.v1 import sandbox_pb2 as pb
    stub, client = grpc_stub()
    r = stub.Execute(pb.ExecuteRequest(code="print(1)"), metadata=md("alice"), timeout=30)
    rec = json.loads(r.receipt_json)
    assert rec["payload"]["call_id"] == r.call_id
    assert client.post("/v1/receipts/verify", json=rec).json()["valid"] is True
    assert stub.GetCallAudit(pb.GetCallAuditRequest(call_id=r.call_id), metadata=md("alice")) is not None
    with pytest.raises(grpc.RpcError) as e:
        stub.GetCallAudit(pb.GetCallAuditRequest(call_id=r.call_id), metadata=md("bob"))
    assert e.value.code() == grpc.StatusCode.NOT_FOUND


def test_grpc_policy_rate_and_quarantine_errors(grpc_stub, detector):
    from agent_sandbox.api.v1 import sandbox_pb2 as pb
    stub, _ = grpc_stub(policies={"bob": Policy(runtimes=["gvisor"], rate_per_minute=1)})
    with pytest.raises(grpc.RpcError) as e:
        stub.Execute(pb.ExecuteRequest(code="1", runtime="runc"), metadata=md("bob"))
    assert e.value.code() == grpc.StatusCode.PERMISSION_DENIED and error_detail(e.value)["reason"] == "forbidden"
    stub.Execute(pb.ExecuteRequest(code="1", runtime="gvisor"), metadata=md("bob"), timeout=30)
    with pytest.raises(grpc.RpcError) as e:
        stub.Execute(pb.ExecuteRequest(code="1", runtime="gvisor"), metadata=md("bob"))
    assert e.value.code() == grpc.StatusCode.RESOURCE_EXHAUSTED and error_detail(e.value)["reason"] == "rate_limited"

    detector.hot = True
    r = stub.Execute(pb.ExecuteRequest(code="1", labels={"agent_session": "g1"}), metadata=md("alice"), timeout=30)
    assert list(r.quarantined) == ["alice/agent_session=g1"] and r.risk == "critical"
    with pytest.raises(grpc.RpcError) as e:
        stub.Execute(pb.ExecuteRequest(code="1", labels={"agent_session": "g1"}), metadata=md("alice"))
    d = error_detail(e.value)
    assert e.value.code() == grpc.StatusCode.PERMISSION_DENIED and d["reason"] == "quarantined"
    assert d["quarantine"]["call_id"] == r.call_id


def test_signer_loads_a_base64_seed(tmp_path):
    seed = Ed25519PrivateKey.generate().private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                                      serialization.NoEncryption())
    f = tmp_path / "seed"
    f.write_text(base64.b64encode(seed).decode() + "\n")
    a, b = Signer(str(f)), Signer(str(f))
    assert a.key_id == b.key_id and not a.ephemeral
    f.write_text(base64.b64encode(b"short").decode())
    with pytest.raises(ValueError):
        Signer(str(f))


def test_alert_url_from_env(monkeypatch):
    with pytest.raises(ValueError):
        AlertSink(name="x")
    with pytest.raises(ValueError):
        AlertSink(name="x", url="https://a", url_env="B")
    sink = AlertSink(name="x", url_env="SLACK_URL", format="slack")
    monkeypatch.setenv("SLACK_URL", "https://hooks.example/abc")
    assert sink.resolved_url() == "https://hooks.example/abc"
    monkeypatch.delenv("SLACK_URL")
    assert sink.resolved_url() is None
