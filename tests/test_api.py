"""HTTP, gRPC and MCP front ends against the local backend."""

import asyncio
import base64

import grpc
import pytest
from fastapi.testclient import TestClient

from agent_sandbox.api.http import create_app
from agent_sandbox.config import Config, RuntimeConfig
from agent_sandbox.main import build_state

TOKEN = "test-token-0123456789abcdef"


@pytest.fixture(scope="module")
def state(tmp_path_factory):
    keys = tmp_path_factory.mktemp("keys") / "keys"
    keys.write_text(f"tests:{TOKEN}\n")
    cfg = Config(backend="local", api_keys_file=str(keys), default_runtime="runc",
                 runtimes=[RuntimeConfig(name="runc", audit_sources=[])])
    cfg.audit.settle_seconds = 0.05
    return build_state(cfg)


@pytest.fixture(scope="module")
def http(state):
    return TestClient(create_app(state), headers={"authorization": f"Bearer {TOKEN}"})


def test_auth_required(state):
    c = TestClient(create_app(state))
    assert c.post("/v1/execute", json={"code": "print(1)"}).status_code == 401
    assert c.post("/v1/execute", json={"code": "print(1)"}, headers={"authorization": "Bearer wrong"}).status_code == 401


def test_execute(http):
    r = http.post("/v1/execute", json={"code": "print(6*7)"})
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ok" and body["stdout"] == "42\n" and body["exit_code"] == 0
    assert body["audit_coverage"]["process"] is False  # honest about having no audit source here
    assert [e["detail"] for e in body["audit"] if e["kind"] == "lifecycle"] == ["sandbox_ready", "pod_deleted"]


def test_files_roundtrip(http):
    r = http.post("/v1/execute", json={
        "code": "open('out/x.bin','wb').write(open('data.bin','rb').read()[::-1])",
        "files": {"data.bin": base64.b64encode(b"\x00\x01\x02").decode()},
    }).json()
    assert base64.b64decode(r["output_files"]["x.bin"]) == b"\x02\x01\x00"


def test_timeout_status(http):
    r = http.post("/v1/execute", json={"code": "import time; time.sleep(30)", "timeout_seconds": 1}).json()
    assert r["status"] == "timeout"


@pytest.mark.parametrize("body,msg", [
    ({"code": "x", "network_profile": "internet"}, "unknown network profile"),
    ({"code": "x", "runtime": "docker"}, "unknown runtime"),
    ({"code": "x", "language": "cobol"}, "language"),
    ({"code": "x", "timeout_seconds": 10_000}, "timeout_seconds"),
    ({"code": "x", "files": {"../x": "eA=="}}, "invalid file path"),
    ({"code": "x", "files": {"a": "not base64!!"}}, "base64"),
    ({"code": "x", "env": {"BAD KEY": "1"}}, "env"),
])
def test_validation(http, body, msg):
    r = http.post("/v1/execute", json=body)
    assert r.status_code == 400 and msg in r.json()["detail"]


def test_listing_and_call_audit(http):
    assert [p["name"] for p in http.get("/v1/profiles").json()] == ["none", "pypi-only"]
    rt = http.get("/v1/runtimes").json()
    assert rt[0]["name"] == "runc" and "no audit source" in rt[0]["audit_coverage"]["note"]
    call = http.post("/v1/execute", json={"code": "pass"}).json()["call_id"]
    assert http.get(f"/v1/calls/{call}/audit").status_code == 200
    assert http.get("/v1/calls/nope/audit").status_code == 404


def test_ingest_requires_token(http, monkeypatch):
    assert http.post("/v1/audit/falco", content=b"{}").status_code == 401
    monkeypatch.setenv("AGENT_SANDBOX_FALCO_TOKEN", "s3cret-token-value")
    assert http.post("/v1/audit/falco?token=s3cret-token-value", content=b"{}").json() == {"ingested": 0}


def test_metrics(http):
    assert "agent_sandbox_calls_total" in http.get("/metrics").text


def test_grpc(state):
    import socket

    from agent_sandbox.api.grpc_server import serve
    from agent_sandbox.api.v1 import sandbox_pb2 as pb
    from agent_sandbox.api.v1 import sandbox_pb2_grpc as pbg
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    server = serve(state, port)
    try:
        stub = pbg.SandboxStub(grpc.insecure_channel(f"127.0.0.1:{port}"))
        md = [("authorization", f"Bearer {TOKEN}")]
        r = stub.Execute(pb.ExecuteRequest(code="import sys; print(sys.stdin.read())", stdin=b"via grpc",
                                           files={"a.txt": b"x"}), metadata=md, timeout=30)
        assert r.status == "ok" and r.stdout == "via grpc\n" and r.has_exit_code
        with pytest.raises(grpc.RpcError) as e:
            stub.Execute(pb.ExecuteRequest(code="x"), timeout=5)
        assert e.value.code() == grpc.StatusCode.UNAUTHENTICATED
        with pytest.raises(grpc.RpcError) as e:
            stub.Execute(pb.ExecuteRequest(code="x", network_profile="internet"), metadata=md, timeout=5)
        assert e.value.code() == grpc.StatusCode.INVALID_ARGUMENT
        assert [p.name for p in stub.ListNetworkProfiles(pb.ListNetworkProfilesRequest(), metadata=md).profiles]
    finally:
        server.stop(0)


def test_sdk_and_mcp(state, monkeypatch):
    """SDK and MCP tools over a real HTTP server on a random port."""
    import socket
    import threading
    import time

    import uvicorn

    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    server = uvicorn.Server(uvicorn.Config(create_app(state), host="127.0.0.1", port=port, log_level="error"))
    t = threading.Thread(target=server.run, daemon=True)
    t.start()
    for _ in range(100):
        if server.started:
            break
        time.sleep(0.05)
    try:
        from agent_sandbox_client import Client
        sb = Client(f"http://127.0.0.1:{port}", token=TOKEN)
        r = sb.run("print('sdk')", files={"f.txt": "hi"})
        assert r.ok and r.stdout == "sdk\n"
        assert sb.shell("echo $((1+1))").stdout == "2\n"

        monkeypatch.setenv("AGENT_SANDBOX_URL", f"http://127.0.0.1:{port}")
        monkeypatch.setenv("AGENT_SANDBOX_TOKEN", TOKEN)
        from agent_sandbox_client import mcp_server
        mcp = mcp_server.build_server()

        async def go():
            tools = {t.name for t in await mcp.list_tools()}
            assert tools == {"execute_code", "run_shell", "list_network_profiles", "get_audit_trail", "reset_sandbox"}
            out = await mcp.call_tool("execute_code", {"code": "print('from mcp')"})
            return out
        out = asyncio.run(go())
        text = str(out)
        assert "from mcp" in text

        # quarantine: a high-risk result locks the session
        mcp_server._state["quarantined"] = "call x, risk critical"
        out = asyncio.run(mcp.call_tool("run_shell", {"command": "echo hi"}))
        assert "quarantined" in str(out)
        mcp_server._state["quarantined"] = None
    finally:
        server.should_exit = True
        t.join(5)
