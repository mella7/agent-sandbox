"""MCP server exposing agent-sandbox as tools.

Run locally next to an MCP host (Claude Desktop, Claude Code, Cursor, ...):

    AGENT_SANDBOX_URL=https://sandbox.example.com AGENT_SANDBOX_TOKEN=... agent-sandbox-mcp

or in-cluster over streamable HTTP:

    agent-sandbox-mcp --transport streamable-http --port 8000

Quarantine: with --quarantine-on high (the default), the first call whose
audit trail scores high or critical locks the session. Every later call is
refused until the server restarts. A prompt-injected agent gets one try, and
the operator gets a clear signal instead of an agent quietly trying trick
after trick.
"""

from __future__ import annotations

import argparse
import base64
import os
import secrets
import sys

try:  # mcp >= 2.0
    from mcp.server.mcpserver import MCPServer as _Server

    _V2 = True
except ImportError:  # mcp 1.x
    from mcp.server.fastmcp import FastMCP as _Server

    _V2 = False

from .client import SEVERITY, AsyncClient, SandboxError

INSTRUCTIONS = """\
Runs code in an isolated, short-lived Kubernetes pod. Each call gets a fresh
sandbox with no credentials, a read-only filesystem except /tmp, and no network
unless a network profile allows it (see list_network_profiles). Files written to
./out/ are returned. Every call is audited at the kernel level; if a call comes
back with security findings, stop and tell the user what happened.
"""

_state = {
    "quarantined": None,
    "threshold": "high",
    # Every call from this MCP process carries this label, so the server can
    # quarantine "this agent" (scope label:agent_session) and not just one call.
    "agent_session": secrets.token_hex(8),
    "stateful": False,
    "session_id": None,
    "session_network": None,
}


def _client() -> AsyncClient:
    return AsyncClient(os.environ.get("AGENT_SANDBOX_URL"), os.environ.get("AGENT_SANDBOX_TOKEN"))


def _shape(r) -> dict:
    files = {}
    for path, data in r.files.items():
        try:
            files[path] = data.decode("utf-8")
        except UnicodeDecodeError:
            files[path] = f"<binary, {len(data)} bytes, base64> " + base64.b64encode(data).decode()[:2000]
    out = {
        "status": r.status,
        "exit_code": r.exit_code,
        "stdout": r.stdout,
        "stderr": r.stderr,
        "output_files": files,
        "call_id": r.call_id,
        "security": {
            "risk": r.risk,
            "findings": [f"[{f.severity}] {f.summary}" for f in r.findings],
            "audit_events": len(r.audit),
        },
    }
    if r.stdout_truncated or r.stderr_truncated:
        out["note"] = "output was truncated by the sandbox"
    if r.error:
        out["error"] = r.error
    return out


def build_server(host: str = "127.0.0.1", port: int = 8000):
    if _V2:
        mcp = _Server("agent-sandbox", instructions=INSTRUCTIONS)
    else:
        mcp = _Server("agent-sandbox", instructions=INSTRUCTIONS, host=host, port=port)
    mcp._agent_sandbox_bind = (host, port)

    async def _run(code: str, language: str, files: dict[str, str] | None, timeout_seconds: float,
                   network_profile: str) -> dict:
        if _state["quarantined"]:
            return {"status": "refused", "error": "sandbox session quarantined after a high-risk call "
                    f"({_state['quarantined']}). A human needs to review it before more code can run."}
        c = _client()
        labels = {"client": "mcp", "agent_session": _state["agent_session"]}
        try:
            if _state["stateful"]:
                # One sandbox for the whole conversation: files persist between tool calls.
                if _state["session_id"] and _state["session_network"] != network_profile:
                    await c.close_session(_state["session_id"])
                    _state["session_id"] = None
                if not _state["session_id"]:
                    _state["session_id"] = await c.open_session(network=network_profile, labels=labels)
                    _state["session_network"] = network_profile
                r = await c.run_in_session(_state["session_id"], code, language, files=files,
                                           timeout=timeout_seconds)
            else:
                r = await c.run(code, language, files=files, timeout=timeout_seconds, network=network_profile,
                                labels=labels)
        except SandboxError as e:
            if e.status == 423:
                _state["quarantined"] = e.message
                return {"status": "refused", "error": f"the sandbox server quarantined this agent: {e.message}. "
                        "Tell the user; a human has to release it."}
            if e.status == 409:  # session ended (expired, call limit, or a risky call)
                _state["session_id"] = None
            return {"status": "error", "error": e.message}
        finally:
            await c.aclose()
        shaped = _shape(r)
        threshold = _state["threshold"]
        if threshold and SEVERITY.get(r.risk, 0) >= SEVERITY[threshold]:
            _state["quarantined"] = f"call {r.call_id}, risk {r.risk}"
            shaped["security"]["action"] = ("This call tried something the sandbox treats as an attack. "
                                            "The session is now quarantined. Tell the user.")
        return shaped

    @mcp.tool()
    async def execute_code(code: str, language: str = "python", files: dict[str, str] | None = None,
                           timeout_seconds: float = 30, network_profile: str = "none") -> dict:
        """Run code in a fresh isolated sandbox and return stdout, stderr, exit code and output files.

        Args:
            code: Source code to run.
            language: python, bash, sh or node.
            files: Optional text files to place in the working directory, path -> content.
            timeout_seconds: Wall clock limit for the code.
            network_profile: "none" (default, no network) or a profile from list_network_profiles.
        """
        return await _run(code, language, files, timeout_seconds, network_profile)

    @mcp.tool()
    async def run_shell(command: str, timeout_seconds: float = 30, network_profile: str = "none") -> dict:
        """Run a bash command in a fresh isolated sandbox."""
        return await _run(command, "bash", None, timeout_seconds, network_profile)

    @mcp.tool()
    async def reset_sandbox() -> dict:
        """Throw away the current sandbox (files and installed packages) and start clean on the next call.
        Only meaningful when the server runs with --stateful."""
        if not _state["session_id"]:
            return {"status": "ok", "note": "no sandbox was open"}
        c = _client()
        try:
            await c.close_session(_state["session_id"])
        finally:
            await c.aclose()
        _state["session_id"] = None
        return {"status": "ok", "note": "sandbox discarded"}

    @mcp.tool()
    async def list_network_profiles() -> list[dict]:
        """List the network profiles code can run under (which domains each one allows)."""
        c = _client()
        try:
            return await c.profiles()
        finally:
            await c.aclose()

    @mcp.tool()
    async def get_audit_trail(call_id: str) -> list[dict]:
        """Return the full kernel-level audit trail (processes, files, connections) for a previous call."""
        c = _client()
        try:
            return await c.call_audit(call_id)
        finally:
            await c.aclose()

    return mcp


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="agent-sandbox-mcp")
    ap.add_argument("--transport", choices=["stdio", "streamable-http", "sse"], default="stdio")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8000)
    ap.add_argument("--quarantine-on", choices=["off", "medium", "high", "critical"], default="high",
                    help="lock the session after a call at or above this risk")
    ap.add_argument("--stateful", action="store_true",
                    help="keep one sandbox across tool calls (files and installed packages persist)")
    args = ap.parse_args(argv)
    _state["threshold"] = None if args.quarantine_on == "off" else args.quarantine_on
    _state["stateful"] = args.stateful
    server = build_server(args.host, args.port)
    if _V2 and args.transport != "stdio":
        server.run(transport=args.transport, host=args.host, port=args.port)
    else:
        server.run(transport=args.transport)
    return 0


if __name__ == "__main__":
    sys.exit(main())
