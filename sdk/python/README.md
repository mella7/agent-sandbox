# agent-sandbox-client

Python client and MCP server for [agent-sandbox](../../README.md).

```bash
pip install "agent-sandbox-client[mcp] @ git+https://github.com/mella7/agent-sandbox#subdirectory=sdk/python"
```

```python
from agent_sandbox_client import Client

sb = Client("http://localhost:8080", token="dev-token-change-me-0000")

r = sb.run("import platform; print(platform.release())")
print(r.stdout, r.risk)

r = sb.run(
    "import requests; print(requests.get('https://pypi.org/simple/').status_code)",
    network="pypi-only",
)
print(r.audit_table())
```

`Result` gives you `stdout`, `stderr`, `exit_code`, `files` (from `./out/`), the
audit trail in `audit`, and `findings` plus an overall `risk`. `result.events("connect")`
filters the trail.

## MCP

```json
{
  "mcpServers": {
    "agent-sandbox": {
      "command": "agent-sandbox-mcp",
      "env": {
        "AGENT_SANDBOX_URL": "http://localhost:8080",
        "AGENT_SANDBOX_TOKEN": "dev-token-change-me-0000"
      }
    }
  }
}
```

Tools: `execute_code`, `run_shell`, `list_network_profiles`, `get_audit_trail`.
After a call scores `high` or worse, the session refuses further calls
(`--quarantine-on` changes the threshold).
