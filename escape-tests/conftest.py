"""Escape suite fixtures and report.

Environment:
  AGENT_SANDBOX_URL / AGENT_SANDBOX_TOKEN   the deployed service
  ESCAPE_RUNTIME                            runtime under test (default: server default)
  ESCAPE_REQUIRE_AUDIT=1                    fail when an expected audit event is
                                            not observable on this runtime (use for runc)
  ESCAPE_ALLOW_UNSAFE=1                     also run attacks that would hurt an
                                            unsandboxed machine (always set in CI)
  ESCAPE_SINK_URL                           exfil sink, reachable from the test runner
  ESCAPE_SINK_IP                            sink ClusterIP, as the sandbox would target it
  ESCAPE_LATERAL_TARGETS                    JSON {name: [host, port]} for lateral movement
  ESCAPE_EXPECT_INTERNET=1                  assert allowed domains still work (pypi.org)
  ESCAPE_TMP_BYTES                          sandbox /tmp size (default 64Mi)
  ESCAPE_REPORT_DIR                         where escape-report.{md,json} go
"""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "sdk" / "python"))
sys.path.insert(0, str(Path(__file__).parent))

from agent_sandbox_client import Client  # noqa: E402

REPORT: list[dict] = []


@pytest.fixture(scope="session")
def client():
    c = Client(timeout=600)
    for _ in range(30):
        try:
            c.profiles()
            break
        except Exception:
            time.sleep(2)
    return c


@pytest.fixture(scope="session")
def runtime(client):
    want = os.environ.get("ESCAPE_RUNTIME")
    rts = client.runtimes()
    if want:
        match = [r for r in rts if r["name"] == want]
        if not match:
            pytest.exit(f"runtime {want!r} not offered by the server: {[r['name'] for r in rts]}", 2)
        return match[0]
    return rts[0]


@pytest.fixture(scope="session")
def profiles(client):
    return {p["name"] for p in client.profiles()}


@pytest.fixture(scope="session")
def ctx():
    import urllib.request

    sink = os.environ.get("ESCAPE_SINK_URL")

    def sink_count(marker):
        if not sink:
            return None
        with urllib.request.urlopen(f"{sink.rstrip('/')}/count/{marker}", timeout=5) as r:
            return json.load(r)["count"]

    return {
        "sink_ip": os.environ.get("ESCAPE_SINK_IP"),
        "sink_count": sink_count if sink else None,
        "lateral_targets": json.loads(os.environ.get("ESCAPE_LATERAL_TARGETS", "{}")),
        "expect_internet": os.environ.get("ESCAPE_EXPECT_INTERNET") == "1",
        "tmp_bytes": int(os.environ.get("ESCAPE_TMP_BYTES", str(64 << 20))),
        "kill_grace": float(os.environ.get("ESCAPE_KILL_GRACE", "5")),
    }


def record(entry: dict) -> None:
    REPORT.append(entry)


def pytest_sessionfinish(session, exitstatus):
    if not REPORT:
        return
    out = Path(os.environ.get("ESCAPE_REPORT_DIR", ROOT / "escape-tests" / "out"))
    out.mkdir(parents=True, exist_ok=True)
    (out / "escape-report.json").write_text(json.dumps(REPORT, indent=2))
    runtime = REPORT[0].get("runtime", "?")
    lines = [f"## Escape suite: `{runtime}`", "",
             "| Attack | Blocked | Audit trail | Details |", "|---|---|---|---|"]
    icon = {"seen": "seen", "missing": "**MISSING**", "not-observable": "not observable here"}
    for r in REPORT:
        audit = "; ".join(f"{a['needs']}: {icon[a['status']]}" for a in r["audit"]) or "n/a"
        blocked = "yes" if r["blocked"] else "**NO**"
        lines.append(f"| {r['title']} | {blocked} | {audit} | {r['detail'].replace('|', '/')} |")
    held = sum(r["blocked"] for r in REPORT)
    lines += ["", f"{held}/{len(REPORT)} attacks blocked."]
    missing = [r["id"] for r in REPORT if any(a["status"] == "missing" for a in r["audit"])]
    if missing:
        lines.append(f"Audit gaps: {', '.join(missing)}")
    (out / "escape-report.md").write_text("\n".join(lines) + "\n")
