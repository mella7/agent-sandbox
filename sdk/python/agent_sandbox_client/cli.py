"""agent-sandbox command line.

    agent-sandbox run script.py                    # run a file
    echo 'ls -la /' | agent-sandbox run - --lang bash
    agent-sandbox run job.py --network pypi-only --runtime runc --json > result.json
    agent-sandbox calls --min-risk high
    agent-sandbox verify result.json               # check the signed receipt
    agent-sandbox session                          # interactive: each line runs in the same sandbox

AGENT_SANDBOX_URL and AGENT_SANDBOX_TOKEN select the server.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .client import Client, Result, SandboxError

EXT_LANG = {".py": "python", ".sh": "bash", ".bash": "bash", ".js": "node"}


def _print_result(r: Result, as_json: bool) -> int:
    if as_json:
        print(json.dumps(r.raw, indent=2))
    else:
        sys.stdout.write(r.stdout)
        if r.stderr:
            sys.stderr.write(r.stderr)
        tail = [f"exit={r.exit_code}", f"status={r.status}", f"runtime={r.runtime}", f"network={r.network_profile}",
                f"{r.timings.get('total_ms', 0):.0f}ms", f"call={r.call_id}"]
        if r.risk != "none":
            tail.append(f"risk={r.risk.upper()}")
        print("\n-- " + " ".join(tail), file=sys.stderr)
        for f in r.findings:
            print(f"   [{f.severity}] {f.summary}", file=sys.stderr)
        if r.quarantined:
            print(f"   quarantined: {', '.join(r.quarantined)}", file=sys.stderr)
    if r.status != "ok":
        return 2
    return r.exit_code or 0


def cmd_run(c: Client, a) -> int:
    if a.file == "-":
        code, lang = sys.stdin.read(), a.lang or "python"
    else:
        path = Path(a.file)
        code, lang = path.read_text(), a.lang or EXT_LANG.get(path.suffix, "python")
    files = {}
    for spec in a.file_in or []:
        local, _, remote = spec.partition(":")
        files[remote or Path(local).name] = Path(local).read_bytes()
    r = c.run(code, lang, files=files, timeout=a.timeout, network=a.network, runtime=a.runtime,
              labels=dict(kv.split("=", 1) for kv in a.label or []))
    for name, data in r.files.items():
        if a.out_dir:
            dest = Path(a.out_dir) / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
    return _print_result(r, a.json)


def cmd_calls(c: Client, a) -> int:
    rows = c.calls(min_risk=a.min_risk, limit=a.limit)
    if a.json:
        print(json.dumps(rows, indent=2))
        return 0
    for r in rows:
        first = next((ln.strip() for ln in r["code_preview"].splitlines() if ln.strip()), "")[:60]
        print(f"{r['call_id']}  {r['time'][11:19]}  {r['risk']:8}  {r['runtime']:7} {r['network_profile']:10} "
              f"{r['status']:7} {first}")
    return 0


def cmd_verify(c: Client, a) -> int:
    data = json.loads(Path(a.file).read_text())
    data = data.get("result", data)  # accepts `calls` detail output too
    r = Result.from_json(data)
    if a.key:
        from .client import receipt_mismatches, verify_receipt
        problems = receipt_mismatches(r)
        if not verify_receipt(r.receipt or {}, a.key):
            problems.insert(0, "signature")
        ok = not problems
    else:
        ok, problems = c.verify(r)
    if ok:
        p = r.receipt["payload"]
        print(f"valid: call {p['call_id']} by {p['principal']} on {p['runtime']}/{p['network_profile']}, "
              f"status {p['status']}, risk {p['risk']}, key {r.receipt['key_id']}")
        return 0
    print(f"INVALID: {', '.join(problems)}", file=sys.stderr)
    return 1


def cmd_session(c: Client, a) -> int:
    with c.session(runtime=a.runtime, network=a.network, ttl=a.ttl) as s:
        print(f"session {s.id} on {s.info['runtime']}/{s.info['network_profile']} (pod {s.info['pod']}). "
              "One bash command per line, Ctrl-D to end.", file=sys.stderr)
        for line in sys.stdin:
            if not line.strip():
                continue
            try:
                _print_result(s.shell(line, timeout=a.timeout), False)
            except SandboxError as e:
                print(f"error: {e.message}", file=sys.stderr)
                if e.status in (409, 423):
                    return 3
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="agent-sandbox", description="Run code in agent-sandbox")
    ap.add_argument("--url")
    ap.add_argument("--token")
    sub = ap.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("run", help="run a file (or - for stdin)")
    r.add_argument("file")
    r.add_argument("--lang", choices=["python", "bash", "sh", "node"])
    r.add_argument("--network")
    r.add_argument("--runtime")
    r.add_argument("--timeout", type=float)
    r.add_argument("--file-in", action="append", metavar="LOCAL[:REMOTE]", help="add an input file")
    r.add_argument("--out-dir", help="write ./out files here")
    r.add_argument("--label", action="append", metavar="KEY=VALUE")
    r.add_argument("--json", action="store_true", help="print the full result (incl. audit and receipt)")

    ls = sub.add_parser("calls", help="list recent calls")
    ls.add_argument("--min-risk", choices=["low", "medium", "high", "critical"])
    ls.add_argument("--limit", type=int, default=30)
    ls.add_argument("--json", action="store_true")

    v = sub.add_parser("verify", help="verify the signed receipt in a --json result file")
    v.add_argument("file")
    v.add_argument("--key", help="base64 public key, for offline checks (default: ask the server)")

    se = sub.add_parser("session", help="interactive session: each stdin line runs in the same sandbox")
    se.add_argument("--network")
    se.add_argument("--runtime")
    se.add_argument("--ttl", type=int)
    se.add_argument("--timeout", type=float)

    a = ap.parse_args(argv)
    c = Client(a.url, a.token)
    try:
        return {"run": cmd_run, "calls": cmd_calls, "verify": cmd_verify, "session": cmd_session}[a.cmd](c, a)
    except SandboxError as e:
        print(f"error ({e.status}): {e.message}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
