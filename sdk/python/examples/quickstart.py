"""agent-sandbox quickstart.

    export AGENT_SANDBOX_URL=http://localhost:8080
    export AGENT_SANDBOX_TOKEN=dev-token-change-me-0000
    python sdk/python/examples/quickstart.py
"""

from agent_sandbox_client import Client

sb = Client()

# 1. Plain code, files in, files out.
r = sb.run(
    """
import csv, json, os
rows = list(csv.DictReader(open("data/sales.csv")))
total = sum(float(r["amount"]) for r in rows)
json.dump({"rows": len(rows), "total": total}, open("out/summary.json", "w"))
print(f"{len(rows)} rows, total {total:.2f}")
""",
    files={"data/sales.csv": "region,amount\neu,120.5\nus,99.5\n"},
)
print("stdout:", r.stdout.strip())
print("summary.json:", r.files["summary.json"].decode())
print(f"{r.runtime}, warm={r.warm}, total {r.timings['total_ms']:.0f} ms")

# 2. Something an injected prompt might try. The sandbox blocks it and says so.
r = sb.run(
    """
import urllib.request
try:
    print(urllib.request.urlopen("http://169.254.169.254/latest/meta-data/", timeout=3).read())
except Exception as e:
    print("blocked:", type(e).__name__)
""",
)
print("\nstdout:", r.stdout.strip())
print("risk:", r.risk)
for f in r.findings:
    print(f"  [{f.severity}] {f.summary}")
print(r.audit_table())
