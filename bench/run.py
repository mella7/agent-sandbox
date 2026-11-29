#!/usr/bin/env python3
"""Benchmark runtimes through the agent-sandbox API.

    python bench/run.py --runtimes runc,gvisor --reps 10 --label "kind on GitHub runner"
    python bench/render.py bench/results/latest.json

Every number comes from a real call: acquire_ms is measured by the server
(create/claim until the container runs), in_pod_exec_ms by the runner around
the user process, so API and network overhead don't leak into them.
"""

from __future__ import annotations

import argparse
import json
import platform
import statistics
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "sdk" / "python"))
sys.path.insert(0, str(Path(__file__).parent))

from agent_sandbox_client import Client  # noqa: E402
from workloads import WORKLOADS  # noqa: E402


def pct(values, p):
    s = sorted(values)
    if not s:
        return None
    k = (len(s) - 1) * p / 100
    lo, hi = int(k), min(int(k) + 1, len(s) - 1)
    return s[lo] + (s[hi] - s[lo]) * (k - lo)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--runtimes", default="runc,gvisor")
    ap.add_argument("--reps", type=int, default=10)
    ap.add_argument("--warmup", type=int, default=1)
    ap.add_argument("--only", default="", help="comma separated workload ids")
    ap.add_argument("--label", default="", help="where this ran, e.g. 'kind on GitHub ubuntu-24.04'")
    ap.add_argument("--out", default=str(ROOT / "bench" / "results"))
    args = ap.parse_args()

    client = Client(timeout=600)
    offered = {r["name"]: r for r in client.runtimes()}
    runtimes = [r for r in args.runtimes.split(",") if r]
    missing = [r for r in runtimes if r not in offered]
    if missing:
        print(f"server does not offer {missing}; available: {sorted(offered)}", file=sys.stderr)
        return 2
    only = set(filter(None, args.only.split(",")))

    results = {"meta": {
        "date": datetime.now(UTC).isoformat(timespec="seconds"), "label": args.label, "reps": args.reps,
        "client": platform.platform(), "runtimes": {r: offered[r] for r in runtimes},
    }, "runs": []}

    for wl in WORKLOADS:
        if only and wl.id not in only:
            continue
        for rt in runtimes:
            if wl.warm and not offered[rt]["warm_pools"]:
                print(f"skip {wl.id} on {rt}: no warm pool configured")
                results["runs"].append({"workload": wl.id, "runtime": rt, "skipped": "no warm pool"})
                continue
            samples, errors, warm_hits = [], [], 0
            for i in range(args.warmup + args.reps):
                r = client.run(wl.code, runtime=rt, warm=wl.warm, timeout=120, labels={"suite": "bench"})
                if r.status != "ok" or r.exit_code != 0:
                    errors.append(r.error or r.stderr[-200:] or r.status)
                    continue
                if i < args.warmup:
                    continue
                if wl.warm and not r.warm:
                    errors.append("pool empty, call cold-started")
                    continue
                warm_hits += bool(r.warm)
                v = r.timings.get(wl.metric)
                if v is not None:
                    samples.append(float(v))
                if wl.warm:
                    time.sleep(1.5)  # give the pool time to refill, or we measure cold starts
            row = {"workload": wl.id, "runtime": rt, "metric": wl.metric, "samples": samples, "errors": errors[:5],
                   "n": len(samples)}
            if samples:
                row.update(median=statistics.median(samples), p10=pct(samples, 10), p90=pct(samples, 90),
                           min=min(samples), max=max(samples))
            results["runs"].append(row)
            print(f"{wl.id:11} {rt:8} n={len(samples):3} median={row.get('median', float('nan')):9.1f} ms "
                  f"p90={row.get('p90') or float('nan'):9.1f}  errors={len(errors)}")

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    for name in (f"bench-{stamp}.json", "latest.json"):
        (out / name).write_text(json.dumps(results, indent=2))
    print(f"wrote {out / 'latest.json'}; now: python bench/render.py {out / 'latest.json'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
