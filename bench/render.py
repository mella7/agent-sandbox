#!/usr/bin/env python3
"""Render benchmark JSON into a markdown table and a PNG chart for the README.

    python bench/render.py bench/results/latest.json [--out-prefix bench/results/latest]

One small panel per workload with its own y-axis: cold start and a CPU loop
differ by orders of magnitude, so they don't share a scale. Bars carry their
value as a label, and the table next to the chart has every number.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from workloads import WORKLOADS  # noqa: E402

# Validated categorical order (fixed: a runtime keeps its color across charts).
COLORS = {"runc": "#257de0", "gvisor": "#f47230", "kata": "#00b894", "urunc": "#f2a600"}
FALLBACK = ["#ee7fac", "#008a17"]
TEXT, TEXT2, GRID = "#1f1f1f", "#6b6b6b", "#e6e6e6"


def fmt(ms: float | None) -> str:
    if ms is None:
        return "-"
    if ms >= 1000:
        return f"{ms / 1000:.2f} s"
    if ms >= 10:
        return f"{ms:.0f} ms"
    return f"{ms:.1f} ms" if ms >= 1 else f"{ms:.2f} ms"


def table(data: dict) -> str:
    runtimes = list(data["meta"]["runtimes"])
    by = {(r["workload"], r["runtime"]): r for r in data["runs"]}
    head = "| Workload | " + " | ".join(runtimes) + " |"
    lines = [head, "|---|" + "---|" * len(runtimes)]
    for wl in WORKLOADS:
        if not any((wl.id, rt) in by for rt in runtimes):
            continue
        cells = []
        for rt in runtimes:
            r = by.get((wl.id, rt))
            if not r or r.get("skipped"):
                cells.append("n/a" + (f" ({r['skipped']})" if r else ""))
            elif "median" in r:
                cells.append(f"{fmt(r['median'])} (p90 {fmt(r['p90'])})")
            else:
                cells.append("failed")
        lines.append(f"| {wl.title} | " + " | ".join(cells) + " |")
    m = data["meta"]
    lines += ["", f"Median of {m['reps']} runs per cell, p90 in brackets. {m.get('label') or ''} ({m['date']})"]
    return "\n".join(lines)


def chart(data: dict, path: Path) -> None:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    runtimes = list(data["meta"]["runtimes"])
    colors = {rt: COLORS.get(rt) or FALLBACK[i % len(FALLBACK)] for i, rt in enumerate(runtimes)}
    by = {(r["workload"], r["runtime"]): r for r in data["runs"]}
    wls = [w for w in WORKLOADS if any("median" in by.get((w.id, rt), {}) for rt in runtimes)]
    if not wls:
        raise SystemExit("no successful runs to plot")

    plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 9, "axes.edgecolor": GRID,
                         "axes.labelcolor": TEXT2, "xtick.color": TEXT2, "ytick.color": TEXT2})
    fig, axes = plt.subplots(1, len(wls), figsize=(2.4 * len(wls) + 0.6, 3.4), dpi=160, squeeze=False)
    for ax, wl in zip(axes[0], wls, strict=True):
        vals = [by.get((wl.id, rt), {}).get("median") for rt in runtimes]
        p90s = [by.get((wl.id, rt), {}).get("p90") for rt in runtimes]
        xs = range(len(runtimes))
        for x, rt, v, p in zip(xs, runtimes, vals, p90s, strict=True):
            if v is None:
                ax.text(x, 0, "n/a", ha="center", va="bottom", color=TEXT2, fontsize=8)
                continue
            ax.bar(x, v, width=0.62, color=colors[rt], edgecolor="white", linewidth=2, zorder=2)
            if p and p > v:
                ax.plot([x, x], [v, p], color=TEXT2, linewidth=1, zorder=3)
            ax.text(x, max(v, p or 0) * 1.03, fmt(v), ha="center", va="bottom", color=TEXT, fontsize=8)
        top = max((max(v or 0, p or 0) for v, p in zip(vals, p90s, strict=True)), default=1)
        ax.set_ylim(0, top * 1.22 or 1)
        ax.set_xticks(list(xs), runtimes)
        ax.set_title(wl.title, fontsize=9, color=TEXT, loc="left", wrap=True)
        ax.grid(axis="y", color=GRID, linewidth=0.8, zorder=0)
        for side in ("top", "right", "left"):
            ax.spines[side].set_visible(False)
        ax.tick_params(axis="both", length=0)
        ax.yaxis.set_major_formatter(matplotlib.ticker.FuncFormatter(lambda v, _: fmt(v) if v else "0"))
    handles = [matplotlib.patches.Patch(color=colors[rt], label=rt) for rt in runtimes]
    fig.legend(handles=handles, loc="upper right", ncol=len(runtimes), frameon=False, fontsize=9)
    m = data["meta"]
    fig.text(0.01, 0.01, f"median of {m['reps']} runs, whisker to p90. {m.get('label') or ''}",
             color=TEXT2, fontsize=7.5)
    fig.tight_layout(rect=(0, 0.04, 1, 0.92))
    fig.savefig(path, facecolor="white")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("results")
    ap.add_argument("--out-prefix", default=None)
    args = ap.parse_args()
    data = json.loads(Path(args.results).read_text())
    prefix = Path(args.out_prefix) if args.out_prefix else Path(args.results).with_suffix("")
    md = table(data)
    prefix.with_suffix(".md").write_text(md + "\n")
    chart(data, prefix.with_suffix(".png"))
    print(md)
    print(f"\nwrote {prefix.with_suffix('.md')} and {prefix.with_suffix('.png')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
