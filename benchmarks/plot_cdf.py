"""Render the throughput CDF CSV to a PNG plot.

Run after benchmarks/adversarial_throughput.py — reads
results/throughput_cdf.csv and writes results/throughput_cdf.png.

The plot shows latency on the X axis (log scale) and cumulative
probability on the Y axis, with the p50, p99, and p99.9 marked. A
vertical reference line marks the spec budget (100 ms).
"""
from __future__ import annotations

import csv
import json
import sys
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt


def main():
    here = Path(__file__).resolve().parents[1]
    csv_path = here / "results" / "throughput_cdf.csv"
    json_path = here / "results" / "adversarial_throughput_report.json"
    out_path = here / "results" / "throughput_cdf.png"

    if not csv_path.exists():
        print(f"missing CSV: {csv_path}", file=sys.stderr)
        return 1

    quantiles, latencies_us = [], []
    with csv_path.open() as f:
        rd = csv.DictReader(f)
        for row in rd:
            latencies_us.append(float(row["latency_us"]))
            quantiles.append(float(row["quantile"]))

    latencies_ms = [v / 1000 for v in latencies_us]

    summary = {}
    if json_path.exists():
        report = json.loads(json_path.read_text())
        cfg = report.get("config", {})
        result = report.get("result", {})
        lat_ms = result.get("latency_ms", {})
        summary = {
            "rate": cfg.get("rate_target"),
            "duration": cfg.get("duration_s"),
            "workers": cfg.get("workers"),
            "achieved": result.get("achieved_rate_per_s"),
            "accepted": result.get("accepted"),
            "bp_rejected": result.get("rejected_backpressure"),
            "p50_ms": lat_ms.get("p50"),
            "p99_ms": lat_ms.get("p99"),
            "p99_9_ms": lat_ms.get("p99_9"),
            "host": report.get("host", {}).get("platform"),
        }

    fig, ax = plt.subplots(figsize=(9, 5.5))

    ax.plot(latencies_ms, quantiles, linewidth=2, color="#1f77b4")
    ax.set_xscale("log")
    ax.set_xlabel("anchor() latency (ms, log scale)")
    ax.set_ylabel("cumulative probability")
    ax.set_ylim(0, 1.005)
    ax.grid(True, which="both", linestyle="--", alpha=0.4)

    # Mark p50/p99/p99.9.
    for label, q in [("p50", 0.50), ("p99", 0.99), ("p99.9", 0.999)]:
        # Closest available quantile.
        idx = min(range(len(quantiles)),
                  key=lambda i: abs(quantiles[i] - q))
        x = latencies_ms[idx]
        ax.axhline(quantiles[idx], color="#999", linestyle=":", linewidth=0.8)
        ax.axvline(x, color="#d62728" if label == "p99" else "#7f7f7f",
                   linestyle=":", linewidth=0.8)
        ax.annotate(
            f"{label} = {x:.2f} ms",
            xy=(x, quantiles[idx]),
            xytext=(5, -10 if label != "p99" else 6),
            textcoords="offset points",
            fontsize=9,
            color="#d62728" if label == "p99" else "#333",
        )

    # Mark the spec budget (100 ms).
    ax.axvline(100, color="#ff7f0e", linestyle="--", linewidth=1.2,
               label="spec budget (100 ms)")

    title = "CAF anchor() latency CDF"
    if summary:
        title += (
            f"\n{summary.get('rate')} envelopes/s target, "
            f"{summary.get('workers')} workers, "
            f"duration={summary.get('duration')}s, "
            f"accepted={summary.get('accepted')}, "
            f"BP rejected={summary.get('bp_rejected')}"
        )
    ax.set_title(title, fontsize=11)
    ax.legend(loc="lower right")

    plt.tight_layout()
    plt.savefig(out_path, dpi=130)
    print(f"wrote {out_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
