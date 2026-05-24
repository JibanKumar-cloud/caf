"""Adversarial throughput benchmark.

Drives sustained anchor() calls at a target rate for a configured
duration and captures per-call latency. Reports p50 / p95 / p99 / p99.9
and writes a CDF data file (CSV) ready for plotting.

Usage:
    python benchmarks/adversarial_throughput.py [--rate 500] [--duration 60]
        [--workers 8] [--payload-size 256]

Defaults: 500/s sustained, 60-second run. In sandboxed CI you may want
to lower duration to 10-15s.

The harness records the result as JSON in
results/adversarial_throughput_report.json and the CDF as
results/throughput_cdf.csv.
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import platform
import statistics
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from caf import CAF, BackPressureError, Envelope  # noqa: E402


def percentile(sorted_xs, p: float):
    if not sorted_xs:
        return None
    idx = max(0, min(len(sorted_xs) - 1, int(round((len(sorted_xs) - 1) * p))))
    return sorted_xs[idx]


def run_benchmark(rate: int, duration: float, workers: int,
                  payload_size: int, p99_bound_ms: float,
                  scratch_dir: Path) -> dict:
    log_dir = scratch_dir / "throughput_caflog"
    if log_dir.exists():
        import shutil
        shutil.rmtree(log_dir)
    log_dir.mkdir(parents=True)

    caf = CAF(log_path=log_dir / "log.bin",
              audit_path=log_dir / "audit.jsonl",
              p99_bound_ms=p99_bound_ms,
              audit_fsync=False)  # audit fsync NOT included in the contract

    # Submission schedule: each worker submits at rate/workers per second.
    per_worker_period = workers / rate  # seconds between submits per worker
    latencies_us: list = []
    accepted = 0
    rejected = 0
    errors = 0
    counter_lock = threading.Lock()
    start_t = time.monotonic()
    stop_t = start_t + duration
    seq_counter = {"v": 0}
    seq_lock = threading.Lock()

    def worker(worker_id: int):
        nonlocal accepted, rejected, errors
        next_due = time.monotonic()
        local_lat = []
        local_acc = 0
        local_rej = 0
        local_err = 0
        payload = b"x" * payload_size
        while True:
            now = time.monotonic()
            if now >= stop_t:
                break
            if now < next_due:
                # Pace ourselves.
                time.sleep(min(0.0005, next_due - now))
                continue
            # Get a unique seq id for the envelope.
            with seq_lock:
                seq_counter["v"] += 1
                my_id = seq_counter["v"]
            t0 = time.monotonic_ns()
            try:
                caf.anchor(Envelope(envelope_id=f"thr-{my_id:08d}",
                                    payload=payload))
                lat_us = (time.monotonic_ns() - t0) // 1000
                local_lat.append(lat_us)
                local_acc += 1
            except BackPressureError:
                local_rej += 1
            except Exception:
                local_err += 1
            next_due += per_worker_period
            if next_due < now - 0.5:
                # We're behind by more than 500ms; reset to "now" to avoid
                # a hot loop of catch-up.
                next_due = now

        with counter_lock:
            latencies_us.extend(local_lat)
            accepted += local_acc
            rejected += local_rej
            errors += local_err

    threads = [threading.Thread(target=worker, args=(i,))
               for i in range(workers)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    actual_duration = time.monotonic() - start_t
    caf.close()

    latencies_us.sort()
    achieved_rate = accepted / actual_duration if actual_duration > 0 else 0
    report = {
        "config": {
            "rate_target": rate,
            "duration_s": duration,
            "workers": workers,
            "payload_size_bytes": payload_size,
            "p99_bound_ms": p99_bound_ms,
            "audit_fsync_disabled": True,
        },
        "host": {
            "platform": platform.platform(),
            "python": platform.python_version(),
            "cpu_count": os.cpu_count(),
        },
        "result": {
            "actual_duration_s": round(actual_duration, 3),
            "accepted": accepted,
            "rejected_backpressure": rejected,
            "errors": errors,
            "achieved_rate_per_s": round(achieved_rate, 1),
            "latency_us": {
                "min": latencies_us[0] if latencies_us else None,
                "p50": percentile(latencies_us, 0.50),
                "p75": percentile(latencies_us, 0.75),
                "p90": percentile(latencies_us, 0.90),
                "p95": percentile(latencies_us, 0.95),
                "p99": percentile(latencies_us, 0.99),
                "p99_9": percentile(latencies_us, 0.999),
                "max": latencies_us[-1] if latencies_us else None,
                "mean": int(statistics.fmean(latencies_us)) if latencies_us else None,
            },
            "latency_ms": {
                "p50": round(percentile(latencies_us, 0.50) / 1000, 2)
                       if latencies_us else None,
                "p99": round(percentile(latencies_us, 0.99) / 1000, 2)
                       if latencies_us else None,
                "p99_9": round(percentile(latencies_us, 0.999) / 1000, 2)
                       if latencies_us else None,
            },
        },
        "pass_criteria": {
            "p99_under_100ms": (
                percentile(latencies_us, 0.99) is not None
                and percentile(latencies_us, 0.99) < 100_000
            ),
            "achieved_rate_within_10pct_of_target": (
                achieved_rate >= rate * 0.9
            ),
        },
    }
    return report, latencies_us


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--rate", type=int, default=500)
    p.add_argument("--duration", type=float, default=60.0)
    p.add_argument("--workers", type=int, default=8)
    p.add_argument("--payload-size", type=int, default=256)
    p.add_argument("--p99-bound-ms", type=float, default=100)
    args = p.parse_args()

    out_dir = Path(__file__).resolve().parents[1] / "results"
    out_dir.mkdir(parents=True, exist_ok=True)
    scratch_dir = out_dir / "throughput_scratch"
    scratch_dir.mkdir(parents=True, exist_ok=True)

    print(f"Running: rate={args.rate}/s duration={args.duration}s "
          f"workers={args.workers} payload={args.payload_size}B "
          f"p99_bound={args.p99_bound_ms}ms")
    print("(this takes the full duration)")
    report, latencies = run_benchmark(
        args.rate, args.duration, args.workers,
        args.payload_size, args.p99_bound_ms, scratch_dir,
    )

    report_path = out_dir / "adversarial_throughput_report.json"
    report_path.write_text(json.dumps(report, indent=2))

    # CDF for plotting.
    cdf_path = out_dir / "throughput_cdf.csv"
    with cdf_path.open("w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["latency_us", "quantile"])
        n = len(latencies)
        # Write every 1% step plus the long tail.
        steps = list(range(0, 100, 1)) + [99.5, 99.9, 99.95, 99.99]
        for s in steps:
            q = s / 100.0
            idx = max(0, min(n - 1, int(round((n - 1) * q))))
            w.writerow([latencies[idx], q])

    print()
    print("=" * 64)
    print("Throughput benchmark result")
    print("=" * 64)
    lm = report["result"]["latency_ms"]
    print(f"Target rate:      {args.rate}/s")
    print(f"Achieved rate:    {report['result']['achieved_rate_per_s']}/s")
    print(f"Accepted:         {report['result']['accepted']}")
    print(f"BP rejected:      {report['result']['rejected_backpressure']}")
    print(f"p50 latency:      {lm['p50']} ms")
    print(f"p99 latency:      {lm['p99']} ms")
    print(f"p99.9 latency:    {lm['p99_9']} ms")
    print()
    pc = report["pass_criteria"]
    print(f"p99 < 100ms:      {pc['p99_under_100ms']}")
    print(f"rate within 10%:  {pc['achieved_rate_within_10pct_of_target']}")
    print()
    print(f"Report:  {report_path}")
    print(f"CDF csv: {cdf_path}")
    return 0 if all(pc.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
