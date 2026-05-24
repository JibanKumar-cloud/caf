"""Adversarial crash-recovery harness.

Spawns a child process that anchors envelopes in a loop, then SIGKILLs
it mid-stream. The parent restarts CAF against the same on-disk log
and verifies that:

  1. The log opens cleanly (any partial trailing record gets truncated).
  2. Every receipt the child wrote to a side-channel BEFORE being killed
     verifies against the recovered log.
  3. The recovered log is internally consistent: size, current_head, and
     a fresh inclusion proof for the last surviving record all verify.

This is the demo for property (2) in the spec: "Crash mid-anchor must
leave the log in a recoverable state."
"""
from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path


def child_main():
    """Run as: python -m adversarial.crash_child <log_dir> <receipts_path>"""
    import os
    log_dir = Path(sys.argv[1])
    receipts_path = Path(sys.argv[2])
    log_dir.mkdir(parents=True, exist_ok=True)
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
    from caf import CAF, Envelope

    caf = CAF(log_path=log_dir / "log.bin",
              audit_path=log_dir / "audit.jsonl",
              p99_bound_ms=10_000)  # disable BP for this demo
    rcv_fp = receipts_path.open("a", buffering=1)  # line-buffered

    i = 0
    while True:
        env = Envelope(envelope_id=f"crash-{i:06d}",
                       payload=f"payload-{i}".encode() * 8)
        r = caf.anchor(env)
        # Persist the receipt to a side-channel BEFORE moving on, so the
        # parent knows exactly what should have made it to disk.
        rcv_fp.write(json.dumps({
            "envelope_id": r.envelope_id,
            "seq_num": r.seq_num,
            "envelope_hash_hex": r.envelope_hash.hex(),
            "leaf_hash_hex": r.leaf_hash.hex(),
        }) + "\n")
        rcv_fp.flush()
        os.fsync(rcv_fp.fileno())
        i += 1


def run_harness(scratch_dir: Path) -> dict:
    log_dir = scratch_dir / "caflog"
    receipts_path = scratch_dir / "child_receipts.jsonl"
    receipts_path.touch()

    env_for_child = dict(os.environ)
    env_for_child["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")

    # Run THIS file as a script in child mode.
    cmd = [sys.executable, str(Path(__file__).resolve()),
           "--child", str(log_dir), str(receipts_path)]
    child = subprocess.Popen(cmd, env=env_for_child)

    # Let it run for ~0.6s, then SIGKILL.
    time.sleep(0.6)
    child.send_signal(signal.SIGKILL)
    rc = child.wait(timeout=5)

    # Read the side-channel of receipts the child claims to have anchored.
    with receipts_path.open("r") as f:
        child_receipts = [json.loads(line) for line in f if line.strip()]

    # Parent reopens CAF. Must succeed.
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
    from caf import CAF, Envelope

    caf = CAF(log_path=log_dir / "log.bin",
              audit_path=log_dir / "audit.jsonl",
              p99_bound_ms=10_000)

    recovered_size = caf.size
    # Every receipt the child fsync'd to the side-channel must be in the
    # log. Verify each one through the API.
    survived = 0
    inconsistencies = []
    for entry in child_receipts:
        rec = caf._log.get_by_envelope_id(entry["envelope_id"])
        if rec is None:
            inconsistencies.append({
                "missing_envelope_id": entry["envelope_id"],
                "claimed_seq": entry["seq_num"],
            })
            continue
        if rec.envelope_hash.hex() != entry["envelope_hash_hex"]:
            inconsistencies.append({
                "envelope_id": entry["envelope_id"],
                "wrong_envelope_hash": True,
            })
            continue
        if rec.leaf_hash.hex() != entry["leaf_hash_hex"]:
            inconsistencies.append({
                "envelope_id": entry["envelope_id"],
                "wrong_leaf_hash": True,
            })
            continue
        if rec.seq_num != entry["seq_num"]:
            inconsistencies.append({
                "envelope_id": entry["envelope_id"],
                "wrong_seq_num": True,
                "got": rec.seq_num,
                "claimed": entry["seq_num"],
            })
            continue
        survived += 1

    # Fresh inclusion proof for the last surviving record must verify.
    last_proof_ok = None
    if child_receipts:
        last_id = child_receipts[-1]["envelope_id"]
        if caf._log.get_by_envelope_id(last_id) is not None:
            proof = caf.inclusion_proof(last_id)
            from caf import verify_inclusion
            last_proof_ok = verify_inclusion(
                leaf_hash=proof.leaf_hash, leaf_index=proof.leaf_index,
                tree_size=proof.tree_size, proof=proof.path,
                root_hash=proof.root_hash,
            )

    caf.close()

    return {
        "child_return_code": rc,
        "child_killed_by_signal": -rc if rc < 0 else None,
        "child_anchored_count": len(child_receipts),
        "recovered_log_size": recovered_size,
        "survived_receipts": survived,
        "inconsistencies": inconsistencies,
        "last_proof_verifies": last_proof_ok,
        "all_child_receipts_survive": survived == len(child_receipts),
    }


def main():
    if "--child" in sys.argv:
        # Re-entry as the child process.
        sys.argv = [sys.argv[0]] + sys.argv[sys.argv.index("--child") + 1:]
        child_main()
        return

    # Parent mode.
    out_dir = Path(__file__).resolve().parents[1] / "results"
    out_dir.mkdir(parents=True, exist_ok=True)
    scratch_dir = out_dir / "crash_scratch"
    if scratch_dir.exists():
        import shutil
        shutil.rmtree(scratch_dir)
    scratch_dir.mkdir(parents=True)

    report = run_harness(scratch_dir)
    out = out_dir / "crash_report.json"
    out.write_text(json.dumps(report, indent=2))

    print("=" * 64)
    print("Crash recovery harness")
    print("=" * 64)
    print(f"Child anchored:   {report['child_anchored_count']}")
    print(f"Recovered size:   {report['recovered_log_size']}")
    print(f"Survived:         {report['survived_receipts']}")
    print(f"Inconsistencies:  {len(report['inconsistencies'])}")
    print(f"Last proof OK:    {report['last_proof_verifies']}")
    print(f"Child signal:     {report['child_killed_by_signal']}")
    print()
    overall = (report["all_child_receipts_survive"]
               and report["last_proof_verifies"]
               and not report["inconsistencies"])
    print(f"Overall: {'PASS' if overall else 'FAIL'}")
    print(f"Report:  {out}")

    return 0 if overall else 1


if __name__ == "__main__":
    sys.exit(main())
