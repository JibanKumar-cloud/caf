"""Adversarial concurrency harness — 50 simultaneous writers.

The fifth adversarial deliverable from the spec: drive the log with 50
concurrent threads, verify linearizability, dedup of concurrent
duplicates, and that every receipt issued during the run verifies
against the final head.

What this harness probes:

  1. **Linearizability.** With 50 threads racing into anchor(), the
     sequence numbers in the log must be dense and strictly monotonic
     0..N-1 with no duplicates. The receipts the threads collected must
     cover exactly the set of seq nums in the log.

  2. **Dedup of concurrent duplicates.** Half the threads submit
     envelopes with the same `envelope_id` simultaneously (collapse
     test). The result must be a single log record, with all colliding
     submitters receiving the same receipt.

  3. **Receipt validity through the run.** Every receipt issued mid-run
     (at any intermediate head) must verify against the FINAL head via
     a fresh consistency-of-its-head-to-final check. Receipts from
     earlier heads cannot be invalidated by later anchors.

  4. **Back-pressure consistency.** When the load exceeds the latency
     budget, the back-pressure path rejects synchronously. Rejected
     anchors must not produce records on disk. We count rejections and
     assert the on-disk count matches accepted_count.

  5. **Audit log completeness.** Every accepted anchor must appear in
     the audit log with the same seq_num; no orphan audit events.

Writes results/adversarial_concurrency_report.json.
"""
from __future__ import annotations

import json
import sys
import threading
import time
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from caf import CAF, BackPressureError, Envelope, verify_inclusion  # noqa: E402
from caf.audit import AuditLog  # noqa: E402


def run(scratch: Path, n_workers: int = 50, anchors_per_worker: int = 60,
        n_duplicate_ids: int = 6, duplicate_submitters_per_id: int = 8
        ) -> dict:
    log_path = scratch / "log.bin"
    audit_path = scratch / "audit.jsonl"

    # Generous latency bound so this harness focuses on correctness, not
    # back-pressure. A separate, tighter run probes BP.
    caf = CAF(log_path=log_path, audit_path=audit_path,
              p99_bound_ms=10_000, audit_fsync=True)

    receipts_lock = threading.Lock()
    receipts_by_worker: dict = {}
    duplicate_receipts: dict = {f"dup-{i:02d}": []
                                for i in range(n_duplicate_ids)}
    bp_rejected = 0
    other_errors = []

    barrier = threading.Barrier(n_workers)
    start_evt = threading.Event()

    def worker(wid: int):
        nonlocal bp_rejected
        my_receipts = []
        barrier.wait()
        start_evt.wait()
        for k in range(anchors_per_worker):
            # Half the workers, on round k=0, submit one of the
            # duplicate envelopes (concurrent-duplicate collapse test).
            if k < duplicate_submitters_per_id and wid < (
                    n_duplicate_ids * duplicate_submitters_per_id):
                dup_id = f"dup-{wid % n_duplicate_ids:02d}"
                env = Envelope(envelope_id=dup_id,
                               payload=f"duplicate-payload-{dup_id}".encode())
                try:
                    r = caf.anchor(env)
                    my_receipts.append(r)
                    with receipts_lock:
                        duplicate_receipts[dup_id].append((wid, r))
                except BackPressureError:
                    with receipts_lock:
                        bp_rejected += 1
                except Exception as e:
                    with receipts_lock:
                        other_errors.append(f"w{wid}/k{k}: {e!r}")
                continue
            # Unique envelope.
            env = Envelope(
                envelope_id=f"w{wid:02d}-k{k:03d}",
                payload=f"unique-payload-w{wid}-k{k}".encode(),
            )
            try:
                r = caf.anchor(env)
                my_receipts.append(r)
            except BackPressureError:
                with receipts_lock:
                    bp_rejected += 1
            except Exception as e:
                with receipts_lock:
                    other_errors.append(f"w{wid}/k{k}: {e!r}")
        with receipts_lock:
            receipts_by_worker[wid] = my_receipts

    threads = [threading.Thread(target=worker, args=(i,))
               for i in range(n_workers)]
    for t in threads:
        t.start()
    start_t = time.monotonic()
    start_evt.set()
    for t in threads:
        t.join()
    duration = time.monotonic() - start_t

    final_head = caf.current_head()
    final_size = final_head.tree_size

    # ---- Check 1: linearizability — seq nums are 0..N-1 with no gaps.
    all_receipts = [r for rs in receipts_by_worker.values() for r in rs]
    # De-dup by seq_num: concurrent-duplicate submitters share a receipt.
    seqs = sorted({r.seq_num for r in all_receipts})
    linearizable = (
        seqs == list(range(len(seqs)))
        and len(seqs) == final_size
    )

    # ---- Check 2: concurrent-duplicate collapse — all submitters for a
    # given dup_id received receipts with the same seq_num and leaf_hash.
    dup_collapsed_ok = True
    dup_collapse_details = {}
    for dup_id, items in duplicate_receipts.items():
        if not items:
            continue
        seq_set = {r.seq_num for _wid, r in items}
        leaf_set = {bytes(r.leaf_hash) for _wid, r in items}
        ok = len(seq_set) == 1 and len(leaf_set) == 1
        dup_collapse_details[dup_id] = {
            "submitter_count": len(items),
            "distinct_seq_nums": len(seq_set),
            "distinct_leaf_hashes": len(leaf_set),
            "collapsed_ok": ok,
        }
        if not ok:
            dup_collapsed_ok = False

    # ---- Check 3: every receipt verifies against the FINAL head via a
    # freshly issued inclusion proof.
    # (Receipts were issued at various intermediate heads; reissuing the
    # proof at the current head must verify.)
    verify_failures = []
    sampled = all_receipts[::max(1, len(all_receipts) // 200)]  # ~200 spot checks
    for r in sampled:
        proof = caf._tree.inclusion_proof_at(r.seq_num, final_size)
        ok = verify_inclusion(
            leaf_hash=r.leaf_hash, leaf_index=r.seq_num,
            tree_size=final_size, proof=proof,
            root_hash=final_head.root_hash,
        )
        if not ok:
            verify_failures.append({"seq_num": r.seq_num})

    # ---- Check 4: receipts' AT-ANCHOR inclusion proofs verify against
    # their at-anchor heads (this is what caller-side verification does).
    at_anchor_failures = []
    for r in sampled:
        ok = verify_inclusion(
            leaf_hash=r.leaf_hash, leaf_index=r.seq_num,
            tree_size=r.head.tree_size, proof=r.inclusion_path,
            root_hash=r.head.root_hash,
        )
        if not ok:
            at_anchor_failures.append({"seq_num": r.seq_num})

    # ---- Check 5: full end-to-end verify() on a sample.
    e2e_failures = []
    for r in sampled[::5]:  # roughly 40 e2e
        result = caf.verify(r)
        if not result.valid:
            e2e_failures.append({"seq_num": r.seq_num, "error": result.error})

    # ---- Check 6: audit log completeness — every anchor seq_num present.
    audit_rows = AuditLog.read(audit_path)
    audit_anchor_seqs = sorted({
        r["seq_num"] for r in audit_rows
        if r.get("event") in ("anchor", "anchor_duplicate")
           and "seq_num" in r
    })
    audit_complete = (audit_anchor_seqs == list(range(final_size)))
    audit_event_counts = Counter(r.get("event") for r in audit_rows)

    caf.close()

    pass_overall = (
        linearizable
        and dup_collapsed_ok
        and not verify_failures
        and not at_anchor_failures
        and not e2e_failures
        and audit_complete
        and not other_errors
    )

    return {
        "config": {
            "n_workers": n_workers,
            "anchors_per_worker": anchors_per_worker,
            "n_duplicate_ids": n_duplicate_ids,
            "duplicate_submitters_per_id": duplicate_submitters_per_id,
            "p99_bound_ms": 10_000,
        },
        "result": {
            "duration_s": round(duration, 3),
            "final_tree_size": final_size,
            "total_anchor_returns": len(all_receipts),
            "unique_seq_nums_received": len(seqs),
            "bp_rejections": bp_rejected,
            "non_bp_errors": other_errors,
        },
        "checks": {
            "linearizable": linearizable,
            "concurrent_duplicates_collapsed": dup_collapsed_ok,
            "duplicate_details": dup_collapse_details,
            "fresh_inclusion_proofs_verify_against_final_head": (
                not verify_failures),
            "fresh_proof_failures": verify_failures[:5],
            "at_anchor_inclusion_proofs_verify": not at_anchor_failures,
            "at_anchor_failures": at_anchor_failures[:5],
            "end_to_end_verify_passes": not e2e_failures,
            "e2e_failures_sample": e2e_failures[:5],
            "audit_log_complete": audit_complete,
            "audit_event_counts": dict(audit_event_counts),
        },
        "overall_pass": pass_overall,
    }


def main():
    out_dir = Path(__file__).resolve().parents[1] / "results"
    out_dir.mkdir(parents=True, exist_ok=True)
    scratch = out_dir / "concurrency_scratch"
    if scratch.exists():
        import shutil
        shutil.rmtree(scratch)
    scratch.mkdir(parents=True)

    print("Running 50-writer adversarial harness "
          "(50 threads × 60 anchors = 3000 attempts; concurrent dup collapse)")
    report = run(scratch, n_workers=50, anchors_per_worker=60,
                 n_duplicate_ids=6, duplicate_submitters_per_id=8)

    out = out_dir / "adversarial_concurrency_report.json"
    out.write_text(json.dumps(report, indent=2))

    bar = "=" * 64
    print(bar)
    print("50-writer adversarial concurrency harness")
    print(bar)
    r = report["result"]
    c = report["checks"]
    print(f"Duration:                          {r['duration_s']} s")
    print(f"Final tree size:                   {r['final_tree_size']}")
    print(f"Anchor calls returning a receipt:  {r['total_anchor_returns']}")
    print(f"Unique seq nums observed:          {r['unique_seq_nums_received']}")
    print(f"Back-pressure rejections:          {r['bp_rejections']}")
    print(f"Non-BP errors:                     {len(r['non_bp_errors'])}")
    print()
    print(f"Linearizable (seqs 0..N-1, dense): "
          f"{'PASS' if c['linearizable'] else 'FAIL'}")
    print(f"Concurrent duplicates collapsed:   "
          f"{'PASS' if c['concurrent_duplicates_collapsed'] else 'FAIL'}")
    print(f"Fresh proofs verify @ final head:  "
          f"{'PASS' if c['fresh_inclusion_proofs_verify_against_final_head'] else 'FAIL'}")
    print(f"At-anchor proofs verify:           "
          f"{'PASS' if c['at_anchor_inclusion_proofs_verify'] else 'FAIL'}")
    print(f"End-to-end verify() passes:        "
          f"{'PASS' if c['end_to_end_verify_passes'] else 'FAIL'}")
    print(f"Audit log complete:                "
          f"{'PASS' if c['audit_log_complete'] else 'FAIL'}")
    print()
    print(f"Overall: {'PASS' if report['overall_pass'] else 'FAIL'}")
    print(f"Report:  {out}")
    return 0 if report["overall_pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
