"""Adversarial consistency-proof harness.

The spec phrases this as: "take a head at second 10 and another at
second 50; consistency proof verifies. Then surgically rewrite one
historical record; the consistency proof from the original old head
must now fail to verify against the new head."

This harness implements exactly that. We anchor a steady stream of
envelopes, capture `old_head` at t=10s and `new_head_legit` at t=50s,
then close, surgically tamper a record from the t<10s window (bypassing
the API and fixing CRC + leaf_hash so storage-layer checks pass), and
reopen. We then verify:

  * the pre-tamper consistency proof verified at capture time;
  * reopening the tampered log succeeds (the tamper bypassed recovery);
  * the post-tamper current root differs from `new_head_legit` root;
  * the pre-tamper consistency proof, when re-verified against the
    tampered current root, FAILS — exactly the deliverable property;
  * a fresh consistency proof generated from the tampered log, verified
    against `old_head.root_hash` (the verifier's remembered root),
    FAILS — anyone who has ever held an old head can detect the
    rewrite.

A `--quick` flag is provided for CI and sandbox use that compresses the
timeline to a few seconds — same logical sequence, faster wall clock.
The on-machine deliverable run uses the spec's full 50-second timeline.
"""
from __future__ import annotations

import argparse
import json
import struct
import sys
import time
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from caf import (  # noqa: E402
    CAF, Envelope, verify_consistency,
)
from caf.hash import HASH_LEN, canonical_leaf_bytes, hash_leaf  # noqa: E402
from caf.log_store import (  # noqa: E402
    _CRC_FMT, _CRC_SIZE, _HDR_SIZE, _LEN_SIZE, _TAIL_FMT, _TAIL_SIZE,
)


def run(scratch: Path, total_seconds: float = 50.0,
        old_head_at_s: float = 10.0, rate: int = 50) -> dict:
    log = scratch / "log.bin"
    audit = scratch / "audit.jsonl"
    caf = CAF(log_path=log, audit_path=audit, p99_bound_ms=10_000)

    period = 1.0 / rate
    t0 = time.monotonic()
    old_head = None
    old_head_size_at_capture = None
    next_due = t0
    seq = 0
    while True:
        now = time.monotonic()
        if old_head is None and (now - t0) >= old_head_at_s:
            old_head = caf.current_head()
            old_head_size_at_capture = old_head.tree_size
        if (now - t0) >= total_seconds:
            break
        if now < next_due:
            time.sleep(min(0.002, next_due - now))
            continue
        caf.anchor(Envelope(envelope_id=f"e{seq:06d}",
                            payload=f"payload-{seq}".encode()))
        seq += 1
        next_due += period

    assert old_head is not None, "old_head was never captured"
    new_head_legit = caf.current_head()

    cp_pre = caf.consistency_proof(old_head, new_head_legit)
    cp_pre_verifies = verify_consistency(
        old_size=cp_pre.old_size, new_size=cp_pre.new_size,
        proof=cp_pre.path,
        old_root=cp_pre.old_root, new_root=cp_pre.new_root,
    )

    victim_seq = max(0, old_head_size_at_capture // 2)
    victim = caf._log.get(victim_seq)
    caf.close()

    raw = bytearray(log.read_bytes())
    frame_start = victim.file_offset
    payload_start = frame_start + _LEN_SIZE
    eid_len = len(victim.envelope_id.encode("utf-8"))
    env_hash_offset = payload_start + _HDR_SIZE + eid_len

    new_env_hash = b"\x00" * HASH_LEN
    raw[env_hash_offset:env_hash_offset + HASH_LEN] = new_env_hash

    payload_size_offset = env_hash_offset + HASH_LEN
    (payload_size,) = struct.unpack_from(
        _TAIL_FMT, bytes(raw), payload_size_offset)
    new_leaf_hash = hash_leaf(canonical_leaf_bytes(
        seq_num=victim.seq_num, timestamp_us=victim.timestamp_us,
        envelope_id=victim.envelope_id, envelope_hash=new_env_hash,
        payload_size=payload_size,
    ))
    leaf_hash_offset = payload_size_offset + _TAIL_SIZE
    raw[leaf_hash_offset:leaf_hash_offset + HASH_LEN] = new_leaf_hash

    rec_len = _HDR_SIZE + eid_len + HASH_LEN + _TAIL_SIZE + HASH_LEN
    payload = bytes(raw[payload_start:payload_start + rec_len])
    new_crc = zlib.crc32(payload) & 0xFFFFFFFF
    crc_offset = payload_start + rec_len
    raw[crc_offset:crc_offset + _CRC_SIZE] = struct.pack(_CRC_FMT, new_crc)
    log.write_bytes(bytes(raw))

    caf2 = CAF(log_path=log, audit_path=audit, p99_bound_ms=10_000)
    reopen_succeeded = (caf2.size == seq)
    new_head_tampered = caf2.current_head()
    roots_differ = (new_head_tampered.root_hash != new_head_legit.root_hash)

    cp_pre_against_tampered = verify_consistency(
        old_size=cp_pre.old_size, new_size=cp_pre.new_size,
        proof=cp_pre.path,
        old_root=cp_pre.old_root, new_root=new_head_tampered.root_hash,
    )

    cp_post = caf2.consistency_proof(old_head, new_head_tampered)
    cp_post_against_old_root = verify_consistency(
        old_size=cp_post.old_size, new_size=cp_post.new_size,
        proof=cp_post.path,
        old_root=old_head.root_hash,
        new_root=new_head_tampered.root_hash,
    )
    caf2.close()

    return {
        "config": {
            "total_seconds": total_seconds,
            "old_head_captured_at_s": old_head_at_s,
            "rate_per_s": rate,
        },
        "anchored": seq,
        "old_head_size": old_head.tree_size,
        "new_head_legit_size": new_head_legit.tree_size,
        "victim_seq": victim_seq,
        "old_head_root_hex": old_head.root_hash.hex(),
        "new_head_legit_root_hex": new_head_legit.root_hash.hex(),
        "new_head_tampered_root_hex": new_head_tampered.root_hash.hex(),
        "consistency_proof_pre_tamper_verifies": cp_pre_verifies,
        "reopen_after_tamper_succeeded": reopen_succeeded,
        "tampered_root_differs_from_legit_root": roots_differ,
        "consistency_against_tampered_head_FAILS": not cp_pre_against_tampered,
        "fresh_proof_from_tampered_log_against_old_root_FAILS":
            not cp_post_against_old_root,
    }


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--quick", action="store_true",
                   help="5-second timeline for sandbox/CI (default: spec's "
                        "50-second timeline with old head at t=10s)")
    p.add_argument("--rate", type=int, default=50)
    args = p.parse_args()

    out_dir = Path(__file__).resolve().parents[1] / "results"
    scratch = out_dir / "consistency_scratch"
    if scratch.exists():
        import shutil
        shutil.rmtree(scratch)
    scratch.mkdir(parents=True)

    if args.quick:
        total_s, old_at = 5.0, 1.0
    else:
        total_s, old_at = 50.0, 10.0

    print(f"Anchoring {args.rate}/s for {total_s}s; old head at t={old_at}s")
    report = run(scratch, total_seconds=total_s, old_head_at_s=old_at,
                 rate=args.rate)

    out = out_dir / "adversarial_consistency_report.json"
    out.write_text(json.dumps(report, indent=2))

    print("=" * 64)
    print("Consistency-proof tamper-detection harness")
    print("=" * 64)
    for k, v in report.items():
        if isinstance(v, str) and k.endswith("_hex") and len(v) > 20:
            print(f"  {k}: {v[:20]}...")
        else:
            print(f"  {k}: {v}")
    passed = (
        report["consistency_proof_pre_tamper_verifies"]
        and report["reopen_after_tamper_succeeded"]
        and report["tampered_root_differs_from_legit_root"]
        and report["consistency_against_tampered_head_FAILS"]
        and report["fresh_proof_from_tampered_log_against_old_root_FAILS"]
    )
    print(f"\nOverall: {'PASS' if passed else 'FAIL'}")
    print(f"Report:  {out}")
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
