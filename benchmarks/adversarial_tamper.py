"""Adversarial tamper-detection harness.

Three scenarios, each progressively more sophisticated:

  A) Byte flip in a record's body, leaving CRC untouched. Detected at
     recovery time: CRC mismatch + another frame follows → LogCorruption.

  B) Byte flip + CRC fix, but the in-record leaf_hash field is stale.
     CRC validates, but the leaf_hash computed from the (modified)
     fields disagrees with the stored leaf_hash. Detected at recovery
     time by the leaf-hash recompute.

  C) Byte flip + CRC fix + leaf_hash recomputed to match. This bypasses
     storage-layer checks. But the resulting in-place edit changes that
     record's leaf hash, which propagates to the root. Any old receipt
     pointing at this seq_num has the OLD leaf_hash; verify() returns
     valid=False on "receipt_leaf_hash_mismatch". Furthermore, a
     consistency proof from any pre-tamper head against the post-tamper
     current head fails — proving the rewrite was detectable to anyone
     holding an older head.

Writes results/adversarial_tamper_report.json.
"""
from __future__ import annotations

import json
import struct
import sys
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from caf import (  # noqa: E402
    CAF, Envelope, LogCorruption, verify_consistency, verify_inclusion,
)
from caf.log_store import (  # noqa: E402
    _CRC_FMT, _CRC_SIZE, _HDR_FMT, _HDR_SIZE, _LEN_FMT, _LEN_SIZE,
    _TAIL_FMT, _TAIL_SIZE, LogStore,
)
from caf.hash import HASH_LEN, canonical_leaf_bytes, hash_leaf  # noqa: E402


def _populate(caf: CAF, n: int):
    receipts = []
    for i in range(n):
        env = Envelope(envelope_id=f"tamp-{i:03d}",
                       payload=f"payload-{i}-some-bytes".encode())
        receipts.append(caf.anchor(env))
    return receipts


def _record_byte_range(rec):
    """Return (frame_start, payload_start, payload_end) for the record's
    byte offsets in the log file."""
    frame_start = rec.file_offset
    payload_start = frame_start + _LEN_SIZE
    payload_end = payload_start + _record_payload_len(rec)
    return frame_start, payload_start, payload_end


def _record_payload_len(rec):
    # Match _encode_payload's layout.
    eid_len = len(rec.envelope_id.encode("utf-8"))
    return _HDR_SIZE + eid_len + HASH_LEN + _TAIL_SIZE + HASH_LEN


# ---------------------------------------------------------------------------
# Scenario A — byte flip without fixing CRC.
# ---------------------------------------------------------------------------

def scenario_a(scratch: Path) -> dict:
    log_path = scratch / "log.bin"
    audit_path = scratch / "audit.jsonl"
    caf = CAF(log_path=log_path, audit_path=audit_path, p99_bound_ms=10_000)
    receipts = _populate(caf, 20)
    target = caf._log.get(10)
    caf.close()

    # Flip a byte in the middle of record 10's payload region.
    _, payload_start, _ = _record_byte_range(target)
    raw = log_path.read_bytes()
    pos = payload_start + 10
    raw_mut = raw[:pos] + bytes([raw[pos] ^ 0x55]) + raw[pos + 1:]
    log_path.write_bytes(raw_mut)

    # Recovery must refuse with LogCorruption (CRC mismatch + frames
    # follow).
    detected = False
    err = None
    try:
        LogStore(log_path)
    except LogCorruption as e:
        detected = True
        err = str(e)

    return {
        "scenario": "A",
        "description": "single byte flip without fixing CRC",
        "detected_at_recovery": detected,
        "error": err,
    }


# ---------------------------------------------------------------------------
# Scenario B — byte flip + CRC fix, but leaf_hash field stale.
# ---------------------------------------------------------------------------

def scenario_b(scratch: Path) -> dict:
    log_path = scratch / "log.bin"
    audit_path = scratch / "audit.jsonl"
    caf = CAF(log_path=log_path, audit_path=audit_path, p99_bound_ms=10_000)
    _populate(caf, 20)
    target = caf._log.get(10)
    caf.close()

    # We will modify the envelope_hash field of record 10 (32 bytes).
    # Layout in payload: u64 seq | u64 ts | u16 eid_len | eid | env_hash | u64 psize | leaf_hash
    frame_start = target.file_offset
    payload_start = frame_start + _LEN_SIZE
    # Compute envelope_hash offset.
    eid_len_bytes = len(target.envelope_id.encode("utf-8"))
    env_hash_offset = (payload_start + _HDR_SIZE + eid_len_bytes)

    raw = bytearray(log_path.read_bytes())
    # Flip one byte of the envelope_hash.
    raw[env_hash_offset + 5] ^= 0xAA

    # Recompute the CRC over the modified payload region.
    rec_len = _record_payload_len(target)
    payload = bytes(raw[payload_start:payload_start + rec_len])
    new_crc = zlib.crc32(payload) & 0xFFFFFFFF
    crc_offset = payload_start + rec_len
    raw[crc_offset:crc_offset + _CRC_SIZE] = struct.pack(_CRC_FMT, new_crc)

    log_path.write_bytes(bytes(raw))

    detected = False
    err = None
    try:
        LogStore(log_path)
    except LogCorruption as e:
        detected = True
        err = str(e)

    return {
        "scenario": "B",
        "description": "byte flip + CRC fix; leaf_hash field is now stale",
        "detected_at_recovery": detected,
        "error": err,
    }


# ---------------------------------------------------------------------------
# Scenario C — byte flip + CRC fix + leaf_hash recomputed to match.
# ---------------------------------------------------------------------------

def scenario_c(scratch: Path) -> dict:
    log_path = scratch / "log.bin"
    audit_path = scratch / "audit.jsonl"

    caf = CAF(log_path=log_path, audit_path=audit_path, p99_bound_ms=10_000)
    receipts = _populate(caf, 20)
    # Capture a head and a receipt from BEFORE the tamper.
    pre_head = caf.current_head()
    target_receipt = receipts[10]
    target_rec = caf._log.get(10)
    caf.close()

    raw = bytearray(log_path.read_bytes())
    frame_start = target_rec.file_offset
    payload_start = frame_start + _LEN_SIZE
    eid_len_bytes = len(target_rec.envelope_id.encode("utf-8"))
    env_hash_offset = (payload_start + _HDR_SIZE + eid_len_bytes)

    # Rewrite envelope_hash to all-zeros (an obvious tamper).
    new_env_hash = b"\x00" * HASH_LEN
    raw[env_hash_offset:env_hash_offset + HASH_LEN] = new_env_hash

    # Recompute the leaf_hash for the modified record.
    payload_size_offset = env_hash_offset + HASH_LEN
    (payload_size,) = struct.unpack_from(
        _TAIL_FMT, bytes(raw), payload_size_offset)
    new_leaf_hash = hash_leaf(canonical_leaf_bytes(
        seq_num=target_rec.seq_num, timestamp_us=target_rec.timestamp_us,
        envelope_id=target_rec.envelope_id, envelope_hash=new_env_hash,
        payload_size=payload_size,
    ))
    leaf_hash_offset = payload_size_offset + _TAIL_SIZE
    raw[leaf_hash_offset:leaf_hash_offset + HASH_LEN] = new_leaf_hash

    # Recompute CRC over the now-fully-consistent payload region.
    rec_len = _record_payload_len(target_rec)
    payload = bytes(raw[payload_start:payload_start + rec_len])
    new_crc = zlib.crc32(payload) & 0xFFFFFFFF
    crc_offset = payload_start + rec_len
    raw[crc_offset:crc_offset + _CRC_SIZE] = struct.pack(_CRC_FMT, new_crc)
    log_path.write_bytes(bytes(raw))

    # Recovery succeeds — the tamper bypassed all storage-layer checks.
    caf2 = CAF(log_path=log_path, audit_path=audit_path, p99_bound_ms=10_000)
    recovery_succeeded = (caf2.size == 20)

    # But the receipt held from before the tamper now fails to verify.
    result = caf2.verify(target_receipt)
    verify_caught_tamper = not result.valid

    # Furthermore, a consistency proof from the pre-tamper head against
    # the post-tamper current head must fail. We construct it ourselves
    # from the tampered tree, then verify it against the OLD root.
    post_head = caf2.current_head()
    cp = caf2._tree.consistency_proof(
        pre_head.tree_size, post_head.tree_size)
    cp_verifies = verify_consistency(
        old_size=pre_head.tree_size, new_size=post_head.tree_size,
        proof=cp, old_root=pre_head.root_hash, new_root=post_head.root_hash,
    )
    consistency_caught_tamper = not cp_verifies

    caf2.close()

    return {
        "scenario": "C",
        "description": ("byte flip + CRC fix + leaf_hash recomputed; "
                        "tamper bypasses storage layer but is caught by "
                        "verify() (stale receipt) and consistency proof"),
        "recovery_succeeded": recovery_succeeded,
        "verify_caught_tamper": verify_caught_tamper,
        "verify_error": result.error,
        "verify_checks_passed_before_failure": result.checks_passed,
        "consistency_proof_caught_tamper": consistency_caught_tamper,
        "pre_head_size": pre_head.tree_size,
        "pre_head_root_hex": pre_head.root_hash.hex(),
        "post_head_root_hex": post_head.root_hash.hex(),
    }


def main():
    out_dir = Path(__file__).resolve().parents[1] / "results"
    out_dir.mkdir(parents=True, exist_ok=True)

    results = {}
    for name, fn in [("A", scenario_a), ("B", scenario_b), ("C", scenario_c)]:
        scratch = out_dir / f"tamper_scratch_{name}"
        if scratch.exists():
            import shutil
            shutil.rmtree(scratch)
        scratch.mkdir(parents=True)
        results[name] = fn(scratch)

    report = {"scenarios": results}

    # Pass criteria.
    passed = (
        results["A"]["detected_at_recovery"]
        and results["B"]["detected_at_recovery"]
        and results["C"]["recovery_succeeded"]
        and results["C"]["verify_caught_tamper"]
        and results["C"]["consistency_proof_caught_tamper"]
    )
    report["overall_pass"] = passed

    out = out_dir / "adversarial_tamper_report.json"
    out.write_text(json.dumps(report, indent=2))

    print("=" * 64)
    print("Tamper detection harness")
    print("=" * 64)
    for name, r in results.items():
        print(f"\n[Scenario {name}] {r['description']}")
        for k, v in r.items():
            if k in ("scenario", "description"):
                continue
            print(f"  {k}: {v}")
    print()
    print(f"Overall: {'PASS' if passed else 'FAIL'}")
    print(f"Report:  {out}")
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
