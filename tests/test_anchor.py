"""Tests for the CAF main flow: anchor, verify, inclusion_proof,
consistency_proof, current_head — and the idempotency contract.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from caf import (
    CAF, Envelope, IdempotencyConflict, UnknownEnvelope, verify_consistency,
    verify_inclusion,
)
from caf.hash import hash_payload


def _mk(tmp_path: Path) -> CAF:
    return CAF(tmp_path / "log.bin", tmp_path / "audit.jsonl",
               p99_bound_ms=10_000)


def test_anchor_one_envelope_returns_consistent_receipt(tmp_path: Path):
    with _mk(tmp_path) as caf:
        e = Envelope(envelope_id="abc", payload=b"hello world")
        r = caf.anchor(e)
        assert r.envelope_id == "abc"
        assert r.envelope_hash == hash_payload(b"hello world")
        assert r.seq_num == 0
        assert r.head.tree_size == 1
        # The receipt's inclusion path against the head with one leaf is
        # empty (the leaf IS the root).
        assert r.inclusion_path == []
        # And verification against the standalone verifier passes.
        assert verify_inclusion(
            leaf_hash=r.leaf_hash, leaf_index=0, tree_size=1,
            proof=r.inclusion_path, root_hash=r.head.root_hash)


def test_two_anchors_have_sequential_seq_nums(tmp_path: Path):
    with _mk(tmp_path) as caf:
        r1 = caf.anchor(Envelope("a", b"one"))
        r2 = caf.anchor(Envelope("b", b"two"))
        assert r1.seq_num == 0
        assert r2.seq_num == 1
        assert r2.head.tree_size == 2
        # r1 was anchored at size 1; r2 is anchored at size 2. r2's
        # inclusion path is non-empty (one sibling: r1's leaf hash).
        assert len(r2.inclusion_path) == 1
        assert r2.inclusion_path[0] == r1.leaf_hash


def test_verify_passes_for_fresh_receipt(tmp_path: Path):
    with _mk(tmp_path) as caf:
        r = caf.anchor(Envelope("only", b"data"))
        result = caf.verify(r)
        assert result.valid, result.error
        assert "inclusion_proof_at_anchor_time" in result.checks_passed
        assert "inclusion_proof_against_current" in result.checks_passed


def test_verify_old_receipt_after_many_appends(tmp_path: Path):
    with _mk(tmp_path) as caf:
        first = caf.anchor(Envelope("first", b"v1"))
        for i in range(30):
            caf.anchor(Envelope(f"e{i}", f"data{i}".encode()))
        # The first receipt should still verify; verify must include a
        # consistency-proof step from the old head to the current.
        result = caf.verify(first)
        assert result.valid, result.error
        assert "consistent_with_current_head" in result.checks_passed


def test_idempotency_same_payload_returns_same_record(tmp_path: Path):
    with _mk(tmp_path) as caf:
        r1 = caf.anchor(Envelope("dup", b"same"))
        r2 = caf.anchor(Envelope("dup", b"same"))
        assert r2.seq_num == r1.seq_num
        assert r2.leaf_hash == r1.leaf_hash
        # Size did NOT grow.
        assert caf.size == 1


def test_idempotency_conflict_on_payload_change(tmp_path: Path):
    with _mk(tmp_path) as caf:
        caf.anchor(Envelope("id", b"first"))
        with pytest.raises(IdempotencyConflict):
            caf.anchor(Envelope("id", b"different"))
        # Log size unchanged.
        assert caf.size == 1


def test_inclusion_proof_round_trip_against_head(tmp_path: Path):
    with _mk(tmp_path) as caf:
        ids = [f"env{i:03d}" for i in range(25)]
        for i, eid in enumerate(ids):
            caf.anchor(Envelope(eid, f"p{i}".encode()))
        head = caf.current_head()
        for eid in ids:
            p = caf.inclusion_proof(eid)
            assert p.tree_size == head.tree_size
            assert verify_inclusion(
                leaf_hash=p.leaf_hash, leaf_index=p.leaf_index,
                tree_size=p.tree_size, proof=p.path,
                root_hash=p.root_hash)


def test_inclusion_proof_unknown_envelope(tmp_path: Path):
    with _mk(tmp_path) as caf:
        caf.anchor(Envelope("known", b"x"))
        with pytest.raises(UnknownEnvelope):
            caf.inclusion_proof("never_anchored")


def test_consistency_proof_round_trip(tmp_path: Path):
    with _mk(tmp_path) as caf:
        for i in range(10):
            caf.anchor(Envelope(f"a{i}", f"p{i}".encode()))
        old_head = caf.current_head()
        for i in range(20):
            caf.anchor(Envelope(f"b{i}", f"q{i}".encode()))
        new_head = caf.current_head()
        cp = caf.consistency_proof(old_head, new_head)
        assert verify_consistency(
            old_size=cp.old_size, new_size=cp.new_size,
            proof=cp.path, old_root=cp.old_root, new_root=cp.new_root)


def test_current_head_grows_on_anchor(tmp_path: Path):
    with _mk(tmp_path) as caf:
        h0 = caf.current_head()
        assert h0.tree_size == 0
        caf.anchor(Envelope("x", b"y"))
        h1 = caf.current_head()
        assert h1.tree_size == 1
        assert h1.root_hash != h0.root_hash


def test_close_blocks_further_anchors(tmp_path: Path):
    caf = _mk(tmp_path)
    caf.anchor(Envelope("a", b"b"))
    caf.close()
    from caf.exceptions import AnchorClosed
    with pytest.raises(AnchorClosed):
        caf.anchor(Envelope("c", b"d"))


def test_recover_from_existing_log(tmp_path: Path):
    log = tmp_path / "log.bin"
    audit = tmp_path / "audit.jsonl"
    with CAF(log, audit) as caf:
        receipts = []
        for i in range(8):
            receipts.append(caf.anchor(
                Envelope(f"e{i}", f"data{i}".encode())))
        head_before = caf.current_head()

    # Reopen.
    with CAF(log, audit) as caf2:
        assert caf2.size == 8
        head_after = caf2.current_head()
        assert head_after.tree_size == head_before.tree_size
        assert head_after.root_hash == head_before.root_hash
        # All old receipts still verify.
        for r in receipts:
            res = caf2.verify(r)
            assert res.valid, res.error


def test_verify_envelope_id_lookup_after_reopen(tmp_path: Path):
    log = tmp_path / "log.bin"
    audit = tmp_path / "audit.jsonl"
    with CAF(log, audit) as caf:
        caf.anchor(Envelope("special", b"payload"))
    with CAF(log, audit) as caf2:
        # Idempotency holds across restart: re-anchoring the same envelope
        # returns the existing record (does not grow the log).
        r = caf2.anchor(Envelope("special", b"payload"))
        assert r.seq_num == 0
        assert caf2.size == 1
        # Wrong payload with same id still conflicts.
        with pytest.raises(IdempotencyConflict):
            caf2.anchor(Envelope("special", b"different"))
