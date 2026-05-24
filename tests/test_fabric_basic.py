"""End-to-end tests for the CAF public API.

Exercises anchor, verify, inclusion_proof, consistency_proof, current_head,
and the idempotency contract. Verifies that standalone verify_inclusion
and verify_consistency work without an instance.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from caf import (
    CAF, AnchorClosed, Envelope, IdempotencyConflict, LogHead,
    UnknownEnvelope, verify_consistency, verify_inclusion,
)
from caf.hash import HASH_LEN, hash_payload


@pytest.fixture
def caf(tmp_path: Path):
    c = CAF(log_path=tmp_path / "log.bin", audit_path=tmp_path / "audit.jsonl")
    yield c
    c.close()


# ---------------------------------------------------------------------------
# anchor + receipt + verify
# ---------------------------------------------------------------------------

def test_first_anchor_returns_well_formed_receipt(caf):
    env = Envelope(envelope_id="abc", payload=b"hello world")
    r = caf.anchor(env)
    assert r.envelope_id == "abc"
    assert r.envelope_hash == hash_payload(b"hello world")
    assert r.seq_num == 0
    assert len(r.leaf_hash) == HASH_LEN
    assert len(r.head.root_hash) == HASH_LEN
    assert r.head.tree_size == 1
    # Single-leaf tree: root == leaf_hash, inclusion path is empty.
    assert r.inclusion_path == []
    assert r.head.root_hash == r.leaf_hash


def test_verify_round_trip(caf):
    receipts = []
    for i in range(10):
        env = Envelope(envelope_id=f"e{i:02d}", payload=f"payload-{i}".encode())
        receipts.append(caf.anchor(env))
    for r in receipts:
        result = caf.verify(r)
        assert result.valid, f"verify failed for seq={r.seq_num}: {result.error}"


def test_inclusion_proof_against_current_head_verifies_standalone(caf):
    for i in range(15):
        caf.anchor(Envelope(envelope_id=f"x{i:02d}",
                            payload=f"data-{i}".encode()))
    head = caf.current_head()
    proof = caf.inclusion_proof("x07")
    # A third party with only (leaf_hash, leaf_index, tree_size, proof.path,
    # root_hash) must be able to verify.
    assert verify_inclusion(
        leaf_hash=proof.leaf_hash,
        leaf_index=proof.leaf_index,
        tree_size=proof.tree_size,
        proof=proof.path,
        root_hash=proof.root_hash,
    )
    # And the proof's root must match the current head.
    assert proof.root_hash == head.root_hash


def test_consistency_proof_between_two_heads_verifies_standalone(caf):
    for i in range(8):
        caf.anchor(Envelope(envelope_id=f"a{i}", payload=bytes([i])))
    head_a = caf.current_head()
    for i in range(8, 20):
        caf.anchor(Envelope(envelope_id=f"a{i}", payload=bytes([i])))
    head_b = caf.current_head()

    cp = caf.consistency_proof(head_a, head_b)
    assert verify_consistency(
        old_size=cp.old_size, new_size=cp.new_size,
        old_root=cp.old_root, new_root=cp.new_root, proof=cp.path,
    )

    # If we substitute the wrong new_root, verification must fail.
    assert not verify_consistency(
        old_size=cp.old_size, new_size=cp.new_size,
        old_root=cp.old_root, new_root=bytes(32), proof=cp.path,
    )


# ---------------------------------------------------------------------------
# Idempotency
# ---------------------------------------------------------------------------

def test_anchor_is_idempotent_for_same_envelope(caf):
    env = Envelope(envelope_id="dup", payload=b"original")
    r1 = caf.anchor(env)
    r2 = caf.anchor(env)
    assert r1.seq_num == r2.seq_num
    assert r1.leaf_hash == r2.leaf_hash
    assert r1.envelope_hash == r2.envelope_hash
    # The log should not have grown.
    assert caf.size == 1


def test_anchor_rejects_payload_collision(caf):
    caf.anchor(Envelope(envelope_id="collide", payload=b"first"))
    with pytest.raises(IdempotencyConflict):
        caf.anchor(Envelope(envelope_id="collide", payload=b"DIFFERENT"))


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------

def test_unknown_envelope_raises(caf):
    with pytest.raises(UnknownEnvelope):
        caf.inclusion_proof("never-anchored")


def test_anchor_after_close_raises(caf):
    caf.anchor(Envelope(envelope_id="pre-close", payload=b"x"))
    caf.close()
    with pytest.raises(AnchorClosed):
        caf.anchor(Envelope(envelope_id="post-close", payload=b"x"))


def test_consistency_rejects_inverted_sizes(caf):
    for i in range(5):
        caf.anchor(Envelope(envelope_id=f"k{i}", payload=bytes([i])))
    old = caf.current_head()
    # Newer head with smaller size is nonsensical.
    bad_new = LogHead(tree_size=3, root_hash=bytes(32), timestamp_us=0)
    from caf import ProofVerificationError
    with pytest.raises(ProofVerificationError):
        caf.consistency_proof(old, bad_new)


# ---------------------------------------------------------------------------
# Receipts survive a close + reopen.
# ---------------------------------------------------------------------------

def test_receipt_verifies_after_reopen(tmp_path: Path):
    log_path = tmp_path / "log.bin"
    audit_path = tmp_path / "audit.jsonl"
    c1 = CAF(log_path=log_path, audit_path=audit_path)
    r = c1.anchor(Envelope(envelope_id="persist", payload=b"data"))
    c1.close()

    c2 = CAF(log_path=log_path, audit_path=audit_path)
    result = c2.verify(r)
    assert result.valid, result.error
    assert c2.size == 1
    c2.close()
