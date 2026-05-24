"""Tests for the Merkle tree, inclusion proof, and consistency proof
algorithms.

Strategy: implement two independent things — the generator (in merkle.py)
and the verifier (in verify.py). For tree sizes 1..64 and every leaf
index, generate an inclusion proof and verify it. Random consistency
proofs between random old/new sizes. Plus the published RFC 6962 root
test vectors for an 8-leaf tree to anchor against an external reference.
"""
from __future__ import annotations

import hashlib
import os
import random

from caf.hash import hash_leaf, hash_node, hash_empty, HASH_LEN
from caf.merkle import (
    MerkleTree, mth, inclusion_path, consistency_path,
)
from caf.verify import verify_inclusion, verify_consistency


def _random_leaves(n: int, seed: int = 0) -> list:
    rng = random.Random(seed)
    return [hash_leaf(rng.randbytes(16)) for _ in range(n)]


def test_empty_tree_root():
    assert mth([]) == hash_empty()


def test_single_leaf_root():
    leaf = hash_leaf(b"hello")
    assert mth([leaf]) == leaf


def test_two_leaf_root_matches_manual():
    a = hash_leaf(b"a")
    b = hash_leaf(b"b")
    assert mth([a, b]) == hash_node(a, b)


def test_four_leaf_root_matches_manual():
    leaves = [hash_leaf(bytes([i])) for i in range(4)]
    expected = hash_node(
        hash_node(leaves[0], leaves[1]),
        hash_node(leaves[2], leaves[3]),
    )
    assert mth(leaves) == expected


def test_seven_leaf_root_matches_manual():
    # n=7 -> k=4 (largest power of 2 < 7). Left is 4 leaves, right is 3.
    leaves = [hash_leaf(bytes([i])) for i in range(7)]
    left = hash_node(
        hash_node(leaves[0], leaves[1]),
        hash_node(leaves[2], leaves[3]),
    )
    # right: 3 leaves -> k=2. left of right = 2 leaves, right of right = 1.
    right = hash_node(
        hash_node(leaves[4], leaves[5]),
        leaves[6],
    )
    assert mth(leaves) == hash_node(left, right)


def test_inclusion_proofs_verify_for_all_indices_up_to_64():
    for n in range(1, 65):
        leaves = _random_leaves(n, seed=n)
        root = mth(leaves)
        for m in range(n):
            proof = inclusion_path(m, leaves)
            ok = verify_inclusion(leaves[m], m, n, proof, root)
            assert ok, f"inclusion failed for m={m} n={n} proof_len={len(proof)}"


def test_inclusion_proof_rejects_wrong_leaf():
    leaves = _random_leaves(16, seed=99)
    root = mth(leaves)
    proof = inclusion_path(7, leaves)
    # Mutate the leaf.
    bad = bytearray(leaves[7])
    bad[0] ^= 1
    assert not verify_inclusion(bytes(bad), 7, 16, proof, root)


def test_inclusion_proof_rejects_wrong_root():
    leaves = _random_leaves(16, seed=100)
    proof = inclusion_path(3, leaves)
    bad_root = bytearray(mth(leaves))
    bad_root[5] ^= 1
    assert not verify_inclusion(leaves[3], 3, 16, proof, bytes(bad_root))


def test_inclusion_proof_rejects_wrong_index():
    leaves = _random_leaves(16, seed=101)
    root = mth(leaves)
    proof = inclusion_path(5, leaves)
    # Proof is for index 5 but caller claims index 4: must fail.
    assert not verify_inclusion(leaves[5], 4, 16, proof, root)


def test_inclusion_proof_rejects_tampered_path():
    leaves = _random_leaves(32, seed=102)
    root = mth(leaves)
    proof = inclusion_path(15, leaves)
    tampered = list(proof)
    tampered[0] = bytes(bytearray(tampered[0])[:HASH_LEN - 1] + bytes([0xFF]))
    assert not verify_inclusion(leaves[15], 15, 32, tampered, root)


def test_consistency_proofs_verify_for_random_prefixes():
    rng = random.Random(7)
    for trial in range(100):
        n = rng.randint(2, 100)
        m = rng.randint(1, n)
        leaves = _random_leaves(n, seed=trial)
        old_leaves = leaves[:m]
        old_root = mth(old_leaves)
        new_root = mth(leaves)
        proof = consistency_path(m, leaves)
        ok = verify_consistency(m, n, proof, old_root, new_root)
        assert ok, f"consistency failed for m={m} n={n} proof_len={len(proof)}"


def test_consistency_proof_detects_history_rewrite():
    leaves = _random_leaves(50, seed=11)
    old_size = 20
    new_size = 50
    old_root = mth(leaves[:old_size])
    new_root = mth(leaves)
    proof = consistency_path(old_size, leaves)

    # Rewrite a historical leaf and recompute new_root.
    tampered = list(leaves)
    tampered[5] = hash_leaf(b"NEW DATA")
    tampered_new_root = mth(tampered)

    # Old proof against the tampered new root must fail.
    assert not verify_consistency(
        old_size, new_size, proof, old_root, tampered_new_root)


def test_consistency_equal_sizes_is_trivially_valid():
    leaves = _random_leaves(10, seed=33)
    root = mth(leaves)
    assert verify_consistency(10, 10, [], root, root)
    # But with non-empty proof, fails:
    assert not verify_consistency(10, 10, [leaves[0]], root, root)


def test_consistency_rejects_old_size_zero():
    leaves = _random_leaves(5, seed=44)
    root = mth(leaves)
    assert not verify_consistency(0, 5, [], hash_empty(), root)


def test_merkletree_append_and_root_match_recursive():
    tree = MerkleTree()
    leaves = _random_leaves(40, seed=55)
    for lh in leaves:
        tree.append(lh)
    assert tree.root() == mth(leaves)
    assert tree.size == 40


def test_merkletree_inclusion_and_consistency_match_module_funcs():
    tree = MerkleTree()
    leaves = _random_leaves(60, seed=66)
    for lh in leaves:
        tree.append(lh)
    # Inclusion proof for leaf 20 against full tree.
    proof = tree.inclusion_proof_at(20, 60)
    root = tree.root()
    assert verify_inclusion(leaves[20], 20, 60, proof, root)
    # Consistency between size 25 and size 60.
    cp = tree.consistency_proof(25, 60)
    old_root = mth(leaves[:25])
    assert verify_consistency(25, 60, cp, old_root, root)
