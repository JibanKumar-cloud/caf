"""Standalone proof verifiers — pure functions, no dependencies on the
Anchor or the log file.

A consumer who has the proof bytes, the relevant hash(es), and the
relevant head(s) can verify both inclusion and consistency using ONLY
this module. The implementations follow RFC 6962 section 2.1.1
(inclusion) and 2.1.2 (consistency) iteratively.
"""
from __future__ import annotations

from typing import List, Sequence

from .hash import hash_node, HASH_LEN


def verify_inclusion(
    leaf_hash: bytes,
    leaf_index: int,
    tree_size: int,
    proof: Sequence[bytes],
    root_hash: bytes,
) -> bool:
    """Verify an RFC 6962 inclusion proof.

    Args:
        leaf_hash: the RFC 6962 leaf hash being proved.
        leaf_index: 0-indexed position of the leaf in the tree.
        tree_size: total number of leaves in the tree at the time of proof.
        proof: ordered list of sibling hashes, leaf-level up.
        root_hash: the claimed Merkle root.

    Returns True iff the proof verifies.
    """
    if not 0 <= leaf_index < tree_size:
        return False
    if len(leaf_hash) != HASH_LEN or len(root_hash) != HASH_LEN:
        return False
    for p in proof:
        if len(p) != HASH_LEN:
            return False

    fn = leaf_index
    sn = tree_size - 1
    r = leaf_hash

    for p in proof:
        if sn == 0:
            return False
        if (fn & 1) == 1 or fn == sn:
            r = hash_node(p, r)
            # Shift up past the trailing zero bits.
            while (fn & 1) == 0 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            r = hash_node(r, p)
        fn >>= 1
        sn >>= 1

    return sn == 0 and r == root_hash


def verify_consistency(
    old_size: int,
    new_size: int,
    proof: Sequence[bytes],
    old_root: bytes,
    new_root: bytes,
) -> bool:
    """Verify an RFC 6962 consistency proof.

    Args:
        old_size: size of the older tree (must be > 0 and <= new_size).
        new_size: size of the newer tree.
        proof: the consistency path.
        old_root: claimed root at old_size.
        new_root: claimed root at new_size.

    Returns True iff the proof verifies and the older tree is a prefix of
    the newer tree.
    """
    if not 0 < old_size <= new_size:
        return False
    if len(old_root) != HASH_LEN or len(new_root) != HASH_LEN:
        return False
    for p in proof:
        if len(p) != HASH_LEN:
            return False

    # Identical trees: only valid if old_root == new_root and proof empty.
    if old_size == new_size:
        return len(proof) == 0 and old_root == new_root

    # If the consistency proof is empty here it's malformed.
    if len(proof) == 0:
        return False

    path: List[bytes] = list(proof)

    # If old_size is an exact power of two, the implicit fr/sr seed is
    # the OLD root itself; we prepend it to the path.
    if old_size & (old_size - 1) == 0:
        path = [old_root] + path

    fn = old_size - 1
    sn = new_size - 1

    while (fn & 1) == 1:
        fn >>= 1
        sn >>= 1

    fr = path[0]
    sr = path[0]
    path = path[1:]

    for c in path:
        if sn == 0:
            return False
        if (fn & 1) == 1 or fn == sn:
            fr = hash_node(c, fr)
            sr = hash_node(c, sr)
            while (fn & 1) == 0 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            sr = hash_node(sr, c)
        fn >>= 1
        sn >>= 1

    return sn == 0 and fr == old_root and sr == new_root
