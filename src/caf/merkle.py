"""In-memory RFC 6962 Merkle tree.

The on-disk log is authoritative; this class is rebuilt from the log on
startup. It holds only leaf hashes; internal nodes are recomputed from
leaves on demand. For the scales we care about (30k leaves in the
adversarial throughput test), recomputation is cheap — sub-millisecond
to derive the root from scratch.

This module's two important contributions are:
  * mth(leaves) — the Merkle Tree Hash of a slice of leaves.
  * inclusion_path(leaf_index, leaves) — the audit path for a single leaf.
  * consistency_path(old_size, leaves) — the consistency proof between
    two prefix lengths.

All three implement the canonical RFC 6962 recursive definitions exactly.
The verifier counterparts live in verify.py and use the standard
iterative algorithms from RFC 6962 section 2.1.1 / 2.1.2.
"""
from __future__ import annotations

import threading
from typing import List, Sequence

from .hash import hash_empty, hash_leaf, hash_node, HASH_LEN


def _largest_pow2_lt(n: int) -> int:
    """Largest power of 2 strictly less than n. Requires n >= 2."""
    if n < 2:
        raise ValueError("n must be >= 2")
    return 1 << ((n - 1).bit_length() - 1)


def mth(leaves: Sequence[bytes]) -> bytes:
    """RFC 6962 Merkle Tree Hash, recursive definition."""
    n = len(leaves)
    if n == 0:
        return hash_empty()
    if n == 1:
        return leaves[0]
    k = _largest_pow2_lt(n)
    return hash_node(mth(leaves[:k]), mth(leaves[k:]))


def inclusion_path(m: int, leaves: Sequence[bytes]) -> List[bytes]:
    """RFC 6962 inclusion proof for the leaf at index m in `leaves`.

    Returns the audit path: the sibling hashes needed to recompute the
    root, ordered from leaf level up to (but not including) the root.
    """
    n = len(leaves)
    if not 0 <= m < n:
        raise ValueError("leaf index out of range")
    if n == 1:
        return []
    k = _largest_pow2_lt(n)
    if m < k:
        return inclusion_path(m, leaves[:k]) + [mth(leaves[k:])]
    else:
        return inclusion_path(m - k, leaves[k:]) + [mth(leaves[:k])]


def consistency_path(m: int, leaves: Sequence[bytes]) -> List[bytes]:
    """RFC 6962 consistency proof between the prefix of size m and the
    full tree (of size n = len(leaves)).
    """
    n = len(leaves)
    if not 0 < m <= n:
        raise ValueError("require 0 < m <= n")
    if m == n:
        return []
    return _subproof(m, leaves, True)


def _subproof(m: int, leaves: Sequence[bytes], b: bool) -> List[bytes]:
    n = len(leaves)
    if m == n:
        return [] if b else [mth(leaves)]
    k = _largest_pow2_lt(n)
    if m <= k:
        return _subproof(m, leaves[:k], b) + [mth(leaves[k:])]
    else:
        return _subproof(m - k, leaves[k:], False) + [mth(leaves[:k])]


class MerkleTree:
    """Append-only collection of leaf hashes with cached root.

    Thread-safety: append() is protected by an internal lock. Read methods
    take a snapshot of the leaf list at entry and operate on it; concurrent
    appends do not affect in-flight reads.

    Performance: subtree-root memoization. _mth_range(start, end) caches
    the root of leaves[start:end]. Because the tree is append-only and
    we cache only ranges where end <= current size, no cache entry ever
    becomes stale — leaves[start:end] is immutable once observed. This
    turns inclusion_proof_at and consistency_proof from O(n) to O(log n)
    once the cache is warm.
    """

    def __init__(self) -> None:
        self._leaves: List[bytes] = []
        self._lock = threading.Lock()
        self._cached_root: bytes = hash_empty()
        self._cached_root_size: int = 0
        # Maps (start, end) -> mth of leaves[start:end]. Once written,
        # never invalidated.
        self._mth_cache: dict = {}

    def append(self, leaf_hash: bytes) -> int:
        if len(leaf_hash) != HASH_LEN:
            raise ValueError(f"leaf hash must be {HASH_LEN} bytes")
        with self._lock:
            idx = len(self._leaves)
            self._leaves.append(leaf_hash)
            self._cached_root_size = -1
            return idx

    @property
    def size(self) -> int:
        return len(self._leaves)

    def leaf_at(self, idx: int) -> bytes:
        return self._leaves[idx]

    def snapshot_leaves(self, upto: int) -> List[bytes]:
        with self._lock:
            return list(self._leaves[:upto])

    def _mth_range(self, start: int, end: int) -> bytes:
        """Memoized mth over leaves[start:end]. Single-thread or
        with-lock callers only. Cache entries are never invalidated."""
        n = end - start
        if n == 0:
            return hash_empty()
        if n == 1:
            return self._leaves[start]
        key = (start, end)
        cached = self._mth_cache.get(key)
        if cached is not None:
            return cached
        k = 1 << ((n - 1).bit_length() - 1)
        r = hash_node(
            self._mth_range(start, start + k),
            self._mth_range(start + k, end),
        )
        self._mth_cache[key] = r
        return r

    def root(self, size: int = -1) -> bytes:
        with self._lock:
            n = len(self._leaves) if size < 0 else size
            if n < 0 or n > len(self._leaves):
                raise ValueError("size out of range")
            if n == self._cached_root_size and self._cached_root_size > 0:
                return self._cached_root
            r = self._mth_range(0, n)
            if size < 0 and n == len(self._leaves):
                self._cached_root = r
                self._cached_root_size = n
            return r

    def inclusion_proof_at(self, leaf_index: int, tree_size: int) -> List[bytes]:
        with self._lock:
            if not 0 <= leaf_index < tree_size:
                raise ValueError("leaf index out of range")
            return self._inclusion_path_range(leaf_index, 0, tree_size)

    def _inclusion_path_range(self, m: int, start: int, end: int) -> List[bytes]:
        """Audit path for leaf at absolute index `m` within leaves[start:end]."""
        n = end - start
        if n == 1:
            return []
        k = 1 << ((n - 1).bit_length() - 1)
        mid = start + k
        if m < mid:
            return (self._inclusion_path_range(m, start, mid)
                    + [self._mth_range(mid, end)])
        else:
            return (self._inclusion_path_range(m, mid, end)
                    + [self._mth_range(start, mid)])

    def consistency_proof(self, old_size: int, new_size: int) -> List[bytes]:
        if not 0 < old_size <= new_size:
            raise ValueError("require 0 < old_size <= new_size")
        with self._lock:
            if new_size > len(self._leaves):
                raise ValueError("new_size > leaves")
            if old_size == new_size:
                return []
            return self._subproof_range(old_size, 0, new_size, True)

    def _subproof_range(self, m: int, start: int, end: int, b: bool) -> List[bytes]:
        n = end - start
        if m == n:
            return [] if b else [self._mth_range(start, end)]
        k = 1 << ((n - 1).bit_length() - 1)
        mid = start + k
        if m <= k:
            return (self._subproof_range(m, start, mid, b)
                    + [self._mth_range(mid, end)])
        else:
            return (self._subproof_range(m - k, mid, end, False)
                    + [self._mth_range(start, mid)])
