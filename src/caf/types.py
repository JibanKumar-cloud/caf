"""Data types for the CAF public API.

Envelope is what callers submit. AnchorReceipt is what they get back. The
proof and head types are returned by the read-side API and are designed
to be serializable so a third party can verify without instantiating an
Anchor.
"""
from __future__ import annotations

import base64
from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def _unb64(s: str) -> bytes:
    return base64.b64decode(s.encode("ascii"))


@dataclass(frozen=True)
class Envelope:
    """An opaque byte blob plus metadata, identified by a caller-supplied id.

    `envelope_id` is the idempotency key. The caller MUST guarantee that
    any two anchor() calls with the same envelope_id carry the same
    payload; the library will detect a mismatch and refuse the second
    anchor.

    `metadata` is informational only; it is not committed into the
    Merkle tree. Bind it into the payload if you want it covered by the
    cryptographic anchor.
    """
    envelope_id: str
    payload: bytes
    metadata: Optional[Dict[str, str]] = None


@dataclass(frozen=True)
class LogHead:
    """Snapshot of the log at a moment in time."""
    tree_size: int
    root_hash: bytes
    timestamp_us: int

    def to_dict(self) -> Dict[str, Any]:
        return {"tree_size": self.tree_size,
                "root_hash": _b64(self.root_hash),
                "timestamp_us": self.timestamp_us}

    @staticmethod
    def from_dict(d: Dict[str, Any]) -> "LogHead":
        return LogHead(tree_size=int(d["tree_size"]),
                       root_hash=_unb64(d["root_hash"]),
                       timestamp_us=int(d["timestamp_us"]))


@dataclass(frozen=True)
class AnchorReceipt:
    """Returned by anchor(). Self-contained: the inclusion proof against
    the head at anchor time is included so a holder can verify offline.

    To verify membership in the CURRENT log, ask the Anchor for a fresh
    inclusion_proof(envelope_id) — the receipt only commits to the moment
    of anchoring.
    """
    envelope_id: str
    envelope_hash: bytes        # SHA-256 of envelope.payload
    seq_num: int                # 0-indexed position in the log
    timestamp_us: int           # when anchored
    leaf_hash: bytes            # RFC 6962 leaf hash
    head: LogHead               # head AFTER this leaf was appended
    inclusion_path: List[bytes]  # path against head.root_hash

    def to_dict(self) -> Dict[str, Any]:
        return {
            "envelope_id": self.envelope_id,
            "envelope_hash": _b64(self.envelope_hash),
            "seq_num": self.seq_num,
            "timestamp_us": self.timestamp_us,
            "leaf_hash": _b64(self.leaf_hash),
            "head": self.head.to_dict(),
            "inclusion_path": [_b64(h) for h in self.inclusion_path],
        }

    @staticmethod
    def from_dict(d: Dict[str, Any]) -> "AnchorReceipt":
        return AnchorReceipt(
            envelope_id=str(d["envelope_id"]),
            envelope_hash=_unb64(d["envelope_hash"]),
            seq_num=int(d["seq_num"]),
            timestamp_us=int(d["timestamp_us"]),
            leaf_hash=_unb64(d["leaf_hash"]),
            head=LogHead.from_dict(d["head"]),
            inclusion_path=[_unb64(h) for h in d["inclusion_path"]],
        )


@dataclass(frozen=True)
class InclusionProof:
    """Membership proof for a single leaf against a specific head."""
    envelope_id: str
    leaf_index: int
    tree_size: int
    leaf_hash: bytes
    path: List[bytes]
    root_hash: bytes

    def to_dict(self) -> Dict[str, Any]:
        return {
            "envelope_id": self.envelope_id,
            "leaf_index": self.leaf_index,
            "tree_size": self.tree_size,
            "leaf_hash": _b64(self.leaf_hash),
            "path": [_b64(h) for h in self.path],
            "root_hash": _b64(self.root_hash),
        }

    @staticmethod
    def from_dict(d: Dict[str, Any]) -> "InclusionProof":
        return InclusionProof(
            envelope_id=str(d["envelope_id"]),
            leaf_index=int(d["leaf_index"]),
            tree_size=int(d["tree_size"]),
            leaf_hash=_unb64(d["leaf_hash"]),
            path=[_unb64(h) for h in d["path"]],
            root_hash=_unb64(d["root_hash"]),
        )


@dataclass(frozen=True)
class ConsistencyProof:
    """Append-only extension proof between two heads."""
    old_size: int
    new_size: int
    old_root: bytes
    new_root: bytes
    path: List[bytes]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "old_size": self.old_size,
            "new_size": self.new_size,
            "old_root": _b64(self.old_root),
            "new_root": _b64(self.new_root),
            "path": [_b64(h) for h in self.path],
        }

    @staticmethod
    def from_dict(d: Dict[str, Any]) -> "ConsistencyProof":
        return ConsistencyProof(
            old_size=int(d["old_size"]),
            new_size=int(d["new_size"]),
            old_root=_unb64(d["old_root"]),
            new_root=_unb64(d["new_root"]),
            path=[_unb64(h) for h in d["path"]],
        )


@dataclass(frozen=True)
class VerificationResult:
    """Result of Anchor.verify(receipt)."""
    valid: bool
    error: Optional[str] = None
    seq_num: Optional[int] = None
    leaf_hash: Optional[bytes] = None
    checks_passed: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "valid": self.valid,
            "error": self.error,
            "seq_num": self.seq_num,
            "leaf_hash": _b64(self.leaf_hash) if self.leaf_hash else None,
            "checks_passed": list(self.checks_passed),
        }
