"""RFC 6962 domain-separated SHA-256 hashing.

RFC 6962 (Certificate Transparency) defines a Merkle tree where:
  - empty tree:    SHA-256("")
  - leaf hash:     SHA-256(0x00 || leaf_data)
  - internal node: SHA-256(0x01 || left_child || right_child)

The 0x00/0x01 prefix is domain separation that prevents second-preimage
attacks where an attacker could try to pass off an internal hash as a
leaf or vice versa.

We also define `canonical_leaf_bytes`: the deterministic serialization of
the metadata that we commit to in the Merkle tree. The leaf hash is a
cryptographic commitment to (seq_num, timestamp_us, envelope_id,
envelope_hash, payload_size). Changing any of these without changing the
leaf hash is impossible without breaking SHA-256.
"""
from __future__ import annotations

import hashlib
import struct

LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"

HASH_LEN = 32  # SHA-256


def hash_empty() -> bytes:
    return hashlib.sha256(b"").digest()


def hash_leaf(leaf_data: bytes) -> bytes:
    """RFC 6962 leaf hash: SHA-256(0x00 || leaf_data)."""
    return hashlib.sha256(LEAF_PREFIX + leaf_data).digest()


def hash_node(left: bytes, right: bytes) -> bytes:
    """RFC 6962 internal node hash: SHA-256(0x01 || left || right)."""
    if len(left) != HASH_LEN or len(right) != HASH_LEN:
        raise ValueError("node children must be 32 bytes each")
    return hashlib.sha256(NODE_PREFIX + left + right).digest()


def canonical_leaf_bytes(
    seq_num: int,
    timestamp_us: int,
    envelope_id: str,
    envelope_hash: bytes,
    payload_size: int,
) -> bytes:
    """Deterministic byte serialization of leaf metadata.

    Layout (all integers big-endian):
        seq_num            u64
        timestamp_us       u64
        envelope_id_len    u16
        envelope_id        utf-8 bytes
        envelope_hash      32 bytes
        payload_size       u64

    `payload_size` is u64 so we can anchor envelopes up to 2^64 bytes
    without artifacts; the actual size of the payload itself is bounded
    elsewhere.
    """
    if len(envelope_hash) != HASH_LEN:
        raise ValueError("envelope_hash must be 32 bytes")
    if seq_num < 0 or seq_num >= 2 ** 64:
        raise ValueError("seq_num out of range")
    if timestamp_us < 0 or timestamp_us >= 2 ** 64:
        raise ValueError("timestamp_us out of range")
    if payload_size < 0 or payload_size >= 2 ** 64:
        raise ValueError("payload_size out of range")
    eid_bytes = envelope_id.encode("utf-8")
    if len(eid_bytes) >= 2 ** 16:
        raise ValueError("envelope_id too long (max 65535 bytes utf-8)")
    return (
        struct.pack(">QQ", seq_num, timestamp_us)
        + struct.pack(">H", len(eid_bytes))
        + eid_bytes
        + envelope_hash
        + struct.pack(">Q", payload_size)
    )


def hash_payload(payload: bytes) -> bytes:
    """The envelope content hash: plain SHA-256 of the payload bytes.

    NOT RFC 6962 domain-separated — this is the content fingerprint that
    callers can independently verify against their own copy of the payload.
    """
    return hashlib.sha256(payload).digest()
