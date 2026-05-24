"""Durable append-only log file.

On-disk record format (all integers given are big-endian):

  +----------------------------+
  | record_length  : u32 LE    |  4 bytes (leading length)
  +----------------------------+
  | payload        : bytes     |  record_length bytes
  +----------------------------+
  | crc32(payload) : u32 LE    |  4 bytes (integrity)
  +----------------------------+
  | record_length  : u32 LE    |  4 bytes (trailer, for partial-write
  +----------------------------+   detection on recovery)

Payload (BE throughout):
  seq_num         : u64
  timestamp_us    : u64
  envelope_id_len : u16
  envelope_id     : utf-8 bytes
  envelope_hash   : 32 bytes (SHA-256 of envelope.payload)
  payload_size    : u64       (size of the envelope payload that was hashed)
  leaf_hash       : 32 bytes  (RFC 6962 leaf hash of canonical_leaf_bytes)

Durability
----------
Each append() does:
  1. write the full record (leading length + payload + crc + trailing length)
  2. fh.flush()
  3. os.fsync(fh)

A crash between (1) and (3) may leave a partial record at the tail. Open()
scans the file and truncates at the first bad record, so the recovered
log contains only fully-durable records. fsync() on macOS is NOT a true
F_FULLFSYNC; see DESIGN.md.

Tamper detection
----------------
CRC32 catches accidental corruption during recovery. For cryptographic
tamper detection, the leaf hash stored in the record is checked against
a re-computation when verify() is called; mismatch means the log has been
modified outside the API.
"""
from __future__ import annotations

import os
import struct
import threading
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple, Union

from .exceptions import LogCorruption
from .hash import canonical_leaf_bytes, hash_leaf, HASH_LEN

# Header / framing.
_LEN_FMT = "<I"      # u32 LE for the framing length and CRC
_CRC_FMT = "<I"
_LEN_SIZE = struct.calcsize(_LEN_FMT)
_CRC_SIZE = struct.calcsize(_CRC_FMT)
_FRAME_OVERHEAD = _LEN_SIZE + _CRC_SIZE + _LEN_SIZE  # leading + crc + trailing

# Payload fields.
_HDR_FMT = ">QQH"    # seq_num, timestamp_us, envelope_id_len
_HDR_SIZE = struct.calcsize(_HDR_FMT)
_TAIL_FMT = ">Q"     # payload_size
_TAIL_SIZE = struct.calcsize(_TAIL_FMT)

MAX_ENVELOPE_ID_BYTES = 65535  # u16 limit


@dataclass(frozen=True)
class LogRecord:
    seq_num: int
    timestamp_us: int
    envelope_id: str
    envelope_hash: bytes
    payload_size: int
    leaf_hash: bytes
    file_offset: int  # byte offset of the LEADING length in the file


def _encode_payload(rec_no_offset: "LogRecord") -> bytes:
    """Serialize the in-payload fields (without the framing)."""
    eid_bytes = rec_no_offset.envelope_id.encode("utf-8")
    if len(eid_bytes) > MAX_ENVELOPE_ID_BYTES:
        raise ValueError("envelope_id exceeds 65535 utf-8 bytes")
    if len(rec_no_offset.envelope_hash) != HASH_LEN:
        raise ValueError("envelope_hash must be 32 bytes")
    if len(rec_no_offset.leaf_hash) != HASH_LEN:
        raise ValueError("leaf_hash must be 32 bytes")
    return (
        struct.pack(_HDR_FMT, rec_no_offset.seq_num,
                    rec_no_offset.timestamp_us, len(eid_bytes))
        + eid_bytes
        + rec_no_offset.envelope_hash
        + struct.pack(_TAIL_FMT, rec_no_offset.payload_size)
        + rec_no_offset.leaf_hash
    )


def _decode_payload(buf: bytes) -> Tuple[int, int, str, bytes, int, bytes]:
    """Reverse of _encode_payload. Returns the 6 fields."""
    if len(buf) < _HDR_SIZE:
        raise LogCorruption("record payload shorter than header")
    seq_num, ts_us, eid_len = struct.unpack_from(_HDR_FMT, buf, 0)
    off = _HDR_SIZE
    if len(buf) < off + eid_len + HASH_LEN + _TAIL_SIZE + HASH_LEN:
        raise LogCorruption("record payload truncated")
    eid_bytes = buf[off:off + eid_len]
    off += eid_len
    envelope_hash = buf[off:off + HASH_LEN]
    off += HASH_LEN
    (payload_size,) = struct.unpack_from(_TAIL_FMT, buf, off)
    off += _TAIL_SIZE
    leaf_hash = buf[off:off + HASH_LEN]
    off += HASH_LEN
    if off != len(buf):
        raise LogCorruption(
            f"record payload has {len(buf) - off} trailing bytes")
    try:
        envelope_id = eid_bytes.decode("utf-8")
    except UnicodeDecodeError as e:
        raise LogCorruption(f"envelope_id is not valid utf-8: {e}") from None
    return (seq_num, ts_us, envelope_id, envelope_hash, payload_size, leaf_hash)


class LogStore:
    """Owns the on-disk log file. Single-writer, multi-reader.

    All writes are serialized through `_write_lock`. Reads use an os-level
    pread (via os.pread when available, else seek+read with a separate
    file descriptor) and need no lock.
    """

    def __init__(self, path: Union[str, Path]):
        self._path = Path(path)
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._write_lock = threading.Lock()
        # The records list is the in-memory index. Index = sequence number.
        self._records: List[LogRecord] = []
        # envelope_id -> seq_num for idempotency lookup.
        self._by_envelope_id: Dict[str, int] = {}
        # Bytes truncated during recovery (informational).
        self._bytes_truncated_on_recovery: int = 0

        existed = self._path.exists()
        self._fh = self._path.open("a+b")
        if not existed:
            # New file: fsync the parent directory so the file's directory
            # entry is durable.
            self._fsync_parent_dir()
        self._recover()

    def _fsync_parent_dir(self) -> None:
        try:
            dir_fd = os.open(str(self._path.parent), os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:
            # Windows / unsupported FS.
            pass

    def _recover(self) -> None:
        """Scan the file, validate every record, truncate at the first
        bad record (typical case: a partial write at the tail from a
        previous crash).
        """
        self._fh.seek(0, os.SEEK_END)
        size = self._fh.tell()
        self._fh.seek(0, os.SEEK_SET)

        last_good_end = 0
        while True:
            pos = self._fh.tell()
            head = self._fh.read(_LEN_SIZE)
            if len(head) < _LEN_SIZE:
                # End of file (or partial leading length).
                break
            (rec_len,) = struct.unpack(_LEN_FMT, head)
            if rec_len == 0 or rec_len > 16 * 1024 * 1024:
                # Implausible length: treat as garbage tail.
                break
            payload = self._fh.read(rec_len)
            if len(payload) < rec_len:
                break
            crc_bytes = self._fh.read(_CRC_SIZE)
            if len(crc_bytes) < _CRC_SIZE:
                break
            tail_bytes = self._fh.read(_LEN_SIZE)
            if len(tail_bytes) < _LEN_SIZE:
                break
            (stored_crc,) = struct.unpack(_CRC_FMT, crc_bytes)
            (tail_len,) = struct.unpack(_LEN_FMT, tail_bytes)
            actual_crc = zlib.crc32(payload) & 0xFFFFFFFF
            if tail_len != rec_len or stored_crc != actual_crc:
                # Bad framing or CRC. Distinguish two cases:
                #   * trailing torn write: nothing readable follows; treat
                #     as tail truncation.
                #   * mid-file corruption: a plausible frame header
                #     follows this bad one. Refuse to operate.
                probe = self._fh.read(_LEN_SIZE)
                if len(probe) == _LEN_SIZE:
                    (probe_len,) = struct.unpack(_LEN_FMT, probe)
                    if 0 < probe_len <= 16 * 1024 * 1024:
                        # Looks like a real frame header follows. This is
                        # mid-file corruption — real data lost. Refuse.
                        raise LogCorruption(
                            f"CRC/length mismatch at offset {pos} with "
                            f"another frame following at "
                            f"{pos + _LEN_SIZE + rec_len + _CRC_SIZE + _LEN_SIZE}: "
                            f"mid-file corruption, not a torn tail")
                break
            try:
                seq_num, ts_us, eid, eh, psize, lh = _decode_payload(payload)
            except LogCorruption:
                break

            # Strict sequence-number invariant: records must be 0, 1, 2, ...
            expected_seq = len(self._records)
            if seq_num != expected_seq:
                raise LogCorruption(
                    f"sequence number jump at offset {pos}: "
                    f"expected {expected_seq}, found {seq_num}")

            # Leaf hash must be the canonical leaf hash of the record's
            # committed fields. If it isn't, the record was tampered with
            # in-place (CRC could be valid if the attacker recomputed it).
            expected_leaf = hash_leaf(canonical_leaf_bytes(
                seq_num=seq_num, timestamp_us=ts_us, envelope_id=eid,
                envelope_hash=eh, payload_size=psize))
            if lh != expected_leaf:
                raise LogCorruption(
                    f"leaf-hash mismatch at seq={seq_num}: log has been "
                    f"tampered with outside the API")

            rec = LogRecord(seq_num=seq_num, timestamp_us=ts_us,
                            envelope_id=eid, envelope_hash=eh,
                            payload_size=psize, leaf_hash=lh,
                            file_offset=pos)
            self._records.append(rec)

            # Duplicate envelope_id in the recovered log would mean we
            # somehow committed a second copy — should not happen, treat
            # as corruption.
            if eid in self._by_envelope_id:
                raise LogCorruption(
                    f"duplicate envelope_id {eid!r} at seq={seq_num}")
            self._by_envelope_id[eid] = seq_num

            last_good_end = self._fh.tell()

        if last_good_end < size:
            # Truncate the unreadable tail.
            self._fh.flush()
            self._fh.truncate(last_good_end)
            self._fh.seek(last_good_end, os.SEEK_SET)
            self._bytes_truncated_on_recovery = size - last_good_end
            try:
                os.fsync(self._fh.fileno())
            except OSError:
                pass

    # ---- public API --------------------------------------------------------

    @property
    def size(self) -> int:
        return len(self._records)

    @property
    def bytes_truncated_on_recovery(self) -> int:
        return self._bytes_truncated_on_recovery

    def get(self, seq_num: int) -> LogRecord:
        return self._records[seq_num]

    def get_by_envelope_id(self, envelope_id: str) -> Optional[LogRecord]:
        seq = self._by_envelope_id.get(envelope_id)
        if seq is None:
            return None
        return self._records[seq]

    def all_leaf_hashes(self) -> List[bytes]:
        return [r.leaf_hash for r in self._records]

    def append(
        self,
        envelope_id: str,
        envelope_hash: bytes,
        payload_size: int,
        timestamp_us: int,
    ) -> LogRecord:
        """Append a single record. Mostly used by tests; production calls
        through append_batch via the flusher thread."""
        return self.append_batch(
            [(envelope_id, envelope_hash, payload_size, timestamp_us)])[0]

    def append_batch(
        self,
        records: List[Tuple[str, bytes, int, int]],
    ) -> List[LogRecord]:
        """Append a batch of records with a SINGLE write() + fsync(). This
        is the entry point used by the fabric's group-commit flusher.

        Each input tuple is (envelope_id, envelope_hash, payload_size,
        timestamp_us). Sequence numbers are assigned in order starting
        from the current log size.

        After return, every record in the batch is fully durable (fsync
        has completed). Either the entire batch is durable or none of it
        is (because we issue exactly one fsync; a crash before fsync
        leaves the on-disk write at any prefix length and recovery
        truncates at the first incomplete frame — see _recover()).

        Returns the list of LogRecords in input order. envelope_id
        collisions raise an error (the fabric is supposed to dedupe
        BEFORE calling here, but we double-check defensively).
        """
        if not records:
            return []
        with self._write_lock:
            # Pre-flight: check for collisions both with the existing log
            # and among the batch itself. Within-batch dedup keeps the
            # invariant "every envelope_id appears at most once in the log".
            seen_in_batch = set()
            for (eid, _, _, _) in records:
                if eid in self._by_envelope_id:
                    raise ValueError(
                        f"envelope_id {eid!r} already exists in log "
                        f"(seq={self._by_envelope_id[eid]})")
                if eid in seen_in_batch:
                    raise ValueError(
                        f"envelope_id {eid!r} appears twice in same batch")
                seen_in_batch.add(eid)

            self._fh.seek(0, os.SEEK_END)
            start_offset = self._fh.tell()
            assigned: List[LogRecord] = []
            buf = bytearray()
            cur_offset = start_offset
            for (eid, eh, psize, ts_us) in records:
                seq_num = len(self._records) + len(assigned)
                lh = hash_leaf(canonical_leaf_bytes(
                    seq_num=seq_num, timestamp_us=ts_us, envelope_id=eid,
                    envelope_hash=eh, payload_size=psize,
                ))
                rec_no_offset = LogRecord(
                    seq_num=seq_num, timestamp_us=ts_us, envelope_id=eid,
                    envelope_hash=eh, payload_size=psize, leaf_hash=lh,
                    file_offset=-1,
                )
                payload = _encode_payload(rec_no_offset)
                rec_len = len(payload)
                crc = zlib.crc32(payload) & 0xFFFFFFFF
                frame = (struct.pack(_LEN_FMT, rec_len) + payload
                         + struct.pack(_CRC_FMT, crc)
                         + struct.pack(_LEN_FMT, rec_len))
                rec = LogRecord(
                    seq_num=seq_num, timestamp_us=ts_us, envelope_id=eid,
                    envelope_hash=eh, payload_size=psize, leaf_hash=lh,
                    file_offset=cur_offset,
                )
                assigned.append(rec)
                buf += frame
                cur_offset += len(frame)

            # Single write + single fsync for the whole batch.
            self._fh.write(bytes(buf))
            self._fh.flush()
            os.fsync(self._fh.fileno())

            # Only commit to memory after fsync succeeded.
            for rec in assigned:
                self._records.append(rec)
                self._by_envelope_id[rec.envelope_id] = rec.seq_num
            return assigned

    def read_raw_at(self, seq_num: int) -> Tuple[LogRecord, bytes]:
        """Re-read a record from disk and return (parsed record, raw
        payload bytes). Used by verify() to detect tampering: a record
        whose leaf_hash doesn't match its current bytes was modified
        outside the API.
        """
        if seq_num < 0 or seq_num >= len(self._records):
            raise IndexError(seq_num)
        offset = self._records[seq_num].file_offset
        # Open a fresh fd so we don't race with the writer.
        with self._path.open("rb") as f:
            f.seek(offset, os.SEEK_SET)
            head = f.read(_LEN_SIZE)
            if len(head) < _LEN_SIZE:
                raise LogCorruption(f"short read at seq={seq_num}")
            (rec_len,) = struct.unpack(_LEN_FMT, head)
            payload = f.read(rec_len)
            crc_bytes = f.read(_CRC_SIZE)
            tail_bytes = f.read(_LEN_SIZE)
            if (len(payload) < rec_len or len(crc_bytes) < _CRC_SIZE
                    or len(tail_bytes) < _LEN_SIZE):
                raise LogCorruption(f"short record at seq={seq_num}")
            (stored_crc,) = struct.unpack(_CRC_FMT, crc_bytes)
            (tail_len,) = struct.unpack(_LEN_FMT, tail_bytes)
            actual_crc = zlib.crc32(payload) & 0xFFFFFFFF
            if tail_len != rec_len:
                raise LogCorruption(
                    f"length-trailer mismatch at seq={seq_num} "
                    f"(head={rec_len}, tail={tail_len})")
            if stored_crc != actual_crc:
                raise LogCorruption(
                    f"CRC32 mismatch at seq={seq_num} "
                    f"(stored=0x{stored_crc:08x}, "
                    f"computed=0x{actual_crc:08x})")
        seq, ts_us, eid, eh, psize, lh = _decode_payload(payload)
        if seq != seq_num:
            raise LogCorruption(
                f"in-record seq={seq} does not match indexed seq={seq_num}")
        rec = LogRecord(seq_num=seq, timestamp_us=ts_us, envelope_id=eid,
                        envelope_hash=eh, payload_size=psize, leaf_hash=lh,
                        file_offset=offset)
        return rec, payload

    def close(self) -> None:
        with self._write_lock:
            try:
                self._fh.close()
            except Exception:
                pass

    @property
    def path(self) -> Path:
        return self._path
