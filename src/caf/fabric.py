"""CAF — Cryptographic Anchor Fabric.

Owns the LogStore (durable disk), in-memory MerkleTree, AuditLog, and a
single flusher thread that group-commits envelope writes.

Group commit
------------
Each anchor() call enqueues (envelope, future) and blocks on the future.
A single flusher thread drains the queue in batches: up to
`batch_max_size` items, or whatever has accumulated by
`batch_max_wait_ms` after the first item, whichever comes first. The
batch is written and fsync'd ONCE; then each future is resolved with
its receipt.

Durability: anchor() returns only after the record's bytes are durable
(the fsync covering this record has completed). A crash before that
fsync means the caller never gets a receipt — the operation never
happened from their perspective. After the fsync returns, every record
in that batch is durable.

Linearizability: sequence numbers are assigned inside the flusher in
batch order. Within a batch, order is the order the futures were
queued (FIFO).

Back-pressure
-------------
Two tiers, both reject synchronously with BackPressureError, no I/O
done:
  * Hard: if the pending queue depth exceeds `max_queue`, reject.
    Catches bursty overload before the latency estimator notices.
  * Soft: rolling-window p99. When the recently-observed p99 latency
    exceeds the configured bound, reject.

Idempotency
-----------
Same envelope_id + same SHA-256(payload) → returns the existing receipt.
Same envelope_id + different payload → IdempotencyConflict.
Concurrent anchors on the same envelope_id are collapsed onto a single
in-flight future.
"""
from __future__ import annotations

import queue as _queue
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple, Union

from . import verify as _verify_mod
from .audit import AuditLog
from .backpressure import BackPressure
from .exceptions import (
    AnchorClosed, AnchoringFailure, BackPressureError, IdempotencyConflict,
    LogCorruption, ProofVerificationError, UnknownEnvelope,
)
from .hash import canonical_leaf_bytes, hash_leaf, hash_payload, HASH_LEN
from .log_store import LogRecord, LogStore
from .merkle import MerkleTree
from .types import (
    AnchorReceipt, ConsistencyProof, Envelope, InclusionProof, LogHead,
    VerificationResult,
)


def _now_us() -> int:
    return time.time_ns() // 1000


DEFAULT_BATCH_MAX_SIZE = 64
DEFAULT_BATCH_MAX_WAIT_MS = 5.0
DEFAULT_MAX_QUEUE = 2048


@dataclass
class _Pending:
    envelope: Envelope
    envelope_hash: bytes
    payload_size: int
    submit_t_ns: int
    future: "_Future"


class _Future:
    """Per-call result handoff between caller thread and flusher thread."""
    __slots__ = ("_event", "_value", "_exception")

    def __init__(self) -> None:
        self._event = threading.Event()
        self._value: Optional[AnchorReceipt] = None
        self._exception: Optional[BaseException] = None

    def set_result(self, v: AnchorReceipt) -> None:
        self._value = v
        self._event.set()

    def set_exception(self, e: BaseException) -> None:
        self._exception = e
        self._event.set()

    def get(self, timeout: Optional[float]) -> AnchorReceipt:
        if not self._event.wait(timeout=timeout):
            raise AnchoringFailure(f"anchor timed out after {timeout}s")
        if self._exception is not None:
            raise self._exception
        assert self._value is not None
        return self._value


class CAF:
    def __init__(
        self,
        log_path: Union[str, Path],
        audit_path: Union[str, Path],
        p99_bound_ms: int = 100,
        backpressure_window_seconds: float = 1.0,
        audit_fsync: bool = True,
        batch_max_size: int = DEFAULT_BATCH_MAX_SIZE,
        batch_max_wait_ms: float = DEFAULT_BATCH_MAX_WAIT_MS,
        max_queue: int = DEFAULT_MAX_QUEUE,
    ):
        self._log = LogStore(log_path)
        self._tree = MerkleTree()
        for r in self._log.all_leaf_hashes():
            self._tree.append(r)

        self._bp = BackPressure(
            p99_bound_us=int(p99_bound_ms * 1000),
            window_seconds=backpressure_window_seconds,
        )

        # Determine whether the audit log's filesystem matches the data
        # log's filesystem. If they match, audit-fsync latency is a
        # close proxy for log-fsync latency and we can feed it back into
        # the BP window as a probe signal — keeping the gate informed
        # during a rejection storm when real-anchor samples drop to
        # zero. If they don't match, the probe channel measures a
        # different device; degrade gracefully (do not wire the
        # callback, fall back to window-eviction-driven release as in
        # the v1 behavior), and emit an audit entry once we have the
        # audit log open.
        #
        # NOTE: st_dev matches the obvious case (same mountpoint, same
        # filesystem). It does NOT catch the pathology of two file-
        # systems on a shared block device with separate journals;
        # detecting that requires platform-specific mount parsing and
        # is out of scope here. Documented limitation.
        probes_enabled, probe_disabled_reason = self._probe_eligible(
            log_path, audit_path, audit_fsync)

        on_fsync_latency = (
            self._bp.record_probe if probes_enabled else None)
        self._audit = AuditLog(
            audit_path, fsync=audit_fsync,
            on_fsync_latency=on_fsync_latency)
        self._probes_enabled = probes_enabled

        if probe_disabled_reason is not None:
            # Surface the degradation. Doesn't fail construction —
            # warn-and-degrade per the deliberate policy.
            self._audit.write(
                AuditLog.EVENT_BP_PROBE_DISABLED,
                reason=probe_disabled_reason,
            )

        self._batch_max_size = int(batch_max_size)
        self._batch_max_wait_s = float(batch_max_wait_ms) / 1000.0
        self._max_queue = int(max_queue)

        self._queue: "_queue.Queue[Optional[_Pending]]" = _queue.Queue()
        self._inflight: Dict[str, _Future] = {}
        self._state_lock = threading.Lock()
        self._closed = False
        self._fatal_error: Optional[BaseException] = None

        if self._log.bytes_truncated_on_recovery > 0:
            self._audit.write(
                AuditLog.EVENT_RECOVERY,
                bytes_truncated=self._log.bytes_truncated_on_recovery,
                tree_size=self._tree.size,
            )

        self._flusher = threading.Thread(
            target=self._flush_loop, name="caf-flusher", daemon=True)
        self._flusher.start()

    @staticmethod
    def _probe_eligible(log_path, audit_path, audit_fsync):
        """Return (enabled, reason_if_disabled). Probes need:
          * audit_fsync=True (otherwise there's nothing to measure)
          * audit and log on the same filesystem (st_dev match)
        """
        import os as _os
        if not audit_fsync:
            return False, "audit_fsync_disabled"
        try:
            log_dev = _os.stat(_os.fspath(
                _os.path.dirname(_os.fspath(log_path)) or ".")).st_dev
            audit_dev = _os.stat(_os.fspath(
                _os.path.dirname(_os.fspath(audit_path)) or ".")).st_dev
        except OSError:
            return False, "stat_failed"
        if log_dev != audit_dev:
            return False, f"different_filesystems_st_dev_{log_dev}_vs_{audit_dev}"
        return True, None

    # ---- public API --------------------------------------------------------

    def anchor(self, envelope: Envelope) -> AnchorReceipt:
        """Anchor an envelope. Returns the receipt only after fsync."""
        with self._state_lock:
            if self._closed:
                raise AnchorClosed("CAF instance is closed")
            if self._fatal_error is not None:
                raise AnchoringFailure(
                    f"CAF in fatal-error state: {self._fatal_error!r}")

        envelope_hash = hash_payload(envelope.payload)
        payload_size = len(envelope.payload)

        existing = self._log.get_by_envelope_id(envelope.envelope_id)
        if existing is not None:
            if existing.envelope_hash != envelope_hash:
                self._audit.write(
                    AuditLog.EVENT_ANCHOR_FAILED,
                    envelope_id=envelope.envelope_id,
                    reason="idempotency_conflict",
                    existing_seq=existing.seq_num,
                )
                raise IdempotencyConflict(
                    f"envelope_id {envelope.envelope_id!r} already anchored "
                    f"at seq={existing.seq_num} with a different payload")
            return self._build_receipt(existing.seq_num)

        new_submission = False
        with self._state_lock:
            inflight = self._inflight.get(envelope.envelope_id)
            if inflight is not None:
                fut = inflight
            else:
                qsize = self._queue.qsize()
                if qsize >= self._max_queue:
                    self._bp.note_rejection()
                    self._audit.write(
                        AuditLog.EVENT_BACKPRESSURE_REJECT,
                        envelope_id=envelope.envelope_id,
                        reason="queue_depth",
                        queue_depth=qsize, max_queue=self._max_queue,
                    )
                    raise BackPressureError(
                        f"pending queue depth {qsize} >= {self._max_queue}")
                if self._bp.is_under_pressure():
                    self._bp.note_rejection()
                    p99 = self._bp.current_p99_us()
                    self._audit.write(
                        AuditLog.EVENT_BACKPRESSURE_REJECT,
                        envelope_id=envelope.envelope_id,
                        reason="p99_breach",
                        p99_us=p99, p99_bound_us=self._bp.p99_bound_us,
                    )
                    raise BackPressureError(
                        f"rolling p99 {p99}us > bound "
                        f"{self._bp.p99_bound_us}us")
                fut = _Future()
                self._inflight[envelope.envelope_id] = fut
                new_submission = True

        t0_ns = time.monotonic_ns()
        if new_submission:
            self._queue.put(_Pending(
                envelope=envelope, envelope_hash=envelope_hash,
                payload_size=payload_size, submit_t_ns=t0_ns, future=fut,
            ))

        receipt = fut.get(timeout=30.0)
        if receipt.envelope_hash != envelope_hash:
            raise IdempotencyConflict(
                f"envelope_id {envelope.envelope_id!r} concurrent-anchored "
                f"with a different payload")

        latency_us = (time.monotonic_ns() - t0_ns) // 1000
        self._bp.record(latency_us)
        return receipt

    def verify(self, receipt: AnchorReceipt) -> VerificationResult:
        checks: List[str] = []
        try:
            rec, _payload = self._log.read_raw_at(receipt.seq_num)
            checks.append("record_read")

            recomputed = hash_leaf(canonical_leaf_bytes(
                seq_num=rec.seq_num, timestamp_us=rec.timestamp_us,
                envelope_id=rec.envelope_id, envelope_hash=rec.envelope_hash,
                payload_size=rec.payload_size,
            ))
            if recomputed != rec.leaf_hash:
                self._audit.write(
                    AuditLog.EVENT_VERIFY, valid=False,
                    seq_num=receipt.seq_num, reason="leaf_hash_recompute")
                return VerificationResult(
                    valid=False,
                    error=(f"leaf_hash mismatch at seq={receipt.seq_num} "
                           f"(record fields do not match stored leaf hash)"),
                    seq_num=receipt.seq_num,
                    leaf_hash=rec.leaf_hash,
                    checks_passed=checks,
                )
            checks.append("leaf_hash_recompute")

            if receipt.leaf_hash != rec.leaf_hash:
                self._audit.write(
                    AuditLog.EVENT_VERIFY, valid=False,
                    seq_num=receipt.seq_num,
                    reason="receipt_leaf_hash_mismatch")
                return VerificationResult(
                    valid=False,
                    error="receipt.leaf_hash does not match log",
                    seq_num=receipt.seq_num,
                    leaf_hash=rec.leaf_hash,
                    checks_passed=checks,
                )
            checks.append("receipt_leaf_match")

            ok = _verify_mod.verify_inclusion(
                leaf_hash=receipt.leaf_hash,
                leaf_index=receipt.seq_num,
                tree_size=receipt.head.tree_size,
                proof=receipt.inclusion_path,
                root_hash=receipt.head.root_hash,
            )
            if not ok:
                self._audit.write(
                    AuditLog.EVENT_VERIFY, valid=False,
                    seq_num=receipt.seq_num,
                    reason="inclusion_proof_invalid")
                return VerificationResult(
                    valid=False,
                    error=("inclusion proof in receipt does not verify "
                           "against receipt.head"),
                    seq_num=receipt.seq_num,
                    leaf_hash=rec.leaf_hash,
                    checks_passed=checks,
                )
            checks.append("inclusion_proof_at_anchor_time")

            current_head = self.current_head()
            if receipt.head.tree_size > current_head.tree_size:
                return VerificationResult(
                    valid=False,
                    error=(f"receipt claims tree_size={receipt.head.tree_size} "
                           f"but current is {current_head.tree_size}"),
                    seq_num=receipt.seq_num,
                    leaf_hash=rec.leaf_hash,
                    checks_passed=checks,
                )
            if receipt.head.tree_size == current_head.tree_size:
                if receipt.head.root_hash != current_head.root_hash:
                    return VerificationResult(
                        valid=False,
                        error="same tree_size but different roots",
                        seq_num=receipt.seq_num,
                        leaf_hash=rec.leaf_hash,
                        checks_passed=checks,
                    )
            else:
                cp = self._tree.consistency_proof(
                    receipt.head.tree_size, current_head.tree_size)
                ok = _verify_mod.verify_consistency(
                    old_size=receipt.head.tree_size,
                    new_size=current_head.tree_size,
                    proof=cp,
                    old_root=receipt.head.root_hash,
                    new_root=current_head.root_hash,
                )
                if not ok:
                    self._audit.write(
                        AuditLog.EVENT_VERIFY, valid=False,
                        seq_num=receipt.seq_num,
                        reason="consistency_proof_invalid")
                    return VerificationResult(
                        valid=False,
                        error=("consistency proof from receipt.head to "
                               "current head failed"),
                        seq_num=receipt.seq_num,
                        leaf_hash=rec.leaf_hash,
                        checks_passed=checks,
                    )
            checks.append("consistent_with_current_head")

            fresh_proof = self._tree.inclusion_proof_at(
                receipt.seq_num, current_head.tree_size)
            ok = _verify_mod.verify_inclusion(
                leaf_hash=receipt.leaf_hash,
                leaf_index=receipt.seq_num,
                tree_size=current_head.tree_size,
                proof=fresh_proof,
                root_hash=current_head.root_hash,
            )
            if not ok:
                return VerificationResult(
                    valid=False,
                    error=("fresh inclusion proof against current head "
                           "failed"),
                    seq_num=receipt.seq_num,
                    leaf_hash=rec.leaf_hash,
                    checks_passed=checks,
                )
            checks.append("inclusion_proof_against_current")

            self._audit.write(
                AuditLog.EVENT_VERIFY, valid=True,
                seq_num=receipt.seq_num, checks=len(checks))
            return VerificationResult(
                valid=True, error=None, seq_num=receipt.seq_num,
                leaf_hash=rec.leaf_hash, checks_passed=checks,
            )

        except LogCorruption as e:
            self._audit.write(
                AuditLog.EVENT_VERIFY, valid=False,
                seq_num=receipt.seq_num, reason="log_corruption", error=str(e))
            return VerificationResult(
                valid=False, error=f"log corruption: {e}",
                seq_num=receipt.seq_num, checks_passed=checks)
        except IndexError:
            return VerificationResult(
                valid=False,
                error=(f"receipt.seq_num={receipt.seq_num} is outside the "
                       f"current log (size={self._tree.size})"),
                seq_num=receipt.seq_num,
                checks_passed=checks,
            )

    def inclusion_proof(self, envelope_id: str) -> InclusionProof:
        if self._closed:
            raise AnchorClosed("CAF instance is closed")
        rec = self._log.get_by_envelope_id(envelope_id)
        if rec is None:
            raise UnknownEnvelope(f"no record for envelope_id={envelope_id!r}")
        head = self.current_head()
        path = self._tree.inclusion_proof_at(rec.seq_num, head.tree_size)
        self._audit.write(
            AuditLog.EVENT_INCLUSION_PROOF,
            envelope_id=envelope_id, seq_num=rec.seq_num,
            tree_size=head.tree_size)
        return InclusionProof(
            envelope_id=envelope_id, leaf_index=rec.seq_num,
            tree_size=head.tree_size, leaf_hash=rec.leaf_hash,
            path=path, root_hash=head.root_hash,
        )

    def consistency_proof(self, old_head: LogHead,
                          new_head: Optional[LogHead] = None
                          ) -> ConsistencyProof:
        if self._closed:
            raise AnchorClosed("CAF instance is closed")
        if new_head is None:
            new_head = self.current_head()
        if not (0 < old_head.tree_size <= new_head.tree_size
                <= self._tree.size):
            raise ProofVerificationError(
                f"invalid sizes: old={old_head.tree_size}, "
                f"new={new_head.tree_size}, current={self._tree.size}")
        path = self._tree.consistency_proof(
            old_head.tree_size, new_head.tree_size)
        self._audit.write(
            AuditLog.EVENT_CONSISTENCY_PROOF,
            old_size=old_head.tree_size, new_size=new_head.tree_size)
        return ConsistencyProof(
            old_size=old_head.tree_size, new_size=new_head.tree_size,
            old_root=old_head.root_hash, new_root=new_head.root_hash,
            path=path,
        )

    def current_head(self) -> LogHead:
        size = self._tree.size
        root = self._tree.root(size) if size > 0 else self._tree.root(0)
        return LogHead(tree_size=size, root_hash=root, timestamp_us=_now_us())

    def close(self) -> None:
        with self._state_lock:
            if self._closed:
                return
            self._closed = True
        # Wake the flusher to drain anything pending and exit.
        self._queue.put(None)
        self._flusher.join(timeout=10.0)
        try:
            self._audit.write(
                AuditLog.EVENT_SHUTDOWN, tree_size=self._tree.size)
        except Exception:
            pass
        self._log.close()
        self._audit.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    # ---- introspection -----------------------------------------------------

    @property
    def size(self) -> int:
        return self._tree.size

    @property
    def backpressure_rejections(self) -> int:
        return self._bp.rejection_count

    def current_p99_us(self) -> Optional[int]:
        return self._bp.current_p99_us()

    # ---- internals ---------------------------------------------------------

    def _build_receipt(self, seq_num: int) -> AnchorReceipt:
        rec = self._log.get(seq_num)
        head_size = seq_num + 1
        root = self._tree.root(head_size)
        head = LogHead(tree_size=head_size, root_hash=root,
                       timestamp_us=rec.timestamp_us)
        path = self._tree.inclusion_proof_at(seq_num, head_size)
        return AnchorReceipt(
            envelope_id=rec.envelope_id, envelope_hash=rec.envelope_hash,
            seq_num=seq_num, timestamp_us=rec.timestamp_us,
            leaf_hash=rec.leaf_hash, head=head, inclusion_path=path,
        )

    def _flush_loop(self) -> None:
        while True:
            try:
                first = self._queue.get()
            except Exception:
                continue
            if first is None:
                return
            batch: List[_Pending] = [first]
            deadline = time.monotonic() + self._batch_max_wait_s
            while len(batch) < self._batch_max_size:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                try:
                    nxt = self._queue.get(timeout=remaining)
                except _queue.Empty:
                    break
                if nxt is None:
                    self._commit_batch(batch)
                    return
                batch.append(nxt)
            self._commit_batch(batch)

    def _commit_batch(self, batch: List[_Pending]) -> None:
        rows: List[Tuple[str, bytes, int, int]] = []
        rows_with_item: List[_Pending] = []
        deferred: List[Tuple[_Pending, str]] = []
        seen_in_batch_first: Dict[str, _Pending] = {}
        now_us = _now_us()
        for item in batch:
            eid = item.envelope.envelope_id
            existing = self._log.get_by_envelope_id(eid)
            if existing is not None:
                deferred.append((item, "preexisting"))
                continue
            if eid in seen_in_batch_first:
                deferred.append((item, "dup_in_batch"))
                continue
            seen_in_batch_first[eid] = item
            rows.append((eid, item.envelope_hash, item.payload_size, now_us))
            rows_with_item.append(item)

        if rows:
            try:
                written: List[LogRecord] = self._log.append_batch(rows)
            except Exception as exc:
                with self._state_lock:
                    self._fatal_error = exc
                for it in batch:
                    it.future.set_exception(AnchoringFailure(
                        f"batch write failed: {exc!r}"))
                    with self._state_lock:
                        self._inflight.pop(it.envelope.envelope_id, None)
                self._audit.write(
                    AuditLog.EVENT_ANCHOR_FAILED,
                    batch_size=len(batch), error=str(exc),
                )
                return
            for rec in written:
                self._tree.append(rec.leaf_hash)
        else:
            written = []

        new_size = self._tree.size
        new_root = self._tree.root(new_size)
        new_head = LogHead(tree_size=new_size, root_hash=new_root,
                           timestamp_us=now_us)

        for rec, item in zip(written, rows_with_item):
            path = self._tree.inclusion_proof_at(rec.seq_num, new_size)
            receipt = AnchorReceipt(
                envelope_id=rec.envelope_id, envelope_hash=rec.envelope_hash,
                seq_num=rec.seq_num, timestamp_us=rec.timestamp_us,
                leaf_hash=rec.leaf_hash, head=new_head, inclusion_path=path,
            )
            item.future.set_result(receipt)
            with self._state_lock:
                self._inflight.pop(rec.envelope_id, None)
            self._audit.write(
                AuditLog.EVENT_ANCHOR,
                envelope_id=rec.envelope_id, seq_num=rec.seq_num,
                tree_size=new_size,
            )

        for item, reason in deferred:
            eid = item.envelope.envelope_id
            rec = self._log.get_by_envelope_id(eid)
            if rec is None:
                item.future.set_exception(AnchoringFailure(
                    "internal: deferred item could not be resolved"))
                with self._state_lock:
                    self._inflight.pop(eid, None)
                continue
            if rec.envelope_hash != item.envelope_hash:
                item.future.set_exception(IdempotencyConflict(
                    f"envelope_id {eid!r} re-anchored with different payload"))
                with self._state_lock:
                    self._inflight.pop(eid, None)
                self._audit.write(
                    AuditLog.EVENT_ANCHOR_FAILED,
                    envelope_id=eid, seq_num=rec.seq_num,
                    reason="idempotency_conflict_in_flusher",
                )
                continue
            item.future.set_result(self._build_receipt(rec.seq_num))
            with self._state_lock:
                self._inflight.pop(eid, None)
            self._audit.write(
                AuditLog.EVENT_ANCHOR_DUPLICATE,
                envelope_id=eid, seq_num=rec.seq_num, reason=reason,
            )
