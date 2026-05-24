"""Append-only JSONL audit log. Same discipline as the scheduler's.

Records every anchor(), every verify(), and every back-pressure rejection.
fsync per write by default.
"""
from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Union


class AuditLog:
    EVENT_ANCHOR = "anchor"
    EVENT_ANCHOR_DUPLICATE = "anchor_duplicate"
    EVENT_VERIFY = "verify"
    EVENT_BACKPRESSURE_REJECT = "backpressure_reject"
    EVENT_INCLUSION_PROOF = "inclusion_proof"
    EVENT_CONSISTENCY_PROOF = "consistency_proof"
    EVENT_RECOVERY = "recovery"
    EVENT_SHUTDOWN = "shutdown"
    EVENT_ANCHOR_FAILED = "anchor_failed"
    EVENT_BP_PROBE_DISABLED = "bp_probe_disabled"

    def __init__(self, path: Union[str, Path], fsync: bool = True,
                 on_fsync_latency: Optional[Callable[[int], None]] = None):
        """
        Args:
            path: JSONL file to append to.
            fsync: if True (default), fsync after every write.
            on_fsync_latency: optional callback invoked with each
                fsync's latency in microseconds. CAF uses this to feed
                back-pressure with disk-readiness signal during
                rejection storms. Only invoked when fsync=True.
                Exceptions from the callback are swallowed so audit
                writes never fail because of consumer-side bugs.
        """
        self._path = Path(path)
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._fh = self._path.open("a", encoding="utf-8")
        self._fsync = fsync
        self._on_fsync_latency = on_fsync_latency

    def write(self, event: str, **fields: Any) -> None:
        record: Dict[str, Any] = {
            "ts": time.time(),
            "ts_iso": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "event": event,
        }
        record.update(fields)
        line = json.dumps(record, separators=(",", ":"), default=str)
        with self._lock:
            self._fh.write(line + "\n")
            self._fh.flush()
            if self._fsync:
                t0 = time.monotonic_ns()
                try:
                    os.fsync(self._fh.fileno())
                except OSError:
                    return
                latency_us = (time.monotonic_ns() - t0) // 1000
                if self._on_fsync_latency is not None:
                    try:
                        self._on_fsync_latency(latency_us)
                    except Exception:
                        # Callback bugs must never propagate into the
                        # audit-write path.
                        pass

    def close(self) -> None:
        with self._lock:
            try:
                self._fh.close()
            except Exception:
                pass

    @property
    def path(self) -> Path:
        return self._path

    @staticmethod
    def read(path: Union[str, Path]) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        with Path(path).open("r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    try:
                        out.append(json.loads(line))
                    except json.JSONDecodeError:
                        continue
        return out
