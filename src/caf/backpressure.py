"""Rolling p99 latency tracker for back-pressure.

Maintains a sliding window of recent anchor() latencies. Computes the p99
on demand. When the p99 exceeds the configured bound, future anchor()
calls are rejected (BackPressureError) until the p99 drops back below the
bound.

The tracker is deliberately simple: a bounded deque of (timestamp,
latency_us) pairs. We aggregate over the last `window_seconds` (default
1 second). At 500 envelopes/sec * 1 sec = 500 samples per window: enough
for a stable p99 estimate, cheap to sort.

Probe samples
-------------
record_probe(latency_us) feeds in latency measurements that are NOT real
anchor() returns — they're disk-readiness signal from elsewhere in the
process (CAF wires this to the audit-log fsync latency callback). They
go into the same rolling window as real samples.

Why no cap on probe-sample share of the window: during back-pressure,
real-anchor samples drop to zero (we're rejecting). Probes become the
only signal. Capping their share at, say, 30% would mean 70% of the
window is empty or holding stale pre-BP samples — exactly the wrong
state for deciding to reopen. Outside back-pressure both signals are
present, correlate, and either would trigger conservatively. The
remaining concern is whether the probe channel (audit fsync) is a
systematically biased proxy for real anchor latency (log batch fsync).
On the platforms we measured, the bias is sub-millisecond — well under
the bound we gate on — and trends low, so any error is in the
direction of reopening the gate slightly early rather than late.

Transient at first BP fire: when BP first triggers, the window holds
mostly pre-BP anchor samples (high latency, about to age out) plus a
thin tail of fresh probe samples. The gate-release decision therefore
lags real disk recovery by roughly the time it takes probe samples to
accumulate enough to dominate the window. This is strictly less bad
than not having probes at all (current alternative would lag by the
FULL window width regardless of disk state); if a deployment hits a
problem from it, the fix is to shrink the window, which is configurable.
"""
from __future__ import annotations

import threading
import time
from collections import deque
from typing import Deque, Optional, Tuple


class BackPressure:
    def __init__(
        self,
        p99_bound_us: int,
        window_seconds: float = 1.0,
        warmup_samples: int = 50,
    ):
        """
        Args:
            p99_bound_us: maximum tolerated p99 latency in microseconds.
            window_seconds: width of the rolling window.
            warmup_samples: minimum samples in the window before the
                tracker will issue back-pressure. Below this, we never
                reject (avoids flapping at startup).
        """
        self._p99_bound_us = int(p99_bound_us)
        self._window_us = int(window_seconds * 1e6)
        self._warmup = int(warmup_samples)
        self._samples: Deque[Tuple[int, int]] = deque()
        self._lock = threading.Lock()
        self._under_pressure = False
        self._last_evaluated_at_us: int = 0
        self._rejections: int = 0
        self._probe_samples_recorded: int = 0

    def record(self, latency_us: int) -> None:
        """Record a real anchor() latency."""
        now = time.monotonic_ns() // 1000
        with self._lock:
            self._samples.append((now, int(latency_us)))
            self._evict_locked(now)

    def record_probe(self, latency_us: int) -> None:
        """Record a probe latency (disk-readiness signal from elsewhere
        in the process). Same window as real samples; no cap. See
        module docstring for the reasoning."""
        now = time.monotonic_ns() // 1000
        with self._lock:
            self._samples.append((now, int(latency_us)))
            self._probe_samples_recorded += 1
            self._evict_locked(now)

    @property
    def probe_samples_recorded(self) -> int:
        """Total probe samples ever ingested. Used by tests and metrics;
        the live count in the current window is harder to expose
        cheaply and not currently needed."""
        with self._lock:
            return self._probe_samples_recorded

    def is_under_pressure(self) -> bool:
        """Whether the tracker would currently reject a new anchor()."""
        now = time.monotonic_ns() // 1000
        with self._lock:
            self._evict_locked(now)
            return self._under_pressure_locked()

    def note_rejection(self) -> None:
        with self._lock:
            self._rejections += 1

    @property
    def rejection_count(self) -> int:
        with self._lock:
            return self._rejections

    @property
    def p99_bound_us(self) -> int:
        return self._p99_bound_us

    def current_p99_us(self) -> Optional[int]:
        now = time.monotonic_ns() // 1000
        with self._lock:
            self._evict_locked(now)
            if len(self._samples) < self._warmup:
                return None
            latencies = sorted(s for _, s in self._samples)
            # p99: rank index = ceil(0.99 * n) - 1
            n = len(latencies)
            idx = max(0, int((n - 1) * 0.99))
            return latencies[idx]

    def _evict_locked(self, now_us: int) -> None:
        cutoff = now_us - self._window_us
        while self._samples and self._samples[0][0] < cutoff:
            self._samples.popleft()

    def _under_pressure_locked(self) -> bool:
        if len(self._samples) < self._warmup:
            self._under_pressure = False
            return False
        latencies = sorted(s for _, s in self._samples)
        n = len(latencies)
        idx = max(0, int((n - 1) * 0.99))
        p99 = latencies[idx]
        self._under_pressure = p99 > self._p99_bound_us
        return self._under_pressure
