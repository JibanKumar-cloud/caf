"""Tests for probe-driven back-pressure release (v2 patch).

The v1 behavior: BackPressure.is_under_pressure() returns True until
samples in the rolling window age out. Under a rejection storm
(callers retrying immediately) there are no new real-anchor samples
because no real anchor succeeds, so the gate can only re-open by
window eviction.

The v2 behavior: AuditLog.write() reports its fsync latency through a
callback. CAF wires that callback to BackPressure.record_probe(), so
the audit log's per-event fsync becomes a continuous disk-readiness
probe. During a rejection storm — when audit fsyncs are happening on
every rejection — the probe stream keeps the window populated with
fresh low-latency samples (once the disk recovers), letting the gate
open without waiting for the full window to age out.

These tests drive that path directly by injecting synthetic
fsync-latency samples into BackPressure and observing gate behavior.
The CAF-construction-level smoke test confirms the wiring exists end
to end and that the audit_fsync=False path falls back cleanly.
"""
from __future__ import annotations

import time
from pathlib import Path

import pytest

from caf import CAF, Envelope
from caf.audit import AuditLog
from caf.backpressure import BackPressure


# ---------- BackPressure unit tests --------------------------------------


def _fill_window(bp: BackPressure, latency_us: int, n: int):
    for _ in range(n):
        bp.record(latency_us)


def test_probe_samples_drive_release_when_no_real_samples():
    """Window is full of high-latency real samples (gate closed).
    Real anchors stop arriving (rejection storm). Probe samples start
    arriving at low latency (disk recovered). Once probes dominate
    the window the gate releases — even if the original high-latency
    samples are still inside the window.

    The arithmetic of this is in the BackPressure docstring: for a p99
    threshold, probes must be at least 99% of the window for the p99
    bucket to flip from a high sample to a probe sample. So with 50
    high samples in the window we need ~5,000 probes to dominate. That
    matches the realistic rejection-storm regime where audit fsyncs
    fire on every rejection (potentially thousands per second).
    """
    bp = BackPressure(p99_bound_us=10_000,    # 10 ms
                      window_seconds=10.0,    # large so nothing ages out
                      warmup_samples=50)

    # Phase 1: high-latency real samples (50 ms) close the gate.
    _fill_window(bp, latency_us=50_000, n=50)
    assert bp.is_under_pressure(), \
        "gate must close when p99 exceeds bound"

    # Phase 2: probe samples at low latency (disk recovered).
    # 50 high samples × 99 = 4,950; we add 5,000 to clear the threshold.
    for _ in range(5_000):
        bp.record_probe(2_000)

    assert not bp.is_under_pressure(), (
        "after probe samples dominate the window the p99 should reflect "
        "the probe latency, not the stale high-latency anchor samples")


def test_probe_samples_below_dominance_do_not_release_gate():
    """Symmetric check: until probes actually dominate, the gate stays
    closed. This confirms the gate doesn't release spuriously on the
    first few probes."""
    bp = BackPressure(p99_bound_us=10_000,
                      window_seconds=10.0,
                      warmup_samples=50)
    _fill_window(bp, latency_us=50_000, n=50)
    assert bp.is_under_pressure()
    # Add too few probes — the p99 still picks up a high sample.
    for _ in range(400):
        bp.record_probe(2_000)
    assert bp.is_under_pressure(), \
        "probes below dominance threshold must not falsely open the gate"


def test_probe_samples_do_not_falsely_open_gate():
    """Inverse: window full of LOW-latency real samples (gate open).
    Probe samples arrive at HIGH latency (disk overloaded).
    Gate must close — probes must be able to TRIGGER the gate, not
    only release it.
    """
    bp = BackPressure(p99_bound_us=10_000,
                      window_seconds=10.0,
                      warmup_samples=50)
    _fill_window(bp, latency_us=2_000, n=50)
    assert not bp.is_under_pressure()

    # High-latency probes outnumber clean real samples by enough
    # margin to flip p99.
    for _ in range(5_000):
        bp.record_probe(80_000)

    assert bp.is_under_pressure(), \
        "probe samples must be able to CLOSE the gate, not only open it"


def test_probe_samples_counted_in_metric():
    bp = BackPressure(p99_bound_us=10_000)
    assert bp.probe_samples_recorded == 0
    for _ in range(13):
        bp.record_probe(1_000)
    assert bp.probe_samples_recorded == 13


# ---------- AuditLog callback wiring -------------------------------------


def test_audit_log_invokes_callback_with_fsync_latency(tmp_path: Path):
    """AuditLog.write triggers the callback exactly once per write,
    with a non-negative latency_us."""
    captured = []
    al = AuditLog(tmp_path / "audit.jsonl", fsync=True,
                  on_fsync_latency=captured.append)
    al.write("test_event", x=1)
    al.write("test_event", x=2)
    al.close()
    assert len(captured) == 2
    assert all(isinstance(v, int) and v >= 0 for v in captured)


def test_audit_log_callback_not_invoked_when_fsync_disabled(tmp_path: Path):
    """audit_fsync=False means no fsync, hence no latency to report."""
    captured = []
    al = AuditLog(tmp_path / "audit.jsonl", fsync=False,
                  on_fsync_latency=captured.append)
    al.write("test_event", x=1)
    al.write("test_event", x=2)
    al.close()
    assert captured == []


def test_audit_log_callback_exceptions_do_not_propagate(tmp_path: Path):
    """A buggy consumer callback must not break audit writes."""
    def boom(_latency_us):
        raise RuntimeError("boom")
    al = AuditLog(tmp_path / "audit.jsonl", fsync=True,
                  on_fsync_latency=boom)
    # Must not raise.
    al.write("test_event", x=1)
    al.close()
    # File still has the line.
    rows = AuditLog.read(tmp_path / "audit.jsonl")
    assert any(r.get("event") == "test_event" for r in rows)


# ---------- CAF end-to-end wiring ---------------------------------------


def test_caf_wires_probes_when_audit_and_log_share_filesystem(
        tmp_path: Path):
    """Default deployment: audit_path and log_path under the same
    directory. Probes must be enabled, and at least one probe sample
    must be recorded after a few anchor() calls (which produce audit
    fsyncs)."""
    caf = CAF(log_path=tmp_path / "log.bin",
              audit_path=tmp_path / "audit.jsonl",
              p99_bound_ms=10_000)
    assert caf._probes_enabled is True

    for i in range(5):
        caf.anchor(Envelope(envelope_id=f"e{i}", payload=b"x" * 64))
    caf.close()

    assert caf._bp.probe_samples_recorded >= 5, (
        "each anchor's audit-log write should have produced a "
        "probe sample via the callback")


def test_caf_disables_probes_when_audit_fsync_false_and_falls_back(
        tmp_path: Path):
    """audit_fsync=False: no probe stream possible. CAF must NOT
    wire the callback (otherwise we'd be measuring nothing or
    misleading the BP tracker), and the gate must still work via the
    v1 window-eviction path. Specifically: a gate that closes due to
    high real-anchor latency must eventually reopen on its own once
    samples age out — i.e., it must not get stuck closed because
    probes never arrive.
    """
    from caf import BackPressureError

    caf = CAF(log_path=tmp_path / "log.bin",
              audit_path=tmp_path / "audit.jsonl",
              p99_bound_ms=100,
              backpressure_window_seconds=0.2,
              audit_fsync=False)
    assert caf._probes_enabled is False
    probes_before = caf._bp.probe_samples_recorded

    # Inject high-latency samples directly to trigger BP without
    # actually slowing the disk.
    for _ in range(200):
        caf._bp.record(500_000)   # 500 ms each
    assert caf._bp.is_under_pressure()

    # An anchor under BP must be rejected (it would also write an
    # audit event; but with audit_fsync=False there's no fsync and
    # therefore no probe sample even if probes were enabled).
    with pytest.raises(BackPressureError):
        caf.anchor(Envelope(envelope_id="rejected", payload=b"x"))

    # No probe sample smuggled in.
    assert caf._bp.probe_samples_recorded == probes_before

    # Now let the window age out. Gate must reopen on its own — this
    # is the "not stuck closed" property.
    time.sleep(0.4)   # > window_seconds
    assert not caf._bp.is_under_pressure(), (
        "with audit_fsync=False the v1 window-eviction path must still "
        "reopen the gate once samples age out; otherwise we've made the "
        "no-probe configuration worse, not better")

    caf.close()


def test_caf_audits_when_probe_disabled(tmp_path: Path):
    """When probes are disabled the audit log should record the reason
    so an operator running a forensic on a sluggish deployment can see
    it immediately."""
    caf = CAF(log_path=tmp_path / "log.bin",
              audit_path=tmp_path / "audit.jsonl",
              audit_fsync=False)
    caf.close()
    rows = AuditLog.read(tmp_path / "audit.jsonl")
    disabled = [r for r in rows
                if r.get("event") == AuditLog.EVENT_BP_PROBE_DISABLED]
    assert len(disabled) == 1
    assert disabled[0]["reason"] == "audit_fsync_disabled"
