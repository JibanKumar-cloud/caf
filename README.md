# CAF — Cryptographic Anchor Fabric

A tamper-evident append-only log over opaque byte envelopes. Every
record is committed into an RFC 6962 binary Merkle tree, durably
`fsync`'d to disk, and exposed through a small synchronous API.
Holders of a receipt can verify inclusion offline; holders of two
log heads can prove the older is an append-only prefix of the newer.

Implements the spec in `task.txt`. See `docs/DESIGN.md` for the
design rationale, especially the two explicit decisions: choice of
Merkle structure (RFC 6962 vs MMR), and where we landed on the
durability/latency tension (group commit with bounded wait).

## Getting started

Requires Python 3.9+ and `pytest` (for tests) plus `matplotlib` (for
the latency-CDF plot). No other runtime dependencies.

```bash
# 1. Set up an isolated environment
cd /path/to/unzipped/caf
python3 -m venv .venv
source .venv/bin/activate
pip install pytest matplotlib

# 2. Sanity-check — should print "49 passed"
make test

# 3. The spec's headline deliverable: 60 seconds @ 500 envelopes/s
#    Produces results/adversarial_throughput_report.json and
#    results/throughput_cdf.png (the rendered latency CDF).
make adversarial-throughput

# 4. The full adversarial harness (all five scenarios)
make adversarial
```

If you don't have `make`, the equivalent direct invocations are:

```bash
PYTHONPATH=src python -m pytest tests/                          # tests
python benchmarks/adversarial_crash.py                          # crash
python benchmarks/adversarial_tamper.py                         # tamper
python benchmarks/adversarial_concurrency.py                    # 50 writers
python benchmarks/adversarial_consistency.py                    # history
python benchmarks/adversarial_throughput.py --duration 60 --rate 500
python benchmarks/plot_cdf.py                                   # → PNG
```

Each adversarial harness writes a JSON report under `results/` and
exits 0 (PASS) / 1 (FAIL). The throughput harness additionally writes
`throughput_cdf.csv`; running `plot_cdf.py` renders it to PNG.

A working end-to-end example is `examples/basic_usage.py`:

```bash
PYTHONPATH=src python examples/basic_usage.py
```

## Quickstart

```python
from caf import CAF, Envelope, verify_inclusion, verify_consistency

caf = CAF(log_path="log.bin", audit_path="audit.jsonl")

# Anchor an envelope. Returns only after fsync.
receipt = caf.anchor(Envelope(envelope_id="abc",
                              payload=b"some opaque payload"))

# Verify the receipt: re-reads the log, recomputes the leaf hash,
# verifies the at-anchor inclusion proof, and checks consistency
# from the at-anchor head to the current head.
result = caf.verify(receipt)
assert result.valid

# Fresh inclusion proof against the current head.
proof = caf.inclusion_proof("abc")

# Standalone verifier — no Anchor instance required. A third party
# who has (proof_bytes, leaf_hash, current_head) can run this:
ok = verify_inclusion(
    leaf_hash=proof.leaf_hash, leaf_index=proof.leaf_index,
    tree_size=proof.tree_size, proof=proof.path,
    root_hash=proof.root_hash,
)

# Consistency proof.
head0 = caf.current_head()
caf.anchor(Envelope("def", b"more"))
head1 = caf.current_head()
cp = caf.consistency_proof(head0, head1)
ok = verify_consistency(cp.old_size, cp.new_size, cp.path,
                        cp.old_root, cp.new_root)

caf.close()
```

## API

| call | returns | notes |
| --- | --- | --- |
| `anchor(env)` | `AnchorReceipt` | synchronous; blocks until fsync. Raises `BackPressureError`, `IdempotencyConflict`, `AnchoringFailure`. |
| `verify(receipt)` | `VerificationResult` | re-reads log, runs six checks. Never raises on cryptographic failure — returns `valid=False` with an error. |
| `inclusion_proof(envelope_id)` | `InclusionProof` | fresh proof against current head. |
| `consistency_proof(old, new=None)` | `ConsistencyProof` | append-only extension proof. |
| `current_head()` | `LogHead` | (tree_size, root_hash, timestamp_us). |
| `close()` | — | drains the flusher, audit-logs shutdown. |

Standalone (importable without an instance):

| function | purpose |
| --- | --- |
| `verify_inclusion(leaf_hash, leaf_index, tree_size, proof, root_hash)` | RFC 6962 §2.1.1 verifier |
| `verify_consistency(old_size, new_size, proof, old_root, new_root)` | RFC 6962 §2.1.2 verifier |

## Layout

```
src/caf/
  __init__.py        — public surface
  fabric.py          — CAF class (group-commit flusher, back-pressure)
  log_store.py       — append-only log file, recovery, batch append
  merkle.py          — RFC 6962 Merkle tree (memoized subtree roots)
  verify.py          — standalone inclusion/consistency verifiers
  hash.py            — domain-separated SHA-256 helpers
  audit.py           — JSONL audit log
  backpressure.py    — rolling-window p99 tracker
  types.py           — dataclasses (Envelope, AnchorReceipt, ...)
  exceptions.py
tests/
  test_merkle.py             — generator/verifier cross-check (~2k proofs)
  test_anchor.py             — public-API behavior
  test_fabric_basic.py       — end-to-end
  test_storage_recovery.py   — partial-write tail, mid-file corruption
  test_concurrency.py        — 50 threads, linearizability, back-pressure
  conftest.py
benchmarks/
  adversarial_crash.py        — subprocess + SIGKILL crash recovery
  adversarial_tamper.py       — 3 tamper scenarios incl. Merkle-detected
  adversarial_concurrency.py  — 50 concurrent writers, linearizability + dedup
  adversarial_throughput.py   — latency CDF (p50/p99/p999), 60s @ 500/s
  adversarial_consistency.py  — surgical history rewrite, proof fails
docs/DESIGN.md
examples/basic_usage.py
results/                      — adversarial run outputs (JSON / CSV)
```

## Tests and adversarial coverage

49 unit tests cover RFC 6962 primitives, proofs, storage recovery
(partial-write tail, mid-file corruption, leaf-hash tamper, sequence
monotonicity), public API, idempotency, and concurrency (50
simultaneous writers, linearizability, dedup of concurrent duplicates,
explicit back-pressure under burst).

Five adversarial harnesses cover the deliverables in the spec:

| harness | demonstrates |
| --- | --- |
| `adversarial_crash.py` | subprocess + SIGKILL mid-anchor; recover; last receipt still verifies |
| `adversarial_tamper.py` | 3 byte-level tampers, including one that bypasses storage-layer checks |
| `adversarial_concurrency.py` | 50 threads, linearizability, concurrent-duplicate collapse, audit completeness |
| `adversarial_consistency.py` | head at t=10s and t=50s, surgical rewrite, original proof fails |
| `adversarial_throughput.py` | 60s @ 500/s sustained, latency CDF (p50/p99/p99.9) |

See **Getting started** above for invocation. `make test` and
`make adversarial` are the standard entry points.

## Real-hardware measurements

Measured on **MacBook Pro 13-inch, M1 (2020), 16 GB, macOS Tahoe 26.1,
Apple internal NVMe SSD**, running `make adversarial-throughput`
(60 seconds, 500 envelopes/s, 16 workers):

| metric | value |
| --- | --- |
| accepted | 30 000 |
| BP rejected | 0 |
| achieved rate | 500.0 / s |
| **p50** | **6.30 ms** |
| **p99** | **10.03 ms** (≈ 10 % of the 100 ms budget) |
| **p99.9** | **12.39 ms** |

The 50-writer adversarial harness completed 3 000 anchor attempts in
0.94 s — an effective ceiling of ~3 200 anchors/s, **~6.4× the spec
target**. Rendered latency CDF at `results/throughput_cdf.png`. See
`docs/DESIGN.md` §7 for the complete sandbox-vs-production breakdown
and the macOS `F_FULLFSYNC` caveat.

## Failure-closed contract

Every public method either returns successfully with the documented
result OR raises a subclass of `AnchoringFailure`. There is no
partial-success state visible to the caller. The audit log records
every accepted anchor, every rejection, every verify, every proof,
and recovery events on startup.
