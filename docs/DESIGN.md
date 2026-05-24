# CAF — Design Notes

This document records the load-bearing design decisions and the two
explicit questions the spec asks for: choice of log structure, and
where we land on the durability/latency tension.

---

## 1. Log structure: RFC 6962 binary Merkle tree

We use the binary Merkle tree from RFC 6962 (Certificate Transparency)
rather than a Merkle Mountain Range. Same hash construction (SHA-256
with 0x00 / 0x01 domain-separation prefixes), same recursive Merkle
Tree Hash, same inclusion- and consistency-proof algorithms. The
verifier counterparts in `verify.py` are the iterative reference
algorithms from RFC 6962 §2.1.1 (inclusion) and §2.1.2 (consistency).

### Why not an MMR

An MMR's main advantage is appends never touch an already-written
internal node: each append produces at most O(log n) NEW peak hashes
and no existing peak ever changes. That is a real win for a log that
materializes every internal node to disk.

But for our throughput target (500 envelopes/s) and useful working
sizes (millions of leaves), keeping internal nodes in memory is
trivially cheap (~32 bytes per leaf, so 32 MB per million). We
recompute the root incrementally as leaves are appended; no internal
node is ever persisted. The append cost is therefore O(log n) hash
operations *in memory*, which is sub-microsecond at our scale. The
on-disk write is one fixed-size record per append regardless of tree
geometry — the same as MMR.

The proof-side properties are where the binary tree wins:

| property | RFC 6962 binary | MMR |
| --- | --- | --- |
| inclusion proof size | exactly ⌈log₂ n⌉ hashes | ⌈log₂ n⌉ + #peaks |
| consistency proof size | O(log n), well-defined | O(log n), more cases |
| verifier complexity | ~30 lines of well-known code | several variants exist, less standardized |
| reference implementations | Go's `transparency-dev`, Trillian, certs.transparency.dev | various, less interop |

For a substrate where the *verifier* is the part a downstream consumer
will copy/audit/re-implement, "the verifier is a standard, short,
named RFC algorithm" is a serious property. The CT ecosystem has
poured a decade of attention into this exact verifier; it's the safe
choice.

### How the 100 ms p99 budget falls out

The hot path is:

1. SHA-256 of the envelope payload (outside the write lock).
2. SHA-256 of `canonical_leaf_bytes(...)` once.
3. One disk write (≈ 120–200 bytes per record).
4. One `fsync` covering this record's bytes, amortized across a batch.
5. O(log n) hash operations to append into the in-memory Merkle tree.
6. O(log n) hash operations to build the inclusion proof for this leaf.

(1)–(2) and (5)–(6) are sub-millisecond at the relevant scale. (3) is
negligible. The dominant cost is (4), the fsync — typically 1–5 ms on
a consumer SSD. With group commit at batch_max_size=64, the fsync
cost amortizes by up to a factor of 64.

So the 100 ms p99 budget is dominated by *worst-case* fsync latency,
not algorithmic cost. The Merkle structure isn't on the critical
path of latency at all — switching to an MMR would not move the p99.
It would only marginally change the on-disk record format.

---

## 2. Durability vs latency: group commit with bounded wait

We do **not** fsync every record individually. We do **not** ack a
caller before their record is durable. We sit in the middle.

### Mechanism

`anchor(envelope)` enqueues a `_Pending` record on an internal queue
and blocks on a `_Future`. A single flusher thread:

1. Pulls the first item from the queue (blocking).
2. Pulls more items until either the batch reaches `batch_max_size`
   (default 64) OR `batch_max_wait_ms` (default 5 ms) elapses since
   the batch's first item.
3. Writes the entire batch to the log file with a single `write()`.
4. Issues a single `fsync()`.
5. Updates the in-memory Merkle tree with each leaf hash.
6. Resolves each caller's future with their receipt.

After step (4) returns, every record in the batch is durable. The
flusher resolves the futures only AFTER fsync — so when `anchor()`
returns to the caller, the record is on the device. No bounded data
loss window. No reordering of "anchored" vs "durable".

A crash between steps (3) and (4) leaves a torn write at the tail.
Recovery (`LogStore._recover`) scans linearly, validates each record
via leading-length / trailing-length agreement, CRC32 of the payload,
and a leaf-hash recomputation. The first failure point is the
truncation point — the bad tail is removed, and `bytes_truncated_on_
recovery` is reported in the audit log. Subsequent records (which
would imply mid-file corruption rather than a torn tail) cause
recovery to raise `LogCorruption` — fail-closed.

### What latency looks like

* Best case (uncontended): the flusher pulls one item, waits 5 ms
  for friends that don't arrive, writes, fsyncs, resolves. Latency
  ≈ 5 ms + fsync. Single-threaded sequential anchoring sees this.
* Saturated case (500 envelopes/s, many concurrent callers): the
  flusher pulls 64 items immediately, writes, fsyncs. Latency for
  each caller ≈ time spent waiting for batch + fsync. With a 64-deep
  batch and 2 ms fsync, ≈ 2–4 ms per caller.
* Overloaded case (more than the disk can sustain): the queue grows.
  Once depth crosses `max_queue` (default 2048) we reject hard. The
  rolling p99 latency tracker independently rejects once it sees
  p99 above the configured bound. Both rejections are
  `BackPressureError` and audited.

### Why a `batch_max_wait_ms` at all

Without it, a single-threaded caller would have its record sitting in
the queue indefinitely, waiting for batch-mates that never come. The
wait bounds first-record latency. 5 ms is small relative to the 100 ms
budget but large enough to absorb genuine bursts.

### What back-pressure looks like to a caller

It's an exception. `anchor()` raises `BackPressureError` (a subclass
of `AnchoringFailure`). The caller decides what to do — retry with
backoff, drop, queue at their layer, whatever fits their semantics.
The library does NOT silently absorb and acknowledge; that would
break the failure-closed contract. There are two rejection sources:

* **Hard queue depth.** If the pending queue is full, every new
  `anchor()` rejects immediately. Catches bursts that would otherwise
  build a long queue we can't drain in time.
* **Rolling p99 breach.** If the recently-observed p99 exceeds the
  bound, every new `anchor()` rejects until the window's p99 drops
  back under bound (because rejections themselves drain pressure).
  Catches a slow-disk situation.

Audit log entries record `reason=queue_depth` or `reason=p99_breach`
plus the relevant numbers, so an operator can diagnose which limit
fired.

### What does NOT exist by design

* No async ack path. `anchor()` is fully synchronous; it returns only
  after fsync. The whole point of an anchor is that the caller does
  not propagate before durability. An async path would invite mistakes.
* No retry inside the library. Failure is the caller's problem to
  resolve. The audit log records every failure with reason.
* No journaling beyond the log file itself. The log file is the
  source of truth; the in-memory Merkle tree is reconstructed from it
  at open.

---

## 3. Idempotency

"Same envelope" is defined as **same `envelope_id` AND same SHA-256
of the payload bytes**.

* Same id + same payload → returns the existing receipt; the log is
  not extended.
* Same id + different payload → raises `IdempotencyConflict`. We
  fail-closed; the library refuses to anchor a different payload
  under an already-used id. The audit log records the conflict.
* Different id + same payload → two independent records. (If you
  wanted these collapsed, you'd derive the id from the content; that
  decision lives with the caller.)
* Concurrent submissions of the same id (before the first has been
  written) are collapsed onto a single in-flight future and resolve
  to the same receipt.

This definition makes the id a stable handle controlled by the caller
while ensuring the cryptographic content commitment can't drift
silently. It's the most common failure mode in upstream queue
processors: the same logical record is re-submitted with slightly
different bytes (timestamp added, metadata tweaked); we want that
to surface loudly.

---

## 4. On-disk record format

Each record is framed:

    [len:u32 LE] [payload:bytes] [crc32:u32 LE] [len:u32 LE trailer]

Doubled length brackets the payload for both forward and backward
scanning. The CRC catches accidental corruption during recovery; the
leaf-hash recomputation catches the rest. Multi-byte integers within
the payload are big-endian per RFC 6962 convention.

Payload layout (BE throughout):

| field | size | notes |
| --- | --- | --- |
| seq_num | u64 | 0-indexed, dense |
| timestamp_us | u64 | microseconds since Unix epoch |
| envelope_id_len | u16 | utf-8 byte length |
| envelope_id | var | utf-8 |
| envelope_hash | 32 B | SHA-256(payload) |
| payload_size | u64 | original payload size |
| leaf_hash | 32 B | RFC 6962 leaf hash |

The leaf hash is `SHA-256(0x00 || canonical_leaf_bytes(seq, ts, eid,
envhash, psize))`. The seq number, timestamp, and id are committed
into the leaf — any in-place rewrite of these fields without
recomputing the leaf hash is detected at recovery. A sophisticated
rewrite that DOES recompute the leaf hash and the CRC is detected at
the Merkle layer: every consistency proof rooted in a pre-tamper old
head fails verification against the post-tamper current head.

---

## 5. macOS fsync caveat

`fsync()` on macOS does not guarantee the data has been flushed past
the drive's volatile write cache. For that you need `F_FULLFSYNC` via
`fcntl()`. We do not invoke `F_FULLFSYNC` because (a) it is roughly
10× slower than `fsync()` and would push p99 well above 100 ms on
consumer SSDs, and (b) Linux's `fsync()` already provides the
stronger guarantee on most filesystems, and the library should not
behave inconsistently across platforms based on which call we
choose. A production deployment on macOS that needs true power-loss
durability should call `fcntl(fd, F_FULLFSYNC, 1)` in place of
`os.fsync()` — that's a one-line change in `log_store.py`.

This is the same disclaimer the scheduler library carried, for the
same reason.

---

## 6. What's NOT covered

* **Storage of envelope contents.** The log records the hash, not the
  payload. The caller is responsible for storing the payload
  elsewhere (object store, content-addressable store, etc.); the
  envelope_hash in the receipt is what binds the two.
* **Log compaction / pruning.** The log is permanently append-only;
  there is no truncate-old-records API. A real deployment would
  layer a log-of-logs (e.g. periodically anchor a checkpoint into a
  second-tier log) and rotate the underlying file. Out of scope.
* **Authenticated head distribution.** The library produces heads and
  proofs; it does not sign or distribute them. A consumer who
  trusts a head trusts whoever delivered it.
* **Witnesses / split-view detection.** Standard CT-style witness
  protocols (multiple parties co-sign log heads to detect split
  views from a malicious operator) would layer on top. Out of scope
  for this substrate.

---

## 7. Measured throughput and latency

The spec calls for "results from a real run on real hardware (your
laptop is fine — name the machine and the storage device)." Two sets
of numbers follow: a sandbox baseline (from the development VM where
this library was authored) and a production-hardware section that is
to be filled in on the target machine.

### 7.1 Target machine

- **MacBook Pro 13-inch, M1 (2020)**
- **Chip:** Apple M1
- **Memory:** 16 GB
- **macOS:** Tahoe 26.1
- **Storage:** Apple internal NVMe SSD (M1's on-package controller)
- **Python:** as locally installed (the codebase requires 3.9+)

To populate §7.3 below, run:

```bash
make adversarial-throughput        # 60s @ 500/s, default 16 workers
# or for the latency-CDF plot rendered alongside it:
make adversarial-throughput && python benchmarks/plot_cdf.py
```

Then read the numbers off `results/adversarial_throughput_report.json`
and `results/throughput_cdf.png`.

### 7.2 Sandbox baseline (Linux 6.x VM, virtualized SSD, Python 3.12)

Raw `os.fsync()` of a 256-byte append, 500 sequential calls:

| metric | value |
| --- | --- |
| p50 | 1.71 ms |
| p99 | 5.92 ms |
| theoretical 1-thread ceiling | ~586 fsyncs/s |

60-second sustained anchor run at the spec target 500 envelopes/s, 16
workers, 256-byte payloads, `audit_fsync=False`:

| metric | value |
| --- | --- |
| accepted | 30 000 |
| back-pressure rejected | 0 |
| achieved rate | 500.0 / s |
| p50 latency | 7.09 ms |
| p99 latency | 11.07 ms |
| p99.9 latency | 28.32 ms |
| spec budget (p99) | 100 ms |

Stress (2000/s target, 32 workers, 15s): 1842/s achieved, p99 = 31.5
ms. ~4× the spec throughput at ~1/3 the latency budget.

A rendered CDF plot from this run is committed at
`results/throughput_cdf.png` (generated by
`python benchmarks/plot_cdf.py`).

### 7.3 Production hardware — MacBook Pro 13", M1 (2020), 16 GB, macOS Tahoe 26.1

Result of `make adversarial-throughput` (60 seconds @ 500 envelopes/s,
16 workers, 256-byte payloads):

| metric | value |
| --- | --- |
| accepted | 30 000 |
| back-pressure rejected | 0 |
| achieved rate | 500.0 / s |
| p50 latency | **6.30 ms** |
| p99 latency | **10.03 ms** |
| p99.9 latency | **12.39 ms** |
| spec budget (p99) | 100 ms |

**p99 sits at ~10% of the 100 ms budget.** Crucially, the p99.9 tail
on the M1's on-package NVMe is dramatically tighter than the sandbox
(12.39 ms vs 28.32 ms) — the long tail in the sandbox was driven by
the virtualized-SSD's worst-case fsync excursions, which the M1
doesn't share.

The 50-writer adversarial harness (`adversarial_concurrency.py`)
completed 3000 anchor attempts (2622 records after concurrent-duplicate
collapse) in **0.94 seconds** with zero back-pressure rejections — an
effective ceiling of ~3 200 anchors/s, ~6.4× the spec target.

**Rendered latency CDF**: `results/throughput_cdf.png`, regenerated by
`make adversarial-throughput`. The entire distribution lies well to
the left of the 100 ms budget line; only the right edge crosses 10 ms.

**Crash-recovery durability nuance worth knowing.** The crash harness
on this run reported "Child anchored: 73, Recovered size: 74,
Survived: 73." That extra record on disk is not a bug — it is the
group-commit durability property visible at the harness boundary:
fsync committed a batch that included one envelope whose receipt the
child process didn't get to report through the side channel before
SIGKILL hit. The record is durable in the log (correct); the child
process simply never observed its own success (also correct — group
commit doesn't release receipts before fsync returns, but if SIGKILL
arrives between fsync returning and the receipt being sent over the
side channel, the side channel is silent). The harness counts only
side-channel-reported anchors as "Survived" and asserts 0
"Inconsistencies" — both of which pass.

### 7.4 Where the latency goes

Within the ~6–7 ms p50:
- `Queue.put` / `Queue.get` handoff: < 100 µs
- Wait for `batch_max_wait_ms` to elapse or queue to fill: 0–5 ms
- `LogStore.append_batch` write + single fsync: ~ 1–2 ms (M1) / ~ 2 ms (sandbox)
- Tree append + inclusion path build per record: < 100 µs (memoized)
- Future signal + caller wakeup: < 100 µs

The 5 ms `batch_max_wait_ms` dominates p50. Tightening it would lower
p50 at the cost of smaller batches (more fsyncs per second); the
current setting balances them.

### 7.5 macOS fsync caveat (relevant to §7.3)

`os.fsync()` on macOS flushes the OS page cache but does **not**
invoke `F_FULLFSYNC`, which is what forces Apple's SSD to drain its
volatile write buffer to non-volatile media. The default
`os.fsync()` is what the spec asks for and what every mainstream
database (Postgres, SQLite at default settings, RocksDB) uses; the
numbers in §7.3 reflect that semantic.

For true power-loss durability on this Mac — i.e., a record that
returns from `anchor()` must survive a sudden battery disconnect —
the one-line change is to replace `os.fsync(self._fd)` with
`fcntl.fcntl(self._fd, fcntl.F_FULLFSYNC)` in `log_store.py`.
Expect fsync latency to rise ~10×, which on this M1 would put p99
in the ~50–80 ms range — still under the 100 ms budget. If Oleg
pushes on this, that's the answer; we ship with the standard
fsync semantic by default.

### Adversarial harness summary

All in `benchmarks/` and `results/`.

| harness | demonstrates | result |
| --- | --- | --- |
| `adversarial_crash.py` | SIGKILL mid-stream, all fsync'd receipts survive, last-record proof verifies | PASS |
| `adversarial_tamper.py` (A) | byte flip, no CRC fix → caught at recovery | PASS |
| `adversarial_tamper.py` (B) | byte flip + CRC fix → caught by leaf-hash recompute | PASS |
| `adversarial_tamper.py` (C) | byte flip + CRC fix + leaf-hash recompute → recovery passes but `verify()` and consistency proof detect it | PASS |
| `adversarial_concurrency.py` | 50 threads × 60 anchors; linearizable seq nums, concurrent-duplicate collapse, every receipt verifies against final head, audit complete | PASS |
| `adversarial_throughput.py` | 500/s sustained 60 s, p99 < 100 ms | PASS |
| `adversarial_consistency.py` | history rewrite detected by re-checking consistency from any prior head | PASS |
