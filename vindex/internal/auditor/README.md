# Independent Log Auditor

Lookup clients ([`client/`](../../client/README.md)) verify that individual query responses match a witnessed Output Log commitment, but they cannot verify that the committed `mpt_root` itself was honestly constructed from the Input Log without omitting or fabricating unqueried keys. `vindex/internal/auditor` (`vindex-auditor`) closes that security loop: it independently replays the Input Log from `from` through the mapping function, recomputes every key's Value Log and the global MPT, and asserts that every state commitment published in the Output Log matches the reconstructed root.

## Design Philosophy: Commodity-Hardware Auditing

Recruiting independent VIndex construction verifiers early requires auditing to be **dramatically cheaper** than operating a serving index (`vindexd`). A serving index must retain every historical `entry_idx` across 65,536-entry windows (for `/values` pagination) and keep the full MPT in RAM (for microsecond `/keys` proofs — 96–224 GiB RAM at 2B unique keys in `torchwood/mpt`).

An auditor never serves `/keys` or `/values` queries — it **only** needs to recompute `mpt_root`. Accordingly, `vindex-auditor` is **all-in on lightweight, write-optimized auditing** and explicitly drops serving-mirror capabilities:

- **Target Hardware**: Even a 1B–2B entry transparency log can be audited on commodity hardware (**16–32 GiB RAM** + NVMe SSD) rather than a 512 GiB serving host.
- **True Implementation Diversity**: Rather than reusing `vindexd`'s `torchwood/mpt` and `kvstore.KVIndexer`, the auditor implements a clean-room stack-based `treehash` MPT over a unified raw-key Pebble store, catching shared MPT or chunking bugs rather than merely re-running the operator's trie code.
- **No Mirror / Serving Mode**: Read-mirror serving is intentionally dropped from `vindex-auditor`. If a specialized serving-mirror auditor is desired in the future, commit [`1e84063`](https://github.com/transparency-dev/incubator/tree/1e84063) preserves the last `torchwood/mpt` + full-chunk `kvstore` auditor implementation as a starting point.

### Non-Goals
- **No Automatic Retry / Self-Healing on Root Mismatch**: On any root mismatch or consistency violation, the auditor halts immediately and freezes local disk state to preserve forensic evidence.
- **No Checkpoint Signing or Publication**: Strictly an independent consumer and verifier of the Output Log and Input Log.
- **No HTTP Lookup Serving or Full Value-Log Retention**: The auditor stores only per-key RFC 6962 compact ranges, never historical `entry_idx` lists.

---

## 1. Architecture

### 1.1 Unified Raw-Key Pebble Store + Adaptive Bit-Prefix Top-of-Tree MPT

Per [`docs/tlog-vindex.md`](../../docs/tlog-vindex.md#merkle-patricia-trie), canonical keys are printable ASCII (`0x21..0x7E`, no `0x00`), so unsigned lexicographical `bytes.Compare` order is **identical** to MPT bit-prefix order. Furthermore, the MPT root hash of any sorted key range can be computed in a single streaming pass using a stack of depth `O(log N)` (`<= 8,192` nodes, ~4 KB RAM) with **zero** explicit tree nodes.

The auditor collapses Value Log storage and MPT state into a **single Pebble DB** with two tiers:

1. **Lower Tier (Disk-only, 0 RAM for cold keys)**:
   - Key: `'k' || canonicalKey` (raw canonical key; Pebble SSTable prefix compression compresses reversed-DNS and Go module paths smaller than 32-byte `SHA-256` hashes and avoids storing keys twice).
   - Value: `lastIdx (8B BE) || count (8B BE) || mptLeafHash (32B) || compactRange (32B * popcount(count))`.
     - Storing `mptLeafHash(key, value_root)` inline means unchanged keys in a bucket require zero leaf-hash SHA-256 recomputation during range scans.
     - Single record per unique key, overwritten in place — no 65,536-entry window fanout, no `RelativeIndices`, no historical chunks.
2. **Upper Tier (In-RAM, memory-bounded)**:
   - An **adaptive binary bit-prefix trie** whose leaves are bucket descriptors `{prefix, empty, count, hash}` persisted under `'b' || depth(2B) || prefixBytes` (omitting empty sibling buckets on disk and reconstructing them on load).
   - Because each bucket `B_p` is defined by a binary bit-prefix `p`, `B_p` is an **exact, self-contained MPT subtree** whose hash depends *only* on keys inside `B_p`, and maps to **one contiguous byte range `[lower, upper)`** in Pebble.
   - Whenever `count(B_p)` exceeds the target bucket size `M` (default `512` keys), `B_p` splits along its next bit into `p||0` and `p||1`, making the tree immune to key skew (e.g. `com.google.*` or `github.com/*`).
   - At 2B unique keys with `M = 512`, the top-of-tree holds ~4M buckets (~512 MB RAM); with `M = 2048`, ~1M buckets (~128 MB RAM).
   - Bucket descriptors and watermarks are persisted under `'b'` and `'m'` prefixes in the **same Pebble DB**, eliminating two-phase `KV_CP` vs. `MPT_Durable_Size` recovery.

### 1.2 Atomic Forensic Freeze via Pebble `IndexedBatch`

On each incremental Output Log leaf `i`:
1. Stage all modified `'k' || canonicalKey` records into a Pebble `IndexedBatch` (not yet applied to the DB).
2. For each touched bucket `B_p`, run a single sequential `stagedBatch.NewIter` scan over `B_p`'s byte range (seeing staged writes overlaid on committed SSTables) and fold `mptLeafHash`es via stack-based `treehash` to obtain `B_p`'s candidate subtree hash.
3. Recompute `candidateMPTRoot` up the in-memory top-of-tree and compare against `outLeaf.MPTRoot`:
   - **Mismatch**: Discard `stagedBatch` and halt immediately. The on-disk Pebble DB remains atomically frozen at leaf `i - 1` with zero rollback logic.
   - **Match**: Stage updated bucket descriptors and watermarks into the same `stagedBatch` and apply atomically (deferring `fsync` during multi-leaf catch-up with periodic durability checkpoints).

### 1.3 Genesis Backfill (Two-Phase Streaming)

When leaf `0` spans a large range (`> CoarseCheckpointInterval`, e.g. 73M SumDB entries):
1. **Phase 1 (Ingest)**: Stream all Input Log entries into Pebble (`'k' || canonicalKey -> compactRange + mptLeafHash`) with **zero MPT work** during ingestion.
2. **Phase 2 (Adaptive Parallel `treehash`)**: Partition `'k'` into balanced bit-prefix shards via Pebble's `EstimateDiskUsage` and `splitBit`, then scan shards concurrently across up to 16 workers over a single Pebble snapshot—computing `mpt_root` via stack-based `treehash` while constructing the adaptive top-of-tree bucket descriptors in the same pass.

### 1.4 Running Input Log Compact Range (Pruned-Log Ready)

Instead of fetching per-bundle hash tiles (`tile/0/*..tile/7/*`) and issuing a remote `ConsistencyProof` for every Output Log leaf:
- When starting at `from == 0`, the auditor initializes an empty running RFC 6962 compact range over Input Log leaf hashes.
- When starting at `from > 0` (including pruned logs with `from >= minimum_index`), the auditor seeds the compact range **once** from unpruned upper hash tiles (`CompactRangeAt`, ≤ 8 tile fetches, guaranteed available by `c2sp.org/tlog-tiles` pruning rules).
- During streaming, the auditor fetches **entry bundles only** (`SetSkipTileAuth(true)`) and increments the local compact range per leaf.
- Before any streamed leaves are trusted, committed to Pebble, or allowed to trigger a permanent halt, the auditor cryptographically authenticates the running compact range root at the end of each slab (Phase 1 backfill), prefetch window (small-step catch-up), or direct leaf range against the signed Input Log checkpoint via `VerifyConsistency` (cached upper tiles with automatic eviction and retry on transient tile corruption).
- Once the local compact range root is proven consistent with the signed Input Log checkpoint, any mismatch with `outLeaf.InputRoot` proves operator forgery (permanent forensic halt), while transit corruption before authentication returns a retryable error without mutating Pebble. Deterministic WASM errors under bundle-only streaming are similarly confirmed with full tile inclusion authentication before halting.

---

## 2. The Continuous Audit Loop

| Step | Phase | Operations | Verification & Persistence Rules |
| :--- | :--- | :--- | :--- |
| **1** | **Poll Output & Input Checkpoints** | Fetches `<output-log-url>/checkpoint` and a signed Input Log `/checkpoint` (`latest_input_size`, `latest_input_root`). | Verifies both checkpoints against expected origins and policies, and verifies Output Log Merkle consistency against the previously audited checkpoint. |
| **2** | **Stream Output Entries** | Streams new Output Log entry bundles in bounded windows (`16,384` leaves) from `<output-log-url>/tile/entries/...`. | Authenticates bundles against the verified Output Log checkpoint root per `tlog-tiles`, parses each 6-line `c2sp.org/tlog-vindex-state@v1` entry, and asserts monotonic `input_size`, immutable `input-origin`, and immutable `from`. |
| **3** | **Stream, Map & Recompute `mpt_root`** | Streams Input Log entry bundles covering `[prev_size, input_size)` (with authenticated small-step prefetch windows), updates the running Input Log compact range, maps entries via WASM `MapFn`, stages updated `'k' || canonicalKey` records, and rehashes touched top-of-tree buckets via `treehash`. | Authenticates streamed compact range roots against signed `latestInCP` via `VerifyConsistency` before trusting or persisting any keys, verifies `workingCR.root() == outLeaf.InputRoot`, validates canonical keys (`1..1024` bytes in `0x21..0x7E`), deduplicates keys per `entry_idx`, and computes candidate `mpt_root`. |
| **4** | **Assert Root Equality** | Compares candidate `mpt_root` against `outLeaf.MPTRoot`. | **Match**: Atomically commits staged keys, bucket descriptors, Input Log compact range, and watermarks to Pebble.<br>**Mismatch**: Discards staged batch, halts immediately, freezes Pebble on disk, sets mismatch metric, and reports `503` on `/readyz`. |

### 2.1 Root Mismatch Alerting & Operational Probes
- `/healthz`: Remains **`200 OK`** while the process is alive so orchestrators do not restart a halted auditor and disturb frozen disk state.
- `/readyz`: Returns **`503 Service Unavailable`** with structured JSON diagnostics (`output_index`, `input_size`, `local_root`, `committed_root`).

---

## 3. Benchmarks

Measured end-to-end against live VIndexes and local full-log clones (with `--oneshot`, cold DB):

| Log / VIndex | Input Leaves | Output Leaves | Wall Time | Peak RSS | Final Disk | Total Written | Notes |
|---|---:|---:|---:|---:|---:|---:|---|
| **DigiCert Test CA 1** (remote HTTPS, `mtc-v8.wasm`) | 109 | 23 | **1.28s** | 152 MB | 36 MB | — | 0.25s `VerifyOnce` |
| **mtcs.dev Test CA 2** (remote HTTPS, `mtc-v8.wasm`) | ~195k | 39,285 | **13.37s** | 675 MB | 228 MB | 65 MB | >1,100× faster than `torchwood/mpt` auditor (~4.2h) |
| **Go SumDB** (local clone, `sumdb.wasm`, 16w) | 73.06M | 1,512 | **7m 03s** | — | **377 MB** | **2.3 GB** | Phase 2 `treehash`: 3.5s (15,878 buckets); 9.3× less write than old auditor (21.5 GB) |
| **Sycamore 2026h1** (local Static-CT, `ct.wasm`, `--db_cache_size_mb=2048`) | **926.06M** | 1 (genesis) | **2h 50m 58s** | **40.96 GiB** | **79 GB** | **1.69 TiB** | Phase 1: 2h 04m 34s (123.9k certs/s avg, 229k/s peak); Phase 2 `treehash`: 46m 16s (5.11M buckets) |
| *Reference: `vindexd` on Sycamore 2026h1 (optimized)* | *926.06M* | — | *~6h* | *~200 GiB* | — | — | Serving index (`torchwood/mpt` + full chunks) |
| *Reference: `vindexd` on Sycamore 2026h1 (baseline)* | *926.06M* | — | *98h 47m* | *68.8 GiB* | *334 GB* | *11.1 TB* | 4.2× larger disk, 6× more bytes written |

> **Memory sizing note (Pebble + CGO):** On Linux with CGO enabled, Pebble's `internal/manual` off-heap block allocator calls glibc `calloc`/`free` across worker threads; glibc's per-thread malloc arenas can hold 2–4× the configured `--db_cache_size_mb` in RSS (outside Go's `GOMEMLIMIT`). For tight RAM budgets on high-core hosts, build with `CGO_ENABLED=0` (so Pebble's cache uses Go's allocator under `GOMEMLIMIT`, noting that `vindex-auditor` uses pure-Go Snappy rather than CGO Zstd) or set `MALLOC_ARENA_MAX=2`.

---

## 4. Verification Gate

```bash
go test -race ./vindex/internal/ingest/... ./vindex/internal/auditor/... ./vindex/cmd/vindex-auditor/... ./vindex/internal/e2e/...
```
