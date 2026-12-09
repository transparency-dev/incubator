# Proposal: Canonical Key Pre-Image Table in KV Storage

**Status:** Deferred (documented for future reconsideration; not currently scheduled for implementation)

This proposal describes an optional, write-once pre-image table in VIndex's embedded KV store that maps each 32-byte key digest back to its un-hashed canonical key byte string. Recording each distinct key once on first insertion restores the ability to rebuild the Merkle Patricia Trie (MPT) locally from KV storage alone, with zero Input Log network fetches and zero WebAssembly mapping execution, without modifying the hot value-log chunk layout or read-serving path.

### Non-Goals
- **No Full Cold Rebuild After KV Loss**: Losing KV storage while an Output Log survives still requires replaying the Input Log through the mapping function from `from` up to `Output_CP.InputSize`. This proposal decouples MPT durability from KV durability, not KV durability from the Output Log.
- **No Lexical Prefix Queries in KV Storage**: Lexical prefix discovery and proof generation remain exclusively in the MPT; the pre-image table is hash-ordered and intended strictly for sequential scans and offline tooling.
- **No Changes to Existing Chunk Format or Read Serving**: Existing value-log chunks and `/values` lookup pagination remain untouched.

---

## 1. Background

Early VIndex designs keyed both the KV store and the authenticated map by `SHA-256(key)`. Because both layers shared the same 32-byte keyspace, a lost or stale map could be reconstructed directly by scanning the KV store and recomputing each key's `value_root`, with no need to re-fetch or re-map Input Log entries.

When VIndex moved the MPT to index un-hashed variable-length canonical keys (`1..1024` bytes in `0x21..0x7E`) to enable native two-sided prefix proofs, the KV store retained fixed-width `SHA-256(key)` chunk keys for uniform LSM layout and prefix Bloom filtering (see [Hybrid Keying](../ARCHITECTURE.md#33-stage-3-value-log-storage--hybrid-keying)). That split quietly removed KV-only MPT reconstruction: Pebble still holds every key's complete occurrence history and compact range hashes, so every `value_root` is derivable locally, but Pebble no longer stores the canonical key byte string needed to insert leaves back into the MPT.

Under the current single-disk shared-failure-domain model, losing this property did not matter: the MPT persists alongside KV storage, and small unclean-crash deltas replay quickly from the local entry-bundle cache. However, restoring local KV-to-MPT reconstruction would be handy for three concrete use cases if they become priorities:

1. **Breaking On-Disk MPT Format Migrations**: Upstream MPT layout changes (such as `torchwood/mpt` format version bumps) can be handled by discarding the old MPT directory and linearly regenerating the new trie from local KV storage, avoiding dual-version MPT readers or multi-hour Input Log replays.
2. **Ephemeral or Zonal MPT Storage**: Operators who want to place the MPT on faster or cheaper zonal SSD or ephemeral local NVMe while keeping KV storage and the Output Log on durable regional storage can recover a wiped MPT locally with zero Input Log egress and zero WebAssembly CPU.
3. **Offline KV Inspection & Diagnostics**: Operational tooling can inspect key distributions, cardinality skew, and per-key storage overhead directly against a KV database snapshot without opening the MPT.

---

## 2. Proposed Design

### 2.1 On-Disk Key Layout

The pre-image table occupies a disjoint 1-byte key prefix (`'k'`) alongside existing `'c'` value-log chunks (see [Inverted Chunk Storage Engine](../../internal/kvstore/README.md)):

| Key Prefix | Key Layout | Value Layout | Purpose |
| :--- | :--- | :--- | :--- |
| `'c'` (existing) | `'c'` (1 B) + `SHA-256(key)` (32 B) + `^BigEndian(chunkNum)` (8 B) | `Preceding` (8 B) + `CompactRange` (32 B * popcount) + `RelativeIndices` (2 B * N) | Newest-first per-key value-log chunks served on `/values`. |
| `'k'` (proposed) | `'k'` (1 B) + `SHA-256(key)` (32 B) | Raw canonical key bytes (`1..1024` bytes in `0x21..0x7E`) | One-time hash-to-pre-image lookup for linear MPT rebuilds and offline inspection. |

Key storage properties:
- **Hot-Path Isolation at L1+**: Because `'k' > 'c'`, pre-image records occupy a disjoint LSM key range once compacted past L0, adding zero payload bloat or steady-state block-cache pressure to `/values` chunk reads. Memtable flushes into L0 briefly co-locate `'c'` and `'k'` keys from the same batch until L0-to-L1 compaction separates them.
- **LSM Write Amplification**: Although `'k'` records are logically write-once, newly discovered keys arrive on every sync cycle with uniformly distributed `SHA-256(key)` digests spanning the entire `'k'` range. Expect standard leveled LSM compaction write amplification (roughly 10x-30x across levels as new distinct keys accumulate), plus per-key 10-bit Bloom filter bits across SSTable levels unless `'k'` filters are tuned separately.

### 2.2 Write Path, Atomicity & Legacy Databases

1. **Zero Extra Reads & Write-Once Ingestion**: On cache miss during batch indexing, the KV writer already performs a Bloom-filtered prefix seek on `'c' + SHA-256(key)` to locate the key's active chunk. A miss proves the key has never been persisted before; the writer stages `'k' + SHA-256(key) -> canonical_key` only on that miss path (preserving write-once semantics across multi-slab staged batch overlays and discarding staged `'k'` writes cleanly on batch abort). Subsequent appearances of an existing key perform zero pre-image reads and zero pre-image writes. Parallel workers emit `'c'` and `'k'` writes in separate ascending passes so batch insertion stays strictly ordered per prefix.
2. **Atomic Persistence**: The initial `'k'` record and the key's first `'c'` chunk are committed in the same atomic write batch. A crash can never leave a durable `'c'` chunk missing its corresponding `'k'` pre-image (or vice versa), preventing silent key omission during a future MPT rebuild.
3. **Legacy Database & Downgrade Safety**: Existing KV databases created before `'k'` support lack historical pre-images, and Pebble persists the comparer name atomically inside its initial manifest on database creation (failing closed if any binary opens the database with a different comparer). Bind the bumped `v2` comparer name strictly to **brand-new database creation** when pre-images are enabled: the `v2` comparer itself acts as the single atomic coverage indicator (eliminating any separate metadata marker and its post-creation crash window, including on empty-range bootstraps at `Target_CP.Size == from`). Pre-existing `v1`-comparer databases always open with the `v1` comparer in legacy mode and **never** acquire `'k'`-enabled rebuild capability, even if they currently contain zero `'c'` keys (preventing a `v1` database from later being silently written without `'k'` after a binary downgrade). If `'k'` is opt-in via CLI flag, bind enabled mode to `v2` and disabled mode to `v1` on fresh databases so accidental flag-off restarts fail closed just like binary downgrades. On legacy `v1` databases, recovery refuses KV-only MPT rebuilds (small unclean-crash deltas continue using local bundle replay where cached bundles remain; a wiped MPT on a legacy database still requires full cold re-ingestion).

### 2.3 Linear KV-to-MPT Rebuild Sequence

**Recovery Dispatch Rule**: Startup checks for a persisted rebuild-in-progress marker or an explicit operator force-rebuild flag *before* opening `--mpt_dir` (so interrupted wipes and forced migrations over corrupt or old-format MPT files bypass the partial-file guard safely without weakening it on normal startups). Otherwise, startup opens `--mpt_dir` and retains fast incremental local bundle replay when `0 < MPT_Durable_Size < target_size` and cached bundles cover `[max(MPT_Durable_Size, from), target_size)` within a bounded lag window. Startup selects full KV-to-MPT rebuild (on `v2`-comparer databases) when the rebuild-in-progress marker or force-rebuild flag is set, when the MPT is empty or wiped (`MPT_Durable_Size == 0`), when the MPT is inexact at `target_size`, when cached bundles are missing for the lag delta, or when lag exceeds the point where a local KV scan is cheaper than bundle replay.

Because both `'k'` and `'c'` are ordered ascending by `SHA-256(key)`, rebuilding the MPT at any target `input_size` (`Output_CP.InputSize` when `Output_CP.Size > 0`, or `KV_CP.Size` during Genesis Backfill when `Output_CP.Size == 0`) reduces to a single sequential two-iterator merge join:

1. **Empty Short-Circuit**: If `target_size == 0`, initialize an empty MPT at version `0`, skip the KV scan (avoiding underflow on `(target_size - 1) / 65536`), and proceed directly to Step 5 finalization (asserting the empty MPT root against the latest Output Log commitment when `Output_CP.Size > 0`).
2. **Wipe-in-Place & Un-Versioned Builds**: Close and release any existing MPT mapping first (keeping host memory and disk usage at 1x rather than doubling off-heap trie RAM and on-disk storage), synchronously persist a rebuild-in-progress marker in KV metadata before unlinking, remove the MPT files inside `--mpt_dir` in place (avoiding cross-device or mountpoint directory-rename failures on dedicated NVMe volumes), and rebuild directly with **no intermediate MPT version snapshots** (keeping persisted MPT version at `0` / inexact throughout, even as underlying trie compaction flushes patch frames). Unlike Genesis Backfill, which commits chronological Input Log prefixes, a KV merge join visits keys in `SHA-256(key)` order; stamping any intermediate version `> 0` as exact would corrupt crash recovery (and during Genesis Backfill, where no Output Log `mpt-root` oracle exists, could silently publish an incomplete `mpt-root` in Output Log Entry 0). Any crash during unlinking, file creation, or scanning leaves the rebuild-in-progress marker set so the next startup deterministically finishes wiping `--mpt_dir` and rebuilds cleanly. (Offline CLI rebuild tools may write to a separate empty output directory instead.)
3. **Consistent Snapshot & Strict 1-to-1 Bijection Merge Join**: Under startup recovery's exclusive database lifecycle (or via an explicit KV read-snapshot handle for offline tools), open two sequential iterators over `'k'` and `'c'`. Advance them in strict lockstep over distinct `key_hash` values: any malformed key length (`'k'` != `33 B` or `'c'` != `41 B`), any `'c'` key hash missing from `'k'` (including trailing `'c'` keys after `'k'` ends), any `'k'` key with zero `'c'` chunks, or any `'k'` value failing `SHA-256(canonical_key) == key_hash` or canonical-key validation MUST abort immediately with a fatal storage-integrity error.
4. **Point-in-Time `value_root` Fold**: For each matched `(key_hash, canonical_key)`, locate the newest `'c'` chunk satisfying `chunkNum <= (target_size - 1) / 65536` (using the database's configured chunk window, and prefix-skipping afterward to bypass remaining sealed chunks of hot keys without decompressing their data blocks). If no chunk satisfies that bound, skip the key (uncommitted crash tail when `KV_CP.Size > Output_CP.InputSize`). Otherwise, clone that chunk's `Preceding` count and `CompactRange`, fold all in-window offsets `< target_size`, and check emptiness **only after folding**: skip the key if and only if `Preceding + matched_in_window == 0` (preserving keys whose boundary chunk has `Preceding > 0` and zero in-window offsets `< target_size`), then derive the count-bound `value_root` (`SHA-256(0x02 || uint64_be(count) || value_mth)`).
5. **Bounded Staging Heap & Verify-Before-Persist**: Apply `(canonical_key, value_root)` entries into the MPT in bounded batches to cap transient Go heap allocation (note that the resident off-heap MPT memory footprint still scales with total distinct keys), keeping HTTP lookup endpoints at `503 Service Unavailable` throughout. Once both iterators finish cleanly, compute the candidate `mpt-root` via an un-versioned snapshot (leaving persisted version `0` / inexact on disk):
   - **Normal Serving (`Output_CP.Size > 0`)**: Assert that the candidate `mpt-root` equals the latest witnessed Output Log state commitment **before** writing the final versioned snapshot and `fsync` at `target_size` (halting fatally on any mismatch without stamping a corrupt trie as exact), clear the rebuild-in-progress marker, and activate `Serving_CP`.
   - **Genesis Backfill (`Output_CP.Size == 0`)**: Execute the final versioned snapshot and `fsync` at `target_size`, clear the rebuild-in-progress marker, keep HTTP lookup endpoints at `503 Service Unavailable`, and resume forward backfill from `max(KV_CP.Size, from)` toward `Target_CP.Size`.

### 2.4 Storage Overhead Estimates

Each distinct `'k'` entry incurs an incompressible floor of roughly `37-40 B` (`32 B` random `SHA-256(key)` + `1.25 B` 10-bit Bloom filter across LSM levels + `~4-7 B` SSTable framing/index) before adding `len(canonical_key)`. Because `'k'` entries are hash-shuffled inside 4 KiB Snappy blocks, adjacent keys cannot share lexical prefixes:

| Workload | Distinct Keys | Avg Canonical Key Size | Raw Overhead | Estimated Snappy-Compressed Disk Overhead |
| :--- | :--- | :--- | :--- | :--- |
| **Sigstore Identity (1-year shard, cleartext OIDC/URI per [APPLICATIONS.md](../APPLICATIONS.md#34-sigstore-rekor))** | ~22M | ~50-100 B | ~2.0-3.2 GB | ~1.6-2.8 GB |
| **Sigstore Identity (1-year shard, composite hex-digest schema)** | ~22M | ~129-194 B | ~3.8-5.2 GB | ~3.5-5.0 GB (random hex is largely incompressible under Snappy) |
| **Certificate Transparency (~1B entries)** | ~200-300M | ~25-30 B (reversed domains) | ~14-23 GB | ~11-19 GB (`~54-64 B/key`) |

These steady-state disk totals come alongside leveled LSM compaction write amplification (~10x-30x across levels during ingestion of new distinct keys).

---

## 3. Alternatives Considered

### 3.1 Embedding Canonical Keys Inside `'c'` Chunk Values
- **Proposed**: Storing `canonical_key` inside every `'c'` chunk record (or only inside a key's initial chunk where `Preceding == 0`).
- **Rejection**: Storing it in every chunk repeats up to 1,024-byte keys across every sealed chunk of hot keys and inflates `/values` reads and block cache usage. Storing it only in the `Preceding == 0` chunk still rewrites the key on every append until that first chunk seals, breaks the delimitless binary chunk format, and forces MPT rebuild scans to walk backward past all newer chunks (since chunks are ordered newest-first) just to recover the key name.
- **Chosen Design**: Keep `'c'` chunk records delimitless and isolated from pre-image storage.

### 3.2 Keying `'c'` Chunks Directly by Variable-Length Canonical Keys
- **Proposed**: Replacing `SHA-256(key)` in `'c'` keys with raw canonical keys (`'c' || canonicalKey || 0x00 || ^BigEndian(chunkNum)`, using `0x00` as delimiter since canonical keys are printable ASCII `0x21..0x7E`, and splitting the fixed 8-byte chunk suffix for prefix Bloom filters).
- **Trade-Off Analysis & Prior Art**: [Independent Log Auditor](../../internal/auditor/README.md#11-unified-raw-key-pebble-store--adaptive-bit-prefix-top-of-tree-mpt) (`vindex-auditor`) proved this raw-key Pebble layout at 926M CT scale: sorting batch keys and slicing evenly across workers avoids prefix skew (`123.9k` entries/s sustained), Pebble SSTable prefix compression shares adjacent hot-key prefixes and compresses reversed-DNS and Go module paths smaller than 32-byte `SHA-256` hashes, and lexical key order matches exact MPT bit-prefix order straight from Pebble (eliminating both `'k'` write amplification and a two-iterator merge join). However, adopting raw keys in `vindexd`'s `'c'` keyspace requires a breaking on-disk format and comparer migration for existing databases, and still pays higher SSTable restart-point and index-block overhead on long-key workloads (up to 1,024 B keys).
- **Chosen Design (If Reconsidered)**: Keep the separate `'k'` table documented as the low-risk additive option, but **re-evaluate direct lexical `'c'` keying alongside `'k'`** if a breaking KV format bump is acceptable when local MPT rebuilds become a priority, as direct lexical keying can strictly dominate `'k'` on disk footprint and write amplification.

---

## 4. Reconsideration & Verification Gate

Bring this proposal back out of storage and reconsider it whenever one of the three operational triggers in [Section 1](#1-background) becomes a concrete priority (also evaluating [Section 3.2](#32-keying-c-chunks-directly-by-variable-length-canonical-keys) if a breaking KV format bump is acceptable).

If implemented, verification must pass:

```bash
go test -race ./vindex/internal/kvstore/... ./vindex/internal/mpt/... ./vindex/internal/coordinator/...
```

Alongside benchmarks confirming negligible regression on bulk ingest throughput and `/values` read latency, plus recovery tests covering: wiped-MPT reconstruction with zero Input Log fetches (for `Output_CP.Size > 0`, Genesis Backfill `Output_CP.Size == 0`, and suffix indices `from > 0`), fatal aborts on injected `'c'`/`'k'` bijection mismatches, legacy `v1` database refusal, and fail-closed rejection on binary downgrade or opt-in flag flip.

---

## 5. Design Log

- **Round 1 Review (`Foundations & Codebase Reviewer`):**
  - `fix(rebuild)`: Replaced intermediate MPT checkpoints during hash-ordered rebuilds with clean staging / un-snapped writes and a single final snapshot + fsync at `target_size` (preventing crash corruption and silent Genesis Entry 0 forgery), and clarified that batching caps transient Go heap rather than off-heap MPT RAM.
  - `fix(integrity)`: Specified a strict 1-to-1 `'k'`/`'c'` bijection merge join with `SHA-256(canonical_key)` verification, fixed the boundary-chunk emptiness check (`Preceding + matched_in_window == 0`), short-circuited `target_size == 0`, and split finalization explicitly between `Output_CP.Size > 0` and Genesis Backfill (`Output_CP.Size == 0`).
  - `fix(compat)`: Tightened legacy DB coverage marker creation (empty DB with zero `'c'` keys), added comparer/format version bump for binary-downgrade safety, and clarified legacy bundle-replay fallback scope.
  - `fix(sizing)`: Recomputed §2.4 overhead against the `~37-40 B/key` incompressible floor and Snappy 4 KiB hash-shuffled compression, reconciled Sigstore key shapes with `APPLICATIONS.md`, and documented leveled LSM write amplification for `'k'`.
  - `docs(alternatives)`: Grounded §3.2 in `vindex-auditor`'s proven raw-key Pebble layout and flagged direct lexical `'c'` keying as a serious rival if a breaking KV format change is acceptable; removed duplicated triggers and Type A key-layout leak.
  - **Verification Gate:** Docs-only proposal; verified all relative Markdown links, heading anchors, zero LaTeX, zero prose em-dashes, and zero internal Go symbol leaks.
- **Round 2 Review (`Reliability & Pragmatism Reviewer`):**
  - `fix(compat)`: Bound the bumped `v2` comparer strictly to brand-new DB creation (never upgrading `v1` DBs even with zero `'c'` keys, and binding opt-in flag modes to `v1`/`v2` so flag-off restarts fail closed).
  - `fix(rebuild)`: Replaced POSIX staging directory swap with wipe-in-place inside `--mpt_dir` (1x off-heap RAM/disk and safe on dedicated NVMe mountpoints), reordered `Output_CP`'s `mpt-root` assertion ahead of the final versioned snapshot and `fsync`, and clarified underlying trie compaction flushes vs. version snapshots.
  - `fix(recovery)`: Added an explicit dispatch rule preserving `< 500ms` local bundle replay for bounded crash deltas while routing wiped/inexact/uncached states to KV-to-MPT rebuild; clamped Genesis Backfill resumption to `max(KV_CP.Size, from)`, added explicit key-length checks (`33 B`/`41 B`) and overflow-safe chunk bounds (`chunkNum <= (target_size - 1) / 65536`), and expanded verification gate cases.
  - **Verification Gate:** Docs-only proposal; verified formatting, links, anchors, and symbol hygiene across all three modified docs.
- **Round 3 Review (`Pragmatism & Convergence Reviewer`):**
  - `refactor(compat)`: Dropped the redundant separate coverage marker in favor of Pebble's atomic manifest-persisted `v2` comparer name, closing the post-creation crash window.
  - `fix(rebuild)`: Added a synced rebuild-in-progress marker in KV metadata (checked alongside any force-rebuild flag before eagerly opening `--mpt_dir` and cleared after final `fsync`) so interrupted wipes and forced migrations over corrupt or old-format MPT files recover cleanly without weakening normal partial-file guards; clarified `target_size == 0` still runs Step 5 verification.
  - **Verification Gate:** Docs-only proposal; verified formatting, links, anchors, and symbol hygiene across all three modified docs.
