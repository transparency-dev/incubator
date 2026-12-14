# MapFn Skip & Failure Diagnostics

A VIndex mapping function (`MapFn`) must be total and deterministic: it cannot return an error for a bad field, and emitting an invalid canonical key (`len == 0`, `len > 1024`, or any byte outside printable ASCII `0x21..0x7E`) halts indexing immediately. When a `MapFn` drops an unparseable entry or skips an unindexable key to avoid halting, operators have no visibility into what was skipped or why. As raised in [transparency-dev/incubator#209](https://github.com/transparency-dev/incubator/issues/209), operators and plugin authors still need diagnostics to detect malicious log entries crafted to evade monitoring, catch `MapFn` bugs during staging or shadow rollout, and decide whether a new Output Log or future log shard needs a revised key schema.

Because a deployed `MapFn` is fixed for the lifetime of an Output Log and must remain portable across independent auditors without custom host dependencies, this design keeps the zero-import WASI bundle ABI (`input_buffer` / `map_bundle`, see [mapfn/README.md](../mapfn/README.md)) and existing public host `MapBundle` signatures unchanged. It combines lightweight host-side observability (empty-leaf and stderr Prometheus counters plus bounded, sanitized WASI `stderr` capture), a zero-bloat additive Go SDK logging helper tagging entries with their within-bundle offset, and a documented in-index sentinel-key convention for structured, audited tracking of anomalous skips.

### Non-Goals
- **No WASM ABI Changes or Custom Host Imports**: Existing pinned `.wasm` binaries continue to run unchanged; non-Go auditors do not need to implement bespoke host imports.
- **No In-Guest Prometheus or Structured Telemetry SDK**: Exposing host metric registries across the WASM boundary adds brittle coupling and cardinality hazards from untrusted log data.
- **No Non-WASM Execution Mode in `vindexd`**: Skipping the WASM sandbox for development risks `wasip1` stdlib, slab-limit, and determinism drift; Go `MapFn` callbacks can already be instrumented directly in native `go test` harnesses.
- **No Built-In Rotating Log File Sink**: Container and host supervisors already manage log rotation; guest diagnostics flow through existing host logging with strict rate limiting.

---

## 1. Design

| Mechanism | Layer | What It Answers | ABI / Pin Impact |
| :--- | :--- | :--- | :--- |
| **`vindex_leaves_without_keys_total`** | Host ingestion pipeline | Rate of entries emitting zero keys (previously averaged away by total-key counters). | None (host only) |
| **Bounded WASI `stderr` capture + `vindex_map_stderr_bundles_total`** | Host WASM runtime & ingestion pipeline | Surfaces guest panic stack traces, validation halts, and ad-hoc diagnostic lines, with an exact Prometheus counter for non-empty bundle calls. | None (uses standard WASI `fd_write` on fd 2) |
| **`sdk.Log(msg string)`** | Go guest SDK (`vindex/mapfn/sdk`) | Prefixes guest `stderr` lines with the entry's within-bundle offset (`leaf[<offset>]:`) so host logs pinpoint exact global log indices. | None (opt-in helper; existing `.wasm` binaries unaffected) |
| **Sentinel keys (e.g. `_skip:<reason>`)** | Ecosystem `MapFn` convention ([APPLICATIONS.md](./APPLICATIONS.md)) | Structured, audited, queryable dead-letter records for anomalous skips, including partial skips on entries that still emit valid keys. | None (standard canonical keys) |

### 1.1 Host Metrics & Bounded WASI `stderr` Capture
1. **Empty-Leaf Counter**: While walking per-entry bundle results in the shared ingestion pipeline (`vindexd` and `vindex-auditor`), increment `vindex_leaves_without_keys_total` whenever an entry produces zero keys (with bounded `-v=2` leaf-index sampling), enabling direct alerting on `rate(vindex_leaves_without_keys_total[5m]) / rate(vindex_leaves_mapped_total[5m])`. (Like `vindex_leaves_mapped_total`, pipeline counters and warnings reflect executed bundle calls, including re-streams and pre-authentication auditor scans.)
2. **Deterministic Tail Ring Buffer**: Replace the host sandbox's discarded `stderr` sink with a lazily allocated, fixed-size (few-KiB) per-instance tail ring buffer so early diagnostic lines in a 256-entry bundle rotate out while a trailing Go panic header and stack trace survive intact. Oversized single writes MUST copy only the trailing capacity bytes in constant time relative to the cap, and every write MUST report full byte acceptance to the guest even after wrapping, or else hosts with different caps could return short-write errors and diverge in guest execution. Reset the buffer after initialization succeeds, at the start of every bundle call (before early validation checks), and on return to the host pool. Silent calls MUST incur zero host allocations and preserve existing public `MapBundle` signatures (exposing captured stderr via an additive runner accessor).
3. **Crash, Timeout & Validation Diagnostics**: Return context cancellation bare during both module instantiation and bundle execution (no `stderr`, not classified as a fatal WASM halt) so graceful shutdown never halts indexing. On every non-cancellation failure (initialization, trap, slab overflow, invalid memory/key, result-length mismatch, or bundle timeout), attach the full sanitized `stderr` tail, plus the global leaf range `[startIdx, endIdx)` for all bundle-level failures while preserving deadline-exceeded classification on pipeline bundle timeouts.
4. **Bundle Counter & Pollution-Safe Logging**: On any bundle call returning non-empty `stderr`, increment `vindex_map_stderr_bundles_total` (counting bundle calls rather than parsing newlines from untrusted bytes keeps the metric exact and ungameable); on normal returns, log with bundle index, `[startIdx, endIdx)`, relative `leaf[i]` base, and `unauthenticated=true` on pre-authentication auditor scans:
   - **Sanitization**: Slice the raw linearized tail to a tight warning cap before a single `strconv.QuoteToASCII` call (prepending `[truncated] ` if wrapped or sliced), so escape sequences never split and untrusted Input Log bytes cannot forge log lines or inject ANSI or Unicode bidi controls.
   - **Rate Limiting**: Share a single pipeline-wide token bucket across workers and repeated polls (checked only on non-empty `stderr`, without holding the lock across quoting or logging), skipping formatting while suppressed and reporting suppressed counts on the next warning while Prometheus records every affected bundle.
5. **Local CLI Visibility (`vindex-wasm test`)**: Because `vindex-wasm test` replicates `--input` across a full bundle (default 256 entries) to verify determinism, run a single-entry deduplication call whenever a multi-entry run produces `stderr`, assert its output matches the cloned bundle result (catching cross-call statefulness), and attach full-bundle `stderr` on determinism mismatches. Print sanitized `stderr` to CLI stderr in plain mode, and expose optional `stderr` and `stderr_truncated` fields in `--format=json` output.

### 1.2 Additive Go Guest SDK Helper (`vindex/mapfn/sdk`)
Inside `EmitMapFunc(leaf []byte, emit func(key []byte))`, a plugin does not know its position within a 256-entry bundle. Because each WASM instance runs entries sequentially, the Go SDK tracks the active offset internally (without exposing an offset getter that plugins could accidentally fold into emitted keys) and exposes an opt-in helper without changing `EmitMapFunc`, the slab ABI, or existing pinned `.wasm` binaries:

```go
// Log writes a single diagnostic line prefixed with the current within-bundle
// entry offset ("leaf[<offset>]: <msg>\n") to WASI stderr.
func Log(msg string)
```

- **Zero-Bloat Build Targets & Safe Framing**: On `wasip1`, `Log` writes directly via `//go:wasmimport wasi_snapshot_preview1 fd_write` (fd 2) using static scratch and iovec storage (GC-safe, TinyGo-compatible, and zero `os`/`fmt`/`syscall` imports that would otherwise inject extra WASI filesystem imports and add ~100 to 200 KB to plugins). On `wasm && !wasip1` (`wasm32-unknown-unknown` / `js/wasm`), `Log` compiles to a no-op; on native (`!wasm`) targets, it writes to `os.Stderr`. Across all targets, reserve space for the prefix and `\n`, truncate oversized messages with `...`, and replace embedded `\r`/`\n` with spaces (trimming trailing newlines) so single-line framing never panics or breaks.
- **Per-Bundle FFI Cap & Zero-Init Lifecycle**: Store `offset + 1` atomically (zero value `0` means outside bundle execution, avoiding an SDK `init()` function) and reset to `0` via `defer` when bundle execution returns. Omit `leaf[<offset>]: ` uniformly whenever `offset == 0` across all targets (preventing underflow during plugin `init()` and keeping direct native unit tests clean). Enforce a small per-bundle `Log` call cap reset once at the start of each bundle call and active only while `offset > 0` (emitting one cap-reached notice before short-circuiting without calling `fd_write`), blocking open-admission FFI/CPU DoS without racing parallel native `go test -race` tests or suppressing Go runtime panics.
- **Exact Global Index**: Combining the host log's global `startIdx` (already adjusted for mid-bundle slicing) with `leaf[<offset>]` yields the exact global Input Log entry (`startIdx + offset`). Direct `os.Stderr` writes and non-Go guests still work without the offset prefix.

### 1.3 In-Index Sentinel Keys Pattern (Documented Convention)
For structured, per-reason tracking of **unexpected or anomalous** skips (including partial skips on entries that still emit valid keys), `MapFn` plugins can emit a disjoint canonical sentinel key such as `_skip:parse`, `_skip:key_len`, `_skip:chars`, or `_skip:cap`:
- **Queryable Verifiable Dead-Letter Records**: Poll `GET /keys?key=_skip:key_len` to detect changes via `value_root`; when it changes, fetch the first page of `GET /values?key=_skip:key_len&before=<input_size>` to obtain both the exact total count (`preceding + len(entries)`) and the newest offending `entry_idx` values for dereferencing. (Because `/values` serves whole chunks, avoid high-frequency polling of `/values` on dense sentinel keys.) Independent auditors verify the identical skip set automatically, with O(1) MPT leaf overhead.
- **Mandatory Plugin Guardrails**:
  1. **Anomalous Skips Only**: Never emit sentinel keys for expected high-volume non-indexable fields (CT org Common Names, SumDB pseudo-versions, MTC null entries).
  2. **Namespace & Prefix Policy**: Keep the prefix strictly disjoint from real keys (for example, `_skip:` cannot collide with trailing-dot reversed DNS or 64-char hex). Note that `--prefix_policy=reversed-dns` rejects `/keys?prefix=_skip:`; exact `/keys?key=_skip:<reason>` lookups still succeed.
  3. **Public Visibility & Auditor Determinism**: Sentinel keys are public on `/keys` and `/values` and frozen into `mpt_root` forever. Keep the taxonomy coarse and define deterministic failure precedence if clean-room native auditors are expected, or else differing parser rejection stages will diverge on `mpt_root`.
  4. **Bundle Slab Ceiling**: To emit `_skip:cap` instead of halting on the shared 4 MiB output slab (~16 KiB/entry worst-case budget across 256 entries), enforce a per-entry key/byte budget inside `MapFn` before calling `emit`.

---

## 2. Alternatives Considered

| Alternative | Why Ruled Out | Chosen Design |
| :--- | :--- | :--- |
| **Per-entry `StatusTable` in output slab (`#209` Option C)** | Requires a versioned `map_bundle_v2` ABI, dual host code paths, SDK callback changes, and spec churn ahead of `C2SP#405`, while still encoding only one opaque integer per entry (misses per-key partial skips and requires a cardinality cap). | Zero-ABI-change host counters + bounded `stderr` + sentinel keys for structured per-reason tracking. |
| **Custom host import `report(code, ptr, len)` (`#209` Option D)** | First non-WASI host import, breaking zero-import hermeticity and failing instantiation on hosts or independent auditors that do not provide it; pays an FFI transition per event and creates untrusted-label cardinality risk. | Standard WASI `stderr` (`fd_write`) with bounded capture and no custom host imports. |
| **Pure-Go non-WASM dev mode in `vindexd`** | Creates dev/prod divergence (hides `wasip1` stdlib quirks, slab caps, and accidental host I/O) and risks shipping an unportable non-WASM deployment. Go `MapFn` callbacks can already be instrumented directly in native `go test` harnesses. | Keep `vindexd` WASM-only; surface `stderr` in `vindex-wasm test` for fast local iteration. |
| **Exported `sdk.LeafOffset()` getter** | Exposes bundle-slice-dependent offsets (which vary under `from % 256 != 0` or partial tail tiles) directly to guest code, risking accidental non-deterministic key emission. | Keep offset internal to `vindex/mapfn/sdk` and expose only `sdk.Log`. |
| **Dedicated rotating log file sink for guest `stderr`** | Duplicates container/host log rotation, adds CLI flags, and introduces local disk-fill failure modes on small hosts. | Emit sanitized, rate-limited warnings to standard host logging alongside an unthrottled Prometheus bundle counter. |

---

## 3. Verification Gate

```bash
go test -race ./vindex/mapfn/... ./vindex/internal/wasmhost/... ./vindex/internal/ingest/... ./vindex/cmd/vindex-wasm/... &&
GOOS=wasip1 GOARCH=wasm go build ./vindex/mapfn/... &&
GOOS=js GOARCH=wasm go build ./vindex/mapfn/sdk
```
