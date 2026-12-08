---
description: Verifiable key and prefix index for transparency logs
---

> [!WARNING]
> This is the editor's copy of this specification.
> For a stable rendered reference, use [c2sp.org/tlog-vindex](https://c2sp.org/tlog-vindex).

# Transparency Log Verifiable Index

This document specifies a verifiable key and prefix lookup index over a transparency log, exposing an HTTP query API alongside a [tiled transparency log][tlog-tiles] of index state commitments.

## Conventions used in this document

The hashing algorithm used throughout is SHA-256, as defined in [FIPS 180-4][], producing a 32-byte digest.

The base64 encoding used throughout is the standard Base 64 encoding specified in [RFC 4648][], Section 4, with `=` padding. Encoders MUST generate canonical base64 according to RFC 4648, Section 3.5, and decoders MUST reject non-canonical encodings.

`U+` followed by four hexadecimal characters denotes a Unicode codepoint, to be encoded in UTF-8. `0x` followed by two hexadecimal characters denotes a byte value in the 0-255 range. `||` denotes concatenation. All text formats in this document consist of lines terminated by a newline character (U+000A) and MUST NOT contain carriage return characters (U+000D).

Unless stated otherwise, integer indices, counts, and tree sizes in this document are unsigned 64-bit integers (`0 <= x < 2^64`). `[start, end)`, where `start <= end`, denotes the half-open interval containing integers `x` such that `start <= x < end`.

A non-negative integer encoded as an ASCII decimal is a string containing the base-10 representation of the integer with no extra leading zeros. Zero is encoded as `0`, not the empty string.

`uint64_be(x)` denotes the 8-byte big-endian encoding of an unsigned 64-bit integer `x`. `uvarint(x)` denotes the unsigned 64-bit Little-Endian Base 128 (LEB128) variable-length integer encoding of `x`: a value in `0..127` encodes as a single byte, and multi-byte encodings MUST use the minimal number of bytes (with no trailing zero continuation bytes) and MUST NOT exceed 10 bytes.

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in [BCP 14][] [RFC 2119][] [RFC 8174][] when, and only when, they appear in all capitals, as shown here.

[FIPS 180-4]: https://csrc.nist.gov/pubs/fips/180-4/final
[RFC 4648]: https://www.rfc-editor.org/rfc/rfc4648.html
[BCP 14]: https://www.rfc-editor.org/info/bcp14
[RFC 2119]: https://www.rfc-editor.org/rfc/rfc2119.html
[RFC 8174]: https://www.rfc-editor.org/rfc/rfc8174.html

## Introduction

A verifiable index allows clients to look up which entries in an existing append-only transparency log (the _input log_) match a given search key or key prefix, without downloading the entire input log or trusting the index operator.

The index operator applies a deterministic _mapping function_ to each entry in the input log to extract zero or more _canonical keys_. For each key, the index maintains an [RFC 6962][] Merkle tree (the key's _value log_) over the ascending sequence of input log _entry indices_ at which that key appeared. A 32-byte count-bound commitment to each non-empty value log (each a _value log root_, `value_root`) is stored in a path-compressed binary Merkle Patricia Trie (_MPT_).

Rather than signing standalone map checkpoints, the index operator publishes each _index state commitment_ (`c2sp.org/tlog-vindex-state@v1`). This binds the input log origin (`input-origin`), the indexed entry range `[from, input_size)`, the input log root hash (`input-root`), and the resulting 32-byte MPT root hash (`mpt-root`) as an entry in a [tiled transparency log][tlog-tiles] (the _output log_) witnessed according to [c2sp.org/tlog-witness][tlog-witness]. Lookup clients verify query responses offline against witnessed output log checkpoints, while monitors and auditors can deterministically replay the input log to verify every state commitment in the output log.

## Parameters

A verifiable index is defined by:

- an _input log_, parameterized by its [checkpoint][] origin (`<input-log-origin>`). Auditors and clients that fetch entries from the input log additionally require the input log's checkpoint verification policy and entry retrieval mechanism (such as [c2sp.org/tlog-tiles][tlog-tiles] or [c2sp.org/static-ct-api][static-ct-api]);

- a _start index_ (`from`), the first input log entry index covered by the verifiable index (`0` when indexing from the start of the input log, or a positive integer when indexing a suffix of an existing input log);

- an _output log_, which is a [tiled transparency log][tlog-tiles] parameterized by its [checkpoint][] origin (`<output-log-origin>`), its checkpoint verification policy, and its URL prefix (`<output-log-url>`);

- an _index URL_ (`<index-url>`), the base URL serving the `/keys` and `/values` HTTP lookup endpoints defined in this document; and

- a deterministic _mapping function_ that maps an authenticated input log entry (for [RFC 6962][] and [c2sp.org/static-ct-api][static-ct-api] logs, the `MerkleTreeLeaf` preimage hashed as `SHA-256(0x00 || leaf_bytes)`, excluding unauthenticated auxiliary data such as certificate chains) to a set of canonical keys.

An operator MAY use the same base URL for both `<output-log-url>` and `<index-url>`.

## Index Structure

This section specifies the deterministic transformation from the indexed input log entry range `[from, input_size)` and a mapping function to the 32-byte MPT root hash (`mpt_root`) committed in an output log entry. Any independent verifier given the input log entries in `[from, input_size)` and the mapping function MUST arrive at the identical `mpt_root`.

### Canonical keys

A _canonical key_ is a byte string representing a normalized search subject (for example, a reversed-label domain name `com.example.mail.` or an escaped Go module path `golang.org/x/crypto`).

A canonical key MUST be between `1` and `1024` bytes in length, inclusive (`1 <= len(key) <= 1024`). Every byte in a canonical key MUST be a printable ASCII character in the range `0x21` to `0x7E` (`!` through `~`), inclusive. Canonical keys MUST NOT contain `NUL` (`0x00`), space (`0x20`), or ASCII control or whitespace characters.

A mapping function MUST be total over all valid input log entries and MUST only emit valid canonical keys (deterministically discarding or encoding any non-canonical data rather than emitting invalid keys). If the mapping function emits the same canonical key `key` multiple times for a single input log entry at entry index `entry_idx`, duplicates MUST be discarded so that `entry_idx` is recorded at most once for `key`.

### Value logs

When indexing an input log of tree size `input_size` from start index `from` (`0 <= from <= input_size`), each canonical key `key` is associated with the input log entry indices in `[from, input_size)` for which the mapping function emitted `key`.

If `key` has zero occurrences in `[from, input_size)`, it MUST NOT be present in the MPT.

If `key` has `count >= 1` occurrences in `[from, input_size)`, the matching input log entry indices `entry_idx` (`from <= entry_idx < input_size`) in strictly increasing order form an append-only [RFC 6962, Section 2.1][] Merkle tree (the key's _value log_), where each leaf commits to the 8-byte big-endian encoding of `entry_idx`:

```
value_log_leaf_hash(entry_idx)   = SHA-256(0x00 || uint64_be(entry_idx))
value_log_node_hash(left, right) = SHA-256(0x01 || left || right)
```

Let `value_mth` be the 32-byte [RFC 6962, Section 2.1][] Merkle Tree Hash of these `count` leaves. The key's 32-byte _value log root_, denoted `value_root`, binds both `count` and `value_mth` under a `0x02` domain separation byte and serves as the 32-byte value stored at `key` in the MPT:

```
value_root = value_log_root(count, value_mth)
           = SHA-256(0x02 || uint64_be(count) || value_mth)
```

### Merkle Patricia Trie

The _MPT_ is a path-compressed binary Merkle Patricia Trie mapping every canonical key `key` with one or more occurrences in `[from, input_size)` to its 32-byte value log root `value_root`.

#### Key padding and bit ordering

To ensure that no distinct key is a bit-prefix of another key, a key `key` of length `L` bytes (`1 <= L <= 1024`) is treated for bit extraction and comparison as an infinite byte stream consisting of `key`, a `0x00` terminator byte, and an infinite sequence of `0xFF` padding bytes:

```
padded(key) = key[0] || key[1] || ... || key[L-1] || 0x00 || 0xFF || 0xFF || ...
```

The bit at _bit position_ `b` of `key` (`b >= 0`, numbered from `0` at the most significant bit of `key[0]`) is:

```
bit(key, b) = (padded(key)[floor(b / 8)] >> (7 - (b mod 8))) & 1
```

Because canonical keys contain no `0x00` bytes (`0x21..0x7E`, see [Canonical keys](#canonical-keys)), the padded bitstream order `padded(x) < padded(y)` is identical to unsigned lexicographical byte order, and a canonical key `key` falls in the MPT subtree of a canonical key prefix `prefix` if and only if `prefix` is a byte prefix of `key`.

For any two distinct canonical keys `x` and `y` (`x != y`), their _split bit_ `split_bit(x, y)` is the smallest bit position `b` (`0 <= b <= 8191`) at which `bit(x, b) != bit(y, b)`. (Because canonical keys are 1 to 1024 bytes long and contain no `0x00` bytes, two distinct keys always differ at or before byte offset `1023`, i.e., bit position `8191`.)

#### Tree topology

The MPT over a set of `(key, value_root)` pairs is the unique path-compressed binary radix trie such that:

- If the set of keys is empty, the trie is the empty trie.
- If the set contains a single pair `(key, value_root)`, the trie is a single MPT leaf node.
- If the set contains two or more keys, let `b` be the minimum `split_bit(x, y)` across all pairs of distinct keys in the set. The root of the subtree is an inner node with split bit `b`, whose left child is the MPT over all keys in the set with `bit(key, b) = 0` and whose right child is the MPT over all keys in the set with `bit(key, b) = 1`.

Because the topology is uniquely determined by the set of present keys and their value log roots, the root hash of the MPT (`mpt_root`) is independent of the order in which keys are inserted or updated. Moreover, when keys are sorted in lexicographical order, the minimum `split_bit(x, y)` in any key range is the minimum `split_bit` between adjacent keys, allowing the root hash of the MPT (or of any prefix subtree) to be computed in a single pass over the sorted keys.

#### Node hashing

Every node in the MPT has a 32-byte hash.

The hash of the empty trie is the SHA-256 hash of the empty byte string:

```
empty_mpt_hash = SHA-256("")
```

The hash of an MPT leaf node for canonical key `key` and 32-byte value `value_root` is:

```
mpt_leaf_hash(key, value_root) = SHA-256(0x00 || uvarint(len(key)) || key || uvarint(len(value_root)) || value_root)
```

Since `value_root` is 32 bytes, `uvarint(len(value_root))` is the single byte `0x20`.

The hash of an MPT inner node with split bit `b` (`0 <= b <= 8191`), 32-byte left child hash `left`, and 32-byte right child hash `right` is:

```
mpt_inner_hash(b, left, right) = SHA-256(0x01 || uvarint(b) || left || right)
```

### Output log entries

Each entry in the output log is an _index state commitment_ over an input log entry range `[from, input_size)` consisting of exactly six newline-terminated lines:

```
c2sp.org/tlog-vindex-state@v1
input-origin <input-log-origin>
from <decimal-start-index>
input-size <decimal-input-size>
input-root <base64-input-root>
mpt-root <base64-mpt-root>
```

The first line MUST be the string `c2sp.org/tlog-vindex-state@v1`.

The second line MUST start with `input-origin` followed by a single space (U+0020) and the input log's [checkpoint][] origin string (`<input-log-origin>`, a valid UTF-8 string of `1` to `255` bytes containing no control characters `< U+0020` or `U+007F`, no leading or trailing space, and no Unicode whitespace other than internal ASCII space U+0020). This is a strict superset of [c2sp.org/tlog-checkpoint][checkpoint] and [c2sp.org/tlog-cosignature][tlog-cosignature] origins (which `<output-log-origin>` follows), additionally permitting internal ASCII spaces and `+` to support legacy input logs such as `sum.golang.org` (`go.sum database tree`). The `input-origin` value MUST remain constant across all entries in a given output log.

The third line MUST start with `from` followed by a single space (U+0020) and the starting input log entry index (inclusive), encoded as an ASCII decimal. The start index MUST be less than or equal to `input-size` (`0 <= from <= input_size`) and MUST remain constant across all entries in a given output log (typically `0` when indexing from the start of the input log).

The fourth line MUST start with `input-size` followed by a single space (U+0020) and the tree size (`input_size`) of the indexed input log [checkpoint][], encoded as an ASCII decimal. Across consecutive entries in a given output log, `input-size` MUST be monotonically non-decreasing (`prev_input_size <= input_size`).

The fifth line MUST start with `input-root` followed by a single space (U+0020) and the base64 encoding of the 32-byte Merkle Tree Hash (`input_root`) of the indexed input log [checkpoint][] at `input_size`. Any extension lines or signatures present on the input log checkpoint are omitted from `state_entry`.

The sixth line MUST start with `mpt-root` followed by a single space (U+0020) and the base64 encoding of the 32-byte MPT root hash (`mpt_root`) derived from the input log entries in `[from, input_size)`.

Decoders MUST reject a `c2sp.org/tlog-vindex-state@v1` entry if it contains fewer or more than six lines, or any trailing data after the sixth newline (U+000A).

The output log entry (`state_entry`) is hashed into the output log's Merkle tree according to [RFC 6962, Section 2.1][] (`SHA-256(0x00 || state_entry)`). Index operators SHOULD retain the signed input log [checkpoint][] corresponding to each published output log entry so they can demonstrate input log equivocation out-of-band if an auditor observes a conflicting input log root at `input_size`.

Example output log entry:

```
c2sp.org/tlog-vindex-state@v1
input-origin example.com/inputlog
from 0
input-size 98765
input-root lxDZaupAJAxWNRnEK4esZKdB8d/Lq+JZGw+GBWCUK58=
mpt-root UFxpN2pP0tW3wQ5xlaluI6r0iIjoc08s2nFK+nnL1uE=
```

## HTTP Interface

A verifiable index exposes two HTTP GET lookup endpoints under `<index-url>`, alongside the output log's [tiled transparency log][tlog-tiles] endpoints under `<output-log-url>`. All successful (`200 OK`) lookup responses MUST have `Content-Type: text/plain; charset=utf-8`. Servers MAY compress responses (for example, using `gzip`) via standard HTTP `Accept-Encoding` content negotiation, and clients SHOULD support `gzip` response compression.

The endpoints defined in this section MUST NOT serve redirect (`3xx`) responses. Servers MUST respond with a "400 Bad Request" HTTP status code if a query string contains duplicate or unknown parameters, literal `+` characters (clients MUST percent-encode `+` as `%2B`), or malformed percent-encoding. If a server has not yet published its first output log checkpoint, or receives a `values` request with `before` greater than the `input-size` of its latest published output log state commitment, it MUST respond with a "503 Service Unavailable" HTTP status code.

`<index-url>/keys` is mutable (returning the latest output log state commitment), so its HTTP headers SHOULD prevent caching beyond a few seconds. Once a server has indexed input log entries at least up to `before`, `<index-url>/values?key=<key>&before=<before>` is deterministic for a fixed server page-boundary policy, so its caching headers MAY be long-lived. Clients querying `/keys` within its short cache TTL receive the same `input-size`, allowing hot-key initial `/values?key=<key>&before=<input-size>` requests to coalesce at a CDN while continuation pages (`before = prev_first_entry_idx`) align across snapshots and cache indefinitely.

### keys

Exact key lookups and key prefix lookups in the MPT are served at

    GET <index-url>/keys?key=<key>
    GET <index-url>/keys?prefix=<key-prefix>

A request MUST specify either the `key` query parameter or the `prefix` query parameter, and MUST NOT specify both:

- `key` specifies an exact key lookup: the server proves whether `<key>` exists in the MPT and, if present, returns its `<key> <base64-value-root>` pair.
- `prefix` specifies a key prefix lookup: the server proves and returns all `(key, value_root)` pairs in the MPT whose key has `<key-prefix>` as a byte prefix.

The `<key>` or `<key-prefix>` parameter value MUST be percent-encoded per [RFC 3986][]. Clients MUST percent-encode `%` and query delimiters (`&`, `=`, `+`, `#`, `?`, `;`), and SHOULD percent-encode any other byte outside the RFC 3986 `unreserved` set (`ALPHA`, `DIGIT`, `-`, `.`, `_`, `~`). The unescaped value MUST be a valid canonical key (`1` to `1024` bytes in `0x21..0x7E`, see [Canonical keys](#canonical-keys)). If neither or both of `key` and `prefix` are present, or if the unescaped value is not a valid canonical key, the server MUST respond with a "400 Bad Request" HTTP status code.

On a `prefix` query, a server MAY enforce an application-specific prefix policy (for example, rejecting bare TLD queries such as `com.` or `uk.co.` that do not contain a registrable domain). If `<key-prefix>` violates the server's prefix policy, the server MUST respond with a "400 Bad Request" HTTP status code. A server SHOULD enforce a maximum matched key count on `prefix` queries; if the number of keys in the MPT starting with `<key-prefix>` exceeds the server's limit, the server MUST abort the scan and respond with a "413 Content Too Large" HTTP status code.

```
c2sp.org/tlog-vindex-keys@v1
proof <base64-mpt-proof>
<canonical-key-1> <base64-value-root-1>
<canonical-key-2> <base64-value-root-2>

<output-log-tlog-proof>
```

The first line MUST be the string `c2sp.org/tlog-vindex-keys@v1`.

The second line MUST start with the string `proof`. If the binary MPT proof (see [Binary MPT proofs](#binary-mpt-proofs)) is non-empty, `proof` is followed by a single space (U+0020) and the base64 encoding of the proof. If the binary MPT proof is empty (`0` bytes), the second line MUST be the bare string `proof` with no trailing space. An empty proof occurs when the MPT is empty, when proving an included key in a single-leaf MPT, or when proving a prefix whose non-empty matched keys form the entire MPT.

The next zero or more non-empty lines are the matched keys and their value log roots, each formatted as `<canonical-key>`, a space (U+0020), and the base64 encoding of the 32-byte `value_root`:

- For a `key=<key>` query, there MUST be either zero matched key lines (when `<key>` is not in the MPT) or one matched key line whose `<canonical-key>` equals `<key>` (when `<key>` is in the MPT).
- For a `prefix=<key-prefix>` query, there are zero or more matched key lines sorted in strictly increasing lexicographical key order, each having `<key-prefix>` as a byte prefix.

After the matched key lines and an empty line, an output log inclusion proof (`<output-log-tlog-proof>`) is included verbatim according to [c2sp.org/tlog-proof][tlog-proof] (`c2sp.org/tlog-proof@v1`), authenticating the index state commitment that the MPT lookup was evaluated against:

- `extra` MUST be the base64-encoded `c2sp.org/tlog-vindex-state@v1` entry (`state_entry`, see [Output log entries](#output-log-entries)).
- `index` MUST be `output_size - 1` (one less than the tree size of the proof's output log checkpoint), proving that `state_entry` is the latest entry in that checkpoint.

Example response body:

```
c2sp.org/tlog-vindex-keys@v1
proof FQUrvVQc2/IXY3yZ4vmGm5Wdxo9B17djMlHbR6i5fTjP
golang.org/x/crypto obw28IrVp+Sx1FhKBsu5p2Lv2JwyXAFseatVCHqtUsE=

c2sp.org/tlog-proof@v1
extra YzJzcC5vcmcvdGxvZy12aW5kZXgtc3RhdGVAdjEKaW5wdXQtb3JpZ2luIGV4YW1wbGUuY29tL2lucHV0bG9nCmZyb20gMAppbnB1dC1zaXplIDk4NzY1CmlucHV0LXJvb3QgbHhEWmF1cEFKQXhXTlJuRUs0ZXNaS2RCOGQvTHErSlpHdytHQldDVUs1OD0KbXB0LXJvb3QgVUZ4cE4ycFAwdFczd1E1eGxhbHVJNnIwaUlqb2MwOHMybkZLK25uTDF1RT0K
index 12
RZP8gEWXTBy4gCcH9XPPkVhodGgAsHm+Z5ob/4sbqfM=
JiuhJcYDxEsAsEN7LCirEe1u+Gwt0JHruBBQo0BqdNs=

example.com/outputlog
13
jR10gZzRRHNJbpwE1qNYfgk7jAv2Ta+5Ud8SpKcWZ6w=

— example.com/outputlog opLqBQsREYCgu6xQkYQwJr9fo45a62DN9EdmHXnZdXNqlcVGlCum2Wks+49/V6267UEjw6QUXTS5Rovnzv++qbSzm9Q=
— witness.example/w1 CMp+6LWBU0anHGH5aNDTJkH/gj79sG+T6+iP2ThYN5krrDJbR1HDnucjL39QsZTSvVjyQLrdk3DXDqI5G2HgLatVs0pWh6Up69HVOw==
```

#### Binary MPT proofs

In a non-empty MPT, looking up any target `<key>` or `<key-prefix>` walks from the root down the split bits `b` of the target until it ends at an MPT leaf `(path_key, path_val)`. A binary MPT proof authenticates that terminal leaf (or, for a non-empty prefix match, the root of the prefix subtree) against `mpt_root`.

A _path step_ in a binary MPT proof is encoded as:

```
step = uvarint(b) || sib_hash
```

where `b` (`0 <= b <= 8191`) is the inner node's split bit position and `sib_hash` is the 32-byte sibling node hash at that split. Across any sequence of `k >= 0` path steps `step_1 || step_2 || ... || step_k` walking from a leaf or prefix subtree up to the MPT root (empty when `k = 0`), the split bit positions MUST be strictly decreasing (`b_1 > b_2 > ... > b_k >= 0`). Decoders MUST reject a binary MPT proof if any `uvarint` is malformed or exceeds 10 bytes, if a length-prefixed byte slice or 32-byte `sib_hash` extends past the end of the proof, or if any unconsumed trailing bytes remain after parsing all path steps.

- **Single-key match (`key=<key>` with 1 matched key line)**: The lookup ended at `path_key = <key>` and `path_val = value_root`. Because `<key>` and `value_root` are already present on the matched key line, the binary proof omits them and encodes only the `k >= 0` path steps from that leaf to the MPT root:

  ```
  step_1 || step_2 || ... || step_k
  ```

- **Prefix match (`prefix=<key-prefix>` with `n >= 1` matched key lines)**: The matched key lines reconstruct the prefix subtree root hash, and the binary proof encodes only the `k >= 0` path steps strictly above the prefix subtree root:

  ```
  step_1 || step_2 || ... || step_k   (where b_1 < 8 * len(prefix))
  ```

- **No match (`0` matched key lines for either `key=<key>` or `prefix=<key-prefix>`)**: If `mpt_root` equals `empty_mpt_hash`, the proof is `0` bytes (`proof` with no argument). Otherwise, because no matched key lines are present in the response, the binary proof encodes the terminal leaf `(path_key, path_val)` (a canonical key `path_key` and 32-byte `path_val`) reached when walking the MPT for the target `<key>` or `<key-prefix>` (padded as a key), followed by its `k >= 0` path steps to the MPT root:

  ```
  uvarint(len(path_key)) || path_key || uvarint(len(path_val)) || path_val || step_1 || ... || step_k
  ```

### values

Value log entries (input log entry indices) for a key are served at

    GET <index-url>/values?key=<key>&before=<before>

`<key>` is a required query parameter containing the canonical key (see [Canonical keys](#canonical-keys)), percent-encoded per [RFC 3986][]. Clients MUST percent-encode `%` and query delimiters (`&`, `=`, `+`, `#`, `?`, `;`), and SHOULD percent-encode any other byte outside the RFC 3986 `unreserved` set (`ALPHA`, `DIGIT`, `-`, `.`, `_`, `~`).

`before` is a required query parameter giving the exclusive upper bound on input log entry indices, encoded as a positive ASCII decimal integer (`1 <= before < 2^64`). On the initial page for a key discovered via `keys`, the client MUST set `before` to the input log tree size (`input-size`) from the `c2sp.org/tlog-vindex-state@v1` payload of the `keys` response, pinning the query to the exact snapshot committed by `value_root`. On continuation pages, the client MUST set `before` to the first (smallest) input log entry index returned on the preceding page.

The server MAY align page boundaries with precomputed storage chunks, provided at least one entry index is returned whenever matching occurrences in `[from, before)` exist.

If `<key>` is missing or is not a valid canonical key, or if `before` is missing or is not a positive ASCII decimal integer (`1 <= before < 2^64`), the server MUST respond with a "400 Bad Request" HTTP status code. Once the `input-size` of the server's latest published output log state commitment is at least `before`, if `<key>` has zero occurrences in `[from, before)`, the server MUST respond with a "404 Not Found" HTTP status code (unless the server responds with "410 Gone" for a pruned range as described below).

In the absence of an ecosystem retention policy, a server MUST NOT prune historical value log entries. Where an ecosystem permits pruning to a horizon `P` (`from <= P <= current_input_size`, where `current_input_size` is the `input-size` of the server's latest published output log state commitment), the server MUST still serve `200 OK` for all `before >= P` whenever `<key>` has one or more occurrences in `[from, before)` (retaining at least each key's highest occurrence `< P` so clients can verify a gapless boundary across `P`), MAY respond with a "410 Gone" HTTP status code for `from < before < P`, and MUST continue returning `404 Not Found` for valid `1 <= before <= from`. Clients that only require occurrences at or above a retention horizon `H >= P` can stop backward pagination once a verified entry index is strictly less than `H` without issuing requests with `before < P`.

```
c2sp.org/tlog-vindex-values@v1
preceding <preceding-count>
<base64-compact-range-hash-1>
<base64-compact-range-hash-2>

<decimal-entry-index-1>
<decimal-entry-index-2>
```

The first line MUST be the string `c2sp.org/tlog-vindex-values@v1`.

The second line MUST start with the string `preceding` followed by a space (U+0020) and the count of older occurrences of `<key>` in the value log that precede `<decimal-entry-index-1>`, encoded as an ASCII decimal (`preceding >= 0`).

The next zero or more non-empty lines are the base64-encoded 32-byte _compact range hashes_ of the `preceding` older leaves of the value log: one hash for each `1` bit in the binary representation of `preceding` (zero lines when `preceding = 0`), giving the [RFC 6962][] Merkle Tree Hashes of the complete binary subtrees of size `2^i` that partition the first `preceding` leaves of the value log, ordered from largest subtree (most significant `1` bit) to smallest subtree (least significant `1` bit).

After the compact range lines and an empty line, one or more non-empty lines give the matching input log entry indices in `[from, before)` in strictly increasing numerical order, each encoded as an ASCII decimal. The returned entry indices MUST form a non-empty contiguous suffix of `<key>`'s occurrences in `[from, before)` ending at the largest occurrence strictly less than `before`. When `preceding > 0`, the first (smallest) returned entry index serves as the `before` cursor for the next backward page.

Example response body:

```
c2sp.org/tlog-vindex-values@v1
preceding 3
7BDsxsNsNzaI3Yk8ckaiz6mxWIUS7449VfEKMo3bwSE=
PXEufxzVxESpCkzsKp7fkkM138tI1fUC1cSzEnEJ+uo=

5120
94102
```

## Verifying a Lookup

A client MUST NOT trust any lookup response until all verification steps below succeed. Non-`200` HTTP responses are unauthenticated error signals and MUST NOT be treated as cryptographic proof of absence or truncation.

### Verifying the state commitment

To authenticate the state commitment in a `keys` response:

1. Split the response body on the first empty line (`\n\n`) into the `c2sp.org/tlog-vindex-keys@v1` block and the trailing `c2sp.org/tlog-proof@v1` block.

2. Extract the base64-encoded `extra` field from the `c2sp.org/tlog-proof@v1` block, decode `state_entry`, and compute the output log leaf hash `SHA-256(0x00 || state_entry)`.

3. Verify the `c2sp.org/tlog-proof@v1` block against that leaf hash, `<output-log-origin>`, and the client's output log checkpoint verification policy according to [c2sp.org/tlog-proof][tlog-proof]. Let `output_size` be the verified output log checkpoint tree size. Check that `output_size >= 1` and that the proven entry `index` equals `output_size - 1`.

4. Parse `state_entry` as a `c2sp.org/tlog-vindex-state@v1` record (see [Output log entries](#output-log-entries)) to obtain `input_origin`, `from`, `input_size`, `input_root`, and `mpt_root`. Check that `input_origin` equals the client's configured `<input-log-origin>` and that `0 <= from <= input_size`. Because a lookup response only attests to input log entries in `[from, input_size)`, callers that require coverage back to a specific entry index MUST check that `from` does not exceed that bound.

   Checking that `index` equals `output_size - 1` proves that `state_entry` is the latest entry in that output log checkpoint, not that the checkpoint is recent or that `input_size` reflects the current tip of the input log. Callers requiring up-to-date coverage SHOULD enforce freshness according to their policy: checking witness cosignature timestamps on the output log checkpoint against a staleness budget to prevent replay of old `/keys` responses (operators can keep timestamps fresh on quiet input logs by re-cosigning an unchanged output log checkpoint under [c2sp.org/tlog-witness][tlog-witness]), enforcing monotonic `output_size` and `input_size` across polls in stateful monitors to prevent rollback, and/or comparing `input_size` against an independently fetched input log [checkpoint][] to detect a stalled or lagging indexer.

   If the client subsequently fetches matched entries from the input log, it MUST authenticate those entries against `(input_size, input_root)` according to the input log's specification. The client SHOULD also verify that `(input_size, input_root)` is Merkle-consistent with a signed input log [checkpoint][] verified under the input log's policy; clients that skip this check rely on independent auditors to detect a forged `input-root` and will accept forged entries if an attacker also controls or intercepts input log entry retrieval.

### Verifying an MPT path

Given a starting node or subtree hash `node_hash`, a lookup target `target` (`<key>` or `<key-prefix>`), a path key `path_key`, and proof path steps `steps`:

1. Read each path step `uvarint(b) || sib_hash` from `steps` in order (rejecting the proof if any `uvarint` is malformed or exceeds 10 bytes, or if fewer than 32 bytes remain for `sib_hash`). Check that `0 <= b <= 8191`, that the split bit positions `b` are strictly decreasing across steps (`b_1 > b_2 > ... > b_k >= 0`), and that `bit(target, b) = bit(path_key, b)`.
2. At each step, update `node_hash = mpt_inner_hash(b, node_hash, sib_hash)` if `bit(target, b) = 0` or `mpt_inner_hash(b, sib_hash, node_hash)` if `bit(target, b) = 1`.
3. Check that `node_hash` equals `mpt_root`.

### Verifying a keys response

To verify an exact key lookup (`GET <index-url>/keys?key=<key>`, with `target = <key>`) or a prefix lookup (`GET <index-url>/keys?prefix=<key-prefix>`, with `target = <key-prefix>`):

1. Check that `target` is a valid canonical key (see [Canonical keys](#canonical-keys)), verify the state commitment (see [Verifying the state commitment](#verifying-the-state-commitment)) to obtain the authenticated `mpt_root`, `from`, and `input_size`, and parse the `c2sp.org/tlog-vindex-keys@v1` header, the `proof` line, and the matched key lines.

2. If there are zero matched key lines (no match in the MPT):
   - If `mpt_root` equals `empty_mpt_hash`, check that the proof is empty (`0` bytes).
   - Otherwise, read `path_key` and `path_val` from the start of the proof (`uvarint(len(path_key)) || path_key || uvarint(len(path_val)) || path_val`). Check that `path_key` is a valid canonical key (see [Canonical keys](#canonical-keys)) and that `len(path_val) = 32`. For an exact key lookup, check that `path_key != target`; for a prefix lookup, check that `target` is not a byte prefix of `path_key`. Verify the remaining proof bytes `steps` using [Verifying an MPT path](#verifying-an-mpt-path) with `node_hash = mpt_leaf_hash(path_key, path_val)`, `target`, and `path_key`.

3. If there are one or more matched key lines:
   - For an exact key lookup, check that there is exactly one matched key line `(key, value_root)` with `key = target`, and verify the proof using [Verifying an MPT path](#verifying-an-mpt-path) with `node_hash = mpt_leaf_hash(key, value_root)` and `path_key = target`.
   - For a prefix lookup, check that every matched key is a valid canonical key with `target` as a byte prefix, and that the matched keys are in strictly increasing lexicographical byte order. Check that the first path step in the proof (if non-empty) has split bit `b_1 < 8 * len(target)`. Compute the MPT root hash `node_hash` over the matched `(key, value_root)` pairs (see [Merkle Patricia Trie](#merkle-patricia-trie)), and verify the proof using [Verifying an MPT path](#verifying-an-mpt-path) with `node_hash` and `path_key = target`.

4. For each verified `(key, value_root)` of interest, proceed to [Verifying value log entries](#verifying-value-log-entries) with start index `from` and initial cursor `before = input_size`.

### Verifying value log entries

Given a canonical key `key`, an expected 32-byte value log root `value_root`, the start index `from`, and cursor `before` (initialized to `input_size` from the `keys` response):

1. Fetch `GET <index-url>/values?key=<key>&before=<before>`. If the server responds with `404 Not Found` for a key proven present in the MPT or for a continuation page with `preceding > 0`, the client MUST treat the response as a verification failure. A `410 Gone` response indicates that the requested range has been pruned below the server's retention horizon `P`; clients enforcing a retention horizon `H >= P` MUST treat `410 Gone` for `before >= H` as an error rather than benign end-of-history.

2. Check that the first line is `c2sp.org/tlog-vindex-values@v1`, parse `preceding` from the second line, and decode the remaining lines before the empty line as 32-byte compact range hashes (checking that the number of hashes equals the number of `1` bits in the binary representation of `preceding`).

3. Parse the one or more decimal input log entry indices after the empty line. Check that they are in strictly increasing order inside `[from, before)`, and that `preceding <= first_entry_idx - from` (where `first_entry_idx` is the first returned entry index). Because `first_entry_idx + len(entries) <= before < 2^64`, the total leaf count `count = preceding + len(entries)` cannot overflow an unsigned 64-bit integer.

4. Compute the [RFC 6962, Section 2.1][] Merkle Tree Hash `value_mth` of the value log from the compact range hashes (covering the `preceding` older leaves) followed by `value_log_leaf_hash(entry_idx)` for each returned `entry_idx` in order, then check that `value_log_root(count, value_mth)` equals `value_root` (where `count = preceding + len(entries)`).

   To compute `value_mth` directly from the compact range list (initially of leaf count `c = preceding`): for each returned `entry_idx` in order, start with `h = value_log_leaf_hash(entry_idx)`, pop the rightmost hash `left` from the list and set `h = value_log_node_hash(left, h)` for each trailing `1` bit of `c`, append `h` to the list, and increment `c` by `1`. Once all returned entry indices have been appended, fold the remaining hashes in the list from right to left using `value_log_node_hash(left, right)` to obtain `value_mth`, and check `SHA-256(0x02 || uint64_be(c) || value_mth) == value_root`.

5. If `preceding = 0`, the client has retrieved and verified all occurrences of `key` in `[from, input_size)`. If `preceding > 0` and the client wishes to fetch older pages, fold the compact range hashes from right to left using `value_log_node_hash(left, right)` to obtain `prev_mth`, compute the expected count-bound commitment `value_root = value_log_root(preceding, prev_mth)` for the `preceding` older leaves, set `before = first_entry_idx`, and repeat from step 1.

## Auditing the Index

Because every state transition of a verifiable index is committed to the output log ([c2sp.org/tlog-tiles][tlog-tiles]), any third party can audit the index operator without trusting the `keys` or `values` HTTP endpoints:

1. Fetch and verify the output log [checkpoint][] at `<output-log-url>/checkpoint` against `<output-log-origin>` and the auditor's output log checkpoint verification policy, verifying Merkle consistency with previously audited output log checkpoints. Fetch new output log entry bundles from `<output-log-url>/tile/entries/...` and authenticate them against the output log checkpoint root hash according to [c2sp.org/tlog-tiles][tlog-tiles].

2. Fetch and verify a signed input log [checkpoint][] against the auditor's input log verification policy to obtain an authenticated input log tree size `latest_input_size` and root hash `latest_input_root` (re-fetching as needed when auditing newer output log entries). Initialize the auditor's local MPT to the empty trie and set `prev_size` to the index's configured `from` parameter.

3. For each output log entry in sequential order:
   - Parse the `c2sp.org/tlog-vindex-state@v1` payload to obtain `input_origin`, `from`, `input_size`, `input_root`, and `mpt_root`. Check that `input_origin` matches `<input-log-origin>`, `from` matches the index's configured start index, and `prev_size <= input_size <= latest_input_size`.
   - Verify that `(input_size, input_root)` is Merkle-consistent with `(latest_input_size, latest_input_root)` (checking `input_root = SHA-256("")` when `input_size = 0`, and `input_root = latest_input_root` when `input_size = latest_input_size`).
   - Fetch the input log entries in `[prev_size, input_size)` and authenticate them against `input_root` (or `latest_input_root`) according to the input log's specification. For each input log entry at `entry_idx` in sequential order, execute the mapping function over the authenticated leaf bytes to obtain the deduplicated set of canonical keys, check that each emitted key is a valid canonical key (see [Canonical keys](#canonical-keys)), append `value_log_leaf_hash(entry_idx)` to the key's value log, and update `(key, value_root)` in the local MPT.
   - Check that the local MPT root hash equals `mpt_root`, and set `prev_size = input_size`. Any mismatch proves that the index operator published an invalid state commitment to the output log.

## Design Rationale

### Unsigned input log state in output log entries

Output log entries commit to `input-origin`, `input-size`, and `input-root` directly rather than embedding a signed input log [checkpoint][]. Embedding input log signatures and checkpoint extension lines inside `state_entry` would freeze a single set of input log witness cosignatures at publish time (preventing clients with different witness policies from verifying the entry), couple `/keys` lookup clients to input log signature formats (such as [c2sp.org/static-ct-api][static-ct-api] ECDSA notes), and allow optional checkpoint extension lines to cause two indexers at the same `input_size` to produce different `state_entry` bytes. Instead, auditors verify Merkle consistency of `(input_size, input_root)` against signed input log checkpoints; any unsubstantiated `input-root` conflict at `input_size` is attributed to the index operator unless the operator produces the retained signed input log checkpoint proving input log equivocation.

### Out-of-band mapping function semantics

Rather than embedding a mapping function identifier or executable digest inside `c2sp.org/tlog-vindex-state@v1`, an index's fixed parameters (`input-origin`, `from`, and its deterministic mapping function) are bound out-of-band to `<output-log-origin>` (matching how [c2sp.org/tlog-cosignature][tlog-cosignature] binds statement semantics to a cosigner name). Lookup clients cannot evaluate an opaque mapping digest at query time, and independent auditors in different languages verify against prose mapping specifications rather than executing shared bytecode.

### Canonical key syntax

Restricting canonical keys to `1..1024` printable ASCII bytes (`0x21..0x7E`, excluding `NUL` and whitespace) keeps `/keys` responses unambiguous space-delimited `text/plain` lines free of control-character, whitespace, and bidirectional-text footguns, guarantees that unsigned lexicographical byte order matches padded MPT bit order for single-pass sorted subtree hashing, and aligns with `filippo.io/torchwood/mpt`'s 1024-byte key limit. Mapping functions indexing arbitrary UTF-8 or binary inputs (such as URIs or digests) can apply an injective encoding such as hex, base64, or percent-encoding (escaping `%` as `%25`).

### MPT wire compatibility

The `0x00 || 0xFF || 0xFF...` key padding and `uvarint(len(value_root))` (`0x20`) leaf framing are retained intentionally for direct hash and wire compatibility with `filippo.io/torchwood/mpt`, even though canonical keys contain no `0x00` bytes and `value_root` is fixed at 32 bytes. The MPT specification is kept inline in this document until a second C2SP specification requires extracting it into a standalone document.

### Unpaginated prefix proofs

Verifying a non-empty prefix proof requires reconstructing the Merkle hash of the matched MPT subtree from all `(key, value_root)` pairs under `<key-prefix>`. Because the subtree hash cannot be verified from a partial subset of keys without introducing interior subtree proofs, `keys?prefix=<key-prefix>` returns the complete matched key set in a single response. Servers bound response sizes by enforcing domain or prefix policies (`400 Bad Request`) and maximum matched-key limits (`413 Content Too Large`). Nothing in the MPT hash or leaf format precludes adding paginated range or interior-subtree lookup endpoints in a future extension without changing `mpt_root`.

### Two-sided prefix verification

When verifying a non-empty prefix proof, the MPT path verification step only checks that every ancestor split bit strictly above `8 * len(prefix)` follows the bits of `prefix`. On its own, that check would not prevent a server from omitting an ancestor step and returning the keys of a larger ancestor subtree that contains `prefix` alongside keys outside `prefix`. Checking that every returned key has `prefix` as a byte prefix ensures that all returned keys lie within the `prefix` subtree, while the MPT path check ensures that no keys within the `prefix` subtree were omitted.

### Backward pagination of value log entries

A single canonical key may appear millions of times in the input log, whereas most lookup clients only need the most recent occurrences. Representing each key's occurrences as an append-only [RFC 6962][] value log and paginating backward from `before` allows the server to summarize all `preceding` older occurrences using the compact range hashes of the `preceding` older leaves. The client verifies the newest page directly against `value_root` and, if it wishes to inspect older pages, folds those same compact range hashes and binds `preceding` to obtain the exact expected `value_root` for the next backward page, requiring no Merkle consistency proofs and no additional round-trips.

### Count-bound value log roots

A bare [RFC 6962][] Merkle Tree Hash does not uniquely commit to the leaf count when verifying partial ranges against unexpanded compact range hashes: two different `preceding` values sharing the same popcount and right-spine merge shape (for example, `1` and `2^20` before a single trailing leaf) fold to the identical Merkle Tree Hash. Wrapping `(count, value_mth)` in `SHA-256(0x02 || uint64_be(count) || value_mth)` binds the exact leaf count into `mpt_root`, preventing `/values` `preceding` count spoofing and allowing `mpt_root` to directly authenticate compact-range snapshots without an external signature. Hashing `(count, value_mth)` down to 32 bytes rather than storing a 40-byte `(count, value_mth)` pair directly in the MPT avoids adding 8 bytes per key to MPT storage and non-membership proofs while keeping `/keys` responses compact; stateful monitors only require `value_root` equality to skip unchanged keys.

### Pruning

Because advancing `from` in-place would rewrite every active key's value log and `value_root`, `from` remains immutable for the lifetime of an output log. Instead, when an input log prunes below a retention horizon `P`, an index can bound storage without rotating `<output-log-origin>`, signing keys, or witness configurations: historical value log chunks older than each key's highest occurrence `< P` can be folded into compact range hashes (returning `410 Gone` for `from < before < P`, distinct from `404 Not Found` which indicates a verification failure on an MPT-included key or promised continuation page), and historical output log entries can be pruned under [c2sp.org/tlog-tiles][tlog-tiles]. Because `value_root` binds each key's leaf count, `mpt_root` can directly authenticate a compact-range base-state snapshot at an output log entry's `input_size` (at or above `P`) for late-joining auditors; the base-state snapshot format will be specified in a follow-up once pruned deployments exercise it.

## Acknowledgements

The MPT structure and binary proof encoding are based on the Merkle Patricia Trie design in `filippo.io/torchwood/mpt`.

[RFC 3986]: https://www.rfc-editor.org/rfc/rfc3986.html
[RFC 6962]: https://www.rfc-editor.org/rfc/rfc6962.html
[RFC 6962, Section 2.1]: https://www.rfc-editor.org/rfc/rfc6962.html#section-2.1
[checkpoint]: https://c2sp.org/tlog-checkpoint@v1.1.0
[static-ct-api]: https://c2sp.org/static-ct-api@v1.1.0
[tlog-cosignature]: https://c2sp.org/tlog-cosignature@v1.1.0
[tlog-proof]: https://c2sp.org/tlog-proof
[tlog-tiles]: https://c2sp.org/tlog-tiles@v1.0.0
[tlog-witness]: https://c2sp.org/tlog-witness@v1.1.0
