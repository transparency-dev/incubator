# MTC MapFn Examples (`mtc/v8`, `mtc/v0`)

This directory contains VIndex WASM MapFn plugins for **Merkle Tree Certificates (MTC)** logs across two wire-format generations:

| Subdirectory | Spec / Target | Wire Format | Checkpoint Verification | Test Coverage |
|---|---|---|---|---|
| **`v8`** (`mtc-v8.wasm`) | `draft-ietf-plants-merkle-tree-certs-08` (compatible with `-07`/`-08`+) & `c2sp.org/mtc-tlog@v0.1.0` | `extensions<0..2^16-1>` + 2-byte `type` (`0x0001`) + DER contents octets of `TBSCertificateLogEntry` (no outer `0x30` `SEQUENCE`, includes `subjectPublicKeyAlgorithm`) | Standard C2SP ML-DSA-44 vkey via `--input_log_pubkey` + explicit `--input_log_origin` (see note below) | Unit + WASM host tests + live E2E indexing & `vindex-client` verification against CQRP `TrustAsia Test CA 3` (`DRAFT07`) |
| **`v0`** (`mtc-v0.wasm`) | Legacy Cloudflare bootstrap prototype (`bootstrap-mtca-shard3`, pre-`draft-davidben-10`) | 2-byte `type` (`0x0001`) + full DER `SEQUENCE` `TBSCertificateLogEntry` (no `extensions` prefix, no `subjectPublicKeyAlgorithm`) | Legacy `mtc+<name>+<cosignerID>+<logID>+<ed25519_base64_pubkey>` via `--input_log_pubkey` | Unit, WASM host, and E2E auditor tests against authentic golden leaves from `bootstrap-mtca-shard3` |

## Indexing & Reversed-Label Canonical Keys

Both MapFns apply identical domain extraction and canonicalization:
1. Extract all DNS names from the **Subject Common Name (CN)** and **Subject Alternative Name (SAN)** extension (`dNSName`).
2. Normalize domains via IDNA2008 Punycode (`idna.Lookup.ToASCII`) and ASCII lowercasing, preserving leading wildcard labels (`*.`) as a terminal wildcard label (`*`).
3. Reverse domain labels and append a mandatory trailing dot (symmetric with `client.DomainToCanonicalKey`), e.g.:
   - `deep.maps.google.co.uk` -> `uk.co.google.maps.deep.`
   - `*.google.co.uk` -> `uk.co.google.*.`
4. Emit each unique reversed-label canonical key to the host runtime via `sdk.RegisterEmit` without map-time parent domain expansion (hierarchical subdomain discovery is served natively at query time via MPT prefix queries `GET /keys?prefix=uk.co.google.`).

## Building & Testing

Compile both WASM binaries:
```bash
go generate ./vindex/mapfn/examples/mtc/...
```

Inspect and test against sample inputs:
```bash
vindex-wasm inspect --wasm=vindex/mapfn/examples/mtc/v8/mtc-v8.wasm
vindex-wasm test --wasm=vindex/mapfn/examples/mtc/v8/mtc-v8.wasm --input_file=leaf.bin
```

## Running with `vindexd`

### `v8` (`draft-ietf-plants-merkle-tree-certs-08` / `c2sp.org/mtc-tlog@v0.1.0`)

Under `c2sp.org/mtc-tlog@v0.1.0`, the CA cosigner signs checkpoints with **ML-DSA-44** (`c2sp.org/tlog-cosignature@v1.1.0`), using cosigner name `oid/1.3.6.1.4.1.<caID>`, while the issuance log origin is `oid/1.3.6.1.4.1.<caID>.0.<logNumber>`.

#### Known Public `DRAFT07`/`DRAFT08` Test Logs (Chrome CQRP)

From [`https://www.gstatic.com/mtcs/cosigners/v1/cosigners.json`](https://www.gstatic.com/mtcs/cosigners/v1/cosigners.json) (keys in [`cosigners.pem`](https://www.gstatic.com/mtcs/cosigners/v1/cosigners.pem)):

| Test CA | `--input_log_url` | `--input_log_origin` | Cosigner `base_id` | `key_sha256` (in `cosigners.pem`) |
|---|---|---|---|---|
| **TrustAsia Test CA 3** | `https://log.mtc-staging.trustasia.com/44494.3.1.3/1` | `oid/1.3.6.1.4.1.44494.3.1.3.0.1` | `44494.3.1.3` | `1ee24d5bd7f8bc65a681fdbfec5d6f0ffa4938ee6987a7b3dba2ad51c8821a9f` |
| **TrustAsia Test CA 4** | `https://log.mtc-staging.trustasia.com/44494.3.1.4/1` | `oid/1.3.6.1.4.1.44494.3.1.4.0.1` | `44494.3.1.4` | `9b936f69cb8c91672ee00be6263803cba9f3edb8d77c1f050c2f4ac9cf1d5a27` |
| **mtcs.dev Test CA 2** | `https://ca1.test.mtcs.dev/1` | `oid/1.3.6.1.4.1.11129.11.99.3.0.1` | `11129.11.99.3` | `7bbfaa42246a53c5ef3371bda4bf980258584467bf914967365c52795481030a` |
| **DigiCert Test CA 1** | `https://phase2.mtc.digicert.dev/plants/3` | `oid/1.3.6.1.4.1.52580.200109.2.1.0.3` | `52580.200109.2.1` | `076eb2033f69185f7ac2b4de9595cddfacf747c9fa6dbd20bd432c2fd55ff06e` |
| **Sectigo Test CA 1** | `https://loga.mon.mtclabs.sectigo.com/1` | `oid/1.3.6.1.4.1.6449.5.2.1.1.0.1` | `6449.5.2.1.1` | `ca34422881aff6404eb41588f6e06bcf5c2bf4e175012972e6fe224015f942e1` |

#### Converting a CQRP `cosigners.pem` Entry to a C2SP ML-DSA-44 Verifier Key

C2SP ML-DSA-44 note verifier keys have the format `oid/1.3.6.1.4.1.<base_id>+<4-byte-hex-hash>+<base64(0x06 || 1312-byte-raw-pubkey)>`, where the 4-byte key hash is `SHA256(name || "\n" || 0x06 || raw_pubkey)[:4]`. To generate a `.vkey` file from `cosigners.pem` for any CA above (e.g., TrustAsia Test CA 3):

```bash
curl -sSfL https://www.gstatic.com/mtcs/cosigners/v1/cosigners.pem -o cosigners.pem
python3 - <<'EOF' > trustasia.vkey
import base64, hashlib, re
base_id = "44494.3.1.3"
key_sha = "1ee24d5bd7f8bc65a681fdbfec5d6f0ffa4938ee6987a7b3dba2ad51c8821a9f"
name = f"oid/1.3.6.1.4.1.{base_id}"
pem = open("cosigners.pem").read()
m = re.search(rf"# {key_sha}\n-----BEGIN PUBLIC KEY-----\n(.*?)\n-----END PUBLIC KEY-----", pem, re.S)
raw_pk = base64.b64decode(m.group(1))[-1312:]
key_bytes = b"\x06" + raw_pk
kh = hashlib.sha256(name.encode() + b"\n" + key_bytes).digest()[:4].hex()
print(f"{name}+{kh}+{base64.b64encode(key_bytes).decode()}")
EOF
```

#### Running `vindexd` Against a `v8` Log

Pass the `.vkey` file to `--input_log_pubkey` and the issuance log's origin to `--input_log_origin` (witness cosignatures on the checkpoint are ignored):

```bash
vindexd \
  --input_log_url="https://log.mtc-staging.trustasia.com/44494.3.1.3/1" \
  --input_log_origin="oid/1.3.6.1.4.1.44494.3.1.3.0.1" \
  --input_log_pubkey="./trustasia.vkey" \
  --wasm_path="vindex/mapfn/examples/mtc/v8/mtc-v8.wasm" \
  --prefix_policy="reversed-dns" \
  --output_log_dir="/data/vindex/outputlog" \
  --output_log_signer_key="/path/to/output_log_signer.sec" \
  --db_path="/data/vindex/pebble" \
  --mpt_dir="/data/vindex/mpt" \
  --listen_addr=":8080"
```

> **Note on `--input_log_policy`:** C2SP `tlog-policy` (`formats/policy.TLogPolicy.Verify`) currently requires the signing log key's name to equal the checkpoint origin, so `--input_log_policy` cannot yet be used for `mtc-tlog@v0.1.0` logs where the CA cosigner name (`oid/1.3.6.1.4.1.<caID>`) differs from the log origin (`oid/1.3.6.1.4.1.<caID>.0.<logNumber>`). Use `--input_log_pubkey` + `--input_log_origin` (or `--insecure_skip_verify` for local test logs) instead.
>
> **Sizing tip:** Default `vindexd` tuning targets ~8 GiB hosts; when indexing large production MTC logs on high-memory machines, pass larger `--coarse_checkpoint_interval`, `--backfill_max_pending_keys`, `--db_cache_size_mb`, `--db_memtable_size_mb`, `--db_max_concurrent_compactions`, and `--kv_chunk_cache_size` values (see [Quickstart](../../../QUICKSTART.md#sizing--tuning-for-large-logs)).

### `v0` (Cloudflare Bootstrap Prototype — Legacy)

The legacy `v0` verifier scheme (`internal/wire`) accepts `mtc+<name>+<cosignerID>+<logID>+<ed25519_base64_pubkey>`:
- `<name>`: Key name matching the checkpoint signature line (e.g., `oid/1.3.6.1.4.1.44363.47.1.44363.48.8`).
- `<cosignerID>`: Dotted relative OID for the cosigner (e.g., `44363.48.9`).
- `<logID>`: Dotted relative OID for the log (e.g., `44363.48.8`).
- `<ed25519_base64_pubkey>`: Base64-encoded 32-byte Ed25519 public key.

```bash
vindexd \
  --input_log_url="https://bootstrap-mtca-shard3.cloudflareresearch.com/" \
  --input_log_origin="bootstrap-mtca.cloudflareresearch.com/logs/shard3" \
  --input_log_pubkey="mtc+oid/1.3.6.1.4.1.44363.47.1.44363.48.8+44363.48.9+44363.48.8+teYkXkxVoKhT1PxKODAyZFqUk8KZ4tUjzS6yAvvZ8hU=" \
  --wasm_path="vindex/mapfn/examples/mtc/v0/mtc-v0.wasm" \
  --prefix_policy="reversed-dns" \
  --output_log_dir="/data/vindex/outputlog" \
  --output_log_signer_key="/path/to/output_log_signer.sec" \
  --db_path="/data/vindex/pebble" \
  --mpt_dir="/data/vindex/mpt" \
  --listen_addr=":8080"
```

## Querying with `vindex-client`

Use `--domain` on `vindex-client` to convert a forward DNS domain (e.g. `example.com`, `*.example.com`, or IDN `bücher.example.com`) into its reversed-DNS canonical key (`com.example.` / `com.example.*.`), or combine `--prefix --domain` to discover all indexed subdomains:

```bash
# Exact domain lookup (queries key=cn.trustasia.mtcdemo.)
vindex-client \
  --vindex_url="http://localhost:8080" \
  --output_log_pubkey="/path/to/output_log_verifier.pub" \
  --input_log_origin="oid/1.3.6.1.4.1.44494.3.1.3.0.1" \
  --domain="mtcdemo.trustasia.cn"

# Subdomain prefix lookup (queries prefix=cn.trustasia.)
vindex-client \
  --vindex_url="http://localhost:8080" \
  --output_log_pubkey="/path/to/output_log_verifier.pub" \
  --input_log_origin="oid/1.3.6.1.4.1.44494.3.1.3.0.1" \
  --prefix \
  --all \
  --domain="trustasia.cn"
```
