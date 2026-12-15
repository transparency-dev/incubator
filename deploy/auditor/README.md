# VIndex Independent Auditor Fleet (Docker Compose & GCP Guide)

This directory packages [`vindex-auditor`](../../vindex/cmd/vindex-auditor) as a generic immutable container image (`CGO_ENABLED=0`, bundled reference WASM MapFns) with a Docker Compose fleet definition monitoring currently live `tlog-vindex` v1 indexes.

Each audited index runs in its own isolated container, memory ceiling (`mem_limit` + `GOMEMLIMIT`), and Pebble volume so a forensic halt or resource spike on one index does not disturb other monitors.

## 1. Quickstart

### Local / Dev Machine (with Local Prometheus & Alert Rules)
```bash
docker compose -f deploy/auditor/docker-compose.yml --profile local up -d --build
```

- Prometheus UI & alert rules: `http://127.0.0.1:9090/alerts`
- Per-auditor endpoints (loopback only):
  - SumDB (`vindex.mhutchinson.uk/sumdb`): `http://127.0.0.1:9101/{metrics,healthz,readyz}`
  - MTC `mtcs.dev` Test CA 2: `http://127.0.0.1:9102/{metrics,healthz,readyz}`
  - MTC DigiCert Test CA 1: `http://127.0.0.1:9103/{metrics,healthz,readyz}`

### GCE VM Exporting Directly to Google Cloud Monitoring (GMP)
```bash
GCP_PROJECT_ID=my-gcp-project \
GCP_LOCATION=us-central1-a \
GCP_CLUSTER=vindex-auditor \
docker compose \
  -f deploy/auditor/docker-compose.yml \
  -f deploy/auditor/docker-compose.gcp.yml \
  up -d --build
```

`gmp-collector` runs Google's official Managed Service for Prometheus collector (`gke.gcr.io/prometheus-engine/prometheus`), authenticating via the GCE VM's metadata server (`roles/monitoring.metricWriter`) and exporting only the active auditor and process health series (`prometheus-gmp.yml` drops unused `vindexd` histograms and Go runtime series).

*(If you run on a Debian/Ubuntu GCE VM with Google Cloud Ops Agent instead of `gmp-collector`, omit `-f deploy/auditor/docker-compose.gcp.yml` and configure Ops Agent's `prometheus` receiver to scrape `127.0.0.1:9101..9103`.)*

---

## 2. Adding Another Audited Index

1. Add a service block reusing `<<: *auditor-base` in `docker-compose.yml` (plus a named volume under `volumes:`).
2. Add its target and `index`/`ecosystem` labels once in `targets.yml` (shared by both local Prometheus and `gmp-collector`).
3. If the Input Log uses a C2SP ML-DSA-44 cosigner key (e.g. MTC draft-08), place its public `.vkey` file in `deploy/auditor/keys/` (generated from `cosigners.pem` per [`vindex/mapfn/examples/mtc/README.md`](../../vindex/mapfn/examples/mtc/README.md)).

---

## 3. Metrics & Alerting Signals

| Metric | Type | Alert Expression | Routing | What It Catches |
| :--- | :--- | :--- | :--- | :--- |
| `vindex_auditor_root_mismatch` | Gauge (`0`/`1`) | `vindex_auditor_root_mismatch > 0` (`for: 0m`) | **Page (Critical)** | Operator published a forged/incorrect `mpt-root`. Pebble DB is frozen; inspect `GET /readyz` for JSON root diagnostics. |
| `vindex_auditor_halted` | Gauge (`0`/`1`) | `vindex_auditor_halted > 0 and vindex_auditor_root_mismatch == 0` (`for: 0m`) | **Page (Critical)** | Non-mismatch forensic halt (log consistency violation, origin/from drift, or deterministic WASM fault) without double-paging on root mismatch. |
| `vindex_auditor_last_progress_timestamp_seconds` | Gauge (Unix s) | `(((time() - metric) > 600 and metric > 0) or ((time() - process_start_time_seconds{job="vindex-auditor"}) > 600 and metric == 0)) and vindex_auditor_halted == 0` (`for: 2m`) | **Ticket (Warning)** | Wedged poll loop or stuck Genesis Backfill (starts at `0` until first real progress; updated per backfill slab, Phase 2 shard, verified leaf, and idle poll). |
| `process_start_time_seconds` | Gauge (Unix s) | `changes(process_start_time_seconds{job="vindex-auditor"}[30m]) >= 3` (`for: 0m`) | **Ticket (Warning)** | Container crash-looping or OOM-looping (fast startup crashes before `:9090` listens trigger `VIndexAuditorTargetDown`). |
| `vindex_auditor_poll_errors_total` | Counter | `increase(vindex_auditor_poll_errors_total[10m]) >= 5 and vindex_auditor_halted == 0` (`for: 0m`) | **Ticket (Warning)** | Sustained or flapping transient errors (upstream unreachable, HTTP 5xx, corrupt transit bundles). |
| `vindex_auditor_output_lag` | Gauge | `vindex_auditor_output_lag > 100 and vindex_output_tree_size > 0 and vindex_auditor_halted == 0 and deriv(vindex_auditor_output_lag[15m]) >= 0` (`for: 15m`) | **Ticket (Warning)** | Auditor falling behind newly published Output Log leaves without draining (suppresses false alarms during initial Genesis Backfill and active catch-up). |
| `up{job="vindex-auditor"}` | Gauge (`0`/`1`) | `== 0` (`for: 5m`) or `absent(...)` (`for: 10m`) | **Ticket (Warning)** | Container down, OOM-killed, or VM offline. |

**Important**: Container and VM health checks MUST probe `/healthz`, not `/readyz`. On a cryptographic mismatch, `vindex-auditor` keeps `/healthz` at `200 OK` and returns `503 Service Unavailable` on `/readyz` so orchestrators do not crash-loop the container and disturb frozen forensic state.

---

## 4. GCP-Native Deployment Pattern (Aligned with TesseraCT / Witness)

For a team-owned GCP deployment consistent with TrustFabric's `static-ct-infra` (GCE COS + Terraform monitoring) and `witness` (Artifact Registry pull-through cache + Cloud Monitoring):

1. **Compute & Storage**:
   - Single GCE VM running **Container-Optimized OS (`cos-121-lts`)** with a persistent data disk (`pd-ssd` or `pd-balanced`, 50-100 GB covers SumDB + multiple MTC logs; bump to 200 GB + 32 GB RAM if adding a 1B-entry CT log) mounted at `/var/lib/vindex-auditor`.
   - Because `vindex-auditor` runs as non-root UID/GID `65532:65532` and `gmp-collector` runs as UID/GID `65534:65534` (`nobody`), `cloud-init` MUST `chown -R 65532:65532 /var/lib/vindex-auditor/<index>` and `chown -R 65534:65534 /var/lib/vindex-auditor/gmp` when bind-mounting host directories (Docker named volumes inherit image permissions automatically; host bind-mounts do not).
   - Unlike TesseraCT (stateless MIG behind an HTTPS Load Balancer), `vindex-auditor` is **outbound-only** (no public LB, no inbound firewall ports, no external uptime checks) and stateful on local Pebble disk (single VM with `automatic_restart = true` and `on_host_maintenance = "MIGRATE"`).
   - Run containers via `cloud-init` systemd units (matching `tesseract`'s COS pattern) with `--log-driver=gcplogs` on a shared Docker bridge network: one unit per audited index (`vindex-auditor`), one `sumdbproxy` unit (reusing `deploy/sumdb/Dockerfile` `target: sumdbproxy`) for SumDB auditing, and one `gmp-collector` unit, pulling images through an **Artifact Registry pull-through remote repository**.
2. **Service Account & IAM (Least Privilege)**:
   - Dedicated `vindex-auditor-sa` with only:
     - `roles/monitoring.metricWriter` (for `gmp-collector`)
     - `roles/logging.logWriter` (for `--log-driver=gcplogs`)
     - `roles/artifactregistry.reader` (for pulling images)
   - No Secret Manager keys are required (auditors use only public verifier keys).
3. **Cloud Monitoring & Alerting (Terraform)**:
   - Run `gmp-collector` on the VM so filtered auditor metrics land natively in Cloud Monitoring (`prometheus.googleapis.com/...`), alongside COS's built-in VM memory metric (`compute.googleapis.com/guest/memory/bytes_used`).
   - Provision `google_monitoring_alert_policy` resources using `condition_prometheus_query_language` (reusing the PromQL expressions in `alerts.yml`), plus a dead-man's absence alert (`absent(up{job="vindex-auditor"})` with `duration = "600s"` and `disable_metric_validation = true`) to catch VM death.
   - Route `VIndexAuditorRootMismatch` and `VIndexAuditorHalted` to the team's paging or high-priority ticketing email channel, and stall/crash-loop/error/lag/down alerts to ticketing email, with `alert_strategy { notification_prompts = ["OPENED"] }` so email-to-ticket gateways do not file duplicate tickets on resolution.
