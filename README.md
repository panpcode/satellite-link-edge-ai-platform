# satellite-link-edge-ai-platform

> **Work in progress.** The pipeline works end to end in Docker Compose: downlink, detection, report, operator approval, alert. What is still missing is listed under [Status](#status).

A small ground segment for Earth observation imagery. An edge node (satellite or UAV) signs and compresses images and sends them over mutual TLS. The ground side checks who sent each image and that it arrived intact, stores it, and publishes an event for the analysis stage.

![Architecture](docs/architecture.drawio.svg)

The diagram can be edited in draw.io (open `docs/architecture.drawio.svg`).

Rust is used on the edge because that code runs on a constrained device and should not crash or leak memory. Go is used for the ground services, and Python for the models.

Events go through Redpanda. It speaks the Kafka protocol, so the services use normal Kafka clients, but it runs as a single small process without a JVM or ZooKeeper. A full Kafka cluster is more than a project this size needs.

The outbox and the object store are plain folders, not databases. The outbox holds frames the edge has not sent yet, one file each. The object store keeps received images named by their SHA-256; it moves to S3 later.

## Status

- [x] Edge transmitter: SHA-256, Ed25519 signature, zstd, mTLS (rustls), retries
- [x] Store and forward: frames that cannot be sent wait in an outbox and go out in order at the next contact
- [x] Ground ingester: mTLS, sender identity check, signature, replay protection, Redpanda events, Prometheus metrics
- [x] Replay state in Postgres, so it survives an ingester restart
- [x] Shared test vector: Rust and Go agree on the signed message byte for byte
- [x] Vision worker: YOLOv8 on every received image, detections to Redpanda
- [ ] Model trained on overhead imagery (xView / DOTA)
- [x] Report step: a short report when a watched object is detected
- [x] Operator approval: reports wait in `PENDING_REVIEW` until approved or rejected, with an audit log
- [x] Operator login with Keycloak: the review API needs a token with the `operator` role
- [x] Satellite public keys in Vault, reloaded every minute without a restart
- [x] Prometheus and a Grafana dashboard for the whole pipeline
- [x] Helm chart for the three ground services
- [x] Terraform for the S3 image bucket (KMS, versioning, TLS only, write-only and read-only policies)
- [ ] Ingester and vision worker using S3 instead of a shared volume

## Quick start

Needs Docker. Go 1.26 for running the Go tests outside Docker.

```bash
make up         # dev certs and signing key for SAT-01, keys into Vault, then all services
# put some .jpg/.png/.tif files in sample-data/
make send       # sign, compress and send everything in sample-data/
make flush      # send frames still waiting in outbox/
make events     # read events from eo.downlink.v1
make detections # read detections from eo.detections.v1
make reports    # reports waiting for review
make approve ID=1 NOTE="seen it"   # or make reject ..., logs in as alice
make alerts     # read alerts from eo.alerts.v1
make test       # Go, Rust and Python tests
```

Grafana: http://localhost:3000. Redpanda console: http://localhost:8080. Keycloak: http://localhost:8081 (admin/admin). Vault: http://localhost:8200 (token dev-root). Prometheus: http://localhost:9090.

## How a downlink is checked

Every request goes through these checks, cheapest first. The first one that fails decides the answer.

| Check | On failure |
|---|---|
| TLS client certificate signed by the ground CA | handshake refused |
| Certificate CN equals `X-Sat-Id` | 403 |
| Satellite has a registered public key | 403 |
| Ed25519 signature over version, sat id, seq, capture time and hash | 401 |
| `X-Seq` higher than the last accepted one | 409 |
| Decompressed size under the limit (64 MB) | 413 |
| SHA-256 of the image equals the signed hash | 422 |

The ingester gets the satellites' public keys from Vault (`secret/ground/edge-keys`, one field per satellite). Its token has a policy that can only read that one secret (`deploy/vault/ground-ingester.hcl`). Keys are reloaded every minute, so adding a satellite is `make keys SATS="SAT-01 SAT-02" && make vault-keys`, no restart. If Vault is unreachable during a reload, the ingester keeps the keys it already has. Without `VAULT_ADDR` it reads `keys/*.pub` from a folder instead.

The TLS certificate and the signing key are separate on purpose. TLS only protects one hop. The signature stays with the image, so it can still be checked after the image has passed through a relay or been stored and forwarded later.

The last accepted seq per satellite is stored in Postgres (`satellite_seq`). The update only succeeds if the new seq is higher, so two copies of the same frame arriving at once cannot both be accepted. Without `DATABASE_URL` the ingester keeps it in memory, which is fine for tests.

Retries are safe. If the response is lost, the edge sends the same frame again with the same seq, and the ingester answers `200 duplicate` instead of storing it twice.

Signed message (`SLEP/1`):

```
SLEP/1\n<sat id>\n<seq>\n<capture time, unix ms>\n<sha256 hex>
```

Headers: `X-Sat-Id`, `X-Seq`, `X-Capture-Ts`, `X-Payload-Sha256`, `X-Signature` (base64), `Content-Encoding: zstd`.

## Store and forward

A satellite only sees a ground station for a few minutes per pass. If a frame cannot be sent after the retries, the edge writes it to `outbox/<SAT-ID>/`, one file per frame, already signed and compressed. The next `send` or `flush` sends those first, oldest first, and stops at the first network failure so the order is kept. New images wait behind them, because the ingester rejects a seq lower than one it has already accepted.

A queued frame keeps its seq and signature, so resending it is safe: if it actually arrived the first time, the ingester answers `duplicate`. Frames the ingester refuses (4xx) are moved to `outbox/<SAT-ID>/rejected/` to be looked at.

The edge only sends files that start like a JPEG, PNG or TIFF, whatever their extension.

## Vision worker

The worker reads `eo.downlink.v1`, loads the image from the object store, checks its SHA-256 again and runs YOLOv8. The result goes to `eo.detections.v1`:

```json
{"sat_id":"SAT-01","seq":9,"sha256":"c020...","model":"yolov8n","inference_ms":93.4,
 "width":810,"height":1080,"detections":[{"label":"bus","confidence":0.873,"box":[23.0,231.2,804.9,756.6]}]}
```

The offset is committed only after the result is written, so a crash means the image is analysed again, not lost. An event that cannot be processed (missing file, wrong hash) is logged and skipped so it does not block the partition.

The model is the stock `yolov8n` trained on COCO, which knows cars, trucks, boats and planes but has not seen them from above. It is there to get the pipeline working. Fine-tuning on xView or DOTA is a separate step.

## Review

Nothing leaves the ground segment without a person looking at it. The review service reads `eo.detections.v1` and creates a report when a watched label (`WATCH_LABELS`, default airplane, boat, truck, bus) is detected with at least `MIN_CONFIDENCE` (0.5). The report text is built from the detections, for example:

```
SAT-01 seq 9, captured 2026-11-28 13:24 UTC: 1 bus (0.87). Also seen: 4 person.
```

Reports are stored in Postgres with status `PENDING_REVIEW`. An operator approves or rejects each one, once. Every step (created, approved, rejected) goes into `audit_log` with who and when, in the same transaction as the status change.

An approved report is published to `eo.alerts.v1`. The approval is saved first and a separate loop sends the alert and marks it sent, so if Redpanda is down the alert goes out later instead of being lost.

Every call needs a Keycloak access token whose `realm_access.roles` contains `operator`. The service checks the signature against the realm keys, the issuer, the audience (`review-service`) and the expiry. The operator name stored in the audit log is `preferred_username` from the token, so it cannot be typed in by the caller. The dev realm in `deploy/keycloak/` has two users: `alice` (operator) and `bob` (no role, gets 403). Their passwords are their names; the Makefile uses the password grant only to keep the demo short.

| Method | Path | |
|---|---|---|
| GET | `/v1/reports?status=PENDING_REVIEW` | list |
| GET | `/v1/reports/{id}` | one report with its audit trail |
| POST | `/v1/reports/{id}/decision` | `{"decision":"approve"\|"reject","note":"..."}` |

## Monitoring

Each service exposes Prometheus metrics (ingester :9102, vision worker :9103, review service :9104). The compose file runs Prometheus and Grafana with one provisioned dashboard, `deploy/grafana/dashboards/ground-segment.json`:

- reports waiting for review, downlinks accepted and refused, alerts sent
- downlinks per minute by result (accepted, duplicate, 401, 403, 409, ...)
- ingest time p50/p95, bytes received compressed and raw
- model time per image, detections by label
- operator decisions

## Deployment

`deploy/helm/ground-segment` deploys the ingester, vision worker and review service. Redpanda, Postgres, Vault and Keycloak are expected to exist already; their addresses and the names of the secrets go in `values.yaml`. Pods run as non-root with a read-only root filesystem and no capabilities. A NetworkPolicy keeps the vision worker and review service reachable only from inside the namespace and from monitoring. The ingester can run more than one replica because the replay state is in Postgres.

```bash
helm install gs deploy/helm/ground-segment -n ground --create-namespace -f my-values.yaml
```

`deploy/terraform` creates the S3 bucket for images: encrypted with its own KMS key, versioned, no public access, plain HTTP refused, moved to Glacier Instant Retrieval after 90 days. It also creates two IAM policies to attach to the service roles: the ingester can only write objects, the vision worker can only read them. The services do not use S3 yet; for now they share a volume.

```bash
cd deploy/terraform
cp terraform.tfvars.example terraform.tfvars   # set bucket_name
terraform init && terraform plan
```

## CI

`.github/workflows/ci.yml` runs on every push: Go vet and tests (with a Postgres service, so the database tests run too), Rust fmt, clippy and tests, the Python tests, `helm lint` and `terraform validate`. On `main` it then builds the four images and pushes them to `ghcr.io/panpcode/satellite-link-edge-ai-platform/<service>`, which is where the Helm chart pulls from.

## Measured

On a Mac (M4 Pro), Docker Desktop, 0.8 MB test images:

| Step | Time |
|---|---|
| First frame (includes TLS handshake and first Kafka produce) | ~350 ms |
| Each following frame, request to event in Redpanda | 2–3 ms |
| YOLOv8n on CPU in Docker, per image | ~100 ms |

These are local numbers. They say nothing about a real radio link.

## Known limits

- Images are stored on a shared volume. The S3 bucket exists in Terraform but the services do not write to it yet.
- Keys and certificates are generated locally for development. No revocation yet.
- Keycloak and Vault run in dev mode: plain HTTP, in-memory storage, fixed dev tokens. The private signing keys stay on the edge node and are not in Vault.

## Layout

```
services/edge-satellite-tx   Rust, runs on the edge node
services/ground-ingester     Go, receives and checks downlinks
services/vision-worker       Python, object detection
services/review-service      Go, reports, operator decisions, alerts
scripts/gen-certs.sh         dev CA and certificates
scripts/vault-load-keys.sh   satellite public keys into Vault (dev)
deploy/keycloak              dev realm with two users
deploy/vault                 ingester policy
deploy/prometheus, grafana   scrape config and dashboard
deploy/helm/ground-segment   Helm chart
deploy/terraform             S3 bucket, KMS key, IAM policies
```
