# satellite-link-edge-ai-platform

> **Work in progress.** The secure downlink (edge → ground) works. The vision worker, operator approval and the infrastructure code are next, see [Status](#status).

A small ground segment for Earth observation imagery. An edge node (satellite or UAV) signs and compresses images and sends them over mutual TLS. The ground side checks who sent each image and that it arrived intact, stores it, and publishes an event for the analysis stage.

```
edge-satellite-tx (Rust) ──mTLS──► ground-ingester (Go) ──► Redpanda ──► vision-agent-worker (Python, planned)
  SHA-256 + Ed25519 + zstd           cert CN = sat id              eo.downlink.v1            │
                                     signature, replay, hash                                ▼
                                     └─► object store              operator approval (planned)
```

Rust is used on the edge because that code runs on a constrained device and should not crash or leak memory. Go is used for the ground services, and Python for the models.

## Status

- [x] Edge transmitter: SHA-256, Ed25519 signature, zstd, mTLS (rustls), retries
- [x] Ground ingester: mTLS, sender identity check, signature, replay protection, Redpanda events, Prometheus metrics
- [ ] Vision worker: YOLOv8 on aerial imagery (xView / Sentinel-2)
- [ ] Report step: a short situation report when a detection looks unusual
- [ ] Operator approval: reports wait in `PENDING_REVIEW` until approved or rejected, with an audit log
- [ ] Keycloak (operator login) and Vault (keys), Helm chart, Terraform, Grafana

## Quick start

Needs Docker.

```bash
make up         # dev certs + signing key for SAT-01, then Redpanda, console, ingester
# put some .jpg/.png/.tif files in sample-data/
make send       # sign, compress and send everything in sample-data/
make events     # read events from eo.downlink.v1
```

Redpanda console: http://localhost:8080. Metrics: http://localhost:9102/metrics.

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

The TLS certificate and the signing key are separate on purpose. TLS only protects one hop. The signature stays with the image, so it can still be checked after the image has passed through a relay or been stored and forwarded later.

Retries are safe. If the response is lost, the edge sends the same frame again with the same seq, and the ingester answers `200 duplicate` instead of storing it twice.

Signed message (`SLEP/1`):

```
SLEP/1\n<sat id>\n<seq>\n<capture time, unix ms>\n<sha256 hex>
```

Headers: `X-Sat-Id`, `X-Seq`, `X-Capture-Ts`, `X-Payload-Sha256`, `X-Signature` (base64), `Content-Encoding: zstd`.

## Measured

On a Mac (M4 Pro), Docker Desktop, 0.8 MB test images:

| Step | Time |
|---|---|
| First frame (includes TLS handshake and first Kafka produce) | ~350 ms |
| Each following frame, request to event in Redpanda | 2–3 ms |

These are local numbers. They say nothing about a real radio link.

## Known limits

- The last accepted seq is kept in memory, so after an ingester restart an old frame could be replayed. It should be stored in Redis or Postgres.
- Images are stored on a local volume. S3 with server-side encryption comes with the Terraform part.
- Keys and certificates are generated locally for development. No revocation yet.

## Layout

```
services/edge-satellite-tx   Rust, runs on the edge node
services/ground-ingester     Go, receives and checks downlinks
scripts/gen-certs.sh         dev CA and certificates
```
