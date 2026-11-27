SATS ?= SAT-01
SAT ?= SAT-01
IMAGES ?= sample-data
EDGE = docker compose run --rm edge-satellite-tx

.PHONY: certs keys up down logs send flush events detections test

# Dev CA + server cert + one client cert per satellite
certs:
	scripts/gen-certs.sh $(SATS)

# Ed25519 signing keys (the ingester trusts every keys/*.pub)
keys:
	@for s in $(SATS); do [ -f keys/$$s.key ] || $(EDGE) keygen --sat-id $$s --out-dir keys; done

up: certs keys
	docker compose up -d --build

down:
	docker compose down

logs:
	docker compose logs -f ground-ingester

send:
	$(EDGE) send --sat-id $(SAT) $(IMAGES)

# Send frames left in outbox/ by an earlier send
flush:
	$(EDGE) flush --sat-id $(SAT)

events:
	docker compose exec redpanda rpk topic consume eo.downlink.v1 -o start -n 10 -f '%v\n'

detections:
	docker compose exec redpanda rpk topic consume eo.detections.v1 -o start -n 10 -f '%v\n'

test:
	cd services/ground-ingester && go test -race ./...
	docker run --rm -v $(PWD)/services/edge-satellite-tx:/src -v slp-cargo:/usr/local/cargo/registry -v slp-target:/src/target -w /src rust:1-slim-bookworm cargo test --locked
	docker run --rm -v $(PWD)/services/vision-worker:/src -w /src python:3.12-slim sh -c 'pip install -q pytest && python -m pytest -q'
