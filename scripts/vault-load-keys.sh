#!/bin/sh
# Dev only: creates the ingester policy and token, then writes every keys/*.pub
# to secret/ground/edge-keys. Safe to run again after adding a satellite.
set -eu

VAULT="docker compose exec -T -e VAULT_TOKEN=dev-root vault vault"

until $VAULT status >/dev/null 2>&1; do sleep 1; done

$VAULT policy write ground-ingester - < deploy/vault/ground-ingester.hcl >/dev/null
$VAULT token lookup ingester-dev-token >/dev/null 2>&1 ||
  $VAULT token create -id=ingester-dev-token -policy=ground-ingester -period=24h -orphan >/dev/null

set --
for f in keys/*.pub; do
  [ -e "$f" ] || { echo "no keys/*.pub, run make keys first" >&2; exit 1; }
  set -- "$@" "$(basename "$f" .pub)=$(tr -d '\n' < "$f")"
done
$VAULT kv put secret/ground/edge-keys "$@" >/dev/null
echo "vault: $# satellite keys in secret/ground/edge-keys"
