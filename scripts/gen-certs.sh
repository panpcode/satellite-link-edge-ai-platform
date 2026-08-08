#!/usr/bin/env bash
# Dev PKI: one CA, a server cert for the ingester, a client cert per satellite.
# Usage: scripts/gen-certs.sh SAT-01 [SAT-02 ...]
set -euo pipefail

OUT=${OUT:-certs}
DAYS=${DAYS:-365}
mkdir -p "$OUT"
cd "$OUT"

key() { openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$1" 2>/dev/null; chmod 600 "$1"; }

if [[ ! -f ca.crt ]]; then
  key ca.key
  openssl req -x509 -new -key ca.key -sha256 -days "$DAYS" -subj "/O=satellite-link dev/CN=dev ground segment CA" -out ca.crt
fi

sign() {
  local name=$1 subj=$2 ext=$3
  key "$name.key"
  openssl req -new -key "$name.key" -subj "$subj" -out "$name.csr"
  printf '%b' "$ext" > "$name.ext"
  openssl x509 -req -in "$name.csr" -CA ca.crt -CAkey ca.key -CAcreateserial \
    -days "$DAYS" -sha256 -extfile "$name.ext" -out "$name.crt" 2>/dev/null
  rm "$name.csr" "$name.ext"
}

[[ -f ground-ingester.crt ]] || sign ground-ingester "/CN=ground-ingester" \
  "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,DNS:ground-ingester,IP:127.0.0.1"

for sat in "$@"; do
  [[ -f "$sat.crt" ]] || sign "$sat" "/CN=$sat" \
    "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=clientAuth"
done

ls -1 *.crt
