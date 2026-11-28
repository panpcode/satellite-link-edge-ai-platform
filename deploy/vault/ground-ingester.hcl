# The ingester only needs to read the satellites' public keys.
path "secret/data/ground/edge-keys" {
  capabilities = ["read"]
}
