use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};

pub const PROTOCOL_VERSION: &str = "SLEP/1";

pub struct Frame {
    pub sat_id: String,
    pub seq: u64,
    pub capture_ts_ms: i64,
    pub sha256_hex: String,
    pub signature_b64: String,
    pub compressed: Vec<u8>,
    pub raw_len: usize,
}

// Must match ground-ingester/verify.go
pub fn canonical_message(sat_id: &str, seq: u64, capture_ts_ms: i64, sha256_hex: &str) -> String {
    format!("{PROTOCOL_VERSION}\n{sat_id}\n{seq}\n{capture_ts_ms}\n{sha256_hex}")
}

pub fn build(
    key: &SigningKey,
    sat_id: &str,
    seq: u64,
    capture_ts_ms: i64,
    image: &[u8],
    zstd_level: i32,
) -> anyhow::Result<Frame> {
    let sha256_hex = hex::encode(Sha256::digest(image));
    let msg = canonical_message(sat_id, seq, capture_ts_ms, &sha256_hex);
    let signature_b64 = B64.encode(key.sign(msg.as_bytes()).to_bytes());
    let compressed = zstd::bulk::compress(image, zstd_level)?;
    Ok(Frame {
        sat_id: sat_id.to_string(),
        seq,
        capture_ts_ms,
        sha256_hex,
        signature_b64,
        compressed,
        raw_len: image.len(),
    })
}
