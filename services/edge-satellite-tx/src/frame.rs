use anyhow::{bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};

pub const PROTOCOL_VERSION: &str = "SLEP/1";

#[derive(Debug, Clone, PartialEq)]
pub struct Frame {
    pub sat_id: String,
    pub seq: u64,
    pub capture_ts_ms: i64,
    pub sha256_hex: String,
    pub signature_b64: String,
    pub raw_len: usize,
    pub source: String,
    pub compressed: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ImageFormat {
    Jpeg,
    Png,
    Tiff,
}

pub fn detect_format(data: &[u8]) -> Option<ImageFormat> {
    match data {
        [0xFF, 0xD8, 0xFF, ..] => Some(ImageFormat::Jpeg),
        [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, ..] => Some(ImageFormat::Png),
        [b'I', b'I', 0x2A, 0x00, ..] | [b'M', b'M', 0x00, 0x2A, ..] => Some(ImageFormat::Tiff),
        _ => None,
    }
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
    source: &str,
) -> Result<Frame> {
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
        raw_len: image.len(),
        source: source.to_string(),
        compressed,
    })
}

// Outbox file: "key=value" lines, an empty line, then the compressed image.
impl Frame {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = format!(
            "version={PROTOCOL_VERSION}\nsat_id={}\nseq={}\ncapture_ts_ms={}\nsha256={}\nsignature={}\nraw_len={}\nsource={}\n\n",
            self.sat_id,
            self.seq,
            self.capture_ts_ms,
            self.sha256_hex,
            self.signature_b64,
            self.raw_len,
            self.source.replace('\n', " "),
        )
        .into_bytes();
        out.extend_from_slice(&self.compressed);
        out
    }

    pub fn decode(data: &[u8]) -> Result<Frame> {
        let split = data
            .windows(2)
            .position(|w| w == b"\n\n")
            .context("no header end")?;
        let header = std::str::from_utf8(&data[..split]).context("header is not utf-8")?;
        let field = |name: &str| -> Result<&str> {
            header
                .lines()
                .find_map(|l| l.strip_prefix(name)?.strip_prefix('='))
                .with_context(|| format!("missing {name}"))
        };
        if field("version")? != PROTOCOL_VERSION {
            bail!("unsupported version {}", field("version")?);
        }
        Ok(Frame {
            sat_id: field("sat_id")?.to_string(),
            seq: field("seq")?.parse()?,
            capture_ts_ms: field("capture_ts_ms")?.parse()?,
            sha256_hex: field("sha256")?.to_string(),
            signature_b64: field("signature")?.to_string(),
            raw_len: field("raw_len")?.parse()?,
            source: field("source")?.to_string(),
            compressed: data[split + 2..].to_vec(),
        })
    }
}
