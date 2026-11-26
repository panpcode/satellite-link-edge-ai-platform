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

#[cfg(test)]
mod tests {
    use super::*;

    // Same vector is checked in ground-ingester/verify_test.go
    #[test]
    fn shared_vector() {
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let f = build(&key, "SAT-01", 42, 1764201600000, b"hello orbit", 3, "t").unwrap();
        assert_eq!(
            f.sha256_hex,
            "aa03d210a8898fd28c8de96984f0bdf0c4dc7bc32e5db49769c65094c84c13e4"
        );
        assert_eq!(
            B64.encode(key.verifying_key().to_bytes()),
            "6kpsY+KcUgq+9VB7Ey7F+ZVHdq6+vnuSQh7qaRRG0iw="
        );
        assert_eq!(
            f.signature_b64,
            "3+flVkZvO/aBOKyaSmZY3Ia5gLzC0TB55ZxhaK/Orib6iA25klFv6xPLpMcNRJdGOYwCbLkLJq5QcraZMX3zDA=="
        );
    }

    #[test]
    fn compress_roundtrip() {
        let key = SigningKey::from_bytes(&[1u8; 32]);
        let img = vec![42u8; 10_000];
        let f = build(&key, "SAT-01", 1, 1, &img, 3, "t").unwrap();
        assert!(f.compressed.len() < img.len());
        assert_eq!(
            zstd::bulk::decompress(&f.compressed, img.len()).unwrap(),
            img
        );
    }

    #[test]
    fn outbox_encoding_roundtrip() {
        let key = SigningKey::from_bytes(&[1u8; 32]);
        // compressed bytes may contain "\n\n" themselves
        let img: Vec<u8> = (0..5000u32).map(|i| (i % 7) as u8 + b'\n').collect();
        let f = build(&key, "SAT-01", 9, 1700000000000, &img, 3, "a/b.png").unwrap();
        assert_eq!(Frame::decode(&f.encode()).unwrap(), f);
        assert!(Frame::decode(b"version=SLEP/9\n\n").is_err());
    }

    #[test]
    fn image_formats() {
        assert_eq!(
            detect_format(&[0xFF, 0xD8, 0xFF, 0xE0]),
            Some(ImageFormat::Jpeg)
        );
        assert_eq!(
            detect_format(b"\x89PNG\r\n\x1a\n...."),
            Some(ImageFormat::Png)
        );
        assert_eq!(detect_format(b"II*\0...."), Some(ImageFormat::Tiff));
        assert_eq!(detect_format(b"MM\0*...."), Some(ImageFormat::Tiff));
        assert_eq!(detect_format(b"GIF89a"), None);
        assert_eq!(detect_format(b""), None);
    }
}
