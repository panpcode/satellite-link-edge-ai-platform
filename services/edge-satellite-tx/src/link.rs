use crate::frame::Frame;
use anyhow::{Context, Result};
use reqwest::blocking::Client;
use reqwest::StatusCode;
use std::fs;
use std::path::Path;
use std::thread::sleep;
use std::time::{Duration, Instant};

pub enum Outcome {
    Accepted(Duration),
    Duplicate(Duration),
    Rejected(String),
    // Link down or server error after all attempts. The frame can be retried later.
    Unreachable(String),
}

pub struct Link {
    client: Client,
    endpoint: String,
    attempts: u32,
}

impl Link {
    pub fn new(endpoint: &str, cert: &Path, key: &Path, ca: &Path, attempts: u32) -> Result<Link> {
        let mut pem = fs::read(cert).with_context(|| format!("read {}", cert.display()))?;
        pem.extend(fs::read(key).with_context(|| format!("read {}", key.display()))?);
        let ca = reqwest::Certificate::from_pem(
            &fs::read(ca).with_context(|| format!("read {}", ca.display()))?,
        )?;
        let client = Client::builder()
            .use_rustls_tls()
            .tls_built_in_root_certs(false)
            .add_root_certificate(ca)
            .identity(reqwest::Identity::from_pem(&pem)?)
            .min_tls_version(reqwest::tls::Version::TLS_1_3)
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(60))
            .build()?;
        Ok(Link {
            client,
            endpoint: endpoint.to_string(),
            attempts: attempts.max(1),
        })
    }

    pub fn deliver(&self, f: &Frame) -> Outcome {
        let mut backoff = Duration::from_millis(500);
        let mut last_err = String::new();
        for attempt in 1..=self.attempts {
            if attempt > 1 {
                eprintln!(
                    "  seq={}: attempt {} failed ({last_err}), retrying in {backoff:?}",
                    f.seq,
                    attempt - 1
                );
                sleep(backoff);
                backoff *= 2;
            }
            let start = Instant::now();
            let res = self
                .client
                .post(&self.endpoint)
                .header("X-Sat-Id", &f.sat_id)
                .header("X-Seq", f.seq.to_string())
                .header("X-Capture-Ts", f.capture_ts_ms.to_string())
                .header("X-Payload-Sha256", &f.sha256_hex)
                .header("X-Signature", &f.signature_b64)
                .header("Content-Encoding", "zstd")
                .header("Content-Type", "application/octet-stream")
                .body(f.compressed.clone())
                .send();
            match res {
                Ok(r) if r.status() == StatusCode::OK => {
                    return Outcome::Duplicate(start.elapsed())
                }
                Ok(r) if r.status().is_success() => return Outcome::Accepted(start.elapsed()),
                Ok(r) if r.status().is_server_error() => last_err = format!("HTTP {}", r.status()),
                Ok(r) => {
                    let status = r.status();
                    return Outcome::Rejected(format!(
                        "HTTP {status} {}",
                        r.text().unwrap_or_default().trim()
                    ));
                }
                Err(e) => last_err = e.to_string(),
            }
        }
        Outcome::Unreachable(last_err)
    }
}
