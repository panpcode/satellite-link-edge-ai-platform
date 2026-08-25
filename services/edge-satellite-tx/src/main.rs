mod frame;

use anyhow::{bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use clap::{Parser, Subcommand};
use ed25519_dalek::SigningKey;
use rand_core::OsRng;
use std::fs;
use std::path::{Path, PathBuf};
use std::thread::sleep;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[derive(Parser)]
#[command(about = "Edge node: sign, compress and downlink images over mTLS")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create an Ed25519 signing key pair: <out-dir>/<SAT-ID>.key and .pub
    Keygen {
        #[arg(long)]
        sat_id: String,
        #[arg(long, default_value = "keys")]
        out_dir: PathBuf,
    },
    /// Send image files (or every image in a directory)
    Send {
        #[arg(long, env = "SAT_ID")]
        sat_id: String,
        #[arg(
            long,
            env = "ENDPOINT",
            default_value = "https://localhost:8443/v1/downlink"
        )]
        endpoint: String,
        /// Ed25519 signing key (defaults to keys/<SAT-ID>.key)
        #[arg(long)]
        signing_key: Option<PathBuf>,
        /// TLS client cert and key (default certs/<SAT-ID>.crt/.key)
        #[arg(long)]
        tls_cert: Option<PathBuf>,
        #[arg(long)]
        tls_key: Option<PathBuf>,
        #[arg(long, default_value = "certs/ca.crt")]
        ca: PathBuf,
        /// Last used sequence number is kept here (default keys/<SAT-ID>.seq)
        #[arg(long)]
        state: Option<PathBuf>,
        #[arg(long, default_value_t = 9)]
        zstd_level: i32,
        #[arg(long, default_value_t = 4)]
        attempts: u32,
        #[arg(required = true)]
        paths: Vec<PathBuf>,
    },
}

fn main() -> Result<()> {
    match Cli::parse().cmd {
        Cmd::Keygen { sat_id, out_dir } => keygen(&sat_id, &out_dir),
        Cmd::Send {
            sat_id,
            endpoint,
            signing_key,
            tls_cert,
            tls_key,
            ca,
            state,
            zstd_level,
            attempts,
            paths,
        } => {
            let signing_key =
                signing_key.unwrap_or_else(|| PathBuf::from(format!("keys/{sat_id}.key")));
            let tls_cert = tls_cert.unwrap_or_else(|| PathBuf::from(format!("certs/{sat_id}.crt")));
            let tls_key = tls_key.unwrap_or_else(|| PathBuf::from(format!("certs/{sat_id}.key")));
            let state = state.unwrap_or_else(|| PathBuf::from(format!("keys/{sat_id}.seq")));

            let key = load_signing_key(&signing_key)?;
            let client = mtls_client(&tls_cert, &tls_key, &ca)?;
            let files = collect_images(&paths)?;
            if files.is_empty() {
                bail!("no images found");
            }

            let mut failed = 0;
            for path in &files {
                let seq = next_seq(&state)?;
                if let Err(e) = send_one(
                    &client, &endpoint, &key, &sat_id, seq, path, zstd_level, attempts,
                ) {
                    eprintln!("{}: {e:#}", path.display());
                    failed += 1;
                }
            }
            if failed > 0 {
                bail!("{failed} of {} images not delivered", files.len());
            }
            Ok(())
        }
    }
}

fn keygen(sat_id: &str, out_dir: &Path) -> Result<()> {
    fs::create_dir_all(out_dir)?;
    let key = SigningKey::generate(&mut OsRng);
    let priv_path = out_dir.join(format!("{sat_id}.key"));
    if priv_path.exists() {
        bail!("{} exists, not overwriting", priv_path.display());
    }
    write_private(&priv_path, B64.encode(key.to_bytes()).as_bytes())?;
    fs::write(
        out_dir.join(format!("{sat_id}.pub")),
        B64.encode(key.verifying_key().to_bytes()) + "\n",
    )?;
    println!("wrote {} and {sat_id}.pub", priv_path.display());
    Ok(())
}

#[cfg(unix)]
fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(data)?;
    Ok(())
}

#[cfg(not(unix))]
fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    Ok(fs::write(path, data)?)
}

fn load_signing_key(path: &Path) -> Result<SigningKey> {
    let raw = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    let bytes: [u8; 32] = B64
        .decode(raw.trim())?
        .try_into()
        .map_err(|_| anyhow::anyhow!("{}: expected 32 bytes", path.display()))?;
    Ok(SigningKey::from_bytes(&bytes))
}

fn mtls_client(cert: &Path, key: &Path, ca: &Path) -> Result<reqwest::blocking::Client> {
    let mut pem = fs::read(cert).with_context(|| format!("read {}", cert.display()))?;
    pem.extend(fs::read(key).with_context(|| format!("read {}", key.display()))?);
    let ca = reqwest::Certificate::from_pem(
        &fs::read(ca).with_context(|| format!("read {}", ca.display()))?,
    )?;
    Ok(reqwest::blocking::Client::builder()
        .use_rustls_tls()
        .tls_built_in_root_certs(false)
        .add_root_certificate(ca)
        .identity(reqwest::Identity::from_pem(&pem)?)
        .min_tls_version(reqwest::tls::Version::TLS_1_3)
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(60))
        .build()?)
}

fn collect_images(paths: &[PathBuf]) -> Result<Vec<PathBuf>> {
    let is_image = |p: &Path| {
        matches!(
            p.extension()
                .and_then(|e| e.to_str())
                .map(|e| e.to_ascii_lowercase())
                .as_deref(),
            Some("jpg" | "jpeg" | "png" | "tif" | "tiff")
        )
    };
    let mut out = Vec::new();
    for p in paths {
        if p.is_dir() {
            let mut entries: Vec<_> = fs::read_dir(p)?
                .filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|p| p.is_file() && is_image(p))
                .collect();
            entries.sort();
            out.extend(entries);
        } else {
            out.push(p.clone());
        }
    }
    Ok(out)
}

// Seq is saved before sending, so a crash can leave a gap but never reuse a number.
fn next_seq(state: &Path) -> Result<u64> {
    let last = match fs::read_to_string(state) {
        Ok(s) => s
            .trim()
            .parse::<u64>()
            .with_context(|| format!("{} is not a number", state.display()))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
        Err(e) => return Err(e.into()),
    };
    let next = last + 1;
    let tmp = state.with_extension("seq.tmp");
    fs::write(&tmp, next.to_string())?;
    fs::rename(&tmp, state)?;
    Ok(next)
}

#[allow(clippy::too_many_arguments)]
fn send_one(
    client: &reqwest::blocking::Client,
    endpoint: &str,
    key: &SigningKey,
    sat_id: &str,
    seq: u64,
    path: &Path,
    zstd_level: i32,
    attempts: u32,
) -> Result<()> {
    let image = fs::read(path)?;
    let capture_ts_ms = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis() as i64;
    let f = frame::build(key, sat_id, seq, capture_ts_ms, &image, zstd_level)?;

    let mut backoff = Duration::from_millis(500);
    for attempt in 1..=attempts {
        let start = Instant::now();
        let res = client
            .post(endpoint)
            .header("X-Sat-Id", &f.sat_id)
            .header("X-Seq", f.seq.to_string())
            .header("X-Capture-Ts", f.capture_ts_ms.to_string())
            .header("X-Payload-Sha256", &f.sha256_hex)
            .header("X-Signature", &f.signature_b64)
            .header("Content-Encoding", "zstd")
            .header("Content-Type", "application/octet-stream")
            .body(f.compressed.clone())
            .send();

        let retry_reason = match res {
            Ok(r) if r.status().is_success() => {
                println!(
                    "{}  seq={} sha256={}  {} -> {} bytes ({:.0}%)  {} in {} ms",
                    path.display(),
                    f.seq,
                    &f.sha256_hex[..12],
                    f.raw_len,
                    f.compressed.len(),
                    100.0 * f.compressed.len() as f64 / f.raw_len.max(1) as f64,
                    if r.status() == reqwest::StatusCode::OK {
                        "duplicate"
                    } else {
                        "accepted"
                    },
                    start.elapsed().as_millis()
                );
                return Ok(());
            }
            Ok(r) if r.status().is_server_error() => format!("HTTP {}", r.status()),
            Ok(r) => bail!(
                "rejected: HTTP {} {}",
                r.status(),
                r.text().unwrap_or_default().trim()
            ),
            Err(e) => format!("{e}"),
        };
        if attempt == attempts {
            bail!("gave up after {attempts} attempts: {retry_reason}");
        }
        eprintln!(
            "{}: attempt {attempt} failed ({retry_reason}), retrying in {backoff:?}",
            path.display()
        );
        sleep(backoff);
        backoff *= 2;
    }
    unreachable!()
}
