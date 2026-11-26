mod frame;
mod link;
mod outbox;

use anyhow::{bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use clap::{Args, Parser, Subcommand};
use ed25519_dalek::SigningKey;
use frame::Frame;
use link::{Link, Outcome};
use outbox::Outbox;
use rand_core::OsRng;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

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
    /// Send queued frames first, then the given images (files or directories)
    Send {
        #[command(flatten)]
        link: LinkArgs,
        /// Ed25519 signing key (default keys/<SAT-ID>.key)
        #[arg(long)]
        signing_key: Option<PathBuf>,
        /// Last used sequence number (default keys/<SAT-ID>.seq)
        #[arg(long)]
        state: Option<PathBuf>,
        #[arg(long, default_value_t = 9)]
        zstd_level: i32,
        #[arg(required = true)]
        paths: Vec<PathBuf>,
    },
    /// Send queued frames only
    Flush {
        #[command(flatten)]
        link: LinkArgs,
    },
}

#[derive(Args)]
struct LinkArgs {
    #[arg(long, env = "SAT_ID")]
    sat_id: String,
    #[arg(
        long,
        env = "ENDPOINT",
        default_value = "https://localhost:8443/v1/downlink"
    )]
    endpoint: String,
    /// TLS client cert and key (default certs/<SAT-ID>.crt/.key)
    #[arg(long)]
    tls_cert: Option<PathBuf>,
    #[arg(long)]
    tls_key: Option<PathBuf>,
    #[arg(long, default_value = "certs/ca.crt")]
    ca: PathBuf,
    /// Frames not sent yet are kept in <outbox>/<SAT-ID>/
    #[arg(long, default_value = "outbox")]
    outbox: PathBuf,
    #[arg(long, default_value_t = 4)]
    attempts: u32,
}

impl LinkArgs {
    fn open(&self) -> Result<(Link, Outbox)> {
        let sat = &self.sat_id;
        let cert = self
            .tls_cert
            .clone()
            .unwrap_or_else(|| format!("certs/{sat}.crt").into());
        let key = self
            .tls_key
            .clone()
            .unwrap_or_else(|| format!("certs/{sat}.key").into());
        let link = Link::new(&self.endpoint, &cert, &key, &self.ca, self.attempts)?;
        Ok((link, Outbox::open(&self.outbox.join(sat))?))
    }
}

#[derive(Default)]
struct Stats {
    delivered: usize,
    duplicates: usize,
    queued: usize,
    rejected: usize,
    invalid: usize,
}

fn main() -> Result<()> {
    match Cli::parse().cmd {
        Cmd::Keygen { sat_id, out_dir } => keygen(&sat_id, &out_dir),
        Cmd::Flush { link } => {
            let (link, outbox) = link.open()?;
            let mut st = Stats::default();
            flush(&link, &outbox, &mut st)?;
            finish(&st, outbox.pending()?.len())
        }
        Cmd::Send {
            link,
            signing_key,
            state,
            zstd_level,
            paths,
        } => {
            let sat = link.sat_id.clone();
            let key =
                load_signing_key(&signing_key.unwrap_or_else(|| format!("keys/{sat}.key").into()))?;
            let state = state.unwrap_or_else(|| format!("keys/{sat}.seq").into());
            let files = collect_images(&paths)?;
            if files.is_empty() {
                bail!("no images found");
            }
            let (link, outbox) = link.open()?;
            let mut st = Stats::default();

            // The ingester only accepts increasing seq, so new frames wait
            // behind queued ones instead of overtaking them.
            let mut link_up = flush(&link, &outbox, &mut st)?;
            for path in &files {
                let image = fs::read(path).with_context(|| format!("read {}", path.display()))?;
                if frame::detect_format(&image).is_none() {
                    eprintln!("{}: not a JPEG, PNG or TIFF, skipped", path.display());
                    st.invalid += 1;
                    continue;
                }
                let seq = next_seq(&state)?;
                let now_ms = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis() as i64;
                let source = path.display().to_string();
                let f = frame::build(&key, &sat, seq, now_ms, &image, zstd_level, &source)?;
                if link_up {
                    link_up = deliver(&link, &f, &mut st);
                    if !link_up {
                        outbox.push(&f)?;
                        st.queued += 1;
                    }
                } else {
                    outbox.push(&f)?;
                    st.queued += 1;
                }
            }
            finish(&st, outbox.pending()?.len())
        }
    }
}

// Returns false if the link is down; the frame then stays where it is.
fn deliver(link: &Link, f: &Frame, st: &mut Stats) -> bool {
    match link.deliver(f) {
        Outcome::Accepted(t) => {
            st.delivered += 1;
            report(f, "accepted", t);
        }
        Outcome::Duplicate(t) => {
            st.duplicates += 1;
            report(f, "duplicate", t);
        }
        Outcome::Rejected(why) => {
            st.rejected += 1;
            eprintln!("{}  seq={}  rejected: {why}", f.source, f.seq);
        }
        Outcome::Unreachable(why) => {
            eprintln!("{}  seq={}  link down: {why}", f.source, f.seq);
            return false;
        }
    }
    true
}

fn flush(link: &Link, outbox: &Outbox, st: &mut Stats) -> Result<bool> {
    for path in outbox.pending()? {
        let f = match outbox.load(&path) {
            Ok(f) => f,
            Err(e) => {
                eprintln!("{e:#}, moved to rejected/");
                outbox.reject(&path)?;
                st.rejected += 1;
                continue;
            }
        };
        let rejected_before = st.rejected;
        if !deliver(link, &f, st) {
            return Ok(false);
        }
        if st.rejected > rejected_before {
            outbox.reject(&path)?;
        } else {
            outbox.remove(&path)?;
        }
    }
    Ok(true)
}

fn report(f: &Frame, what: &str, t: Duration) {
    println!(
        "{}  seq={} sha256={}  {} -> {} bytes ({:.0}%)  {what} in {} ms",
        f.source,
        f.seq,
        &f.sha256_hex[..12],
        f.raw_len,
        f.compressed.len(),
        100.0 * f.compressed.len() as f64 / f.raw_len.max(1) as f64,
        t.as_millis()
    );
}

fn finish(st: &Stats, still_queued: usize) -> Result<()> {
    println!(
        "delivered {}, duplicates {}, newly queued {}, rejected {}, skipped {}, in outbox {}",
        st.delivered, st.duplicates, st.queued, st.rejected, st.invalid, still_queued
    );
    if st.rejected + st.invalid > 0 {
        bail!("{} frames rejected or skipped", st.rejected + st.invalid);
    }
    Ok(())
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

// Saved before sending, so a crash can leave a gap but never reuse a number.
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seq_increases_and_survives_restart() {
        let p = std::env::temp_dir().join(format!("seq-test-{}.seq", std::process::id()));
        let _ = fs::remove_file(&p);
        assert_eq!(next_seq(&p).unwrap(), 1);
        assert_eq!(next_seq(&p).unwrap(), 2);
        fs::write(&p, "41\n").unwrap();
        assert_eq!(next_seq(&p).unwrap(), 42);
        fs::write(&p, "garbage").unwrap();
        assert!(next_seq(&p).is_err());
        fs::remove_file(&p).unwrap();
    }
}
