use crate::frame::Frame;
use anyhow::{Context, Result};
use std::fs;
use std::path::{Path, PathBuf};

// Frames that could not be sent yet, one file per frame, named by seq so
// they are sent again in order. Rejected frames are moved to rejected/.
pub struct Outbox {
    dir: PathBuf,
}

impl Outbox {
    pub fn open(dir: &Path) -> Result<Outbox> {
        fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
        Ok(Outbox {
            dir: dir.to_path_buf(),
        })
    }

    pub fn push(&self, f: &Frame) -> Result<PathBuf> {
        let path = self.dir.join(format!("{:020}.frame", f.seq));
        let tmp = path.with_extension("tmp");
        fs::write(&tmp, f.encode())?;
        fs::rename(&tmp, &path)?;
        Ok(path)
    }

    pub fn pending(&self) -> Result<Vec<PathBuf>> {
        let mut out: Vec<_> = fs::read_dir(&self.dir)?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().is_some_and(|e| e == "frame"))
            .collect();
        out.sort();
        Ok(out)
    }

    pub fn load(&self, path: &Path) -> Result<Frame> {
        Frame::decode(&fs::read(path)?).with_context(|| format!("{}", path.display()))
    }

    pub fn remove(&self, path: &Path) -> Result<()> {
        Ok(fs::remove_file(path)?)
    }

    pub fn reject(&self, path: &Path) -> Result<()> {
        let dir = self.dir.join("rejected");
        fs::create_dir_all(&dir)?;
        fs::rename(path, dir.join(path.file_name().context("no file name")?))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    #[test]
    fn pending_in_seq_order() {
        let dir = std::env::temp_dir().join(format!("outbox-test-{}", std::process::id()));
        let ob = Outbox::open(&dir).unwrap();
        let key = SigningKey::from_bytes(&[3u8; 32]);
        for seq in [10, 2, 100] {
            let f = crate::frame::build(&key, "SAT-01", seq, 1, b"img", 1, "x").unwrap();
            ob.push(&f).unwrap();
        }
        let seqs: Vec<u64> = ob
            .pending()
            .unwrap()
            .iter()
            .map(|p| ob.load(p).unwrap().seq)
            .collect();
        assert_eq!(seqs, vec![2, 10, 100]);

        let first = &ob.pending().unwrap()[0];
        ob.reject(first).unwrap();
        assert_eq!(ob.pending().unwrap().len(), 2);
        fs::remove_dir_all(&dir).unwrap();
    }
}
