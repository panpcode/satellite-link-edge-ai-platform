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
