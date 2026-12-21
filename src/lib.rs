//! Android/Linux DMA-BUF heap discovery and owned-buffer diagnostics.
//! This crate never opens process memory and never exposes physical addresses.

use dma_buf::DmaBuf;
use dma_heap::{Heap, HeapKind};
use serde::Serialize;
use std::{
    fs, io,
    path::{Path, PathBuf},
};
use thiserror::Error;

pub const DEFAULT_HEAP_ROOT: &str = "/dev/dma_heap";
pub const MAX_PROBE_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum Error {
    #[error("expected a non-protected character device directly under {DEFAULT_HEAP_ROOT}: {0}")]
    InvalidHeap(PathBuf),
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("heap root is not a directory: {0}")]
    InvalidRoot(PathBuf),
    #[error("probe size must be between 1 and {MAX_PROBE_BYTES} bytes")]
    InvalidSize,
    #[error("DMA-BUF access failed: {0}")]
    Buffer(#[from] dma_buf::BufferError),
    #[error(
        "buffer verification failed at byte {index}: expected {expected:#04x}, got {actual:#04x}"
    )]
    Verification {
        index: usize,
        expected: u8,
        actual: u8,
    },
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct HeapInfo {
    pub name: String,
    pub path: PathBuf,
    pub readable: bool,
    pub writable: bool,
    pub security_sensitive: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ProbeReport {
    pub heap: PathBuf,
    pub requested_bytes: usize,
    pub pattern: u8,
    pub verified: bool,
}

pub fn list_heaps(root: impl AsRef<Path>) -> Result<Vec<HeapInfo>, Error> {
    let root = root.as_ref();
    if !root.is_dir() {
        return Err(Error::InvalidRoot(root.to_path_buf()));
    }
    let mut heaps = Vec::new();
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let ty = entry.file_type()?;
        if !ty.is_char_device() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        heaps.push(HeapInfo {
            path: entry.path(),
            readable: rustix::fs::access(entry.path(), rustix::fs::Access::READ_OK).is_ok(),
            writable: rustix::fs::access(entry.path(), rustix::fs::Access::WRITE_OK).is_ok(),
            security_sensitive: protected(&name),
            name,
        });
    }
    heaps.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(heaps)
}

/// Allocate from a caller-selected heap and verify CPU mapping/cache-sync on this owned buffer.
pub fn probe_owned_buffer(
    path: impl AsRef<Path>,
    size: usize,
    pattern: u8,
) -> Result<ProbeReport, Error> {
    if size == 0 || size > MAX_PROBE_BYTES {
        return Err(Error::InvalidSize);
    }
    let path = path.as_ref().to_path_buf();
    validate_heap(&path)?;
    if !fs::symlink_metadata(&path)?.file_type().is_char_device() {
        return Err(Error::InvalidHeap(path));
    }
    let heap = Heap::new(HeapKind::Custom(path.clone()))?;
    let fd = heap.allocate(size)?;
    let mut mapped = DmaBuf::from(fd).memory_map()?;
    mapped.write(
        |bytes, value| {
            bytes[..size].fill(value.unwrap_or(0));
            Ok(())
        },
        Some(pattern),
    )?;
    mapped.read(
        |bytes, value| {
            let expected = value.unwrap_or(0);
            if let Some((index, actual)) = bytes[..size]
                .iter()
                .copied()
                .enumerate()
                .find(|(_, b)| *b != expected)
            {
                return Err(Box::new(Error::Verification {
                    index,
                    expected,
                    actual,
                }) as Box<dyn std::error::Error>);
            }
            Ok(())
        },
        Some(pattern),
    )?;
    Ok(ProbeReport {
        heap: path,
        requested_bytes: size,
        pattern,
        verified: true,
    })
}

#[cfg(unix)]
use std::os::unix::fs::FileTypeExt;

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_size() {
        assert!(matches!(
            probe_owned_buffer("/none", 0, 0),
            Err(Error::InvalidSize)
        ));
    }
    #[test]
    fn rejects_non_directory() {
        let f = tempfile::NamedTempFile::new().unwrap();
        assert!(matches!(list_heaps(f.path()), Err(Error::InvalidRoot(_))));
    }
    #[test]
    fn lists_empty_directory() {
        let d = tempfile::tempdir().unwrap();
        assert!(list_heaps(d.path()).unwrap().is_empty());
    }
}

#[cfg(feature = "lilyco")]
pub mod lilyco_adapter;

pub mod plan;
fn protected(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    ["secure", "qseecom", "protected"]
        .iter()
        .any(|s| lower.contains(s))
}
fn validate_heap(path: &Path) -> Result<(), Error> {
    if path.parent() != Some(Path::new(DEFAULT_HEAP_ROOT))
        || !path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| !protected(n) && !n.contains('\0'))
    {
        return Err(Error::InvalidHeap(path.into()));
    }
    Ok(())
}
