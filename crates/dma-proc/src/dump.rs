//! Fault-tolerant process memory and module dumper to `.bin` with SHA-256 verification.

use crate::{summarize_modules, MemoryRegion, ProcError, ProcessMemory};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};

const MAX_DUMP_BYTES: usize = 256 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DumpReport {
    pub pid: u32,
    pub start_hex: String,
    pub requested_bytes: usize,
    pub ok_bytes: usize,
    pub failed_pages: usize,
    pub sha256: String,
    pub output_path: PathBuf,
}

/// Dump `[start, start + len)` from `mem` to `output_path`, zero-filling unreadable pages.
pub fn dump_range_to_file(
    mem: &dyn ProcessMemory,
    start: u64,
    len: usize,
    output_path: impl AsRef<Path>,
) -> Result<DumpReport, ProcError> {
    if len == 0 || len > MAX_DUMP_BYTES {
        return Err(ProcError::InvalidArgument(format!(
            "dump length must be between 1 and {MAX_DUMP_BYTES} bytes"
        )));
    }
    let out = output_path.as_ref().to_path_buf();
    let read = mem.read_fault_tolerant(start, len);
    if read.ok_bytes == 0 {
        return Err(ProcError::UnmappedAddress { addr: start });
    }
    let mut file = File::create(&out)?;
    file.write_all(&read.data)?;
    file.flush()?;

    let mut hasher = Sha256::new();
    hasher.update(&read.data);
    let sha256 = hex::encode(hasher.finalize());

    Ok(DumpReport {
        pid: mem.pid(),
        start_hex: format!("{start:#x}"),
        requested_bytes: len,
        ok_bytes: read.ok_bytes,
        failed_pages: read.failed_pages,
        sha256,
        output_path: out,
    })
}

/// Dump an entire ELF module (including contiguous trailing BSS if present) by name substring.
pub fn dump_module_to_file(
    mem: &dyn ProcessMemory,
    regions: &[MemoryRegion],
    module_name: &str,
    output_path: impl AsRef<Path>,
) -> Result<DumpReport, ProcError> {
    let modules = summarize_modules(regions);
    let module = modules
        .iter()
        .find(|m| m.name == module_name || m.path.contains(module_name))
        .ok_or_else(|| {
            ProcError::InvalidArgument(format!("module `{module_name}` not found in process maps"))
        })?;
    let span = module
        .segments
        .iter()
        .map(|s| s.end)
        .max()
        .unwrap_or(module.end)
        .saturating_sub(module.base);
    dump_range_to_file(mem, module.base, span as usize, output_path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::BufferMemory;

    #[test]
    fn fault_tolerant_dump_zero_fills_missing_pages_and_hashes() {
        let mem = BufferMemory::new(7);
        mem.add_segment(0x10000, vec![0xAA; 4096]);
        // Skip 0x11000 (unmapped guard page)
        mem.add_segment(0x12000, vec![0xBB; 4096]);

        let tmp = std::env::temp_dir().join(format!("dma_dump_test_{}.bin", std::process::id()));
        let report = dump_range_to_file(&mem, 0x10000, 12288, &tmp).unwrap();
        assert_eq!(report.ok_bytes, 8192);
        assert_eq!(report.failed_pages, 1);
        assert_eq!(report.sha256.len(), 64);

        let dumped = std::fs::read(&tmp).unwrap();
        let _ = std::fs::remove_file(&tmp);
        assert_eq!(dumped.len(), 12288);
        assert_eq!(dumped[0], 0xAA);
        assert_eq!(dumped[4096], 0x00);
        assert_eq!(dumped[8192], 0xBB);
    }
}
