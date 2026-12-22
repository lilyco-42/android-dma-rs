//! Address-centered signature workflow compatible with the Linux memory tool's
//! `Signature.txt` format: create around an address, wildcard changed bytes, scan from file.

use crate::scanbuf::{visit_region_chunks, CHUNK_SIZE};
use crate::value::BytePattern;
use crate::ScanError;
use dma_proc::{MemoryRegion, ProcessMemory};
use serde::{Deserialize, Serialize};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::Path;

pub const SIG_MAX_RANGE: i32 = 1200;
pub const SIG_DEFAULT_FILE: &str = "Signature.txt";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureFile {
    pub target_addr: u64,
    pub range: i32,
    pub signature: BytePattern,
}

impl SignatureFile {
    pub fn byte_len(&self) -> usize {
        self.signature.len()
    }

    pub fn to_text(&self) -> String {
        let target_line = if self.target_addr != 0 {
            format!("目标地址: 0x{:X}\n", self.target_addr)
        } else {
            String::new()
        };
        format!(
            "{target_line}范围: {}\n总字节: {}\n特征码: {}\n",
            self.range,
            self.signature.len(),
            format_signature(&self.signature)
        )
    }

    pub fn parse_text(text: &str) -> Result<Self, ScanError> {
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        let mut range: Option<i32> = None;
        let mut sig_text: Option<String> = None;
        let mut target_addr = 0u64;
        for raw_line in text.lines() {
            let line = raw_line.trim_end_matches(['\r', '\n']);
            if let Some(rest) = line.strip_prefix("目标地址:") {
                let rest = rest.trim();
                let rest = rest
                    .strip_prefix("0x")
                    .or_else(|| rest.strip_prefix("0X"))
                    .unwrap_or(rest);
                if let Ok(v) = u64::from_str_radix(rest, 16) {
                    target_addr = v;
                }
            } else if let Some(rest) = line.strip_prefix("范围:") {
                let digits: String = rest.chars().filter(|c| c.is_ascii_digit()).collect();
                if !digits.is_empty() {
                    range = digits.parse().ok();
                }
            } else if let Some(rest) = line.strip_prefix("特征码:") {
                sig_text = Some(rest.trim().to_string());
            }
        }
        let range = range.ok_or_else(|| {
            ScanError::InvalidPattern("signature file is missing `范围:` line".into())
        })?;
        let sig_text = sig_text.ok_or_else(|| {
            ScanError::InvalidPattern("signature file is missing `特征码:` line".into())
        })?;
        if sig_text.is_empty() {
            return Err(ScanError::InvalidPattern(
                "signature file has an empty pattern".into(),
            ));
        }
        let signature = BytePattern::parse(&sig_text)?;
        validate_range(range)?;
        Ok(Self {
            target_addr,
            range,
            signature,
        })
    }

    pub fn write_to(&self, path: &Path) -> Result<(), ScanError> {
        let mut file = File::create(path)?;
        file.write_all(self.to_text().as_bytes())?;
        file.flush()?;
        Ok(())
    }

    pub fn read_from(path: &Path) -> Result<Self, ScanError> {
        let text = std::fs::read_to_string(path)?;
        Self::parse_text(&text)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureFilterResult {
    pub success: bool,
    pub changed_count: usize,
    pub total_count: usize,
    pub old_signature: String,
    pub new_signature: String,
    pub signature_file: SignatureFile,
}

fn validate_range(range: i32) -> Result<(), ScanError> {
    if range <= 0 || range > SIG_MAX_RANGE {
        return Err(ScanError::InvalidParam(format!(
            "signature range must be between 1 and {SIG_MAX_RANGE}"
        )));
    }
    Ok(())
}

/// Format as Linux tool compatible tokens: uppercase `XXh` and `??`.
pub fn format_signature(pattern: &BytePattern) -> String {
    pattern
        .bytes
        .iter()
        .map(|b| match b {
            Some(v) => format!("{v:02X}h"),
            None => "??".to_string(),
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Resolve a signature filename, falling back to `/data/akernel/<name>` on read/write failure.
pub fn resolve_signature_path(path: &str) -> String {
    if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/data/akernel/{path}")
    }
}

/// Read signature file directly, then fall back to `/data/akernel/<name>` for relative paths.
pub fn read_signature_file_with_fallback(path: &str) -> Result<SignatureFile, ScanError> {
    let normalized = if path.is_empty() {
        SIG_DEFAULT_FILE
    } else {
        path
    };
    match SignatureFile::read_from(Path::new(normalized)) {
        Ok(sig) => Ok(sig),
        Err(first_err) => {
            if normalized.starts_with('/') {
                Err(first_err)
            } else {
                SignatureFile::read_from(Path::new(&resolve_signature_path(normalized)))
            }
        }
    }
}

/// Write signature file directly, then fall back to `/data/akernel/<name>` for relative paths.
pub fn write_signature_file_with_fallback(
    path: &str,
    sig: &SignatureFile,
) -> Result<String, ScanError> {
    let normalized = if path.is_empty() {
        SIG_DEFAULT_FILE
    } else {
        path
    };
    match sig.write_to(Path::new(normalized)) {
        Ok(()) => Ok(normalized.to_string()),
        Err(first_err) => {
            if normalized.starts_with('/') {
                Err(first_err)
            } else {
                let fallback = resolve_signature_path(normalized);
                sig.write_to(Path::new(&fallback))?;
                Ok(fallback)
            }
        }
    }
}

/// Capture `[addr - range, addr + range)` as a fully-masked signature centered on `addr`.
pub fn create_signature_from_memory(
    mem: &dyn ProcessMemory,
    addr: u64,
    range: i32,
) -> Result<SignatureFile, ScanError> {
    validate_range(range)?;
    let range_u = range as u64;
    if addr < range_u {
        return Err(ScanError::InvalidParam(
            "address is smaller than signature range (would underflow)".into(),
        ));
    }
    let total = (range as usize).saturating_mul(2);
    let bytes = mem.read_bytes(addr - range_u, total)?;
    let signature = BytePattern {
        bytes: bytes.into_iter().map(Some).collect(),
    };
    Ok(SignatureFile {
        target_addr: addr,
        range,
        signature,
    })
}

/// Re-read the centered window and turn every byte that changed (or was already wildcarded)
/// into `??` while keeping stable bytes concrete.
pub fn filter_signature_from_memory(
    mem: &dyn ProcessMemory,
    addr: u64,
    old: &SignatureFile,
) -> Result<SignatureFilterResult, ScanError> {
    validate_range(old.range)?;
    let range_u = old.range as u64;
    if addr < range_u {
        return Err(ScanError::InvalidParam(
            "address is smaller than signature range (would underflow)".into(),
        ));
    }
    let total = (old.range as usize).saturating_mul(2);
    let cur = mem.read_bytes(addr - range_u, total)?;
    let cmp_size = old.signature.len().min(cur.len());
    let mut new_bytes = Vec::with_capacity(cmp_size);
    let mut changed_count = 0usize;
    for i in 0..cmp_size {
        match old.signature.bytes[i] {
            None => new_bytes.push(None),
            Some(old_byte) => {
                if old_byte != cur[i] {
                    new_bytes.push(None);
                    changed_count += 1;
                } else {
                    new_bytes.push(Some(cur[i]));
                }
            }
        }
    }
    let updated_sig = BytePattern { bytes: new_bytes };
    let old_text = format_signature(&old.signature);
    let new_text = format_signature(&updated_sig);
    let signature_file = SignatureFile {
        target_addr: addr,
        range: old.range,
        signature: updated_sig,
    };
    Ok(SignatureFilterResult {
        success: true,
        changed_count,
        total_count: cmp_size,
        old_signature: old_text,
        new_signature: new_text,
        signature_file,
    })
}

/// Scan a signature over the kernel-policy scan regions using chunked, fault-tolerant reads.
/// `range_offset` is added to every match address (typically the signature `range` to recover
/// the centered target address).
pub fn scan_signature(
    mem: &dyn ProcessMemory,
    regions: &[MemoryRegion],
    pattern: &BytePattern,
    range_offset: i64,
    max_hits: usize,
) -> Result<Vec<u64>, ScanError> {
    if pattern.is_empty() {
        return Err(ScanError::InvalidPattern("pattern cannot be empty".into()));
    }
    if max_hits == 0 {
        return Ok(Vec::new());
    }
    let sig_len = pattern.len();
    if sig_len > CHUNK_SIZE * 4 {
        return Err(ScanError::InvalidPattern(format!(
            "signature length {sig_len} is too large"
        )));
    }
    let overlap = sig_len.saturating_sub(1).min(CHUNK_SIZE - 1);
    let mut hits: Vec<u64> = Vec::new();
    'regions: for region in regions.iter().filter(|r| r.perms.read && !r.is_empty()) {
        let mut stop = false;
        visit_region_chunks(mem, region, overlap, |view| {
            let data_len = view.data.len();
            if data_len < sig_len {
                return true;
            }
            let max_off = data_len - sig_len;
            let start_limit = view.start_limit.min(max_off.saturating_add(1));
            let anchor = pattern
                .bytes
                .iter()
                .enumerate()
                .find_map(|(i, b)| b.map(|v| (i, v)));
            for off in 0..start_limit {
                if let Some((a, expected)) = anchor {
                    if view.data[off + a] != expected {
                        continue;
                    }
                }
                if !pattern.matches_at(&view.data[off..off + sig_len]) {
                    continue;
                }
                if !view.is_valid(off, sig_len) {
                    continue;
                }
                let addr = view
                    .addr
                    .wrapping_add(off as u64)
                    .wrapping_add_signed(range_offset);
                hits.push(addr);
                if hits.len() >= max_hits {
                    stop = true;
                    return false;
                }
            }
            let _ = max_off;
            true
        });
        if stop {
            break 'regions;
        }
    }
    hits.sort_unstable();
    hits.dedup();
    Ok(hits)
}

/// Scan a parsed signature file's pattern, adding its `range` offset to matches.
pub fn scan_signature_file(
    mem: &dyn ProcessMemory,
    regions: &[MemoryRegion],
    sig: &SignatureFile,
    max_hits: usize,
) -> Result<Vec<u64>, ScanError> {
    scan_signature(mem, regions, &sig.signature, i64::from(sig.range), max_hits)
}

/// Append scan results to a signature result file in the Linux tool's text format.
pub fn append_signature_results(path: &Path, matches: &[u64]) -> Result<(), ScanError> {
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    writeln!(file, "\n扫描结果: {} 个", matches.len())?;
    for addr in matches {
        writeln!(file, "0x{addr:X}")?;
    }
    file.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use dma_proc::{BufferMemory, Permissions, RegionKind};

    fn rw_region(start: u64, len: u64) -> MemoryRegion {
        MemoryRegion {
            start,
            end: start + len,
            perms: Permissions {
                read: true,
                write: true,
                exec: false,
                shared: false,
            },
            offset: 0,
            dev: "00:00".into(),
            inode: 0,
            pathname: None,
            kind: RegionKind::Anonymous,
        }
    }

    #[test]
    fn create_filter_and_scan_signature_across_chunks() {
        let mem = BufferMemory::new(42);
        let mut data = vec![0u8; 0x10000];
        let target = 0x9000u64;
        for i in 0..8u8 {
            data[target as usize - 4 + i as usize] = 0xA0 + i;
        }
        // Second occurrence near a 0x8000 chunk boundary.
        let boundary_off = 0x7FF8usize;
        data[boundary_off..boundary_off + 8]
            .copy_from_slice(&[0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7]);
        mem.add_segment(0x100000, data);
        let regions = vec![rw_region(0x100000, 0x10000)];

        let sig = create_signature_from_memory(&mem, 0x100000 + target, 4).unwrap();
        assert_eq!(sig.byte_len(), 8);
        assert!(sig.to_text().contains("范围: 4"));
        assert!(sig
            .to_text()
            .contains("特征码: A0h A1h A2h A3h A4h A5h A6h A7h"));

        let parsed = SignatureFile::parse_text(&sig.to_text()).unwrap();
        assert_eq!(parsed, sig);

        // Mutate one byte at center -> that byte becomes wildcard after filtering.
        mem.write_exact_at(0x100000 + target, &[0xFF]).unwrap();
        let filtered = filter_signature_from_memory(&mem, 0x100000 + target, &sig).unwrap();
        assert!(filtered.success);
        assert_eq!(filtered.changed_count, 1);
        assert_eq!(filtered.total_count, 8);
        assert_eq!(filtered.new_signature, "A0h A1h A2h A3h ?? A5h A6h A7h");

        // Scanning filtered signature should find both copies (boundary and original).
        let hits = scan_signature_file(&mem, &regions, &filtered.signature_file, 16).unwrap();
        assert!(hits.contains(&(0x100000u64 + 0x9000)));
        assert!(hits.contains(&(0x100000 + boundary_off as u64 + 4)));
    }

    #[test]
    fn rejects_bad_range_and_underflow() {
        let mem = BufferMemory::new(1);
        assert!(create_signature_from_memory(&mem, 0x1000, 0).is_err());
        assert!(create_signature_from_memory(&mem, 0x1000, SIG_MAX_RANGE + 1).is_err());
        assert!(create_signature_from_memory(&mem, 2, 4).is_err());
    }
}
