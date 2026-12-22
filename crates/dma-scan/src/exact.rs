//! Exact integer, floating-point (with optional tolerance), and byte-sequence/AOB scanner.

use crate::scanbuf::{aligned_offset, visit_region_chunks};
use crate::value::{BytePattern, TypedValue};
use crate::ScanError;
use byteorder::{ByteOrder, LittleEndian};
use dma_proc::{MemoryRegion, ProcessMemory};
use memchr::memmem;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanHit {
    pub addr: u64,
    pub region_start: u64,
    pub module: Option<String>,
    pub raw: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ExactQuery {
    Value {
        value: TypedValue,
        #[serde(default)]
        align: Option<usize>,
    },
    FloatApprox {
        target: f64,
        tolerance: f64,
        is_f64: bool,
        #[serde(default)]
        align: Option<usize>,
    },
    Pattern {
        pattern: String,
    },
}

pub fn scan_exact(
    mem: &dyn ProcessMemory,
    regions: &[MemoryRegion],
    query: &ExactQuery,
    max_hits: usize,
) -> Result<Vec<ScanHit>, ScanError> {
    if max_hits == 0 {
        return Ok(Vec::new());
    }
    let parsed_pattern = match query {
        ExactQuery::Pattern { pattern } => Some(BytePattern::parse(pattern)?),
        _ => None,
    };

    let per_region: Vec<Vec<ScanHit>> = regions
        .par_iter()
        .filter(|r| r.perms.read && !r.is_empty())
        .map(|region| {
            let mut local = Vec::new();
            let module = region.module_name().map(str::to_string);
            let push = |local: &mut Vec<ScanHit>, addr: u64, raw: &[u8]| -> bool {
                local.push(ScanHit {
                    addr,
                    region_start: region.start,
                    module: module.clone(),
                    raw: raw.to_vec(),
                });
                local.len() < max_hits
            };
            match query {
                ExactQuery::Value { value, align } => {
                    let needle = value.to_le_bytes();
                    if needle.is_empty() {
                        return local;
                    }
                    let overlap = needle.len().saturating_sub(1);
                    let step = align.unwrap_or_else(|| value.default_align()).max(1);
                    visit_region_chunks(mem, region, overlap, |view| {
                        if needle.len() > view.data.len() {
                            return true;
                        }
                        let max_off = view.data.len() - needle.len();
                        let limit = view.start_limit.min(max_off + 1);
                        if step == 1 {
                            for off in memmem::find_iter(&view.data, &needle) {
                                if off >= limit {
                                    break;
                                }
                                if view.is_valid(off, needle.len())
                                    && !push(&mut local, view.addr + off as u64, &needle)
                                {
                                    return false;
                                }
                            }
                        } else {
                            let finder = memmem::Finder::new(&needle);
                            let mut pos = 0usize;
                            while let Some(rel) = finder.find(&view.data[pos..]) {
                                let off = pos + rel;
                                if off >= limit {
                                    break;
                                }
                                let addr = view.addr + off as u64;
                                if addr % step as u64 == 0
                                    && view.is_valid(off, needle.len())
                                    && !push(&mut local, addr, &needle)
                                {
                                    return false;
                                }
                                pos = off + 1;
                            }
                        }
                        true
                    });
                }
                ExactQuery::FloatApprox {
                    target,
                    tolerance,
                    is_f64,
                    align,
                } => {
                    let width = if *is_f64 { 8 } else { 4 };
                    let step = align.unwrap_or(width).max(1);
                    let tol = tolerance.abs();
                    let overlap = width.saturating_sub(1);
                    visit_region_chunks(mem, region, overlap, |view| {
                        let mut off = aligned_offset(view, region, step);
                        while off + width <= view.data.len() && off < view.start_limit {
                            if view.is_valid(off, width) {
                                let val = if *is_f64 {
                                    LittleEndian::read_f64(&view.data[off..off + 8])
                                } else {
                                    f64::from(LittleEndian::read_f32(&view.data[off..off + 4]))
                                };
                                if val.is_finite()
                                    && (val - *target).abs() <= tol
                                    && !push(
                                        &mut local,
                                        view.addr + off as u64,
                                        &view.data[off..off + width],
                                    )
                                {
                                    return false;
                                }
                            }
                            off += step;
                        }
                        true
                    });
                }
                ExactQuery::Pattern { .. } => {
                    let Some(pat) = parsed_pattern.as_ref() else {
                        return local;
                    };
                    let pat_len = pat.len();
                    let overlap = pat_len.saturating_sub(1);
                    visit_region_chunks(mem, region, overlap, |view| {
                        if pat_len > view.data.len() {
                            return true;
                        }
                        let max_off = view.data.len() - pat_len;
                        let limit = view.start_limit.min(max_off + 1);
                        if let Some(exact) = pat.as_exact() {
                            for off in memmem::find_iter(&view.data, &exact) {
                                if off >= limit {
                                    break;
                                }
                                if view.is_valid(off, pat_len)
                                    && !push(&mut local, view.addr + off as u64, &exact)
                                {
                                    return false;
                                }
                            }
                        } else {
                            let first_anchor = pat
                                .bytes
                                .iter()
                                .enumerate()
                                .find_map(|(i, b)| b.map(|val| (i, val)));
                            for off in 0..limit {
                                if let Some((a, expected)) = first_anchor {
                                    if view.data[off + a] != expected {
                                        continue;
                                    }
                                }
                                if pat.matches_at(&view.data[off..off + pat_len])
                                    && view.is_valid(off, pat_len)
                                    && !push(
                                        &mut local,
                                        view.addr + off as u64,
                                        &view.data[off..off + pat_len],
                                    )
                                {
                                    return false;
                                }
                            }
                        }
                        true
                    });
                }
            }
            local
        })
        .collect();

    let mut out = Vec::new();
    for mut chunk in per_region {
        let remaining = max_hits.saturating_sub(out.len());
        if remaining == 0 {
            break;
        }
        chunk.truncate(remaining);
        out.append(&mut chunk);
    }
    out.sort_by_key(|h| h.addr);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use dma_proc::{BufferMemory, Permissions, RegionKind};

    fn test_region(start: u64, len: u64) -> MemoryRegion {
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
            pathname: Some("[anon:test]".into()),
            kind: RegionKind::Anonymous,
        }
    }

    #[test]
    fn exact_int_float_and_aob_scan() {
        let mem = BufferMemory::new(1);
        let mut data = vec![0u8; 256];
        data[16..20].copy_from_slice(&1337i32.to_le_bytes());
        data[40..44].copy_from_slice(&99.5f32.to_le_bytes());
        data[80..85].copy_from_slice(&[0x48, 0x8B, 0xAA, 0x10, 0xFF]);
        mem.add_segment(0x10000, data);
        let regions = vec![test_region(0x10000, 256)];

        let hits = scan_exact(
            &mem,
            &regions,
            &ExactQuery::Value {
                value: TypedValue::I32(1337),
                align: Some(4),
            },
            16,
        )
        .unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].addr, 0x10010);

        let fhits = scan_exact(
            &mem,
            &regions,
            &ExactQuery::FloatApprox {
                target: 100.0,
                tolerance: 0.6,
                is_f64: false,
                align: Some(4),
            },
            16,
        )
        .unwrap();
        assert_eq!(fhits.len(), 1);
        assert_eq!(fhits[0].addr, 0x10028);

        let ahits = scan_exact(
            &mem,
            &regions,
            &ExactQuery::Pattern {
                pattern: "48 8B ?? 10 FF".into(),
            },
            16,
        )
        .unwrap();
        assert_eq!(ahits.len(), 1);
        assert_eq!(ahits[0].addr, 0x10050);
    }
}
