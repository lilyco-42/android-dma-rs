//! Exact integer, floating-point (with optional tolerance), and byte-sequence/AOB scanner.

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
            let len = region.len() as usize;
            let Ok(buf) = mem.read_bytes(region.start, len) else {
                return Vec::new();
            };
            let mut local = Vec::new();
            let module = region.module_name().map(str::to_string);
            match query {
                ExactQuery::Value { value, align } => {
                    let needle = value.to_le_bytes();
                    if needle.is_empty() || needle.len() > buf.len() {
                        return local;
                    }
                    let step = align.unwrap_or_else(|| value.default_align()).max(1);
                    if step == 1 {
                        for off in memmem::find_iter(&buf, &needle) {
                            local.push(ScanHit {
                                addr: region.start + off as u64,
                                region_start: region.start,
                                module: module.clone(),
                                raw: needle.clone(),
                            });
                            if local.len() >= max_hits {
                                break;
                            }
                        }
                    } else {
                        let finder = memmem::Finder::new(&needle);
                        let mut pos = 0usize;
                        while let Some(rel) = finder.find(&buf[pos..]) {
                            let off = pos + rel;
                            let addr = region.start + off as u64;
                            if addr % step as u64 == 0 {
                                local.push(ScanHit {
                                    addr,
                                    region_start: region.start,
                                    module: module.clone(),
                                    raw: needle.clone(),
                                });
                                if local.len() >= max_hits {
                                    break;
                                }
                            }
                            pos = off + 1;
                        }
                    }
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
                    let mut off = 0usize;
                    while off + width <= buf.len() {
                        let val = if *is_f64 {
                            LittleEndian::read_f64(&buf[off..off + 8])
                        } else {
                            f64::from(LittleEndian::read_f32(&buf[off..off + 4]))
                        };
                        if val.is_finite() && (val - *target).abs() <= tol {
                            local.push(ScanHit {
                                addr: region.start + off as u64,
                                region_start: region.start,
                                module: module.clone(),
                                raw: buf[off..off + width].to_vec(),
                            });
                            if local.len() >= max_hits {
                                break;
                            }
                        }
                        off += step;
                    }
                }
                ExactQuery::Pattern { .. } => {
                    let Some(pat) = parsed_pattern.as_ref() else {
                        return local;
                    };
                    if let Some(exact) = pat.as_exact() {
                        for off in memmem::find_iter(&buf, &exact) {
                            local.push(ScanHit {
                                addr: region.start + off as u64,
                                region_start: region.start,
                                module: module.clone(),
                                raw: exact.clone(),
                            });
                            if local.len() >= max_hits {
                                break;
                            }
                        }
                    } else if pat.len() <= buf.len() {
                        let first_anchor = pat
                            .bytes
                            .iter()
                            .enumerate()
                            .find_map(|(i, b)| b.map(|val| (i, val)));
                        for off in 0..=buf.len() - pat.len() {
                            if let Some((a, expected)) = first_anchor {
                                if buf[off + a] != expected {
                                    continue;
                                }
                            }
                            if pat.matches_at(&buf[off..off + pat.len()]) {
                                local.push(ScanHit {
                                    addr: region.start + off as u64,
                                    region_start: region.start,
                                    module: module.clone(),
                                    raw: buf[off..off + pat.len()].to_vec(),
                                });
                                if local.len() >= max_hits {
                                    break;
                                }
                            }
                        }
                    }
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
