//! Encrypted / obfuscated value analysis:
//! - Paired field & checksum invariant detection (`a ^ b == C`, `a + b == C`, `a == !b`)
//! - Affine encoding solver (`encoded = a * x + b` across 3 known samples)
//! - Multi-step change-correlation scanner for arbitrarily encrypted fields

use crate::scanbuf::{aligned_offset, visit_region_chunks, CHUNK_SIZE};
use crate::ScanError;
use byteorder::{ByteOrder, LittleEndian};
use dma_proc::{MemoryRegion, ProcessMemory};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "rule", rename_all = "snake_case")]
pub enum PairedRule {
    XorConst { constant: u32 },
    SumConst { constant: u32 },
    BitwiseNot,
    Negated,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairedMatch {
    pub primary_addr: u64,
    pub mate_addr: u64,
    pub primary_raw: u32,
    pub mate_raw: u32,
}

/// Detect paired / checksum-protected `u32` fields separated by `mate_offset` bytes.
pub fn scan_paired_checksum(
    mem: &dyn ProcessMemory,
    regions: &[MemoryRegion],
    mate_offset: usize,
    rule: PairedRule,
    max_hits: usize,
) -> Result<Vec<PairedMatch>, ScanError> {
    if mate_offset == 0 {
        return Err(ScanError::InvalidParam("mate_offset must be > 0".into()));
    }
    if max_hits == 0 {
        return Ok(Vec::new());
    }
    let span = mate_offset + 4;
    let overlap = span.saturating_sub(1);
    if overlap >= CHUNK_SIZE {
        return Err(ScanError::InvalidParam(format!(
            "mate_offset {mate_offset} is too large for chunked scanning"
        )));
    }
    let mut hits = Vec::new();
    'regions: for region in regions.iter().filter(|r| r.perms.read && !r.is_empty()) {
        let mut full = false;
        visit_region_chunks(mem, region, overlap, |view| {
            let mut off = aligned_offset(view, region, 4);
            while off + span <= view.data.len() && off < view.start_limit {
                if view.is_valid(off, span) {
                    let a = LittleEndian::read_u32(&view.data[off..off + 4]);
                    let b = LittleEndian::read_u32(
                        &view.data[off + mate_offset..off + mate_offset + 4],
                    );
                    let matched = match rule {
                        PairedRule::XorConst { constant } => a != 0 && (a ^ b) == constant,
                        PairedRule::SumConst { constant } => {
                            a != 0 && a.wrapping_add(b) == constant
                        }
                        PairedRule::BitwiseNot => a != 0 && b == !a,
                        PairedRule::Negated => a != 0 && b == a.wrapping_neg(),
                    };
                    if matched {
                        hits.push(PairedMatch {
                            primary_addr: view.addr + off as u64,
                            mate_addr: view.addr + (off + mate_offset) as u64,
                            primary_raw: a,
                            mate_raw: b,
                        });
                        if hits.len() >= max_hits {
                            full = true;
                            return false;
                        }
                    }
                }
                off += 4;
            }
            true
        });
        if full {
            break 'regions;
        }
    }
    Ok(hits)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AffineMatch {
    pub addr: u64,
    pub multiplier: i64,
    pub bias: i64,
}

/// Solve `encoded = a * x + b` (integer affine encoding) given 3 snapshots of `(addr, raw_i32)`
/// corresponding to known logical values `(x1, x2, x3)`.
pub fn scan_affine_encoded(
    snap1: &[(u64, i32)],
    snap2: &[(u64, i32)],
    snap3: &[(u64, i32)],
    x: (i64, i64, i64),
    max_hits: usize,
) -> Result<Vec<AffineMatch>, ScanError> {
    let dx12 = x.1 - x.0;
    let dx23 = x.2 - x.1;
    if dx12 == 0 || dx23 == 0 {
        return Err(ScanError::InvalidParam(
            "affine samples must have distinct logical values".into(),
        ));
    }
    let len = snap1.len().min(snap2.len()).min(snap3.len());
    let mut hits = Vec::new();
    for i in 0..len {
        let (addr, c1) = snap1[i];
        if snap2[i].0 != addr || snap3[i].0 != addr {
            continue;
        }
        let c1 = i64::from(c1);
        let c2 = i64::from(snap2[i].1);
        let c3 = i64::from(snap3[i].1);
        let dc12 = c2 - c1;
        let dc23 = c3 - c2;
        if dc12 == 0 {
            continue;
        }
        if dc12 % dx12 != 0 {
            continue;
        }
        let a = dc12 / dx12;
        if a * dx23 == dc23 {
            let b = c1 - a * x.0;
            hits.push(AffineMatch {
                addr,
                multiplier: a,
                bias: b,
            });
            if hits.len() >= max_hits {
                break;
            }
        }
    }
    Ok(hits)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Trend {
    Changed,
    Unchanged,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CorrelationHit {
    pub addr: u64,
    pub matched_steps: usize,
    pub total_steps: usize,
    pub score: f64,
}

/// Tracks arbitrary memory slots across N user-triggered events.
/// Works even when values are encrypted with AES/custom cipher, because we correlate
/// *whether* a slot mutated (`Changed` vs `Unchanged`) with the expected event timeline.
#[derive(Debug, Clone)]
pub struct CorrelationTracker {
    addrs: Vec<u64>,
    prev: Vec<u32>,
    matched_steps: Vec<usize>,
    total_steps: usize,
}

impl CorrelationTracker {
    pub fn start(
        mem: &dyn ProcessMemory,
        regions: &[MemoryRegion],
        max_slots: usize,
    ) -> Result<Self, ScanError> {
        let mut addrs = Vec::new();
        let mut prev = Vec::new();
        if max_slots == 0 {
            return Ok(Self {
                addrs,
                prev,
                matched_steps: Vec::new(),
                total_steps: 0,
            });
        }
        'outer: for region in regions.iter().filter(|r| r.perms.read && !r.is_empty()) {
            let mut full = false;
            visit_region_chunks(mem, region, 3, |view| {
                let mut off = aligned_offset(view, region, 4);
                while off + 4 <= view.data.len() && off < view.start_limit {
                    if view.is_valid(off, 4) {
                        addrs.push(view.addr + off as u64);
                        prev.push(LittleEndian::read_u32(&view.data[off..off + 4]));
                        if addrs.len() >= max_slots {
                            full = true;
                            return false;
                        }
                    }
                    off += 4;
                }
                true
            });
            if full {
                break 'outer;
            }
        }
        let matched_steps = vec![0; addrs.len()];
        Ok(Self {
            addrs,
            prev,
            matched_steps,
            total_steps: 0,
        })
    }

    pub fn observe(&mut self, mem: &dyn ProcessMemory, expected: Trend) {
        self.total_steps += 1;
        for i in 0..self.addrs.len() {
            let Ok(curr) = mem.read_u32_le(self.addrs[i]) else {
                continue;
            };
            let changed = curr != self.prev[i];
            let ok = match expected {
                Trend::Changed => changed,
                Trend::Unchanged => !changed,
            };
            if ok {
                self.matched_steps[i] += 1;
            }
            self.prev[i] = curr;
        }
    }

    pub fn top_hits(&self, min_score: f64, limit: usize) -> Vec<CorrelationHit> {
        if self.total_steps == 0 {
            return Vec::new();
        }
        let mut hits: Vec<CorrelationHit> = self
            .addrs
            .iter()
            .enumerate()
            .filter_map(|(i, &addr)| {
                let score = self.matched_steps[i] as f64 / self.total_steps as f64;
                if score >= min_score {
                    Some(CorrelationHit {
                        addr,
                        matched_steps: self.matched_steps[i],
                        total_steps: self.total_steps,
                        score,
                    })
                } else {
                    None
                }
            })
            .collect();
        hits.sort_by(|a, b| {
            b.score
                .partial_cmp(&a.score)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.addr.cmp(&b.addr))
        });
        hits.truncate(limit);
        hits
    }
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
    fn paired_affine_and_correlation_detection() {
        let mem = BufferMemory::new(4);
        let mut data = vec![0u8; 64];
        // Paired bitwise-not checksum at 0x4008 and 0x400C
        data[8..12].copy_from_slice(&0x1234_5678u32.to_le_bytes());
        data[12..16].copy_from_slice(&(!0x1234_5678u32).to_le_bytes());
        mem.add_segment(0x4000, data);
        let regions = vec![rw_region(0x4000, 64)];

        let paired = scan_paired_checksum(&mem, &regions, 4, PairedRule::BitwiseNot, 10).unwrap();
        assert_eq!(paired.len(), 1);
        assert_eq!(paired[0].primary_addr, 0x4008);

        // Affine: enc = 7 * x + 42
        let s1 = vec![(0x5000, 7 * 10 + 42), (0x5004, 100)];
        let s2 = vec![(0x5000, 7 * 15 + 42), (0x5004, 100)];
        let s3 = vec![(0x5000, 7 * 22 + 42), (0x5004, 999)];
        let affine = scan_affine_encoded(&s1, &s2, &s3, (10, 15, 22), 10).unwrap();
        assert_eq!(affine.len(), 1);
        assert_eq!(affine[0].multiplier, 7);
        assert_eq!(affine[0].bias, 42);

        // Correlation tracker: mutate 0x4020 on Changed events, leave static on Unchanged
        let mut tracker = CorrelationTracker::start(&mem, &regions, 64).unwrap();
        mem.write_u32_le(0x4020, 0xAAAA_1111).unwrap();
        tracker.observe(&mem, Trend::Changed);
        tracker.observe(&mem, Trend::Unchanged);
        mem.write_u32_le(0x4020, 0xBBBB_2222).unwrap();
        tracker.observe(&mem, Trend::Changed);

        let top = tracker.top_hits(0.99, 5);
        assert_eq!(top.len(), 1);
        assert_eq!(top[0].addr, 0x4020);
        assert_eq!(top[0].matched_steps, 3);
    }
}
