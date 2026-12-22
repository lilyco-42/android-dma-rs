//! Stateful fuzzy memory scanner:
//! supports unknown initial snapshot, increased/decreased/changed/unchanged,
//! exact delta, range, tolerance filters, and undo history.

use crate::scanbuf::{aligned_offset, visit_region_chunks};
use crate::value::ValueType;
use crate::ScanError;
use dma_proc::{MemoryRegion, ProcessMemory};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum FuzzyCondition {
    Increased,
    Decreased,
    Changed,
    Unchanged,
    IncreasedBy { delta: f64, tolerance: f64 },
    DecreasedBy { delta: f64, tolerance: f64 },
    InRange { min: f64, max: f64 },
    ApproxEqual { target: f64, tolerance: f64 },
}

impl FuzzyCondition {
    pub fn matches(&self, prev: f64, curr: f64) -> bool {
        match *self {
            Self::Increased => curr > prev,
            Self::Decreased => curr < prev,
            Self::Changed => (curr - prev).abs() > f64::EPSILON,
            Self::Unchanged => (curr - prev).abs() <= f64::EPSILON,
            Self::IncreasedBy { delta, tolerance } => {
                ((curr - prev) - delta).abs() <= tolerance.abs()
            }
            Self::DecreasedBy { delta, tolerance } => {
                ((prev - curr) - delta).abs() <= tolerance.abs()
            }
            Self::InRange { min, max } => curr >= min && curr <= max,
            Self::ApproxEqual { target, tolerance } => (curr - target).abs() <= tolerance.abs(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FuzzyEntry {
    pub addr: u64,
    pub value: f64,
}

#[derive(Debug, Clone)]
pub struct FuzzySession {
    value_type: ValueType,
    align: usize,
    candidates: Vec<FuzzyEntry>,
    history: Vec<Vec<FuzzyEntry>>,
}

impl FuzzySession {
    /// Capture an initial snapshot of all aligned values in `regions`.
    pub fn initial_snapshot(
        mem: &dyn ProcessMemory,
        regions: &[MemoryRegion],
        value_type: ValueType,
        align: Option<usize>,
        max_candidates: usize,
    ) -> Result<Self, ScanError> {
        let step = align.unwrap_or_else(|| value_type.default_align()).max(1);
        let width = value_type.size();
        let mut candidates = Vec::new();

        if max_candidates == 0 {
            return Ok(Self {
                value_type,
                align: step,
                candidates,
                history: Vec::new(),
            });
        }
        'outer: for region in regions.iter().filter(|r| r.perms.read && !r.is_empty()) {
            let mut full = false;
            let overlap = width.saturating_sub(1);
            visit_region_chunks(mem, region, overlap, |view| {
                let mut off = aligned_offset(view, region, step);
                while off + width <= view.data.len() && off < view.start_limit {
                    if view.is_valid(off, width) {
                        if let Some(val) = value_type.decode_f64(&view.data[off..off + width]) {
                            candidates.push(FuzzyEntry {
                                addr: view.addr + off as u64,
                                value: val,
                            });
                            if candidates.len() >= max_candidates {
                                full = true;
                                return false;
                            }
                        }
                    }
                    off += step;
                }
                true
            });
            if full {
                break 'outer;
            }
        }

        Ok(Self {
            value_type,
            align: step,
            candidates,
            history: Vec::new(),
        })
    }

    pub fn align(&self) -> usize {
        self.align
    }

    pub fn candidates(&self) -> &[FuzzyEntry] {
        &self.candidates
    }

    pub fn len(&self) -> usize {
        self.candidates.len()
    }

    pub fn is_empty(&self) -> bool {
        self.candidates.is_empty()
    }

    /// Re-read current values for every candidate and retain those matching `cond`.
    pub fn refine(
        &mut self,
        mem: &dyn ProcessMemory,
        cond: &FuzzyCondition,
    ) -> Result<usize, ScanError> {
        let width = self.value_type.size();
        let mut next = Vec::with_capacity(self.candidates.len() / 2 + 1);
        let mut raw = [0u8; 8];

        for entry in &self.candidates {
            if mem.read_exact_at(entry.addr, &mut raw[..width]).is_err() {
                continue;
            }
            let Some(curr) = self.value_type.decode_f64(&raw[..width]) else {
                continue;
            };
            if cond.matches(entry.value, curr) {
                next.push(FuzzyEntry {
                    addr: entry.addr,
                    value: curr,
                });
            }
        }

        self.history
            .push(std::mem::replace(&mut self.candidates, next));
        Ok(self.candidates.len())
    }

    /// Revert to the previous snapshot state.
    pub fn undo(&mut self) -> Result<usize, ScanError> {
        let prev = self.history.pop().ok_or(ScanError::NoSnapshot)?;
        self.candidates = prev;
        Ok(self.candidates.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dma_proc::{BufferMemory, Permissions, RegionKind};

    #[test]
    fn fuzzy_workflow_increased_decreased_range_and_undo() {
        let mem = BufferMemory::new(2);
        let mut data = vec![0u8; 64];
        data[0..4].copy_from_slice(&100i32.to_le_bytes());
        data[4..8].copy_from_slice(&500i32.to_le_bytes());
        mem.add_segment(0x2000, data);
        let regions = vec![MemoryRegion {
            start: 0x2000,
            end: 0x2040,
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
        }];

        let mut session =
            FuzzySession::initial_snapshot(&mem, &regions, ValueType::I32, Some(4), 1024).unwrap();
        assert_eq!(session.len(), 16);

        // Mutate addr 0x2000: 100 -> 125 (+25); addr 0x2004: 500 -> 450 (-50)
        mem.write_u32_le(0x2000, 125).unwrap();
        mem.write_u32_le(0x2004, 450).unwrap();

        session
            .refine(
                &mem,
                &FuzzyCondition::IncreasedBy {
                    delta: 25.0,
                    tolerance: 0.01,
                },
            )
            .unwrap();
        assert_eq!(session.len(), 1);
        assert_eq!(session.candidates()[0].addr, 0x2000);

        // Undo back to 16 candidates, then filter Decreased + InRange
        session.undo().unwrap();
        assert_eq!(session.len(), 16);
        session.refine(&mem, &FuzzyCondition::Decreased).unwrap();
        assert_eq!(session.len(), 1);
        assert_eq!(session.candidates()[0].addr, 0x2004);
    }
}
