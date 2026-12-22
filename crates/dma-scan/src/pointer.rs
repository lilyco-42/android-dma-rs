//! Multi-level pointer chain reverse scanner with snapshot serialization & restart revalidation.

use crate::scanbuf::{aligned_offset, visit_region_chunks};
use crate::ScanError;
use byteorder::{ByteOrder, LittleEndian};
use dma_proc::{
    summarize_modules, MemoryRegion, ModuleSummary, PointerWidth, ProcessMemory, RegionKind,
};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PointerScanConfig {
    pub max_depth: usize,
    pub max_offset: u64,
    pub max_results: usize,
    pub ptr_width: PointerWidth,
}

impl Default for PointerScanConfig {
    fn default() -> Self {
        Self {
            max_depth: 3,
            max_offset: 0x1000,
            max_results: 256,
            ptr_width: PointerWidth::Bits64,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PointerChain {
    pub module_name: String,
    pub module_offset: u64,
    pub offsets: Vec<i64>,
    pub resolved_addr: u64,
}

/// Reverse index of `(pointed_target, pointer_slot_addr)` sorted by `pointed_target`.
#[derive(Debug, Clone)]
pub struct PointerMap {
    /// Sorted by `0` (pointed_target) for fast binary-search range queries.
    entries: Vec<(u64, u64)>,
    ptr_width: PointerWidth,
}

impl PointerMap {
    pub fn build(
        mem: &dyn ProcessMemory,
        regions: &[MemoryRegion],
        ptr_width: PointerWidth,
    ) -> Self {
        let valid_ranges: Vec<(u64, u64)> = regions
            .iter()
            .filter(|r| r.perms.read && !r.is_empty())
            .map(|r| (r.start, r.end))
            .collect();

        let step = ptr_width.bytes();
        let mut entries: Vec<(u64, u64)> = regions
            .par_iter()
            .filter(|r| r.perms.read && !r.is_empty())
            .flat_map(|region| {
                let mut local = Vec::new();
                let overlap = step.saturating_sub(1);
                visit_region_chunks(mem, region, overlap, |view| {
                    let mut off = aligned_offset(view, region, step);
                    while off + step <= view.data.len() && off < view.start_limit {
                        if view.is_valid(off, step) {
                            let target = match ptr_width {
                                PointerWidth::Bits64 => {
                                    LittleEndian::read_u64(&view.data[off..off + 8])
                                }
                                PointerWidth::Bits32 => {
                                    u64::from(LittleEndian::read_u32(&view.data[off..off + 4]))
                                }
                            };
                            if is_in_ranges(&valid_ranges, target) {
                                local.push((target, view.addr + off as u64));
                            }
                        }
                        off += step;
                    }
                    true
                });
                local
            })
            .collect();

        entries.sort_unstable_by_key(|&(target, slot)| (target, slot));
        Self { entries, ptr_width }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Return all `(pointed_target, pointer_slot)` where `target_addr - max_offset <= pointed_target <= target_addr`.
    pub fn pointers_reaching(&self, target_addr: u64, max_offset: u64) -> &[(u64, u64)] {
        let low = target_addr.saturating_sub(max_offset);
        let start = self.entries.partition_point(|&(t, _)| t < low);
        let end = self.entries.partition_point(|&(t, _)| t <= target_addr);
        &self.entries[start..end]
    }

    pub fn ptr_width(&self) -> PointerWidth {
        self.ptr_width
    }
}

fn is_in_ranges(sorted_or_raw: &[(u64, u64)], addr: u64) -> bool {
    if addr < 0x1000 {
        return false;
    }
    sorted_or_raw
        .iter()
        .any(|&(start, end)| addr >= start && addr < end)
}

fn find_static_module<'a>(
    addr: u64,
    regions: &[MemoryRegion],
    modules: &'a [ModuleSummary],
) -> Option<(&'a ModuleSummary, u64)> {
    let reg = regions.iter().find(|r| r.contains(addr))?;
    if reg.kind != RegionKind::ElfModule {
        return None;
    }
    let path = reg.pathname.as_deref()?;
    let module = modules.iter().find(|m| m.path == path)?;
    Some((module, addr - module.base))
}

/// Reverse BFS from `target_addr` up to `config.max_depth` levels until reaching static ELF modules.
pub fn scan_pointer_chains(
    pmap: &PointerMap,
    regions: &[MemoryRegion],
    target_addr: u64,
    config: &PointerScanConfig,
) -> Vec<PointerChain> {
    let modules = summarize_modules(regions);
    let mut results = Vec::new();
    // Queue holds (current_target_addr, reversed_offsets_from_target)
    let mut queue: VecDeque<(u64, Vec<i64>)> = VecDeque::new();
    queue.push_back((target_addr, Vec::new()));

    while let Some((cur_target, rev_offsets)) = queue.pop_front() {
        if results.len() >= config.max_results {
            break;
        }
        if rev_offsets.len() >= config.max_depth {
            continue;
        }
        for &(pointed, slot_addr) in pmap.pointers_reaching(cur_target, config.max_offset) {
            let offset = (cur_target - pointed) as i64;
            let mut next_rev = rev_offsets.clone();
            next_rev.push(offset);

            if let Some((module, mod_off)) = find_static_module(slot_addr, regions, &modules) {
                let mut forward_offsets = next_rev.clone();
                forward_offsets.reverse();
                results.push(PointerChain {
                    module_name: module.name.clone(),
                    module_offset: mod_off,
                    offsets: forward_offsets,
                    resolved_addr: target_addr,
                });
                if results.len() >= config.max_results {
                    break;
                }
            } else if next_rev.len() < config.max_depth {
                queue.push_back((slot_addr, next_rev));
            }
        }
    }
    results
}

/// Serializable pointer scan snapshot supporting restart revalidation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PointerSnapshot {
    pub ptr_width: PointerWidth,
    pub chains: Vec<PointerChain>,
}

impl PointerSnapshot {
    pub fn new(ptr_width: PointerWidth, chains: Vec<PointerChain>) -> Self {
        Self { ptr_width, chains }
    }

    pub fn to_json(&self) -> Result<String, ScanError> {
        Ok(serde_json::to_string_pretty(self)?)
    }

    pub fn from_json(text: &str) -> Result<Self, ScanError> {
        Ok(serde_json::from_str(text)?)
    }

    /// Re-resolve every saved chain against a new process instance (`new_mem` + `new_regions`).
    /// Keeps only chains that still resolve (and match `expected_target` when provided).
    pub fn revalidate(
        &self,
        new_mem: &dyn ProcessMemory,
        new_regions: &[MemoryRegion],
        expected_target: Option<u64>,
    ) -> Vec<PointerChain> {
        let modules = summarize_modules(new_regions);
        let mut surviving = Vec::new();

        for chain in &self.chains {
            let Some(module) = modules.iter().find(|m| m.name == chain.module_name) else {
                continue;
            };
            let base = module.base.wrapping_add(chain.module_offset);
            let Ok(resolved) = new_mem.resolve_pointer_chain(base, &chain.offsets, self.ptr_width)
            else {
                continue;
            };
            if expected_target.is_none_or(|exp| exp == resolved) {
                surviving.push(PointerChain {
                    module_name: chain.module_name.clone(),
                    module_offset: chain.module_offset,
                    offsets: chain.offsets.clone(),
                    resolved_addr: resolved,
                });
            }
        }
        surviving
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dma_proc::{BufferMemory, Permissions};

    fn make_region(start: u64, len: u64, path: Option<&str>, kind: RegionKind) -> MemoryRegion {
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
            pathname: path.map(str::to_string),
            kind,
        }
    }

    #[test]
    fn pointer_scan_snapshot_and_restart_revalidation() {
        // Run 1: libgame.so @ 0x100000 -> heap1 @ 0x200000 -> heap2 @ 0x300000 + 0x28
        let mem1 = BufferMemory::new(10);
        mem1.add_segment(0x100000, vec![0; 0x1000]);
        mem1.add_segment(0x200000, vec![0; 0x1000]);
        mem1.add_segment(0x300000, vec![0; 0x1000]);
        mem1.write_u64_le(0x100040, 0x200000).unwrap();
        mem1.write_u64_le(0x200010, 0x300000).unwrap();
        let regions1 = vec![
            make_region(
                0x100000,
                0x1000,
                Some("/data/app/libgame.so"),
                RegionKind::ElfModule,
            ),
            make_region(0x200000, 0x1000, None, RegionKind::Heap),
            make_region(0x300000, 0x1000, None, RegionKind::Heap),
        ];

        let pmap = PointerMap::build(&mem1, &regions1, PointerWidth::Bits64);
        let chains = scan_pointer_chains(&pmap, &regions1, 0x300028, &PointerScanConfig::default());
        assert_eq!(chains.len(), 1);
        assert_eq!(chains[0].module_name, "libgame.so");
        assert_eq!(chains[0].module_offset, 0x40);
        assert_eq!(chains[0].offsets, vec![0x10, 0x28]);

        // Serialize snapshot and revalidate after ASLR restart (new bases!)
        let snap = PointerSnapshot::new(PointerWidth::Bits64, chains);
        let json = snap.to_json().unwrap();
        let reloaded = PointerSnapshot::from_json(&json).unwrap();

        let mem2 = BufferMemory::new(20);
        mem2.add_segment(0x700000, vec![0; 0x1000]);
        mem2.add_segment(0x800000, vec![0; 0x1000]);
        mem2.add_segment(0x900000, vec![0; 0x1000]);
        mem2.write_u64_le(0x700040, 0x800000).unwrap();
        mem2.write_u64_le(0x800010, 0x900000).unwrap();
        let regions2 = vec![
            make_region(
                0x700000,
                0x1000,
                Some("/data/app/libgame.so"),
                RegionKind::ElfModule,
            ),
            make_region(0x800000, 0x1000, None, RegionKind::Heap),
            make_region(0x900000, 0x1000, None, RegionKind::Heap),
        ];

        let valid = reloaded.revalidate(&mem2, &regions2, Some(0x900028));
        assert_eq!(valid.len(), 1);
        assert_eq!(valid[0].resolved_addr, 0x900028);
    }
}
