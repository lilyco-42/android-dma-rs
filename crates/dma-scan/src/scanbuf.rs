//! Chunked, fault-tolerant region traversal shared by all memory scanners.
//! Avoids reading huge mappings into one allocation and skips unreadable guard pages.

use dma_proc::{MemoryRegion, ProcessMemory};

pub(crate) const CHUNK_SIZE: usize = 0x8000;
const PAGE_SIZE: usize = 4096;

pub(crate) struct ChunkView {
    /// Address of `data[0]`.
    pub addr: u64,
    pub data: Vec<u8>,
    /// Per-byte readability; false for zero-filled failed pages.
    pub valid: Vec<bool>,
    /// Exclusive start-position limit for non-duplicating overlap scans.
    pub start_limit: usize,
}

impl ChunkView {
    pub fn is_valid(&self, off: usize, len: usize) -> bool {
        if len == 0 || off.checked_add(len).is_none_or(|end| end > self.data.len()) {
            return false;
        }
        self.valid[off..off + len].iter().all(|&v| v)
    }
}

pub(crate) fn read_chunk_tolerant(
    mem: &dyn ProcessMemory,
    addr: u64,
    len: usize,
) -> (Vec<u8>, Vec<bool>) {
    let mut data = vec![0u8; len];
    let mut valid = vec![false; len];
    if len == 0 {
        return (data, valid);
    }
    if mem.read_exact_at(addr, &mut data).is_ok() {
        valid.fill(true);
        return (data, valid);
    }
    data.fill(0);
    let mut offset = 0usize;
    while offset < len {
        let cur = addr.wrapping_add(offset as u64);
        let page_rem = PAGE_SIZE - (cur as usize % PAGE_SIZE);
        let step = (len - offset).min(page_rem);
        if mem
            .read_exact_at(cur, &mut data[offset..offset + step])
            .is_ok()
        {
            valid[offset..offset + step].fill(true);
        }
        offset += step;
    }
    (data, valid)
}

/// Visit a region in bounded chunks with `overlap` bytes of carry-over so a needle of
/// length `overlap + 1` spanning a chunk boundary is still matched exactly once.
/// Returning `false` from `f` stops iteration of this region early.
pub(crate) fn visit_region_chunks<F>(
    mem: &dyn ProcessMemory,
    region: &MemoryRegion,
    overlap: usize,
    mut f: F,
) where
    F: FnMut(&ChunkView) -> bool,
{
    if region.is_empty() {
        return;
    }
    let overlap = overlap.min(CHUNK_SIZE - 1);
    let chunk_size = CHUNK_SIZE;
    let step = chunk_size - overlap;
    let mut addr = region.start;
    while addr < region.end {
        let remaining = (region.end - addr).min(chunk_size as u64) as usize;
        let is_last = addr + remaining as u64 >= region.end;
        let (data, valid) = read_chunk_tolerant(mem, addr, remaining);
        let start_limit = if is_last {
            remaining
        } else {
            remaining.saturating_sub(overlap)
        };
        let view = ChunkView {
            addr,
            data,
            valid,
            start_limit,
        };
        if !f(&view) {
            break;
        }
        if is_last {
            break;
        }
        addr = addr.saturating_add(step as u64);
    }
}

/// First offset in a chunk whose absolute address is aligned relative to `region.start`.
pub(crate) fn aligned_offset(view: &ChunkView, region: &MemoryRegion, step: usize) -> usize {
    if step <= 1 {
        return 0;
    }
    let global_off = view.addr.saturating_sub(region.start);
    let rem = (global_off % step as u64) as usize;
    if rem == 0 {
        0
    } else {
        step - rem
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dma_proc::{BufferMemory, Permissions, RegionKind};

    fn region(start: u64, len: u64) -> MemoryRegion {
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
    fn chunked_walk_skips_guard_pages_and_preserves_global_view() {
        let mem = BufferMemory::new(1);
        let r = region(0x10000, 0x1_0000);
        mem.add_segment(0x10000, vec![0x11; 0x4000]);
        // 0x14000..0x1c000 unreadable guard hole
        mem.add_segment(0x1c000, vec![0x22; 0x4000]);
        let mut seen_chunks = 0usize;
        let mut saw_first = false;
        let mut saw_tail = false;
        visit_region_chunks(&mem, &r, 3, |view| {
            seen_chunks += 1;
            if view.is_valid(0, 1) && view.data[0] == 0x11 {
                saw_first = true;
            }
            if let Some(off) = view.data.iter().position(|&b| b == 0x22) {
                if view.is_valid(off, 1) {
                    saw_tail = true;
                }
            }
            true
        });
        assert!(seen_chunks >= 2);
        assert!(saw_first && saw_tail);
    }
}
