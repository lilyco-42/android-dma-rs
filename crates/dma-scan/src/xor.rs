//! XOR-obfuscated value search:
//! 1. Known XOR key (32-bit and 64-bit)
//! 2. Unknown adjacent-slot XOR key (e.g. Unity ObscuredInt: `[key, value ^ key]` or `[value ^ key, key]`)
//! 3. Unknown static XOR key via differential sampling (`c1 ^ c2 == v1 ^ v2 => key = c1 ^ v1`)

use crate::ScanError;
use byteorder::{ByteOrder, LittleEndian};
use dma_proc::{MemoryRegion, ProcessMemory};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XorMatch {
    pub addr: u64,
    pub key: u64,
    pub key_addr: Option<u64>,
    pub raw_encoded: u64,
    pub decoded: u64,
}

pub fn scan_xor_known_u32(
    mem: &dyn ProcessMemory,
    regions: &[MemoryRegion],
    plain: u32,
    key: u32,
    max_hits: usize,
) -> Result<Vec<XorMatch>, ScanError> {
    let encoded = plain ^ key;
    let mut hits = Vec::new();
    for region in regions.iter().filter(|r| r.perms.read && !r.is_empty()) {
        let Ok(buf) = mem.read_bytes(region.start, region.len() as usize) else {
            continue;
        };
        let mut off = 0usize;
        while off + 4 <= buf.len() {
            let v = LittleEndian::read_u32(&buf[off..off + 4]);
            if v == encoded {
                hits.push(XorMatch {
                    addr: region.start + off as u64,
                    key: u64::from(key),
                    key_addr: None,
                    raw_encoded: u64::from(v),
                    decoded: u64::from(plain),
                });
                if hits.len() >= max_hits {
                    return Ok(hits);
                }
            }
            off += 4;
        }
    }
    Ok(hits)
}

pub fn scan_xor_known_u64(
    mem: &dyn ProcessMemory,
    regions: &[MemoryRegion],
    plain: u64,
    key: u64,
    max_hits: usize,
) -> Result<Vec<XorMatch>, ScanError> {
    let encoded = plain ^ key;
    let mut hits = Vec::new();
    for region in regions.iter().filter(|r| r.perms.read && !r.is_empty()) {
        let Ok(buf) = mem.read_bytes(region.start, region.len() as usize) else {
            continue;
        };
        let mut off = 0usize;
        while off + 8 <= buf.len() {
            let v = LittleEndian::read_u64(&buf[off..off + 8]);
            if v == encoded {
                hits.push(XorMatch {
                    addr: region.start + off as u64,
                    key,
                    key_addr: None,
                    raw_encoded: v,
                    decoded: plain,
                });
                if hits.len() >= max_hits {
                    return Ok(hits);
                }
            }
            off += 8;
        }
    }
    Ok(hits)
}

/// Search for unknown XOR-obfuscated `u32` where the key is stored at one of `key_offsets`
/// relative to the encoded value (for example `[-4, 4, -8, 8]`).
pub fn scan_xor_adjacent_key(
    mem: &dyn ProcessMemory,
    regions: &[MemoryRegion],
    target_plain: u32,
    key_offsets: &[isize],
    max_hits: usize,
) -> Result<Vec<XorMatch>, ScanError> {
    let mut hits = Vec::new();
    for region in regions.iter().filter(|r| r.perms.read && !r.is_empty()) {
        let Ok(buf) = mem.read_bytes(region.start, region.len() as usize) else {
            continue;
        };
        let mut off = 0usize;
        while off + 4 <= buf.len() {
            let raw = LittleEndian::read_u32(&buf[off..off + 4]);
            for &koff in key_offsets {
                let kpos = off as isize + koff;
                if kpos < 0 || (kpos as usize) + 4 > buf.len() {
                    continue;
                }
                let kpos = kpos as usize;
                let key = LittleEndian::read_u32(&buf[kpos..kpos + 4]);
                // Skip trivial zero-key matches unless caller specifically wants them elsewhere.
                if key == 0 {
                    continue;
                }
                if (raw ^ key) == target_plain {
                    hits.push(XorMatch {
                        addr: region.start + off as u64,
                        key: u64::from(key),
                        key_addr: Some(region.start + kpos as u64),
                        raw_encoded: u64::from(raw),
                        decoded: u64::from(target_plain),
                    });
                    if hits.len() >= max_hits {
                        return Ok(hits);
                    }
                }
            }
            off += 4;
        }
    }
    Ok(hits)
}

/// Differential scanner for an unknown static XOR key across two or more samples.
/// If memory stores `c_i = v_i ^ key`, then `c1 ^ c2 == v1 ^ v2` eliminates `key`.
#[derive(Debug, Clone)]
pub struct XorDiffSession {
    first_plain: u32,
    snapshot: Vec<(u64, u32)>,
}

impl XorDiffSession {
    pub fn capture_first(
        mem: &dyn ProcessMemory,
        regions: &[MemoryRegion],
        first_plain: u32,
        max_slots: usize,
    ) -> Result<Self, ScanError> {
        let mut snapshot = Vec::new();
        'outer: for region in regions.iter().filter(|r| r.perms.read && !r.is_empty()) {
            let Ok(buf) = mem.read_bytes(region.start, region.len() as usize) else {
                continue;
            };
            let mut off = 0usize;
            while off + 4 <= buf.len() {
                let val = LittleEndian::read_u32(&buf[off..off + 4]);
                snapshot.push((region.start + off as u64, val));
                if snapshot.len() >= max_slots {
                    break 'outer;
                }
                off += 4;
            }
        }
        Ok(Self {
            first_plain,
            snapshot,
        })
    }

    pub fn resolve_second(
        &self,
        mem: &dyn ProcessMemory,
        second_plain: u32,
        max_hits: usize,
    ) -> Result<Vec<XorMatch>, ScanError> {
        let expected_xor = self.first_plain ^ second_plain;
        let mut hits = Vec::new();
        for &(addr, c1) in &self.snapshot {
            let Ok(c2) = mem.read_u32_le(addr) else {
                continue;
            };
            if (c1 ^ c2) == expected_xor {
                let key = c1 ^ self.first_plain;
                if key == 0 {
                    continue;
                }
                hits.push(XorMatch {
                    addr,
                    key: u64::from(key),
                    key_addr: None,
                    raw_encoded: u64::from(c2),
                    decoded: u64::from(second_plain),
                });
                if hits.len() >= max_hits {
                    break;
                }
            }
        }
        Ok(hits)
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
    fn xor_known_adjacent_and_differential_unknown_key() {
        let mem = BufferMemory::new(3);
        let mut data = vec![0u8; 128];
        let key: u32 = 0x5A3C_9911;
        // Adjacent ObscuredInt layout at 0x3010 (key) and 0x3014 (encoded)
        data[0x10..0x14].copy_from_slice(&key.to_le_bytes());
        data[0x14..0x18].copy_from_slice(&(777u32 ^ key).to_le_bytes());
        // Static unknown key at 0x3040
        let secret_key: u32 = 0xDEAD_BEEF;
        data[0x40..0x44].copy_from_slice(&(100u32 ^ secret_key).to_le_bytes());
        mem.add_segment(0x3000, data);
        let regions = vec![rw_region(0x3000, 128)];

        let known = scan_xor_known_u32(&mem, &regions, 777, key, 10).unwrap();
        assert_eq!(known.len(), 1);
        assert_eq!(known[0].addr, 0x3014);

        let adj = scan_xor_adjacent_key(&mem, &regions, 777, &[-4, 4], 10).unwrap();
        assert!(adj
            .iter()
            .any(|m| m.addr == 0x3014 && m.key == u64::from(key) && m.key_addr == Some(0x3010)));

        let diff = XorDiffSession::capture_first(&mem, &regions, 100, 1024).unwrap();
        mem.write_u32_le(0x3040, 250u32 ^ secret_key).unwrap();
        let resolved = diff.resolve_second(&mem, 250, 10).unwrap();
        assert_eq!(resolved.len(), 1);
        assert_eq!(resolved[0].addr, 0x3040);
        assert_eq!(resolved[0].key, u64::from(secret_key));
    }
}
