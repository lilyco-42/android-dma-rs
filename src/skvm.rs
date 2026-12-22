//! Static inspection and extraction of SkVM-protected ELF binaries.

use object::{Object, ObjectSection};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SkvmSection {
    pub name: String,
    pub address: String,
    pub size: u64,
    pub file_offset: Option<String>,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SkvmThunk {
    pub section: String,
    pub stub_address: String,
    pub dispatcher: Option<String>,
    pub vm_index: Option<u32>,
    pub table_address: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SkvmBytecode {
    pub rva: String,
    pub encoded_len: u64,
    pub encrypted: bool,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SkvmReport {
    pub file: String,
    pub vm_sections: Vec<SkvmSection>,
    pub thunks: Vec<SkvmThunk>,
    pub bytecode: Option<SkvmBytecode>,
    pub strings: Vec<String>,
    pub extracted: Vec<String>,
}

struct ElfView<'a> {
    sections: Vec<(String, u64, u64, &'a [u8])>,
}

impl<'a> ElfView<'a> {
    fn contains_vm_name(name: &str) -> bool {
        name.starts_with(".skvmp") || name.starts_with(".s") && name.ends_with(".x")
    }

    fn section_data(&self, name: &str) -> Option<(u64, &'a [u8])> {
        self.sections
            .iter()
            .find(|(n, _, _, _)| n == name)
            .map(|(_, addr, _, data)| (*addr, *data))
    }

    fn read_at(&self, address: u64, len: usize) -> Option<&'a [u8]> {
        for (_, base, size, data) in &self.sections {
            let end = base.saturating_add(*size);
            if address >= *base && address.saturating_add(len as u64) <= end {
                let off = (address - base) as usize;
                return data.get(off..off + len);
            }
        }
        None
    }

    fn read_u64(&self, address: u64) -> Option<u64> {
        self.read_at(address, 8)
            .and_then(|b| b.try_into().ok())
            .map(u64::from_le_bytes)
    }
}

fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut out = String::with_capacity(64);
    for b in digest {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Decode an AArch64 `B` instruction at `pc` to its absolute target.
fn decode_b(pc: u64, insn: u32) -> Option<u64> {
    if insn & 0xfc00_0000 != 0x1400_0000 {
        return None;
    }
    let imm = ((insn & 0x03ff_ffff) as i32) << 6 >> 4;
    Some(pc.wrapping_add(imm as i64 as u64))
}

/// Decode an AArch64 `ADR` instruction at `pc` to its absolute target.
fn decode_adr(pc: u64, insn: u32) -> Option<u64> {
    if insn & 0x9f00_0000 != 0x1000_0000 {
        return None;
    }
    let immlo = (insn >> 29) & 0x3;
    let immhi = (insn >> 5) & 0x7ffff;
    let imm = (((immhi << 2) | immlo) as i32) << 11 >> 11;
    Some(pc.wrapping_add(imm as i64 as u64))
}

fn movz_w17_imm(insn: u32) -> Option<u32> {
    if insn & 0xffe0_001f == 0x5280_0011 {
        Some((insn >> 5) & 0xffff)
    } else {
        None
    }
}

fn movk_w17_imm(insn: u32) -> Option<u32> {
    if insn & 0xffe0_001f == 0x72a0_0011 {
        Some((insn >> 5) & 0xffff)
    } else {
        None
    }
}

fn parse_stub(view: &ElfView<'_>, stub: u64) -> (Option<u32>, Option<u64>, Option<u64>) {
    let Some(insns) = view.read_at(stub, 32) else {
        return (None, None, None);
    };
    let words: Vec<u32> = insns
        .chunks_exact(4)
        .filter_map(|c| c.try_into().ok().map(u32::from_le_bytes))
        .collect();
    if words.len() < 6 {
        return (None, None, None);
    }
    let index = movz_w17_imm(words[3]).map(|low| {
        let high = movk_w17_imm(words[4]).unwrap_or(0);
        low | (high << 16)
    });
    let table = decode_adr(stub + 8, words[2]);
    let dispatcher = decode_b(stub + 20, words[5]);
    (index, table, dispatcher)
}

pub fn inspect_skvm(path: &str, extract_dir: Option<&str>) -> Result<SkvmReport, String> {
    let raw = fs::read(path).map_err(|e| format!("failed to read {path}: {e}"))?;
    let file = object::File::parse(&*raw).map_err(|e| format!("failed to parse ELF: {e}"))?;

    let mut view_sections = Vec::new();
    let mut vm_sections = Vec::new();
    for sec in file.sections() {
        let name = sec.name().unwrap_or("").to_string();
        let data = sec.data().unwrap_or(&[]);
        let addr = sec.address();
        let size = sec.size();
        view_sections.push((name.clone(), addr, size, data));
        if ElfView::contains_vm_name(&name) {
            vm_sections.push(SkvmSection {
                name: name.clone(),
                address: format!("{addr:#x}"),
                size,
                file_offset: sec.file_range().map(|(off, _)| format!("{off:#x}")),
                sha256: sha256_hex(data),
            });
        }
    }
    let view = ElfView {
        sections: view_sections,
    };

    let mut thunks = Vec::new();
    let mut table_address = None;
    let mut dispatcher = None;
    let mut index_table = Vec::new();
    for (name, addr, size, data) in &view.sections {
        if !name.starts_with(".skvmp.fn.v1.") {
            continue;
        }
        index_table.push((name.clone(), *addr, *size));
        let Some(first) = data
            .get(..4)
            .and_then(|b| b.try_into().ok())
            .map(u32::from_le_bytes)
        else {
            continue;
        };
        let Some(stub) = decode_b(*addr, first) else {
            continue;
        };
        let (vm_index, table, disp) = parse_stub(&view, stub);
        if dispatcher.is_none() {
            dispatcher = disp;
        }
        if table_address.is_none() {
            table_address = table;
        }
        thunks.push(SkvmThunk {
            section: name.clone(),
            stub_address: format!("{stub:#x}"),
            dispatcher: disp.map(|d| format!("{d:#x}")),
            vm_index,
            table_address: table.map(|t| format!("{t:#x}")),
        });
    }

    let bytecode = table_address.and_then(|table| {
        let rva = view.read_u64(table)?;
        let encoded_len = view.read_u64(table + 8)?;
        let data_start = view.section_data(".skvmp.text")?.0;
        let data_len = view.section_data(".skvmp.text")?.1.len() as u64;
        if rva < data_start || rva.checked_add(encoded_len)? > data_start + data_len {
            return None;
        }
        let bytes = view.read_at(rva, encoded_len as usize)?;
        let encrypted = bytes
            .iter()
            .filter(|b| !b.is_ascii_graphic() && !b.is_ascii_whitespace())
            .count()
            * 4
            > bytes.len();
        Some(SkvmBytecode {
            rva: format!("{rva:#x}"),
            encoded_len,
            encrypted,
            sha256: sha256_hex(bytes),
        })
    });

    let mut strings = Vec::new();
    for (name, _, _, data) in &view.sections {
        if name != ".skvmp.text" {
            continue;
        }
        for needle in ["SKVMSTR1", "/proc/self/auxv", "frida", "SKVM"] {
            if data.windows(needle.len()).any(|w| w == needle.as_bytes()) {
                strings.push(needle.to_string());
            }
        }
    }

    let mut extracted = Vec::new();
    if let Some(dir) = extract_dir {
        fs::create_dir_all(dir).map_err(|e| format!("failed to create {dir}: {e}"))?;
        for (name, addr, _, data) in &view.sections {
            if !ElfView::contains_vm_name(name) {
                continue;
            }
            let file_name = format!("{}.{addr:#x}.bin", name.trim_start_matches('.'));
            let out = Path::new(dir).join(&file_name);
            fs::write(&out, data).map_err(|e| format!("failed to write {}: {e}", out.display()))?;
            extracted.push(out.to_string_lossy().into_owned());
        }
        if let (Some(table), Some(bc)) = (table_address, &bytecode) {
            let rva = view.read_u64(table).unwrap_or(0);
            if let Some((_, data)) = view.section_data(".skvmp.text") {
                let section_base = view.section_data(".skvmp.text").unwrap().0;
                let off = (rva - section_base) as usize;
                if let Some(bytes) = data.get(off..off + bc.encoded_len as usize) {
                    let out = Path::new(dir).join("skvm-bytecode.bin");
                    fs::write(&out, bytes)
                        .map_err(|e| format!("failed to write {}: {e}", out.display()))?;
                    extracted.push(out.to_string_lossy().into_owned());
                }
            }
        }
    }

    Ok(SkvmReport {
        file: path.to_string(),
        vm_sections,
        thunks,
        bytecode,
        strings,
        extracted,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_known_branch_and_adr() {
        assert_eq!(decode_b(0xd87aac, 0x17ffff79), Some(0xd87890));
        assert_eq!(decode_adr(0xd87aa0, 0x10ffff50), Some(0xd87a88));
        assert_eq!(decode_adr(0xd87ab8, 0x10fffe90), Some(0xd87a88));
        assert!(decode_b(0xd87aac, 0x0000_0000).is_none());
    }

    #[test]
    fn decodes_w17_index() {
        assert_eq!(movz_w17_imm(0x5280f671), Some(0x7b3));
        assert_eq!(movk_w17_imm(0x72a00011), Some(0));
        assert_eq!(movz_w17_imm(0x5280f711), Some(0x7b8));
    }
}
