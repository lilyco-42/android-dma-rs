//! ELF module base, `PT_LOAD` load-bias, RVA/file-offset conversion, Build-ID, and symbol resolution.

use crate::ProcError;
use object::elf::{FileHeader32, FileHeader64, PT_LOAD};
use object::read::elf::{FileHeader, ProgramHeader};
use object::{Endianness, Object, ObjectSymbol};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoadSegment {
    pub vaddr: u64,
    pub memsz: u64,
    pub file_offset: u64,
    pub filesz: u64,
    pub flags: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElfLayout {
    pub path: Option<PathBuf>,
    pub is_64bit: bool,
    pub min_vaddr: u64,
    pub runtime_base: u64,
    pub load_bias: i128,
    pub build_id: Option<String>,
    pub segments: Vec<LoadSegment>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SymbolAddress {
    pub name: String,
    pub elf_vaddr: u64,
    pub rva: u64,
    pub runtime_va: u64,
    pub file_offset: Option<u64>,
}

impl ElfLayout {
    pub fn from_file(path: impl AsRef<Path>, runtime_base: u64) -> Result<Self, ProcError> {
        let path = path.as_ref();
        let bytes = fs::read(path)?;
        Self::from_bytes(&bytes, runtime_base, Some(path.to_path_buf()))
    }

    pub fn from_bytes(
        bytes: &[u8],
        runtime_base: u64,
        path: Option<PathBuf>,
    ) -> Result<Self, ProcError> {
        if bytes.len() < 16 || &bytes[0..4] != b"\x7fELF" {
            return Err(ProcError::ElfParse {
                path,
                detail: "not an ELF binary".into(),
            });
        }
        let is_64bit = match bytes[4] {
            1 => false,
            2 => true,
            class => {
                return Err(ProcError::ElfParse {
                    path,
                    detail: format!("unsupported ELF class: {class}"),
                });
            }
        };

        let segments = if is_64bit {
            parse_load_segments_64(bytes, &path)?
        } else {
            parse_load_segments_32(bytes, &path)?
        };
        if segments.is_empty() {
            return Err(ProcError::ElfParse {
                path,
                detail: "ELF contains no PT_LOAD segments".into(),
            });
        }

        let min_vaddr = segments.iter().map(|s| s.vaddr & !0xfff).min().unwrap_or(0);
        let load_bias = i128::from(runtime_base) - i128::from(min_vaddr);

        let build_id = object::File::parse(bytes)
            .ok()
            .and_then(|obj| obj.build_id().ok().flatten().map(hex::encode));

        Ok(Self {
            path,
            is_64bit,
            min_vaddr,
            runtime_base,
            load_bias,
            build_id,
            segments,
        })
    }

    /// Convert a runtime virtual address to an RVA relative to `runtime_base`.
    pub fn va_to_rva(&self, runtime_va: u64) -> Option<u64> {
        runtime_va.checked_sub(self.runtime_base)
    }

    /// Convert an RVA (relative to `runtime_base`) to a runtime virtual address.
    pub fn rva_to_va(&self, rva: u64) -> Option<u64> {
        self.runtime_base.checked_add(rva)
    }

    /// Convert an ELF static virtual address (`p_vaddr` space) to runtime VA using `load_bias`.
    pub fn elf_vaddr_to_runtime_va(&self, elf_vaddr: u64) -> Option<u64> {
        (i128::from(elf_vaddr) + self.load_bias).try_into().ok()
    }

    /// Convert a runtime VA back to ELF static `p_vaddr` space.
    pub fn runtime_va_to_elf_vaddr(&self, runtime_va: u64) -> Option<u64> {
        (i128::from(runtime_va) - self.load_bias).try_into().ok()
    }

    /// Convert a runtime VA to its ELF file offset (if backed by file bytes, not BSS).
    pub fn va_to_file_offset(&self, runtime_va: u64) -> Option<u64> {
        let elf_va = self.runtime_va_to_elf_vaddr(runtime_va)?;
        for seg in &self.segments {
            if elf_va >= seg.vaddr && elf_va < seg.vaddr.saturating_add(seg.filesz) {
                return Some(seg.file_offset + (elf_va - seg.vaddr));
            }
        }
        None
    }

    /// Convert an ELF file offset to runtime VA.
    pub fn file_offset_to_va(&self, file_offset: u64) -> Option<u64> {
        for seg in &self.segments {
            if file_offset >= seg.file_offset
                && file_offset < seg.file_offset.saturating_add(seg.filesz)
            {
                let elf_va = seg.vaddr + (file_offset - seg.file_offset);
                return self.elf_vaddr_to_runtime_va(elf_va);
            }
        }
        None
    }
}

/// Resolve an exported or static symbol in an ELF binary to its runtime virtual address.
pub fn resolve_symbol_in_bytes(
    bytes: &[u8],
    runtime_base: u64,
    symbol_name: &str,
    path: Option<PathBuf>,
) -> Result<Option<SymbolAddress>, ProcError> {
    let layout = ElfLayout::from_bytes(bytes, runtime_base, path.clone())?;
    let obj = object::File::parse(bytes).map_err(|e| ProcError::ElfParse {
        path,
        detail: e.to_string(),
    })?;

    let found = obj
        .dynamic_symbols()
        .chain(obj.symbols())
        .find(|s| s.name().ok() == Some(symbol_name) && s.address() != 0);

    let Some(sym) = found else {
        return Ok(None);
    };

    let elf_vaddr = sym.address();
    let runtime_va = layout
        .elf_vaddr_to_runtime_va(elf_vaddr)
        .unwrap_or(runtime_base.wrapping_add(elf_vaddr));
    let rva = layout.va_to_rva(runtime_va).unwrap_or(elf_vaddr);
    let file_offset = layout.va_to_file_offset(runtime_va);

    Ok(Some(SymbolAddress {
        name: symbol_name.to_string(),
        elf_vaddr,
        rva,
        runtime_va,
        file_offset,
    }))
}

pub fn resolve_symbol_in_file(
    path: impl AsRef<Path>,
    runtime_base: u64,
    symbol_name: &str,
) -> Result<Option<SymbolAddress>, ProcError> {
    let path = path.as_ref();
    let bytes = fs::read(path)?;
    resolve_symbol_in_bytes(&bytes, runtime_base, symbol_name, Some(path.to_path_buf()))
}

fn parse_load_segments_64(
    bytes: &[u8],
    path: &Option<PathBuf>,
) -> Result<Vec<LoadSegment>, ProcError> {
    let header = FileHeader64::<Endianness>::parse(bytes).map_err(|e| ProcError::ElfParse {
        path: path.clone(),
        detail: e.to_string(),
    })?;
    let endian = header.endian().map_err(|e| ProcError::ElfParse {
        path: path.clone(),
        detail: e.to_string(),
    })?;
    let phdrs = header
        .program_headers(endian, bytes)
        .map_err(|e| ProcError::ElfParse {
            path: path.clone(),
            detail: e.to_string(),
        })?;
    Ok(phdrs
        .iter()
        .filter(|p| p.p_type(endian) == PT_LOAD)
        .map(|p| LoadSegment {
            vaddr: p.p_vaddr(endian),
            memsz: p.p_memsz(endian),
            file_offset: p.p_offset(endian),
            filesz: p.p_filesz(endian),
            flags: p.p_flags(endian),
        })
        .collect())
}

fn parse_load_segments_32(
    bytes: &[u8],
    path: &Option<PathBuf>,
) -> Result<Vec<LoadSegment>, ProcError> {
    let header = FileHeader32::<Endianness>::parse(bytes).map_err(|e| ProcError::ElfParse {
        path: path.clone(),
        detail: e.to_string(),
    })?;
    let endian = header.endian().map_err(|e| ProcError::ElfParse {
        path: path.clone(),
        detail: e.to_string(),
    })?;
    let phdrs = header
        .program_headers(endian, bytes)
        .map_err(|e| ProcError::ElfParse {
            path: path.clone(),
            detail: e.to_string(),
        })?;
    Ok(phdrs
        .iter()
        .filter(|p| p.p_type(endian) == PT_LOAD)
        .map(|p| LoadSegment {
            vaddr: u64::from(p.p_vaddr(endian)),
            memsz: u64::from(p.p_memsz(endian)),
            file_offset: u64::from(p.p_offset(endian)),
            filesz: u64::from(p.p_filesz(endian)),
            flags: p.p_flags(endian),
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_current_executable_elf_layout() {
        let exe = std::env::current_exe().unwrap();
        let layout = ElfLayout::from_file(&exe, 0x5555_0000_0000).unwrap();
        assert!(layout.is_64bit);
        assert!(!layout.segments.is_empty());
        let first = &layout.segments[0];
        let va = layout.elf_vaddr_to_runtime_va(first.vaddr).unwrap();
        assert_eq!(layout.va_to_file_offset(va), Some(first.file_offset));
        assert_eq!(layout.file_offset_to_va(first.file_offset), Some(va));
    }
}
