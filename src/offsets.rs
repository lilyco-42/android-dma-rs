//! Sy offline RVA offset table parsing and read-only probing.

use dma_proc::{
    read_process_maps, summarize_modules, LinuxProcessMemory, ModuleSummary, ProcessMemory,
};
use serde::Serialize;
use std::fmt::Write as _;
use std::fs;

pub const DEFAULT_OFFSET_TABLE: &str = "/storage/emulated/0/Sy美化/Sy离线偏移表.txt";
pub const MAX_OFFSETS: usize = 256;
pub const MAX_READ_BYTES: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OffsetEntry {
    pub rva: String,
    pub address: Option<String>,
    pub ok: bool,
    pub hex: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OffsetReport {
    pub pid: u32,
    pub module: String,
    pub module_path: String,
    pub base: String,
    pub table_path: String,
    pub read_len: usize,
    pub auto_selected: bool,
    pub readable_count: usize,
    pub entries: Vec<OffsetEntry>,
}

/// Parse comma/whitespace-separated hexadecimal RVAs, ignoring `#` comments.
pub fn parse_offset_table(text: &str) -> Result<Vec<u64>, String> {
    let mut offsets = Vec::new();
    for (line_no, raw) in text.lines().enumerate() {
        let line = raw.split('#').next().unwrap_or("");
        for token in line.split(|c: char| c.is_whitespace() || c == ',' || c == ';') {
            let token = token.trim();
            if token.is_empty() {
                continue;
            }
            let hex_part = token
                .strip_prefix("0x")
                .or_else(|| token.strip_prefix("0X"))
                .unwrap_or(token);
            if hex_part.is_empty() || !hex_part.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err(format!("invalid offset at line {}: {token}", line_no + 1));
            }
            if offsets.len() >= MAX_OFFSETS {
                return Err(format!("too many offsets (max {MAX_OFFSETS})"));
            }
            offsets
                .push(u64::from_str_radix(hex_part, 16).map_err(|e| {
                    format!("invalid offset at line {}: {token}: {e}", line_no + 1)
                })?);
        }
    }
    if offsets.is_empty() {
        return Err("offset table is empty".into());
    }
    Ok(offsets)
}

fn resolve_module<'a>(
    modules: &'a [ModuleSummary],
    needle: &str,
) -> Result<&'a ModuleSummary, String> {
    if let Some(exact) = modules
        .iter()
        .find(|m| m.name == needle || m.path == needle)
    {
        return Ok(exact);
    }
    let matches: Vec<_> = modules
        .iter()
        .filter(|m| m.name.contains(needle) || m.path.contains(needle))
        .collect();
    match matches.as_slice() {
        [] => Err(format!("module not found: {needle}")),
        [only] => Ok(only),
        many => {
            let names = many
                .iter()
                .map(|m| m.path.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            Err(format!("module name is ambiguous ({needle}): {names}"))
        }
    }
}

fn module_score(
    mem: &dyn ProcessMemory,
    module: &ModuleSummary,
    offsets: &[u64],
    read_len: usize,
) -> usize {
    let mut buf = vec![0u8; read_len];
    let mut score = 0usize;
    for &rva in offsets {
        let Some(addr) = module.base.checked_add(rva) else {
            continue;
        };
        let Some(end) = addr.checked_add(read_len as u64) else {
            continue;
        };
        if end > module.end {
            continue;
        }
        if mem.read_exact_at(addr, &mut buf).is_ok() {
            score += 1;
        }
    }
    score
}

fn select_best_module<'a>(
    mem: &dyn ProcessMemory,
    modules: &'a [ModuleSummary],
    offsets: &[u64],
    read_len: usize,
) -> Result<&'a ModuleSummary, String> {
    let mut best: Option<(usize, u64, &ModuleSummary)> = None;
    for module in modules {
        if !module.has_exec || !module.path.starts_with('/') {
            continue;
        }
        let score = module_score(mem, module, offsets, read_len);
        if score == 0 {
            continue;
        }
        let replace = match best {
            None => true,
            Some((best_score, best_size, _)) => {
                score > best_score || (score == best_score && module.size > best_size)
            }
        };
        if replace {
            best = Some((score, module.size, module));
        }
    }
    best.map(|(_, _, module)| module)
        .ok_or_else(|| "no executable module matched the offset table".to_string())
}

/// Resolve and read the given RVAs relative to the target module mapping base.
/// When `module` is `None`, the executable module with the most readable in-bounds RVAs is used.
pub fn probe_offsets(
    pid: u32,
    module: Option<&str>,
    table_path: &str,
    read_len: usize,
) -> Result<OffsetReport, String> {
    if read_len == 0 || read_len > MAX_READ_BYTES {
        return Err(format!("read_len must be between 1 and {MAX_READ_BYTES}"));
    }
    let text = fs::read_to_string(table_path)
        .map_err(|e| format!("failed to read offset table {table_path}: {e}"))?;
    let offsets = parse_offset_table(&text)?;
    let regions = read_process_maps(pid).map_err(|e| format!("failed to read maps: {e}"))?;
    let modules = summarize_modules(&regions);
    let mem = LinuxProcessMemory::open_auto(pid);
    let (found, auto_selected) = match module {
        Some(needle) => (resolve_module(&modules, needle)?, false),
        None => (
            select_best_module(&mem, &modules, &offsets, read_len)?,
            true,
        ),
    };

    let mut entries = Vec::with_capacity(offsets.len());
    let mut readable_count = 0usize;
    for rva in offsets {
        let Some(addr) = found.base.checked_add(rva) else {
            entries.push(OffsetEntry {
                rva: format!("{rva:#x}"),
                address: None,
                ok: false,
                hex: None,
                error: Some("address overflow".into()),
            });
            continue;
        };
        let mut buf = vec![0u8; read_len];
        match mem.read_exact_at(addr, &mut buf) {
            Ok(()) => {
                readable_count += 1;
                let mut hex_str = String::with_capacity(read_len * 2);
                for b in &buf {
                    let _ = write!(&mut hex_str, "{b:02x}");
                }
                entries.push(OffsetEntry {
                    rva: format!("{rva:#x}"),
                    address: Some(format!("{addr:#x}")),
                    ok: true,
                    hex: Some(hex_str),
                    error: None,
                });
            }
            Err(e) => entries.push(OffsetEntry {
                rva: format!("{rva:#x}"),
                address: Some(format!("{addr:#x}")),
                ok: false,
                hex: None,
                error: Some(e.to_string()),
            }),
        }
    }

    Ok(OffsetReport {
        pid,
        module: found.name.clone(),
        module_path: found.path.clone(),
        base: format!("{:#x}", found.base),
        table_path: table_path.to_string(),
        read_len,
        auto_selected,
        readable_count,
        entries,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use dma_proc::BufferMemory;

    fn module(name: &str, base: u64, size: u64) -> ModuleSummary {
        ModuleSummary {
            name: name.into(),
            path: format!("/system/lib64/{name}"),
            base,
            end: base + size,
            size,
            segment_count: 1,
            has_exec: true,
            has_write: false,
            bss_size: 0,
        }
    }

    #[test]
    fn parses_comma_and_comment_lines() {
        let text = "00000000003649c0,0000000000034130\n# note\n0x389fa0 0x3A0FC0\n";
        assert_eq!(
            parse_offset_table(text).unwrap(),
            vec![0x3649c0, 0x34130, 0x389fa0, 0x3a0fc0]
        );
    }

    #[test]
    fn rejects_empty_and_invalid() {
        assert!(parse_offset_table("# only comment\n").is_err());
        assert!(parse_offset_table("nothex").is_err());
        assert!(parse_offset_table("0x").is_err());
    }

    #[test]
    fn auto_selects_module_with_most_in_bounds_readable_offsets() {
        let mem = BufferMemory::new(1);
        mem.add_segment(0x10000, vec![0x11; 0x400]);
        mem.add_segment(0x20000, vec![0x22; 0x400]);
        let modules = vec![
            module("partial.so", 0x10000, 0x200),
            module("best.so", 0x20000, 0x400),
        ];
        let offsets = [0x100u64, 0x180, 0x300];
        let selected = select_best_module(&mem, &modules, &offsets, 8).unwrap();
        assert_eq!(selected.name, "best.so");
        assert_eq!(module_score(&mem, selected, &offsets, 8), 3);
    }
}
