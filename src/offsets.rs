//! Sy offline RVA offset table parsing and read-only probing.

use dma_proc::{read_process_maps, summarize_modules, LinuxProcessMemory, ProcessMemory};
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
    modules: &'a [dma_proc::ModuleSummary],
    needle: &str,
) -> Result<&'a dma_proc::ModuleSummary, String> {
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

/// Resolve and read the given RVAs relative to the target module mapping base.
pub fn probe_offsets(
    pid: u32,
    module: &str,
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
    let found = resolve_module(&modules, module)?;
    let mem = LinuxProcessMemory::open_auto(pid);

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
        readable_count,
        entries,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
