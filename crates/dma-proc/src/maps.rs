//! `/proc/<pid>/maps` parser backed by `procfs-core` with Android region classification.

use crate::ProcError;
use procfs_core::process::{MMPermissions, MMapPath, MemoryMaps};
use procfs_core::FromRead;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io::Cursor;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Permissions {
    pub read: bool,
    pub write: bool,
    pub exec: bool,
    pub shared: bool,
}

impl Permissions {
    pub fn from_procfs(perms: MMPermissions) -> Self {
        Self {
            read: perms.contains(MMPermissions::READ),
            write: perms.contains(MMPermissions::WRITE),
            exec: perms.contains(MMPermissions::EXECUTE),
            shared: perms.contains(MMPermissions::SHARED),
        }
    }

    pub fn as_str(&self) -> String {
        format!(
            "{}{}{}{}",
            if self.read { 'r' } else { '-' },
            if self.write { 'w' } else { '-' },
            if self.exec { 'x' } else { '-' },
            if self.shared { 's' } else { 'p' },
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegionKind {
    ElfModule,
    Heap,
    Stack,
    Anonymous,
    Ashmem,
    Dmabuf,
    Vdso,
    Vvar,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryRegion {
    pub start: u64,
    pub end: u64,
    pub perms: Permissions,
    pub offset: u64,
    pub dev: String,
    pub inode: u64,
    pub pathname: Option<String>,
    pub kind: RegionKind,
}

impl MemoryRegion {
    pub fn len(&self) -> u64 {
        self.end.saturating_sub(self.start)
    }

    pub fn is_empty(&self) -> bool {
        self.end <= self.start
    }

    pub fn contains(&self, addr: u64) -> bool {
        addr >= self.start && addr < self.end
    }

    pub fn module_name(&self) -> Option<&str> {
        let path = self.pathname.as_deref()?;
        let clean = path.strip_suffix(" (deleted)").unwrap_or(path);
        Path::new(clean).file_name().and_then(|n| n.to_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleSummary {
    pub name: String,
    pub path: String,
    pub base: u64,
    pub end: u64,
    pub size: u64,
    pub segment_count: usize,
    pub has_exec: bool,
    pub has_write: bool,
    /// Trailing contiguous anonymous writable BSS size (including `-w-p` BSS pages).
    pub bss_size: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RegionFilter {
    pub readable_only: bool,
    pub writable_only: bool,
    pub executable_only: bool,
    pub anonymous_only: bool,
    pub exclude_special: bool,
    pub module_contains: Option<String>,
    pub min_size: Option<u64>,
    pub max_size: Option<u64>,
}

impl RegionFilter {
    pub fn readable_writable() -> Self {
        Self {
            readable_only: true,
            writable_only: true,
            exclude_special: true,
            ..Self::default()
        }
    }

    pub fn matches(&self, region: &MemoryRegion) -> bool {
        if self.readable_only && !region.perms.read {
            return false;
        }
        if self.writable_only && !region.perms.write {
            return false;
        }
        if self.executable_only && !region.perms.exec {
            return false;
        }
        if self.anonymous_only
            && !matches!(
                region.kind,
                RegionKind::Anonymous | RegionKind::Heap | RegionKind::Ashmem
            )
        {
            return false;
        }
        if self.exclude_special && matches!(region.kind, RegionKind::Vdso | RegionKind::Vvar) {
            return false;
        }
        if let Some(ref needle) = self.module_contains {
            let path = region.pathname.as_deref().unwrap_or("");
            if !path.contains(needle) {
                return false;
            }
        }
        let len = region.len();
        if let Some(min) = self.min_size {
            if len < min {
                return false;
            }
        }
        if let Some(max) = self.max_size {
            if len > max {
                return false;
            }
        }
        true
    }
}

fn classify_mmap_path(mpath: &MMapPath, perms: Permissions) -> (Option<String>, RegionKind) {
    match mpath {
        MMapPath::Anonymous | MMapPath::Rollup => (None, RegionKind::Anonymous),
        MMapPath::Heap => (Some("[heap]".into()), RegionKind::Heap),
        MMapPath::Stack => (Some("[stack]".into()), RegionKind::Stack),
        MMapPath::TStack(tid) => (Some(format!("[stack:{tid}]")), RegionKind::Stack),
        MMapPath::Vdso => (Some("[vdso]".into()), RegionKind::Vdso),
        MMapPath::Vvar => (Some("[vvar]".into()), RegionKind::Vvar),
        MMapPath::Vsyscall => (Some("[vsyscall]".into()), RegionKind::Vvar),
        MMapPath::Vsys(key) => (Some(format!("[vsys:{key}]")), RegionKind::Other),
        MMapPath::Path(pb) => {
            let path = pb.to_string_lossy().into_owned();
            let kind = classify_path_str(&path, perms);
            (Some(path), kind)
        }
        MMapPath::Other(raw) => {
            let path = raw.trim().to_string();
            let kind = classify_path_str(&path, perms);
            (if path.is_empty() { None } else { Some(path) }, kind)
        }
    }
}

fn classify_path_str(path: &str, perms: Permissions) -> RegionKind {
    if path.is_empty() {
        return RegionKind::Anonymous;
    }
    let unbracketed = path
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(path);
    if unbracketed == "heap"
        || unbracketed.starts_with("anon:scudo")
        || unbracketed.starts_with("anon:libc_malloc")
    {
        return RegionKind::Heap;
    }
    if unbracketed == "stack" || unbracketed.starts_with("stack:") {
        return RegionKind::Stack;
    }
    if unbracketed == "vdso" {
        return RegionKind::Vdso;
    }
    if unbracketed == "vvar" || unbracketed == "vsyscall" {
        return RegionKind::Vvar;
    }
    if unbracketed.starts_with("anon:") {
        return RegionKind::Anonymous;
    }
    if path.contains("ashmem") || path.starts_with("/memfd:") {
        return RegionKind::Ashmem;
    }
    if path.contains("dmabuf") || path.starts_with("/dmabuf:") {
        return RegionKind::Dmabuf;
    }
    let clean = path.strip_suffix(" (deleted)").unwrap_or(path);
    if clean.ends_with(".so")
        || clean.contains(".so.")
        || clean.ends_with(".oat")
        || clean.ends_with(".odex")
        || clean.starts_with("/system/bin/")
        || clean.starts_with("/vendor/bin/")
        || (clean.starts_with('/') && perms.exec)
    {
        return RegionKind::ElfModule;
    }
    RegionKind::Other
}

/// Parse `/proc/<pid>/maps` text using `procfs-core`.
/// Normalizes anonymous lines without trailing spaces (common on trimmed Android `/proc/<pid>/maps`).
pub fn parse_maps(content: &str) -> Result<Vec<MemoryRegion>, ProcError> {
    let mut normalized = String::with_capacity(content.len() + 64);
    for raw in content.lines() {
        let trimmed = raw.trim_end();
        if trimmed.is_empty() {
            continue;
        }
        normalized.push_str(trimmed);
        // `procfs-core` expects a 6th `splitn(6, ' ')` token even for anonymous mappings.
        if trimmed.split(' ').count() == 5 {
            normalized.push(' ');
        }
        normalized.push('\n');
    }

    let parsed = MemoryMaps::from_read(Cursor::new(normalized.as_bytes())).map_err(|e| {
        ProcError::MalformedMapsLine {
            line: 0,
            detail: e.to_string(),
        }
    })?;

    let mut regions = Vec::with_capacity(parsed.0.len());
    for entry in parsed.0 {
        let (start, end) = entry.address;
        if end < start {
            return Err(ProcError::MalformedMapsLine {
                line: regions.len() + 1,
                detail: format!("end ({end:#x}) < start ({start:#x})"),
            });
        }
        let perms = Permissions::from_procfs(entry.perms);
        let (pathname, kind) = classify_mmap_path(&entry.pathname, perms);
        let dev = format!("{:02x}:{:02x}", entry.dev.0, entry.dev.1);
        regions.push(MemoryRegion {
            start,
            end,
            perms,
            offset: entry.offset,
            dev,
            inode: entry.inode,
            pathname,
            kind,
        });
    }
    Ok(regions)
}

/// Read and parse `/proc/<pid>/maps`.
pub fn read_process_maps(pid: u32) -> Result<Vec<MemoryRegion>, ProcError> {
    let path = format!("/proc/{pid}/maps");
    let content = fs::read_to_string(path)?;
    parse_maps(&content)
}

/// Group file-backed ELF module mappings into module summaries with base/end bounds.
pub fn summarize_modules(regions: &[MemoryRegion]) -> Vec<ModuleSummary> {
    let mut grouped: BTreeMap<String, ModuleSummary> = BTreeMap::new();
    for r in regions {
        let Some(ref path) = r.pathname else {
            continue;
        };
        if !path.starts_with('/') {
            continue;
        }
        let clean = path.strip_suffix(" (deleted)").unwrap_or(path);
        let name = Path::new(clean)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(clean)
            .to_string();

        grouped
            .entry(path.clone())
            .and_modify(|m| {
                m.base = m.base.min(r.start);
                m.end = m.end.max(r.end);
                m.size = m.end.saturating_sub(m.base);
                m.segment_count += 1;
                m.has_exec |= r.perms.exec;
                m.has_write |= r.perms.write;
            })
            .or_insert_with(|| ModuleSummary {
                name,
                path: path.clone(),
                base: r.start,
                end: r.end,
                size: r.len(),
                segment_count: 1,
                has_exec: r.perms.exec,
                has_write: r.perms.write,
                bss_size: 0,
            });
    }
    let mut modules: Vec<ModuleSummary> = grouped.into_values().collect();
    // Attach immediately contiguous anonymous writable BSS segments (including `-w-p` BSS).
    for m in &mut modules {
        let mut cursor = m.end;
        for r in regions {
            if r.start == cursor
                && matches!(r.kind, RegionKind::Anonymous)
                && r.perms.write
                && !r.perms.exec
            {
                m.bss_size = m.bss_size.saturating_add(r.len());
                cursor = r.end;
            }
        }
    }
    modules
}

/// Identify anonymous `rwx` mappings (JIT / dynamically unpacked code) as pseudo-modules.
pub fn find_rwx_pseudo_modules(regions: &[MemoryRegion]) -> Vec<MemoryRegion> {
    regions
        .iter()
        .filter(|r| {
            matches!(r.kind, RegionKind::Anonymous | RegionKind::Ashmem)
                && r.perms.read
                && r.perms.write
                && r.perms.exec
                && !r.is_empty()
        })
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_ANDROID_MAPS: &str = "\
70a0000000-70a0040000 r--p 00000000 fd:04 12345  /data/app/com.example/lib/arm64/libil2cpp.so
70a0040000-70a0200000 r-xp 00040000 fd:04 12345  /data/app/com.example/lib/arm64/libil2cpp.so
70a0200000-70a0210000 rw-p 00200000 fd:04 12345  /data/app/com.example/lib/arm64/libil2cpp.so
7100000000-7100100000 rw-p 00000000 00:00 0      [anon:scudo:primary]
7100100000-7100120000 rw-p 00000000 00:00 0
7100200000-7100210000 rw-s 00000000 00:01 999    /dmabuf:system (deleted)
7ff0000000-7ff0021000 rw-p 00000000 00:00 0      [stack]
7ff0040000-7ff0041000 r-xp 00000000 00:00 0      [vdso]
";

    #[test]
    fn parses_android_maps_and_modules() {
        let regions = parse_maps(SAMPLE_ANDROID_MAPS).unwrap();
        assert_eq!(regions.len(), 8);
        assert_eq!(regions[0].kind, RegionKind::ElfModule);
        assert_eq!(regions[3].kind, RegionKind::Heap);
        assert_eq!(regions[4].kind, RegionKind::Anonymous);
        assert_eq!(regions[5].kind, RegionKind::Dmabuf);
        assert_eq!(
            regions[5].pathname.as_deref(),
            Some("/dmabuf:system (deleted)")
        );
        assert_eq!(regions[6].kind, RegionKind::Stack);
        assert_eq!(regions[7].kind, RegionKind::Vdso);

        let mods = summarize_modules(&regions);
        let il2cpp = mods.iter().find(|m| m.name == "libil2cpp.so").unwrap();
        assert_eq!(il2cpp.base, 0x70a0000000);
        assert_eq!(il2cpp.end, 0x70a0210000);
        assert_eq!(il2cpp.segment_count, 3);
        assert!(il2cpp.has_exec && il2cpp.has_write);
    }

    #[test]
    fn reads_self_maps() {
        let regions = read_process_maps(std::process::id()).unwrap();
        assert!(!regions.is_empty());
        assert!(regions.iter().any(|r| r.perms.read));
    }
}
