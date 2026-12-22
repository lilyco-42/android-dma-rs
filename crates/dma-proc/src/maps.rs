//! `/proc/<pid>/maps` parser backed by `procfs-core` with Android region classification,
//! anti-fragmentation module normalization, module segment resolution, and scan-region policy.

use crate::ProcError;
use procfs_core::process::{MMPermissions, MMapPath, MemoryMaps};
use procfs_core::FromRead;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io::Cursor;
use std::path::Path;

const MODULE_CLUSTER_GAP: u64 = 0x1000_0000; // 16 MiB
const BSS_GUARD_SLACK: u64 = 0x3000; // one guard page tolerance

const SCAN_EXCLUDE_PREFIXES: &[&str] = &["/dev/", "/system/", "/vendor/", "/apex/"];
const SCAN_EXCLUDE_KEYWORDS: &[&str] = &[
    ".oat", ".art", ".odex", ".vdex", ".dex", ".ttf", "dalvik", "gralloc", "ashmem",
];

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

    /// Linux kernel `prot` bitmask: 1 = R, 2 = W, 4 = X.
    pub fn from_prot(prot: u8) -> Self {
        Self {
            read: prot & 1 != 0,
            write: prot & 2 != 0,
            exec: prot & 4 != 0,
            shared: false,
        }
    }

    pub fn prot(&self) -> u8 {
        (u8::from(self.read)) | (u8::from(self.write) << 1) | (u8::from(self.exec) << 2)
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

/// One normalized module segment, mirroring `struct segment_info` in the kernel driver.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleSegment {
    /// Normalized topological index (`-1` = trailing anonymous BSS).
    pub index: i32,
    /// Normalized Linux `prot` mask: 1 = R, 2 = W, 4 = X.
    pub prot: u8,
    pub start: u64,
    pub end: u64,
}

impl ModuleSegment {
    pub fn len(&self) -> u64 {
        self.end.saturating_sub(self.start)
    }

    pub fn is_empty(&self) -> bool {
        self.end <= self.start
    }

    pub fn perms(&self) -> Permissions {
        Permissions::from_prot(self.prot)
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
    /// Normalized physical segments (anti-fragmentation / decoy defense applied).
    pub segments: Vec<ModuleSegment>,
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

/// Group file-backed ELF module mappings into normalized module summaries.
///
/// This mirrors the kernel driver's `virtual_memory_enum` post-processing:
/// 1. sort segments by physical address;
/// 2. cluster segments with gaps > 16 MiB and keep the largest cluster (decoy defense);
/// 3. preserve trailing anonymous BSS even when `-w-p` / just past the cluster end;
/// 4. assign topological tags (RO/RX/RW/BSS) up to the first native data segment;
/// 5. normalize `prot` to canonical values (1/5/3) and stitch adjacent same-tag segments;
/// 6. re-number non-BSS segment indices sequentially from 0.
pub fn summarize_modules(regions: &[MemoryRegion]) -> Vec<ModuleSummary> {
    let mut modules: Vec<ModuleSummary> = Vec::new();
    let mut key_to_idx: BTreeMap<String, usize> = BTreeMap::new();
    // On Android (`/data/` process libraries present) mirror the driver's `/data/` whitelist.
    // On desktop Linux hosts without `/data/` mappings, fall back to all private absolute paths
    // so libc/libdl etc. remain resolvable.
    let data_whitelist = regions.iter().any(|r| {
        r.pathname
            .as_deref()
            .is_some_and(|p| p.starts_with("/data/"))
            && !r.perms.shared
    });
    let mut last_mod_idx: Option<usize> = None;
    let mut prev: Option<&MemoryRegion> = None;

    for r in regions {
        // Kernel driver module whitelist: only `/data/` mappings are treated as ELF modules.
        let file_path = r.pathname.as_deref().filter(|p| {
            !r.perms.shared
                && if data_whitelist {
                    p.starts_with("/data/")
                } else {
                    p.starts_with('/') && !p.starts_with("/dev/")
                }
        });
        if let Some(path) = file_path {
            let clean = path.strip_suffix(" (deleted)").unwrap_or(path);
            let name = Path::new(clean)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(clean)
                .to_string();
            let idx = match key_to_idx.get(path) {
                Some(&idx) => idx,
                None => {
                    let idx = modules.len();
                    key_to_idx.insert(path.to_string(), idx);
                    modules.push(ModuleSummary {
                        name,
                        path: path.to_string(),
                        base: r.start,
                        end: r.end,
                        size: r.len(),
                        segment_count: 0,
                        has_exec: false,
                        has_write: false,
                        bss_size: 0,
                        segments: Vec::new(),
                    });
                    idx
                }
            };
            modules[idx].segments.push(ModuleSegment {
                index: 0,
                prot: r.perms.prot(),
                start: r.start,
                end: r.end,
            });
            last_mod_idx = Some(idx);
            prev = Some(r);
            continue;
        } else if r.perms.read && r.perms.write && r.perms.exec && !r.is_empty() {
            // RWX pseudo-module (JIT / unpacked code): mirrors the driver's fallback collection.
            let name = rwx_pseudo_module_name(r);
            modules.push(ModuleSummary {
                name: name.clone(),
                path: name,
                base: r.start,
                end: r.end,
                size: r.len(),
                segment_count: 1,
                has_exec: true,
                has_write: true,
                bss_size: 0,
                segments: vec![ModuleSegment {
                    index: 0,
                    prot: r.perms.prot(),
                    start: r.start,
                    end: r.end,
                }],
            });
            last_mod_idx = None;
            prev = Some(r);
            continue;
        } else if let (Some(prev_reg), Some(idx)) = (prev, last_mod_idx) {
            // Anonymous contiguous writable mapping (BSS); write is sufficient, read is optional.
            if r.pathname.is_none() && r.start == prev_reg.end && r.perms.write {
                modules[idx].segments.push(ModuleSegment {
                    index: -1,
                    prot: r.perms.prot(),
                    start: r.start,
                    end: r.end,
                });
                // Keep BSS chain attached for further anonymous trailing fragments.
            } else if r.pathname.is_some()
                || r.start != prev_reg.end
                || (!r.pathname.is_some() && !r.perms.write)
            {
                last_mod_idx = None;
            }
        } else {
            last_mod_idx = None;
        }
        prev = Some(r);
    }

    for module in &mut modules {
        normalize_module_segments(module);
    }
    modules.sort_by_key(|m| m.base);
    modules
}

fn normalize_module_segments(module: &mut ModuleSummary) {
    if module.segments.is_empty() {
        return;
    }

    // Step 1: pure physical address ordering.
    module.segments.sort_by_key(|s| (s.start, s.end));

    // Step 2: volume clustering (largest physical cluster is the real library body).
    let seg0 = &module.segments[0];
    let mut current_base = seg0.start;
    let mut current_end = seg0.end;
    let mut current_volume = seg0.end.saturating_sub(seg0.start);
    let mut max_volume = 0u64;
    let mut best_base = current_base;
    let mut best_end = current_end;

    for seg in &module.segments[1..] {
        if seg.start >= current_end && seg.start - current_end > MODULE_CLUSTER_GAP {
            if current_volume > max_volume {
                max_volume = current_volume;
                best_base = current_base;
                best_end = current_end;
            }
            current_base = seg.start;
            current_end = seg.end;
            current_volume = seg.end.saturating_sub(seg.start);
        } else if seg.end > current_end {
            let increment_start = seg.start.max(current_end);
            current_volume = current_volume.saturating_add(seg.end.saturating_sub(increment_start));
            current_end = seg.end;
        }
    }
    if current_volume > max_volume {
        best_base = current_base;
        best_end = current_end;
    }

    // Step 3: drop decoy segments far outside the cluster, keeping trailing BSS near the end.
    let mut kept: Vec<ModuleSegment> = Vec::with_capacity(module.segments.len());
    for seg in module.segments.drain(..) {
        if seg.start >= best_base && seg.end <= best_end {
            kept.push(seg);
        } else if seg.index == -1
            && seg.start >= best_base
            && seg.start <= best_end.saturating_add(BSS_GUARD_SLACK)
        {
            best_end = best_end.max(seg.end);
            kept.push(seg);
        }
    }
    module.segments = kept;
    if module.segments.is_empty() {
        return;
    }

    // Step 4: topology tagging up to the first native data segment (write && !exec).
    let first_data_idx = module
        .segments
        .iter()
        .position(|s| s.index != -1 && (s.prot & 2 != 0) && (s.prot & 4 == 0));
    for j in 0..module.segments.len() {
        if module.segments[j].index == -1 {
            continue;
        }
        let prot = module.segments[j].prot;
        let tag = if j == 0 {
            if prot & 4 == 0 && prot & 2 == 0 {
                1
            } else if prot & 4 != 0 {
                0
            } else {
                2
            }
        } else if first_data_idx.is_some_and(|fd| j < fd) || prot & 4 != 0 {
            0
        } else if prot & 2 != 0 {
            2
        } else {
            1
        };
        module.segments[j].index = tag;
    }

    // Step 5: canonicalize prot based on authoritative topology tag.
    for seg in &mut module.segments {
        seg.prot = match seg.index {
            1 => 1,
            0 => 5,
            2 | -1 => 3,
            _ => seg.prot,
        };
    }

    // Step 6: zipper-stitch adjacent segments with identical topology tag.
    let mut stitched: Vec<ModuleSegment> = Vec::with_capacity(module.segments.len());
    for seg in module.segments.drain(..) {
        if let Some(prev) = stitched.last_mut() {
            if prev.end == seg.start && prev.index == seg.index {
                prev.end = seg.end;
                continue;
            }
        }
        stitched.push(seg);
    }

    // Step 7: re-number non-BSS segment indices sequentially from 0.
    let mut next_index = 0i32;
    for seg in &mut stitched {
        if seg.index != -1 {
            seg.index = next_index;
            next_index += 1;
        }
    }
    module.segments = stitched;

    module.base = module
        .segments
        .iter()
        .map(|s| s.start)
        .min()
        .unwrap_or(module.base);
    module.end = module
        .segments
        .iter()
        .map(|s| s.end)
        .max()
        .unwrap_or(module.end);
    module.size = module.end.saturating_sub(module.base);
    module.segment_count = module.segments.len();
    module.has_exec = module.segments.iter().any(|s| s.prot & 4 != 0);
    module.has_write = module.segments.iter().any(|s| s.prot & 2 != 0);
    module.bss_size = module
        .segments
        .iter()
        .filter(|s| s.index == -1)
        .map(ModuleSegment::len)
        .sum();
}

/// Resolve a module segment address by module path suffix/name and normalized segment index.
///
/// Mirrors `Driver::GetModuleAddress(moduleName, segmentIndex, isStart)`.
pub fn resolve_module_address(
    regions: &[MemoryRegion],
    module_name: &str,
    segment_index: i32,
    is_start: bool,
) -> Result<u64, ProcError> {
    if module_name.is_empty() {
        return Err(ProcError::InvalidArgument(
            "module name cannot be empty".into(),
        ));
    }
    let modules = summarize_modules(regions);
    let module = modules
        .iter()
        .find(|m| {
            if m.path == module_name || m.name == module_name {
                return true;
            }
            m.path.len() >= module_name.len()
                && m.path.ends_with(module_name)
                && (m.path.len() == module_name.len()
                    || m.path.as_bytes()[m.path.len() - module_name.len() - 1] == b'/')
        })
        .ok_or_else(|| ProcError::InvalidArgument(format!("module `{module_name}` not found")))?;
    let seg = module
        .segments
        .iter()
        .find(|s| s.index == segment_index)
        .ok_or_else(|| {
            ProcError::InvalidArgument(format!(
                "module `{module_name}` has no segment index {segment_index}"
            ))
        })?;
    Ok(if is_start { seg.start } else { seg.end })
}

/// Android scan-region policy matching the kernel driver:
/// keep private `rw-p` mappings, exclude `/dev/`, `/system/`, `/vendor/`, `/apex/`,
/// dalvik/oat/art/odex/vdex/dex/ttf/gralloc/ashmem, stack/vdso/vvar/vsyscall;
/// sort and merge overlapping/adjacent ranges.
pub fn collect_scan_regions(regions: &[MemoryRegion]) -> Vec<MemoryRegion> {
    let mut selected: Vec<MemoryRegion> = regions
        .iter()
        .filter(|r| r.perms.read && r.perms.write && !r.perms.shared && !r.is_empty())
        .filter(|r| {
            if let Some(path) = r.pathname.as_deref() {
                if SCAN_EXCLUDE_PREFIXES
                    .iter()
                    .any(|prefix| path.starts_with(prefix))
                {
                    return false;
                }
                if SCAN_EXCLUDE_KEYWORDS
                    .iter()
                    .any(|keyword| path.contains(keyword))
                {
                    return false;
                }
                if matches!(path, "[stack]" | "[vdso]" | "[vvar]" | "[vsyscall]") {
                    return false;
                }
            }
            !matches!(
                r.kind,
                RegionKind::Stack | RegionKind::Vdso | RegionKind::Vvar
            )
        })
        .cloned()
        .collect::<Vec<_>>();
    // `Driver::GetScanRegions` also brings in every normalized module segment
    // (including RX code) before the final sort/merge.
    for module in summarize_modules(regions) {
        if SCAN_EXCLUDE_KEYWORDS
            .iter()
            .any(|keyword| module.path.contains(keyword))
        {
            continue;
        }
        let kind = if module.path.starts_with("anon:") || module.path.starts_with("rwx") {
            RegionKind::Anonymous
        } else {
            RegionKind::ElfModule
        };
        for seg in &module.segments {
            if seg.is_empty() {
                continue;
            }
            selected.push(MemoryRegion {
                start: seg.start,
                end: seg.end,
                perms: seg.perms(),
                offset: 0,
                dev: "00:00".into(),
                inode: 0,
                pathname: Some(module.path.clone()),
                kind,
            });
        }
    }
    merge_regions(selected)
}

fn merge_regions(mut regions: Vec<MemoryRegion>) -> Vec<MemoryRegion> {
    regions.sort_by_key(|r| (r.start, r.end));
    let mut merged: Vec<MemoryRegion> = Vec::with_capacity(regions.len());
    for region in regions {
        if let Some(last) = merged.last_mut() {
            if region.start <= last.end {
                last.end = last.end.max(region.end);
                continue;
            }
        }
        merged.push(region);
    }
    merged
}

/// Align scan regions for an element width (start rounded up, end rounded down),
/// then sort and merge adjacent/overlapping ranges (mirrors `normalizeScanRegions`).
pub fn align_scan_regions(regions: &[MemoryRegion], alignment: usize) -> Vec<MemoryRegion> {
    let align = alignment.max(1) as u64;
    let mut out = Vec::new();
    for r in regions {
        if r.end <= r.start {
            continue;
        }
        let rem = r.start % align;
        let Some(start) = r.start.checked_add(if rem == 0 { 0 } else { align - rem }) else {
            continue;
        };
        let end = r.end - (r.end % align);
        if end <= start || end - start < align {
            continue;
        }
        out.push(MemoryRegion {
            start,
            end,
            perms: r.perms,
            offset: r.offset,
            dev: r.dev.clone(),
            inode: r.inode,
            pathname: r.pathname.clone(),
            kind: r.kind,
        });
    }
    merge_regions(out)
}

/// Identify `rwx` mappings (JIT / dynamically unpacked code) as pseudo-modules.
pub fn find_rwx_pseudo_modules(regions: &[MemoryRegion]) -> Vec<MemoryRegion> {
    regions
        .iter()
        .filter(|r| r.perms.read && r.perms.write && r.perms.exec && !r.is_empty())
        .cloned()
        .collect()
}

/// Linux-compatible pseudo-module name for an anonymous/file-backed RWX mapping.
pub fn rwx_pseudo_module_name(region: &MemoryRegion) -> String {
    let kind = if region.perms.shared { "rwxs" } else { "rwxp" };
    if let Some(path) = region.pathname.as_deref() {
        if let Some(label) = path
            .strip_prefix("[anon:")
            .and_then(|s| s.strip_suffix(']'))
        {
            return format!("anon:{label}");
        }
        if let Some(label) = path.strip_prefix("anon:") {
            return format!("anon:{label}");
        }
        if let Some(label) = path.strip_prefix("[rwx").and_then(|s| s.strip_suffix(']')) {
            return format!("anon:rwx{label}");
        }
        if path.starts_with('/') {
            return format!("{kind}:{path}:{:x}-{:x}", region.start, region.end);
        }
    }
    format!("anon:{kind}:{:x}-{:x}", region.start, region.end)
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
        assert_eq!(il2cpp.segments.len(), 3);
        assert_eq!(il2cpp.segments[0].index, 0);
        assert_eq!(il2cpp.segments[0].prot, 1);
        assert_eq!(il2cpp.segments[1].index, 1);
        assert_eq!(il2cpp.segments[1].prot, 5);
        assert_eq!(il2cpp.segments[2].index, 2);
        assert_eq!(il2cpp.segments[2].prot, 3);
    }

    #[test]
    fn normalizes_fragmented_module_and_drops_decoy() {
        let maps = "\
6e32250000-6e32260000 r--p 00000000 fd:04 1 /data/app/libil2cpp.so
70a0000000-70a0040000 r--p 00000000 fd:04 1 /data/app/libil2cpp.so
70a0040000-70a0100000 r-xp 00040000 fd:04 1 /data/app/libil2cpp.so
70a0100000-70a0104000 rwxp 00100000 fd:04 1 /data/app/libil2cpp.so
70a0104000-70a0140000 rw-p 00104000 fd:04 1 /data/app/libil2cpp.so
70a0140000-70a0150000 -w-p 00000000 00:00 0
70a0150000-70a0160000 rw-p 00000000 00:00 0
";
        let regions = parse_maps(maps).unwrap();
        let mods = summarize_modules(&regions);
        let m = mods.iter().find(|m| m.name == "libil2cpp.so").unwrap();
        assert_eq!(m.base, 0x70a0000000);
        assert_eq!(m.end, 0x70a0160000);
        assert_eq!(m.bss_size, 0x20000);
        assert_eq!(m.segments.len(), 4);
        assert_eq!(m.segments[0].index, 0);
        assert_eq!(m.segments[0].prot, 1);
        assert_eq!(m.segments[1].index, 1);
        assert_eq!(m.segments[1].prot, 5);
        assert_eq!(m.segments[1].start, 0x70a0040000);
        assert_eq!(m.segments[1].end, 0x70a0104000);
        assert_eq!(m.segments[2].index, 2);
        assert_eq!(m.segments[2].prot, 3);
        assert_eq!(m.segments[2].start, 0x70a0104000);
        assert_eq!(m.segments[2].end, 0x70a0140000);
        assert_eq!(m.segments[3].index, -1);
        assert_eq!(m.segments[3].prot, 3);
        assert_eq!(m.segments[3].start, 0x70a0140000);
        assert_eq!(m.segments[3].end, 0x70a0160000);
        assert_eq!(
            resolve_module_address(&regions, "libil2cpp.so", 1, true).unwrap(),
            0x70a0040000
        );
        assert_eq!(
            resolve_module_address(&regions, "libil2cpp.so", 1, false).unwrap(),
            0x70a0104000
        );
    }

    #[test]
    fn scan_region_policy_excludes_system_and_special() {
        let maps = "\
70000000-70001000 rw-p 00000000 00:00 0
70001000-70002000 rw-p 00000000 00:00 0
71000000-71001000 rw-p 00000000 fd:04 1 /data/app/libfoo.so
72000000-72001000 rw-p 00000000 fd:04 1 /system/lib64/libc.so
73000000-73001000 rw-p 00000000 fd:04 1 /data/dalvik-cache/foo.oat
74000000-74001000 rw-s 00000000 00:01 1 /data/app/shared
75000000-75001000 rw-p 00000000 00:00 0 [stack]
76000000-76001000 rw-p 00000000 00:00 0 [vdso]
77000000-77001000 rwxp 00000000 00:00 0 [anon:rwx_jit]
";
        let regions = parse_maps(maps).unwrap();
        let scan = collect_scan_regions(&regions);
        assert!(scan
            .iter()
            .any(|r| r.start == 0x70000000 && r.end == 0x70002000));
        assert!(scan.iter().any(|r| r.start == 0x71000000));
        assert!(!scan.iter().any(|r| r.start == 0x72000000));
        assert!(!scan.iter().any(|r| r.start == 0x73000000));
        assert!(!scan.iter().any(|r| r.start == 0x74000000));
        assert!(!scan.iter().any(|r| r.start == 0x75000000));
        assert!(!scan.iter().any(|r| r.start == 0x76000000));
        // RWX anonymous JIT page is private rw-p-like scan candidate (rwxp).
        assert!(scan.iter().any(|r| r.start == 0x77000000));
        let rwx = find_rwx_pseudo_modules(&regions);
        assert_eq!(rwx.len(), 1);
        assert_eq!(rwx_pseudo_module_name(&rwx[0]), "anon:rwx_jit");
    }

    #[test]
    fn reads_self_maps() {
        let regions = read_process_maps(std::process::id()).unwrap();
        assert!(!regions.is_empty());
        assert!(regions.iter().any(|r| r.perms.read));
    }
}
