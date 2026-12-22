//! Declarative TOML script engine for memory maps, ELF offsets, scanning, writing, and injection plans.

use crate::policy::{SecurityPolicy, SecurityTier};
use crate::ScriptError;
use dma_inject::{encode_aarch64_abs_jump, PtraceInjector, TimeScaleController};
use dma_kernel::{BreakPointSpec, KernelDriver, KernelOptions, MmapBackend};
use dma_proc::{
    collect_scan_regions,
    elf::{resolve_symbol_in_file, ElfLayout},
    find_pid_by_package, read_process_maps, resolve_module_address, summarize_modules, IoMode,
    LinuxProcessMemory, PointerWidth, ProcessMemory, RegionFilter,
};
use dma_scan::{
    create_signature_from_memory, filter_signature_from_memory, format_signature,
    read_signature_file_with_fallback, scan_exact, scan_pointer_chains, scan_signature,
    scan_signature_file, scan_xor_known_u32, write_signature_file_with_fallback, BytePattern,
    ExactQuery, PointerMap, PointerScanConfig, TypedValue, SIG_DEFAULT_FILE, SIG_MAX_RANGE,
};
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::Read;
use std::path::PathBuf;

const MAX_SCRIPT_BYTES: u64 = 128 * 1024;
const MAX_STEPS: usize = 64;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkflowScript {
    pub version: u8,
    pub target_pid: u32,
    #[serde(default = "default_io_mode")]
    pub io_mode: IoMode,
    pub step: Vec<StepAction>,
}

fn default_io_mode() -> IoMode {
    IoMode::Auto
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum StepAction {
    Maps {
        #[serde(default)]
        module_contains: Option<String>,
        #[serde(default)]
        writable_only: bool,
    },
    ElfOffset {
        module_path: PathBuf,
        runtime_base: u64,
        #[serde(default)]
        symbol: Option<String>,
        #[serde(default)]
        rva: Option<u64>,
    },
    MemRead {
        addr: u64,
        len: usize,
    },
    MemWrite {
        addr: u64,
        hex_bytes: String,
    },
    ScanExact {
        query: ExactQuery,
        #[serde(default = "default_max_hits")]
        max_hits: usize,
        #[serde(default)]
        writable_only: bool,
    },
    ScanXor {
        plain: u32,
        key: u32,
        #[serde(default = "default_max_hits")]
        max_hits: usize,
    },
    PointerScan {
        target_addr: u64,
        #[serde(default = "default_max_depth")]
        max_depth: usize,
        #[serde(default = "default_max_offset")]
        max_offset: u64,
        #[serde(default = "default_max_hits")]
        max_results: usize,
    },
    ModuleResolve {
        module_name: String,
        segment_index: i32,
        #[serde(default = "default_which")]
        which: String,
    },
    ScanRegions,
    TargetFind {
        package_name: String,
    },
    SignatureCreate {
        address: u64,
        range: i32,
        #[serde(default)]
        file_name: Option<String>,
    },
    SignatureFilter {
        address: u64,
        #[serde(default)]
        file_name: Option<String>,
    },
    SignatureScan {
        #[serde(default)]
        file_name: Option<String>,
        #[serde(default = "default_max_hits")]
        max_hits: usize,
    },
    SignatureMatch {
        pattern: String,
        #[serde(default)]
        range_offset: i64,
        #[serde(default = "default_max_hits")]
        max_hits: usize,
    },
    InjectSo {
        so_path: PathBuf,
        #[serde(default = "default_true")]
        dry_run: bool,
    },
    TimeHookPlan {
        scale: f64,
        target_hook_va: u64,
    },
    // ---- LSDriver kernel-mode actions (crates/dma-kernel, kernel/lsdriver) ----
    KernelInfo,
    KernelMemRead {
        addr: u64,
        len: usize,
    },
    KernelMemWrite {
        addr: u64,
        hex_bytes: String,
    },
    KernelReadString {
        addr: u64,
        #[serde(default = "default_read_string_len")]
        max_len: usize,
    },
    KernelTouchInit {
        slots: i32,
    },
    KernelTouchDown {
        slot: i32,
        x: i32,
        y: i32,
        screen_w: i32,
        screen_h: i32,
    },
    KernelTouchMove {
        slot: i32,
        x: i32,
        y: i32,
        screen_w: i32,
        screen_h: i32,
    },
    KernelTouchUp {
        slot: i32,
    },
    KernelGyroInit,
    KernelGyroReport {
        x: i32,
        y: i32,
        z: i32,
    },
    KernelGnssInit,
    KernelGnssReport {
        latitude_e7: i32,
        longitude_e7: i32,
    },
    KernelHwbpSet {
        points: Vec<BreakPointSpec>,
    },
    KernelHwbpRemove,
    KernelPtebpSet {
        points: Vec<BreakPointSpec>,
    },
    KernelPtebpRemove,
    KernelStepbpSet {
        points: Vec<BreakPointSpec>,
    },
    KernelStepbpRemove,
    KernelBpSnapshot,
    KernelSyscallStart {
        #[serde(default)]
        tgid: Option<i32>,
    },
    KernelSyscallStop {
        #[serde(default)]
        tgid: Option<i32>,
    },
    KernelCntvctStart {
        #[serde(default)]
        tgid: Option<i32>,
    },
    KernelCntvctStop {
        #[serde(default)]
        tgid: Option<i32>,
    },
    KernelEnvGet {
        thread_name: String,
    },
    KernelNull,
    KernelExit,
}

fn default_max_hits() -> usize {
    64
}
fn default_max_depth() -> usize {
    3
}
fn default_max_offset() -> u64 {
    0x1000
}
fn default_true() -> bool {
    true
}
fn default_which() -> String {
    "start".to_string()
}
fn default_read_string_len() -> usize {
    128
}

impl StepAction {
    pub fn name(&self) -> &'static str {
        match self {
            Self::Maps { .. } => "maps",
            Self::ElfOffset { .. } => "elf_offset",
            Self::MemRead { .. } => "mem_read",
            Self::MemWrite { .. } => "mem_write",
            Self::ScanExact { .. } => "scan_exact",
            Self::ScanXor { .. } => "scan_xor",
            Self::PointerScan { .. } => "pointer_scan",
            Self::ModuleResolve { .. } => "module_resolve",
            Self::ScanRegions => "scan_regions",
            Self::TargetFind { .. } => "target_find",
            Self::SignatureCreate { .. } => "signature_create",
            Self::SignatureFilter { .. } => "signature_filter",
            Self::SignatureScan { .. } => "signature_scan",
            Self::SignatureMatch { .. } => "signature_match",
            Self::InjectSo { .. } => "inject_so",
            Self::TimeHookPlan { .. } => "time_hook_plan",
            Self::KernelInfo => "kernel_info",
            Self::KernelMemRead { .. } => "kernel_mem_read",
            Self::KernelMemWrite { .. } => "kernel_mem_write",
            Self::KernelReadString { .. } => "kernel_read_string",
            Self::KernelTouchInit { .. } => "kernel_touch_init",
            Self::KernelTouchDown { .. } => "kernel_touch_down",
            Self::KernelTouchMove { .. } => "kernel_touch_move",
            Self::KernelTouchUp { .. } => "kernel_touch_up",
            Self::KernelGyroInit => "kernel_gyro_init",
            Self::KernelGyroReport { .. } => "kernel_gyro_report",
            Self::KernelGnssInit => "kernel_gnss_init",
            Self::KernelGnssReport { .. } => "kernel_gnss_report",
            Self::KernelHwbpSet { .. } => "kernel_hwbp_set",
            Self::KernelHwbpRemove => "kernel_hwbp_remove",
            Self::KernelPtebpSet { .. } => "kernel_ptebp_set",
            Self::KernelPtebpRemove => "kernel_ptebp_remove",
            Self::KernelStepbpSet { .. } => "kernel_stepbp_set",
            Self::KernelStepbpRemove => "kernel_stepbp_remove",
            Self::KernelBpSnapshot => "kernel_bp_snapshot",
            Self::KernelSyscallStart { .. } => "kernel_syscall_start",
            Self::KernelSyscallStop { .. } => "kernel_syscall_stop",
            Self::KernelCntvctStart { .. } => "kernel_cntvct_start",
            Self::KernelCntvctStop { .. } => "kernel_cntvct_stop",
            Self::KernelEnvGet { .. } => "kernel_env_get",
            Self::KernelNull => "kernel_null",
            Self::KernelExit => "kernel_exit",
        }
    }

    /// True for actions that require the LSDriver shared-memory session.
    pub fn uses_kernel(&self) -> bool {
        matches!(
            self,
            Self::KernelInfo
                | Self::KernelMemRead { .. }
                | Self::KernelMemWrite { .. }
                | Self::KernelReadString { .. }
                | Self::KernelTouchInit { .. }
                | Self::KernelTouchDown { .. }
                | Self::KernelTouchMove { .. }
                | Self::KernelTouchUp { .. }
                | Self::KernelGyroInit
                | Self::KernelGyroReport { .. }
                | Self::KernelGnssInit
                | Self::KernelGnssReport { .. }
                | Self::KernelHwbpSet { .. }
                | Self::KernelHwbpRemove
                | Self::KernelPtebpSet { .. }
                | Self::KernelPtebpRemove
                | Self::KernelStepbpSet { .. }
                | Self::KernelStepbpRemove
                | Self::KernelBpSnapshot
                | Self::KernelSyscallStart { .. }
                | Self::KernelSyscallStop { .. }
                | Self::KernelCntvctStart { .. }
                | Self::KernelCntvctStop { .. }
                | Self::KernelEnvGet { .. }
                | Self::KernelNull
                | Self::KernelExit
        )
    }

    pub fn required_tier(&self) -> SecurityTier {
        match self {
            Self::Maps { .. }
            | Self::ElfOffset { .. }
            | Self::MemRead { .. }
            | Self::ModuleResolve { .. }
            | Self::ScanRegions
            | Self::TargetFind { .. }
            | Self::KernelInfo
            | Self::KernelMemRead { .. }
            | Self::KernelReadString { .. }
            | Self::KernelBpSnapshot
            | Self::KernelNull => SecurityTier::T0,
            Self::ScanExact { .. }
            | Self::ScanXor { .. }
            | Self::PointerScan { .. }
            | Self::SignatureCreate { .. }
            | Self::SignatureFilter { .. }
            | Self::SignatureScan { .. }
            | Self::SignatureMatch { .. } => SecurityTier::T1,
            Self::MemWrite { .. }
            | Self::KernelMemWrite { .. }
            | Self::KernelTouchInit { .. }
            | Self::KernelTouchDown { .. }
            | Self::KernelTouchMove { .. }
            | Self::KernelTouchUp { .. }
            | Self::KernelGyroInit
            | Self::KernelGyroReport { .. }
            | Self::KernelGnssInit
            | Self::KernelGnssReport { .. }
            | Self::KernelExit => SecurityTier::T2,
            Self::InjectSo { .. }
            | Self::TimeHookPlan { .. }
            | Self::KernelHwbpSet { .. }
            | Self::KernelHwbpRemove
            | Self::KernelPtebpSet { .. }
            | Self::KernelPtebpRemove
            | Self::KernelStepbpSet { .. }
            | Self::KernelStepbpRemove
            | Self::KernelSyscallStart { .. }
            | Self::KernelSyscallStop { .. }
            | Self::KernelCntvctStart { .. }
            | Self::KernelCntvctStop { .. }
            | Self::KernelEnvGet { .. } => SecurityTier::T3,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StepOutcome {
    pub index: usize,
    pub action: String,
    pub tier: SecurityTier,
    pub data: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkflowReport {
    pub version: u8,
    pub target_pid: u32,
    pub required_tier: SecurityTier,
    pub outcomes: Vec<StepOutcome>,
}

impl WorkflowScript {
    pub fn load(path: &str) -> Result<Self, ScriptError> {
        let mut text = String::new();
        File::open(path)?
            .take(MAX_SCRIPT_BYTES + 1)
            .read_to_string(&mut text)?;
        if text.len() as u64 > MAX_SCRIPT_BYTES {
            return Err(ScriptError::Validation(
                "TOML script exceeds 128 KiB limit".into(),
            ));
        }
        Self::parse_str(&text)
    }

    pub fn parse_str(text: &str) -> Result<Self, ScriptError> {
        let script: Self = toml::from_str(text)?;
        script.validate()?;
        Ok(script)
    }

    pub fn required_tier(&self) -> SecurityTier {
        self.step
            .iter()
            .map(StepAction::required_tier)
            .max()
            .unwrap_or(SecurityTier::T0)
    }

    pub fn validate(&self) -> Result<(), ScriptError> {
        if self.version != 1 {
            return Err(ScriptError::Validation(format!(
                "unsupported script version {}, expected 1",
                self.version
            )));
        }
        if self.step.is_empty() || self.step.len() > MAX_STEPS {
            return Err(ScriptError::Validation(format!(
                "step count must be between 1 and {MAX_STEPS}"
            )));
        }
        for s in &self.step {
            match s {
                StepAction::MemRead { len, .. } if *len == 0 || *len > 1024 * 1024 => {
                    return Err(ScriptError::Validation(
                        "mem_read len must be between 1 and 1 MiB".into(),
                    ));
                }
                StepAction::MemWrite { hex_bytes, .. } => {
                    decode_hex_bytes(hex_bytes)?;
                }
                StepAction::KernelMemRead { len, .. } if *len == 0 || *len > 1024 * 1024 => {
                    return Err(ScriptError::Validation(
                        "kernel_mem_read len must be between 1 and 1 MiB".into(),
                    ));
                }
                StepAction::KernelMemWrite { hex_bytes, .. } => {
                    decode_hex_bytes(hex_bytes)?;
                }
                StepAction::KernelReadString { max_len, .. }
                    if *max_len == 0 || *max_len > 4096 =>
                {
                    return Err(ScriptError::Validation(
                        "kernel_read_string max_len must be between 1 and 4096".into(),
                    ));
                }
                StepAction::TimeHookPlan { scale, .. } => {
                    TimeScaleController::new(*scale)?;
                }
                StepAction::SignatureCreate { range, .. }
                    if *range <= 0 || *range > SIG_MAX_RANGE =>
                {
                    return Err(ScriptError::Validation(format!(
                        "signature range must be between 1 and {SIG_MAX_RANGE}"
                    )));
                }
                StepAction::ModuleResolve { which, .. }
                    if !matches!(which.to_ascii_lowercase().as_str(), "start" | "end") =>
                {
                    return Err(ScriptError::Validation(
                        "module_resolve `which` must be start or end".into(),
                    ));
                }
                StepAction::SignatureMatch { pattern, .. } => {
                    BytePattern::parse(pattern)?;
                }
                _ => {}
            }
        }
        Ok(())
    }

    pub fn execute(&self, policy: &SecurityPolicy) -> Result<WorkflowReport, ScriptError> {
        self.validate()?;
        policy.check_pid(self.target_pid)?;

        // Up-front policy check before running any step.
        for s in &self.step {
            policy.check_tier(s.name(), s.required_tier())?;
        }

        let mem = LinuxProcessMemory::new(self.target_pid, self.io_mode);
        let mut kernel_driver: Option<KernelDriver<MmapBackend>> =
            if self.step.iter().any(StepAction::uses_kernel) {
                let options = KernelOptions {
                    target_pid: Some(self.target_pid),
                    ..Default::default()
                };
                Some(KernelDriver::open(options)?)
            } else {
                None
            };
        let mut kernel_exited = false;
        let mut outcomes = Vec::with_capacity(self.step.len());

        for (index, step) in self.step.iter().enumerate() {
            let data = match step {
                StepAction::Maps {
                    module_contains,
                    writable_only,
                } => {
                    let regions = read_process_maps(self.target_pid)?;
                    let filter = RegionFilter {
                        readable_only: true,
                        writable_only: *writable_only,
                        module_contains: module_contains.clone(),
                        ..RegionFilter::default()
                    };
                    let filtered: Vec<_> =
                        regions.into_iter().filter(|r| filter.matches(r)).collect();
                    let modules = summarize_modules(&filtered);
                    serde_json::json!({
                        "region_count": filtered.len(),
                        "modules": modules,
                        "regions": filtered,
                    })
                }
                StepAction::ElfOffset {
                    module_path,
                    runtime_base,
                    symbol,
                    rva,
                } => {
                    let layout = ElfLayout::from_file(module_path, *runtime_base)?;
                    let sym_info = match symbol {
                        Some(name) => resolve_symbol_in_file(module_path, *runtime_base, name)?,
                        None => None,
                    };
                    let rva_info = rva.map(|off| {
                        let va = layout.rva_to_va(off);
                        let file_off = va.and_then(|v| layout.va_to_file_offset(v));
                        serde_json::json!({
                            "rva": off,
                            "runtime_va": va,
                            "file_offset": file_off,
                        })
                    });
                    serde_json::json!({
                        "layout": layout,
                        "symbol": sym_info,
                        "rva_resolution": rva_info,
                    })
                }
                StepAction::MemRead { addr, len } => {
                    let bytes = mem.read_bytes(*addr, *len)?;
                    serde_json::json!({
                        "addr": addr,
                        "len": bytes.len(),
                        "hex": hex::encode(&bytes),
                    })
                }
                StepAction::MemWrite { addr, hex_bytes } => {
                    let bytes = decode_hex_bytes(hex_bytes)?;
                    if bytes.len() > policy.max_write_bytes {
                        return Err(ScriptError::Validation(format!(
                            "write length {} exceeds policy max_write_bytes {}",
                            bytes.len(),
                            policy.max_write_bytes
                        )));
                    }
                    mem.write_exact_at(*addr, &bytes)?;
                    serde_json::json!({
                        "addr": addr,
                        "written": bytes.len(),
                    })
                }
                StepAction::ScanExact {
                    query,
                    max_hits,
                    writable_only,
                } => {
                    let regions = read_process_maps(self.target_pid)?;
                    let filter = RegionFilter {
                        readable_only: true,
                        writable_only: *writable_only,
                        exclude_special: true,
                        ..RegionFilter::default()
                    };
                    let target_regions: Vec<_> =
                        regions.into_iter().filter(|r| filter.matches(r)).collect();
                    let hits = scan_exact(&mem, &target_regions, query, *max_hits)?;
                    serde_json::json!({ "hits": hits })
                }
                StepAction::ScanXor {
                    plain,
                    key,
                    max_hits,
                } => {
                    let regions = read_process_maps(self.target_pid)?;
                    let filter = RegionFilter::readable_writable();
                    let target_regions: Vec<_> =
                        regions.into_iter().filter(|r| filter.matches(r)).collect();
                    let hits = scan_xor_known_u32(&mem, &target_regions, *plain, *key, *max_hits)?;
                    serde_json::json!({ "hits": hits })
                }
                StepAction::PointerScan {
                    target_addr,
                    max_depth,
                    max_offset,
                    max_results,
                } => {
                    let regions = read_process_maps(self.target_pid)?;
                    let filter = RegionFilter::readable_writable();
                    let target_regions: Vec<_> =
                        regions.into_iter().filter(|r| filter.matches(r)).collect();
                    let pmap = PointerMap::build(&mem, &target_regions, PointerWidth::Bits64);
                    let cfg = PointerScanConfig {
                        max_depth: *max_depth,
                        max_offset: *max_offset,
                        max_results: *max_results,
                        ptr_width: PointerWidth::Bits64,
                    };
                    let chains = scan_pointer_chains(&pmap, &target_regions, *target_addr, &cfg);
                    serde_json::json!({ "chains": chains })
                }
                StepAction::ModuleResolve {
                    module_name,
                    segment_index,
                    which,
                } => {
                    let regions = read_process_maps(self.target_pid)?;
                    let is_start = which.eq_ignore_ascii_case("start");
                    let address =
                        resolve_module_address(&regions, module_name, *segment_index, is_start)?;
                    serde_json::json!({
                        "module_name": module_name,
                        "segment_index": segment_index,
                        "which": which,
                        "address": address,
                        "address_hex": format!("{address:#X}"),
                    })
                }
                StepAction::ScanRegions => {
                    let regions = read_process_maps(self.target_pid)?;
                    let selected = collect_scan_regions(&regions);
                    serde_json::json!({
                        "count": selected.len(),
                        "regions": selected,
                    })
                }
                StepAction::TargetFind { package_name } => {
                    let pid = find_pid_by_package(package_name)?.ok_or_else(|| {
                        ScriptError::Validation(format!("process `{package_name}` not found"))
                    })?;
                    serde_json::json!({ "package_name": package_name, "pid": pid })
                }
                StepAction::SignatureCreate {
                    address,
                    range,
                    file_name,
                } => {
                    let sig = create_signature_from_memory(&mem, *address, *range)?;
                    let file = file_name
                        .clone()
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or_else(|| SIG_DEFAULT_FILE.to_string());
                    let resolved_file = write_signature_file_with_fallback(&file, &sig)?;
                    serde_json::json!({
                        "saved": true,
                        "file": file,
                        "resolved_file": resolved_file,
                        "target_addr": address,
                        "range": sig.range,
                        "byte_len": sig.byte_len(),
                        "signature": format_signature(&sig.signature),
                    })
                }
                StepAction::SignatureFilter { address, file_name } => {
                    let file = file_name
                        .clone()
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or_else(|| SIG_DEFAULT_FILE.to_string());
                    let sig = read_signature_file_with_fallback(&file)?;
                    let result = filter_signature_from_memory(&mem, *address, &sig)?;
                    let resolved_file =
                        write_signature_file_with_fallback(&file, &result.signature_file)?;
                    serde_json::json!({
                        "success": result.success,
                        "changed_count": result.changed_count,
                        "total_count": result.total_count,
                        "old_signature": result.old_signature,
                        "new_signature": result.new_signature,
                        "file": file,
                        "resolved_file": resolved_file,
                    })
                }
                StepAction::SignatureScan {
                    file_name,
                    max_hits,
                } => {
                    let file = file_name
                        .clone()
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or_else(|| SIG_DEFAULT_FILE.to_string());
                    let sig = read_signature_file_with_fallback(&file)?;
                    let regions = read_process_maps(self.target_pid)?;
                    let target = collect_scan_regions(&regions);
                    let hits = scan_signature_file(&mem, &target, &sig, *max_hits)?;
                    serde_json::json!({
                        "file": file,
                        "range_offset": sig.range,
                        "count": hits.len(),
                        "matches": hits,
                    })
                }
                StepAction::SignatureMatch {
                    pattern,
                    range_offset,
                    max_hits,
                } => {
                    let parsed = BytePattern::parse(pattern)?;
                    let regions = read_process_maps(self.target_pid)?;
                    let target = collect_scan_regions(&regions);
                    let hits = scan_signature(&mem, &target, &parsed, *range_offset, *max_hits)?;
                    serde_json::json!({
                        "pattern": pattern,
                        "range_offset": range_offset,
                        "count": hits.len(),
                        "matches": hits,
                    })
                }
                StepAction::InjectSo { so_path, dry_run } => {
                    let res = PtraceInjector::inject_so(self.target_pid, so_path, *dry_run)?;
                    serde_json::to_value(res).unwrap_or_default()
                }
                StepAction::TimeHookPlan {
                    scale,
                    target_hook_va,
                } => {
                    let _ = TimeScaleController::new(*scale)?;
                    let stub = encode_aarch64_abs_jump(*target_hook_va);
                    serde_json::json!({
                        "scale": scale,
                        "target_hook_va": target_hook_va,
                        "aarch64_trampoline_hex": hex::encode(stub),
                    })
                }
                StepAction::KernelInfo => {
                    let driver = kernel_driver.as_mut().expect("kernel driver opened");
                    let info = driver.memory_info()?;
                    let scan = info.scan_regions();
                    serde_json::json!({
                        "module_count": info.modules.len(),
                        "region_count": info.regions.len(),
                        "modules": info.modules,
                        "regions": info.regions,
                        "scan_regions": scan,
                    })
                }
                StepAction::KernelMemRead { addr, len } => {
                    let driver = kernel_driver.as_mut().expect("kernel driver opened");
                    let (bytes, bytes_read) = driver.read_bytes_with_count(*addr, *len)?;
                    serde_json::json!({
                        "addr": format!("{addr:#x}"),
                        "len": len,
                        "bytes_read": bytes_read,
                        "hex": hex::encode(&bytes),
                    })
                }
                StepAction::KernelMemWrite { addr, hex_bytes } => {
                    let bytes = decode_hex_bytes(hex_bytes)?;
                    if bytes.len() > policy.max_write_bytes {
                        return Err(ScriptError::Validation(format!(
                            "write length {} exceeds policy max_write_bytes {}",
                            bytes.len(),
                            policy.max_write_bytes
                        )));
                    }
                    let driver = kernel_driver.as_mut().expect("kernel driver opened");
                    let written = driver.vmem_write(*addr, &bytes)?;
                    serde_json::json!({
                        "addr": format!("{addr:#x}"),
                        "written": written,
                    })
                }
                StepAction::KernelReadString { addr, max_len } => {
                    let driver = kernel_driver.as_mut().expect("kernel driver opened");
                    let value = driver.read_string(*addr, *max_len)?;
                    serde_json::json!({ "addr": format!("{addr:#x}"), "value": value })
                }
                StepAction::KernelTouchInit { slots } => {
                    let driver = kernel_driver.as_mut().expect("kernel driver opened");
                    let res = driver.init_touch(*slots)?;
                    serde_json::json!({
                        "status": res.status,
                        "slots": res.slots,
                        "position_x": res.position_x,
                        "position_y": res.position_y,
                    })
                }
                StepAction::KernelTouchDown {
                    slot,
                    x,
                    y,
                    screen_w,
                    screen_h,
                } => {
                    let driver = kernel_driver.as_mut().expect("kernel driver opened");
                    serde_json::to_value(driver.touch_down(*slot, *x, *y, *screen_w, *screen_h)?)
                        .unwrap_or_default()
                }
                StepAction::KernelTouchMove {
                    slot,
                    x,
                    y,
                    screen_w,
                    screen_h,
                } => {
                    let driver = kernel_driver.as_mut().expect("kernel driver opened");
                    serde_json::to_value(driver.touch_move(*slot, *x, *y, *screen_w, *screen_h)?)
                        .unwrap_or_default()
                }
                StepAction::KernelTouchUp { slot } => {
                    let driver = kernel_driver.as_mut().expect("kernel driver opened");
                    serde_json::to_value(driver.touch_up(*slot)?).unwrap_or_default()
                }
                StepAction::KernelGyroInit => {
                    let driver = kernel_driver.as_mut().expect("kernel driver opened");
                    let status = driver.init_gyro()?;
                    serde_json::json!({ "status": status })
                }
                StepAction::KernelGyroReport { x, y, z } => {
                    let driver = kernel_driver.as_mut().expect("kernel driver opened");
                    let status = driver.report_gyro(*x, *y, *z)?;
                    serde_json::json!({ "status": status, "x": x, "y": y, "z": z })
                }
                StepAction::KernelGnssInit => {
                    let driver = kernel_driver.as_mut().expect("kernel driver opened");
                    let status = driver.init_gnss()?;
                    serde_json::json!({ "status": status })
                }
                StepAction::KernelGnssReport {
                    latitude_e7,
                    longitude_e7,
                } => {
                    let driver = kernel_driver.as_mut().expect("kernel driver opened");
                    let status = driver.report_gnss(*latitude_e7, *longitude_e7)?;
                    serde_json::json!({
                        "status": status,
                        "latitude_e7": latitude_e7,
                        "longitude_e7": longitude_e7,
                    })
                }
                StepAction::KernelHwbpSet { points } => {
                    let driver = kernel_driver.as_mut().expect("kernel driver opened");
                    let status = driver.set_hwbp(points)?;
                    serde_json::json!({ "status": status, "point_count": points.len() })
                }
                StepAction::KernelHwbpRemove => {
                    let driver = kernel_driver.as_mut().expect("kernel driver opened");
                    let status = driver.remove_hwbp()?;
                    serde_json::json!({ "status": status })
                }
                StepAction::KernelPtebpSet { points } => {
                    let driver = kernel_driver.as_mut().expect("kernel driver opened");
                    let status = driver.set_ptebp(points)?;
                    serde_json::json!({ "status": status, "point_count": points.len() })
                }
                StepAction::KernelPtebpRemove => {
                    let driver = kernel_driver.as_mut().expect("kernel driver opened");
                    let status = driver.remove_ptebp()?;
                    serde_json::json!({ "status": status })
                }
                StepAction::KernelStepbpSet { points } => {
                    let driver = kernel_driver.as_mut().expect("kernel driver opened");
                    let status = driver.set_stepbp(points)?;
                    serde_json::json!({ "status": status, "point_count": points.len() })
                }
                StepAction::KernelStepbpRemove => {
                    let driver = kernel_driver.as_mut().expect("kernel driver opened");
                    let status = driver.remove_stepbp()?;
                    serde_json::json!({ "status": status })
                }
                StepAction::KernelBpSnapshot => {
                    let driver = kernel_driver.as_mut().expect("kernel driver opened");
                    serde_json::to_value(driver.breakpoint_snapshot()).unwrap_or_default()
                }
                StepAction::KernelSyscallStart { tgid } => {
                    let driver = kernel_driver.as_mut().expect("kernel driver opened");
                    let res =
                        driver.start_syscall_monitor(tgid.unwrap_or(self.target_pid as i32))?;
                    serde_json::to_value(res).unwrap_or_default()
                }
                StepAction::KernelSyscallStop { tgid } => {
                    let driver = kernel_driver.as_mut().expect("kernel driver opened");
                    let res =
                        driver.stop_syscall_monitor(tgid.unwrap_or(self.target_pid as i32))?;
                    serde_json::to_value(res).unwrap_or_default()
                }
                StepAction::KernelCntvctStart { tgid } => {
                    let driver = kernel_driver.as_mut().expect("kernel driver opened");
                    let res =
                        driver.start_cntvct_monitor(tgid.unwrap_or(self.target_pid as i32))?;
                    serde_json::to_value(res).unwrap_or_default()
                }
                StepAction::KernelCntvctStop { tgid } => {
                    let driver = kernel_driver.as_mut().expect("kernel driver opened");
                    let res = driver.stop_cntvct_monitor(tgid.unwrap_or(self.target_pid as i32))?;
                    serde_json::to_value(res).unwrap_or_default()
                }
                StepAction::KernelEnvGet { thread_name } => {
                    let driver = kernel_driver.as_mut().expect("kernel driver opened");
                    let res = driver.get_env_params(thread_name)?;
                    serde_json::to_value(res).unwrap_or_default()
                }
                StepAction::KernelNull => {
                    let driver = kernel_driver.as_mut().expect("kernel driver opened");
                    driver.null_io()?;
                    serde_json::json!({ "ok": true })
                }
                StepAction::KernelExit => {
                    let driver = kernel_driver.as_mut().expect("kernel driver opened");
                    driver.kernel_exit()?;
                    kernel_exited = true;
                    serde_json::json!({ "ok": true })
                }
            };

            outcomes.push(StepOutcome {
                index,
                action: step.name().to_string(),
                tier: step.required_tier(),
                data,
            });
        }

        if let Some(driver) = kernel_driver.as_mut() {
            if !kernel_exited {
                let _ = driver.kernel_exit();
            }
        }

        Ok(WorkflowReport {
            version: self.version,
            target_pid: self.target_pid,
            required_tier: self.required_tier(),
            outcomes,
        })
    }
}

pub fn decode_hex_bytes(input: &str) -> Result<Vec<u8>, ScriptError> {
    let cleaned: String = input.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if cleaned.is_empty() {
        return Err(ScriptError::Validation("hex_bytes cannot be empty".into()));
    }
    hex::decode(&cleaned)
        .map_err(|e| ScriptError::Validation(format!("invalid hex_bytes `{input}`: {e}")))
}

#[allow(dead_code)]
fn _keep_typed_value_import(_: TypedValue) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_validates_and_runs_t0_maps_script_on_self() {
        let pid = std::process::id();
        let toml_src = format!(
            r#"
version = 1
target_pid = {pid}

[[step]]
action = "maps"
writable_only = true
"#
        );
        let script = WorkflowScript::parse_str(&toml_src).unwrap();
        assert_eq!(script.required_tier(), SecurityTier::T0);
        let report = script.execute(&SecurityPolicy::default()).unwrap();
        assert_eq!(report.outcomes.len(), 1);
        assert_eq!(report.outcomes[0].action, "maps");
    }

    #[test]
    fn rejects_unknown_fields_and_enforces_tier_gate() {
        let bad = r#"
version = 1
target_pid = 1234
shell = "id"
[[step]]
action = "maps"
"#;
        assert!(WorkflowScript::parse_str(bad).is_err());

        let write_script = format!(
            r#"
version = 1
target_pid = {}
[[step]]
action = "mem_write"
addr = 4096
hex_bytes = "90 90"
"#,
            std::process::id()
        );
        let script = WorkflowScript::parse_str(&write_script).unwrap();
        assert_eq!(script.required_tier(), SecurityTier::T2);
        let err = script.execute(&SecurityPolicy::default()).unwrap_err();
        assert!(matches!(err, ScriptError::PolicyDenied { .. }));
    }

    #[test]
    fn runs_scan_regions_and_validates_parity_actions() {
        let pid = std::process::id();
        let src = format!(
            r#"
version = 1
target_pid = {pid}
[[step]]
action = "scan_regions"
"#
        );
        let script = WorkflowScript::parse_str(&src).unwrap();
        let report = script.execute(&SecurityPolicy::default()).unwrap();
        assert_eq!(report.outcomes[0].action, "scan_regions");
        assert!(report.outcomes[0].data["count"].as_u64().unwrap() > 0);

        let bad_range = format!(
            r#"
version = 1
target_pid = {pid}
[[step]]
action = "signature_create"
address = 4096
range = 0
"#
        );
        assert!(WorkflowScript::parse_str(&bad_range).is_err());

        let bad_which = format!(
            r#"
version = 1
target_pid = {pid}
[[step]]
action = "module_resolve"
module_name = "libc.so"
segment_index = 0
which = "middle"
"#
        );
        assert!(WorkflowScript::parse_str(&bad_which).is_err());

        let bad_pattern = format!(
            r#"
version = 1
target_pid = {pid}
[[step]]
action = "signature_match"
pattern = "ZZ"
"#
        );
        assert!(WorkflowScript::parse_str(&bad_pattern).is_err());

        let kernel_script = format!(
            r#"
version = 1
target_pid = {pid}
[[step]]
action = "kernel_mem_read"
addr = 65536
len = 64
[[step]]
action = "kernel_touch_down"
slot = 0
x = 10
y = 20
screen_w = 100
screen_h = 200
[[step]]
action = "kernel_hwbp_set"
points = [{{ hit_addr = 4096, bt = 4, bl = 4, bs = 2 }}]
[[step]]
action = "kernel_env_get"
thread_name = "main"
[[step]]
action = "kernel_exit"
"#
        );
        let script = WorkflowScript::parse_str(&kernel_script).unwrap();
        assert_eq!(script.required_tier(), SecurityTier::T3);
        assert_eq!(script.step.len(), 5);
        assert!(script.step[0].uses_kernel());
        assert_eq!(script.step[0].name(), "kernel_mem_read");
        assert!(matches!(script.step[2], StepAction::KernelHwbpSet { .. }));
        assert_eq!(script.step[4].required_tier(), SecurityTier::T2);
        // Policy gate rejects T3 kernel actions before any connection attempt.
        let err = script.execute(&SecurityPolicy::default()).unwrap_err();
        assert!(matches!(err, ScriptError::PolicyDenied { .. }));

        let bad_kernel_hex = format!(
            r#"
version = 1
target_pid = {pid}
[[step]]
action = "kernel_mem_write"
addr = 4096
hex_bytes = "ZZ"
"#
        );
        assert!(WorkflowScript::parse_str(&bad_kernel_hex).is_err());
    }
}
