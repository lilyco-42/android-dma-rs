//! Lilyco Router adapter: one typed schema for CLI, MCP, TUI and Web frontends.
//! Enforces T0 (ReadOnly) / T1 (Confirm) / T2 (Token) / T3 (NeverAuto) safety tiers.

use crate::{list_heaps, probe_owned_buffer, HeapInfo, ProbeReport, DEFAULT_HEAP_ROOT};
use dma_inject::{PtraceInjector, RemoteInjectResult};
use dma_kernel::{BreakPointSpec, KernelDriver, KernelOptions, MmapBackend};
use dma_proc::{
    collect_scan_regions, elf::ElfLayout, find_pid_by_package, read_process_maps,
    resolve_module_address, summarize_modules, IoMode, LinuxProcessMemory, MemoryRegion,
    ModuleSummary, ProcessMemory, RegionFilter,
};
use dma_scan::{
    create_signature_from_memory, filter_signature_from_memory, format_signature,
    read_signature_file_with_fallback, scan_exact, scan_signature, scan_signature_file,
    write_signature_file_with_fallback, BytePattern, ExactQuery, ScanHit, TypedValue,
    SIG_DEFAULT_FILE,
};
use dma_script::{inspect_capabilities, script::decode_hex_bytes, CapabilityReport};
use lilyco::prelude::{AppError, Router, SafetyTier};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::sync::{Mutex, OnceLock};

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ListRequest {
    /// DMA-HEAP device directory. Defaults to /dev/dma_heap.
    pub root: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ProbeRequest {
    /// Exact heap device, for example /dev/dma_heap/system.
    pub heap: String,
    /// Owned test-buffer size in bytes (1..=67108864).
    #[schemars(range(min = 1, max = 67108864))]
    pub bytes: usize,
    /// Byte pattern written and verified. Defaults to 165.
    pub pattern: Option<u8>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct MapsRequest {
    /// Target process PID.
    pub pid: u32,
    /// Optional substring filter on module path.
    pub module_contains: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct MapsResponse {
    pub pid: u32,
    pub modules: Vec<ModuleSummary>,
    pub regions: Vec<MemoryRegion>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ElfOffsetRequest {
    /// Path to ELF binary on disk.
    pub path: String,
    /// Runtime module base address.
    pub runtime_base: u64,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ScanI32Request {
    /// Target process PID.
    pub pid: u32,
    /// Exact 32-bit signed integer value to search.
    pub value: i32,
    /// Maximum hits to return (default 64).
    pub max_hits: Option<usize>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct MemWriteRequest {
    /// Target process PID.
    pub pid: u32,
    /// Virtual address to write.
    pub addr: u64,
    /// Hex-encoded bytes (e.g. "90 90").
    pub hex_bytes: String,
}

#[derive(Debug, Serialize)]
pub struct MemWriteResponse {
    pub pid: u32,
    pub addr: u64,
    pub written: usize,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct InjectSoRequest {
    /// Target process PID.
    pub pid: u32,
    /// Path to Rust cdylib `.so`.
    pub so_path: String,
    /// When true, only resolves remote dlopen without ptrace attach.
    pub dry_run: Option<bool>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ModuleResolveRequest {
    /// Target process PID.
    pub pid: u32,
    /// Module path or basename (e.g. `libil2cpp.so`).
    pub module_name: String,
    /// Segment index from the normalized module layout (`-1` for BSS-like tail).
    pub segment_index: i32,
    /// `start` or `end` (default `start`).
    pub which: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ModuleResolveResponse {
    pub pid: u32,
    pub module_name: String,
    pub segment_index: i32,
    pub which: String,
    pub address: u64,
    pub address_hex: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ScanRegionsRequest {
    /// Target process PID.
    pub pid: u32,
}

#[derive(Debug, Serialize)]
pub struct ScanRegionsResponse {
    pub pid: u32,
    pub count: usize,
    pub regions: Vec<MemoryRegion>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct TargetFindRequest {
    /// Process/package name matched against `/proc/<pid>/cmdline` argv[0].
    pub package_name: String,
}

#[derive(Debug, Serialize)]
pub struct TargetFindResponse {
    pub package_name: String,
    pub pid: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SignatureCreateRequest {
    /// Target process PID.
    pub pid: u32,
    /// Center address in the target process.
    pub addr: u64,
    /// Half-width in bytes around `addr` (1..=1200).
    pub range: i32,
    /// Signature file name. Defaults to `Signature.txt`.
    pub file_name: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SignatureFilterRequest {
    /// Target process PID.
    pub pid: u32,
    /// Center address in the target process.
    pub addr: u64,
    /// Signature file name. Defaults to `Signature.txt`.
    pub file_name: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SignatureScanRequest {
    /// Target process PID.
    pub pid: u32,
    /// Signature file name. Defaults to `Signature.txt`.
    pub file_name: Option<String>,
    /// Maximum hits to return (default 256, max 4096).
    pub max_hits: Option<usize>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SignatureMatchRequest {
    /// Target process PID.
    pub pid: u32,
    /// Pattern tokens such as `A0h ?? 12h`.
    pub pattern: String,
    /// Offset added to every match address (default 0).
    pub range_offset: Option<i64>,
    /// Maximum hits to return (default 256, max 4096).
    pub max_hits: Option<usize>,
}

#[derive(Debug, Serialize)]
pub struct SignatureMatchesResponse {
    pub pid: u32,
    pub file: Option<String>,
    pub pattern: Option<String>,
    pub range_offset: Option<i64>,
    pub count: usize,
    pub matches: Vec<String>,
    pub appended_to: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct EmptyRequest {}

fn list(req: ListRequest) -> Result<Vec<HeapInfo>, AppError> {
    list_heaps(req.root.as_deref().unwrap_or(DEFAULT_HEAP_ROOT))
        .map_err(|e| AppError::Runtime(e.to_string()))
}

fn probe(req: ProbeRequest) -> Result<ProbeReport, AppError> {
    probe_owned_buffer(&req.heap, req.bytes, req.pattern.unwrap_or(165))
        .map_err(|e| AppError::Runtime(e.to_string()))
}

fn policy(_req: EmptyRequest) -> Result<CapabilityReport, AppError> {
    inspect_capabilities().map_err(|e| AppError::Runtime(e.to_string()))
}

fn maps(req: MapsRequest) -> Result<MapsResponse, AppError> {
    let all = read_process_maps(req.pid).map_err(|e| AppError::Runtime(e.to_string()))?;
    let filter = RegionFilter {
        module_contains: req.module_contains,
        ..RegionFilter::default()
    };
    let regions: Vec<_> = all.into_iter().filter(|r| filter.matches(r)).collect();
    let modules = summarize_modules(&regions);
    Ok(MapsResponse {
        pid: req.pid,
        modules,
        regions,
    })
}

fn elf_offset(req: ElfOffsetRequest) -> Result<ElfLayout, AppError> {
    ElfLayout::from_file(&req.path, req.runtime_base).map_err(|e| AppError::Runtime(e.to_string()))
}

fn module_resolve(req: ModuleResolveRequest) -> Result<ModuleResolveResponse, AppError> {
    let which = req
        .which
        .unwrap_or_else(|| "start".to_string())
        .to_ascii_lowercase();
    let is_start = match which.as_str() {
        "start" => true,
        "end" => false,
        _ => return Err(AppError::Runtime("which must be start or end".into())),
    };
    let regions = read_process_maps(req.pid).map_err(|e| AppError::Runtime(e.to_string()))?;
    let address = resolve_module_address(&regions, &req.module_name, req.segment_index, is_start)
        .map_err(|e| AppError::Runtime(e.to_string()))?;
    Ok(ModuleResolveResponse {
        pid: req.pid,
        module_name: req.module_name,
        segment_index: req.segment_index,
        which,
        address,
        address_hex: format!("{address:#X}"),
    })
}

fn scan_regions(req: ScanRegionsRequest) -> Result<ScanRegionsResponse, AppError> {
    let regions = read_process_maps(req.pid).map_err(|e| AppError::Runtime(e.to_string()))?;
    let regions = collect_scan_regions(&regions);
    Ok(ScanRegionsResponse {
        pid: req.pid,
        count: regions.len(),
        regions,
    })
}

fn target_find(req: TargetFindRequest) -> Result<TargetFindResponse, AppError> {
    let pid = find_pid_by_package(&req.package_name)
        .map_err(|e| AppError::Runtime(e.to_string()))?
        .ok_or_else(|| AppError::Runtime(format!("process `{}` not found", req.package_name)))?;
    Ok(TargetFindResponse {
        package_name: req.package_name,
        pid,
    })
}

fn normalize_sig_file(file_name: Option<String>) -> String {
    file_name
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| SIG_DEFAULT_FILE.to_string())
}

fn signature_create(req: SignatureCreateRequest) -> Result<serde_json::Value, AppError> {
    let mem = LinuxProcessMemory::open_auto(req.pid);
    let sig = create_signature_from_memory(&mem, req.addr, req.range)
        .map_err(|e| AppError::Runtime(e.to_string()))?;
    let file = normalize_sig_file(req.file_name);
    let resolved_file = write_signature_file_with_fallback(&file, &sig)
        .map_err(|e| AppError::Runtime(e.to_string()))?;
    Ok(serde_json::json!({
        "saved": true,
        "file": file,
        "resolved_file": resolved_file,
        "target_addr": req.addr,
        "target_addr_hex": format!("{:#X}", req.addr),
        "range": sig.range,
        "byte_len": sig.byte_len(),
        "signature": format_signature(&sig.signature),
    }))
}

fn signature_filter(req: SignatureFilterRequest) -> Result<serde_json::Value, AppError> {
    let file = normalize_sig_file(req.file_name);
    let sig =
        read_signature_file_with_fallback(&file).map_err(|e| AppError::Runtime(e.to_string()))?;
    let mem = LinuxProcessMemory::open_auto(req.pid);
    let result = filter_signature_from_memory(&mem, req.addr, &sig)
        .map_err(|e| AppError::Runtime(e.to_string()))?;
    let resolved_file = write_signature_file_with_fallback(&file, &result.signature_file)
        .map_err(|e| AppError::Runtime(e.to_string()))?;
    Ok(serde_json::json!({
        "success": result.success,
        "changed_count": result.changed_count,
        "total_count": result.total_count,
        "old_signature": result.old_signature,
        "new_signature": result.new_signature,
        "file": file,
        "resolved_file": resolved_file,
    }))
}

fn signature_scan(req: SignatureScanRequest) -> Result<SignatureMatchesResponse, AppError> {
    let file = normalize_sig_file(req.file_name);
    let sig =
        read_signature_file_with_fallback(&file).map_err(|e| AppError::Runtime(e.to_string()))?;
    let regions = read_process_maps(req.pid).map_err(|e| AppError::Runtime(e.to_string()))?;
    let target = collect_scan_regions(&regions);
    let mem = LinuxProcessMemory::open_auto(req.pid);
    let max_hits = req.max_hits.unwrap_or(256).min(4096);
    let hits = scan_signature_file(&mem, &target, &sig, max_hits)
        .map_err(|e| AppError::Runtime(e.to_string()))?;
    Ok(SignatureMatchesResponse {
        pid: req.pid,
        file: Some(file),
        pattern: Some(format_signature(&sig.signature)),
        range_offset: Some(i64::from(sig.range)),
        count: hits.len(),
        matches: hits.iter().map(|a| format!("0x{a:X}")).collect(),
        appended_to: None,
    })
}

fn signature_match(req: SignatureMatchRequest) -> Result<SignatureMatchesResponse, AppError> {
    let pattern = BytePattern::parse(&req.pattern).map_err(|e| AppError::Runtime(e.to_string()))?;
    let regions = read_process_maps(req.pid).map_err(|e| AppError::Runtime(e.to_string()))?;
    let target = collect_scan_regions(&regions);
    let mem = LinuxProcessMemory::open_auto(req.pid);
    let range_offset = req.range_offset.unwrap_or(0);
    let max_hits = req.max_hits.unwrap_or(256).min(4096);
    let hits = scan_signature(&mem, &target, &pattern, range_offset, max_hits)
        .map_err(|e| AppError::Runtime(e.to_string()))?;
    Ok(SignatureMatchesResponse {
        pid: req.pid,
        file: None,
        pattern: Some(req.pattern),
        range_offset: Some(range_offset),
        count: hits.len(),
        matches: hits.iter().map(|a| format!("0x{a:X}")).collect(),
        appended_to: None,
    })
}

fn scan_i32(req: ScanI32Request) -> Result<Vec<ScanHit>, AppError> {
    let regions = read_process_maps(req.pid).map_err(|e| AppError::Runtime(e.to_string()))?;
    let target = collect_scan_regions(&regions);
    let mem = LinuxProcessMemory::open_auto(req.pid);
    scan_exact(
        &mem,
        &target,
        &ExactQuery::Value {
            value: TypedValue::I32(req.value),
            align: Some(4),
        },
        req.max_hits.unwrap_or(64),
    )
    .map_err(|e| AppError::Runtime(e.to_string()))
}

fn mem_write(req: MemWriteRequest) -> Result<MemWriteResponse, AppError> {
    let bytes = decode_hex_bytes(&req.hex_bytes).map_err(|e| AppError::Runtime(e.to_string()))?;
    let mem = LinuxProcessMemory::new(req.pid, IoMode::Auto);
    mem.write_exact_at(req.addr, &bytes)
        .map_err(|e| AppError::Runtime(e.to_string()))?;
    Ok(MemWriteResponse {
        pid: req.pid,
        addr: req.addr,
        written: bytes.len(),
    })
}

fn inject_so(req: InjectSoRequest) -> Result<RemoteInjectResult, AppError> {
    PtraceInjector::inject_so(req.pid, &req.so_path, req.dry_run.unwrap_or(true))
        .map_err(|e| AppError::Runtime(e.to_string()))
}

// ---------------------------------------------------------------------------
// LSDriver kernel-mode adapter commands (persistent session)
// ---------------------------------------------------------------------------

static KERNEL_SESSION: OnceLock<Mutex<Option<KernelDriver<MmapBackend>>>> = OnceLock::new();

fn kernel_mutex() -> &'static Mutex<Option<KernelDriver<MmapBackend>>> {
    KERNEL_SESSION.get_or_init(|| Mutex::new(None))
}

fn with_kernel<T>(
    pid: Option<u32>,
    options: KernelOptions,
    f: impl FnOnce(&mut KernelDriver<MmapBackend>) -> Result<T, dma_kernel::KernelError>,
) -> Result<T, AppError> {
    let mut guard = kernel_mutex()
        .lock()
        .map_err(|_| AppError::Runtime("kernel session mutex poisoned".into()))?;
    if guard.is_none() {
        let mut opts = options;
        opts.target_pid = pid;
        let driver = KernelDriver::open(opts).map_err(|e| AppError::Runtime(e.to_string()))?;
        *guard = Some(driver);
    } else if let Some(pid) = pid {
        if let Some(driver) = guard.as_mut() {
            driver.set_target_pid(pid);
        }
    }
    let driver = guard
        .as_mut()
        .ok_or_else(|| AppError::Runtime("kernel session unavailable".into()))?;
    f(driver).map_err(|e| AppError::Runtime(e.to_string()))
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct KernelPidRequest {
    /// Target process PID/TGID.
    pub pid: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct KernelReadRequest {
    pub pid: u32,
    /// Kernel virtual address.
    pub addr: u64,
    /// Byte count (1..=1048576).
    #[schemars(range(min = 1, max = 1048576))]
    pub len: usize,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct KernelWriteRequest {
    pub pid: u32,
    pub addr: u64,
    /// Hex-encoded bytes.
    pub hex_bytes: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct KernelTouchRequest {
    #[schemars(range(min = 1))]
    pub pid: u32,
    /// Touch action: init, down, move, up. Run `init` first; for down/move/up in
    /// a fresh process pass touch_slots so connect initializes the slots.
    pub action: String,
    /// Slots for `touch_init` (1..=9); defaults to 1 for init and 0 (no init) otherwise.
    pub touch_slots: Option<i32>,
    pub slot: Option<i32>,
    pub x: Option<i32>,
    pub y: Option<i32>,
    pub screen_w: Option<i32>,
    pub screen_h: Option<i32>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct KernelSensorRequest {
    #[schemars(range(min = 1))]
    pub pid: u32,
    /// gyro or gnss.
    pub sensor: String,
    /// When true only runs gyro_init/gnss_init; run it once before reporting
    /// so the kernel installs the sensor hook.
    pub init_only: Option<bool>,
    pub x: Option<i32>,
    pub y: Option<i32>,
    pub z: Option<i32>,
    pub latitude_e7: Option<i32>,
    pub longitude_e7: Option<i32>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct KernelBpPointRequest {
    pub hit_addr: u64,
    pub bt: i32,
    pub bl: i32,
    pub bs: i32,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct KernelBpRequest {
    #[schemars(range(min = 1))]
    pub pid: u32,
    /// hwbp, ptebp or stepbp.
    pub kind: String,
    /// set, remove or snapshot.
    pub action: String,
    pub points: Option<Vec<KernelBpPointRequest>>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct KernelMonitorRequest {
    #[schemars(range(min = 1))]
    pub pid: u32,
    /// syscall or cntvct.
    pub kind: String,
    /// start or stop.
    pub action: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct KernelEnvRequest {
    #[schemars(range(min = 1))]
    pub pid: u32,
    /// Target thread name (max 15 bytes).
    pub thread_name: String,
}

fn kernel_info(req: KernelPidRequest) -> Result<serde_json::Value, AppError> {
    with_kernel(Some(req.pid), KernelOptions::default(), |driver| {
        let info = driver.memory_info()?;
        let scan = info.scan_regions();
        Ok(serde_json::json!({
            "pid": driver.target_pid(),
            "module_count": info.modules.len(),
            "region_count": info.regions.len(),
            "modules": info.modules,
            "regions": info.regions,
            "scan_regions": scan,
        }))
    })
}

fn kernel_read(req: KernelReadRequest) -> Result<serde_json::Value, AppError> {
    with_kernel(Some(req.pid), KernelOptions::default(), |driver| {
        let (bytes, bytes_read) = driver.read_bytes_with_count(req.addr, req.len)?;
        Ok(serde_json::json!({
            "pid": driver.target_pid(),
            "addr": format!("{:#x}", req.addr),
            "len": req.len,
            "bytes_read": bytes_read,
            "hex": hex::encode(bytes),
        }))
    })
}

fn kernel_write(req: KernelWriteRequest) -> Result<serde_json::Value, AppError> {
    let bytes = decode_hex_bytes(&req.hex_bytes).map_err(|e| AppError::Runtime(e.to_string()))?;
    with_kernel(Some(req.pid), KernelOptions::default(), |driver| {
        let written = driver.vmem_write(req.addr, &bytes)?;
        Ok(serde_json::json!({
            "pid": driver.target_pid(),
            "addr": format!("{:#x}", req.addr),
            "written": written,
        }))
    })
}

fn kernel_touch(req: KernelTouchRequest) -> Result<serde_json::Value, AppError> {
    let action = req.action.to_ascii_lowercase();
    let slots = req
        .touch_slots
        .unwrap_or(if action == "init" { 1 } else { 0 });
    let options = KernelOptions {
        touch_slots: if action == "init" { 0 } else { slots },
        ..Default::default()
    };
    with_kernel(Some(req.pid), options, |driver| match action.as_str() {
        "init" => {
            let res = driver.init_touch(slots)?;
            Ok(serde_json::json!({
                "op": "touch_init",
                "status": res.status,
                "slots": res.slots,
                "position_x": res.position_x,
                "position_y": res.position_y,
            }))
        }
        "down" | "move" => {
            let slot = req.slot.unwrap_or(0);
            let x = req.x.unwrap_or(0);
            let y = req.y.unwrap_or(0);
            let sw = req.screen_w.unwrap_or(1);
            let sh = req.screen_h.unwrap_or(1);
            let outcome = if action == "down" {
                driver.touch_down(slot, x, y, sw, sh)?
            } else {
                driver.touch_move(slot, x, y, sw, sh)?
            };
            serde_json::to_value(outcome)
                .map_err(|e| dma_kernel::KernelError::Invalid(e.to_string()))
        }
        "up" => {
            let outcome = driver.touch_up(req.slot.unwrap_or(0))?;
            serde_json::to_value(outcome)
                .map_err(|e| dma_kernel::KernelError::Invalid(e.to_string()))
        }
        other => Err(dma_kernel::KernelError::Invalid(format!(
            "unknown touch action `{other}`"
        ))),
    })
}

fn kernel_sensor(req: KernelSensorRequest) -> Result<serde_json::Value, AppError> {
    let sensor = req.sensor.to_ascii_lowercase();
    with_kernel(Some(req.pid), KernelOptions::default(), |driver| {
        if sensor == "gyro" {
            if req.init_only.unwrap_or(false) {
                let status = driver.init_gyro()?;
                return Ok(serde_json::json!({ "op": "gyro_init", "status": status }));
            }
            let status =
                driver.report_gyro(req.x.unwrap_or(0), req.y.unwrap_or(0), req.z.unwrap_or(0))?;
            Ok(serde_json::json!({
                "op": "gyro_report",
                "status": status,
                "x": req.x.unwrap_or(0),
                "y": req.y.unwrap_or(0),
                "z": req.z.unwrap_or(0),
            }))
        } else if sensor == "gnss" {
            if req.init_only.unwrap_or(false) {
                let status = driver.init_gnss()?;
                return Ok(serde_json::json!({ "op": "gnss_init", "status": status }));
            }
            let status =
                driver.report_gnss(req.latitude_e7.unwrap_or(0), req.longitude_e7.unwrap_or(0))?;
            Ok(serde_json::json!({
                "op": "gnss_report",
                "status": status,
                "latitude_e7": req.latitude_e7.unwrap_or(0),
                "longitude_e7": req.longitude_e7.unwrap_or(0),
            }))
        } else {
            Err(dma_kernel::KernelError::Invalid(format!(
                "unknown sensor `{sensor}` (expected gyro|gnss)"
            )))
        }
    })
}

fn kernel_bp(req: KernelBpRequest) -> Result<serde_json::Value, AppError> {
    let kind = req.kind.to_ascii_lowercase();
    let action = req.action.to_ascii_lowercase();
    if !matches!(kind.as_str(), "hwbp" | "ptebp" | "stepbp") {
        return Err(AppError::Runtime(format!(
            "unknown breakpoint kind `{kind}` (expected hwbp|ptebp|stepbp)"
        )));
    }
    if !matches!(action.as_str(), "set" | "remove" | "snapshot") {
        return Err(AppError::Runtime(format!(
            "unknown breakpoint action `{action}` (expected set|remove|snapshot)"
        )));
    }
    let specs: Vec<BreakPointSpec> = req
        .points
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .map(|p| BreakPointSpec::new(p.hit_addr, p.bt, p.bl, p.bs))
        .collect();
    with_kernel(Some(req.pid), KernelOptions::default(), |driver| {
        if action == "snapshot" {
            let snap = driver.breakpoint_snapshot();
            return serde_json::to_value(snap)
                .map_err(|e| dma_kernel::KernelError::Invalid(e.to_string()));
        }
        let status = match (action.as_str(), kind.as_str()) {
            ("set", "hwbp") => driver.set_hwbp(&specs)?,
            ("set", "ptebp") => driver.set_ptebp(&specs)?,
            ("set", _) => driver.set_stepbp(&specs)?,
            ("remove", "hwbp") => driver.remove_hwbp()?,
            ("remove", "ptebp") => driver.remove_ptebp()?,
            (_, _) => driver.remove_stepbp()?,
        };
        Ok(serde_json::json!({
            "kind": kind,
            "action": action,
            "status": status,
            "point_count": specs.len(),
        }))
    })
}

fn kernel_monitor(req: KernelMonitorRequest) -> Result<serde_json::Value, AppError> {
    let kind = req.kind.to_ascii_lowercase();
    let action = req.action.to_ascii_lowercase();
    let start = match action.as_str() {
        "start" => true,
        "stop" => false,
        other => {
            return Err(AppError::Runtime(format!(
                "unknown monitor action `{other}` (expected start|stop)"
            )))
        }
    };
    with_kernel(Some(req.pid), KernelOptions::default(), |driver| {
        let tgid = req.pid as i32;
        let res = match (kind.as_str(), start) {
            ("syscall", true) => driver.start_syscall_monitor(tgid)?,
            ("syscall", false) => driver.stop_syscall_monitor(tgid)?,
            ("cntvct", true) => driver.start_cntvct_monitor(tgid)?,
            ("cntvct", false) => driver.stop_cntvct_monitor(tgid)?,
            (other, _) => {
                return Err(dma_kernel::KernelError::Invalid(format!(
                    "unknown monitor kind `{other}`"
                )))
            }
        };
        serde_json::to_value(res).map_err(|e| dma_kernel::KernelError::Invalid(e.to_string()))
    })
}

fn kernel_env(req: KernelEnvRequest) -> Result<serde_json::Value, AppError> {
    with_kernel(Some(req.pid), KernelOptions::default(), |driver| {
        let res = driver.get_env_params(&req.thread_name)?;
        Ok(serde_json::json!({
            "status": res.status,
            "thread_name": res.params.thread_name,
            "tpidr_el0_hex": format!("{:#x}", res.params.tpidr_el0),
            "pacga_lo_hex": format!("{:#x}", res.params.pacga_lo),
            "pacga_hi_hex": format!("{:#x}", res.params.pacga_hi),
            "tls_status": res.params.tls_status,
            "pacga_status": res.params.pacga_status,
        }))
    })
}

pub fn router() -> Router {
    Router::named("android-dma")
        .command("list", "枚举 Android/Linux DMA-BUF heaps", list)
        .command("probe", "分配自有 DMA-BUF 并执行 CPU SYNC 写读回环", probe)
        .command("policy", "检查当前进程 UID 与 Linux capabilities", policy)
        .command("maps", "解析目标进程 /proc/<pid>/maps 与 ELF 模块", maps)
        .command(
            "module_resolve",
            "按归一化模块段解析 start/end 地址",
            module_resolve,
        )
        .command(
            "scan_regions",
            "列出 Android 扫描区域策略下的区域",
            scan_regions,
        )
        .command(
            "target_find",
            "按包名/进程名在 /proc 中查找 PID",
            target_find,
        )
        .command(
            "signature_create",
            "以目标地址为中心生成 Linux 兼容特征码文件",
            signature_create,
        )
        .command(
            "signature_filter",
            "重新读取特征码窗口并将变化字节置为通配",
            signature_filter,
        )
        .command("signature_scan", "按特征码文件扫描进程内存", signature_scan)
        .command(
            "signature_match",
            "按内联 AOB/XXh 特征码扫描进程内存",
            signature_match,
        )
        .command(
            "elf_offset",
            "解析 ELF PT_LOAD load bias 与偏移换算",
            elf_offset,
        )
        .command(
            "scan_i32",
            "精确扫描目标进程可读写内存中的 i32 数值",
            scan_i32,
        )
        .command("mem_write", "写入目标进程指定虚拟地址字节", mem_write)
        .command(
            "inject_so",
            "规划或通过 ptrace 远程装载 Rust cdylib .so",
            inject_so,
        )
        .command(
            "kernel_info",
            "LSDriver 内核虚拟内存模块/区域枚举",
            kernel_info,
        )
        .command("kernel_read", "LSDriver 内核态虚拟内存读取", kernel_read)
        .command("kernel_write", "LSDriver 内核态虚拟内存写入", kernel_write)
        .command(
            "kernel_touch",
            "LSDriver 虚拟触摸初始化/按下/移动/抬起",
            kernel_touch,
        )
        .command(
            "kernel_sensor",
            "LSDriver 虚拟陀螺仪/定位上报",
            kernel_sensor,
        )
        .command(
            "kernel_bp",
            "LSDriver 硬件/PTE/单步断点设置、移除与快照",
            kernel_bp,
        )
        .command(
            "kernel_monitor",
            "LSDriver syscall/CNTVCT 监控启停",
            kernel_monitor,
        )
        .command(
            "kernel_env",
            "LSDriver 线程 tpidr_el0 与 PACGA 参数查询",
            kernel_env,
        )
        .safety("list", SafetyTier::ReadOnly)
        .safety("policy", SafetyTier::ReadOnly)
        .safety("maps", SafetyTier::ReadOnly)
        .safety("module_resolve", SafetyTier::ReadOnly)
        .safety("scan_regions", SafetyTier::ReadOnly)
        .safety("target_find", SafetyTier::ReadOnly)
        .safety("elf_offset", SafetyTier::ReadOnly)
        .safety("probe", SafetyTier::Confirm)
        .safety("scan_i32", SafetyTier::Confirm)
        .safety("signature_create", SafetyTier::Confirm)
        .safety("signature_filter", SafetyTier::Confirm)
        .safety("signature_scan", SafetyTier::Confirm)
        .safety("signature_match", SafetyTier::Confirm)
        .safety("mem_write", SafetyTier::Token)
        .safety("inject_so", SafetyTier::NeverAuto)
        .safety("kernel_info", SafetyTier::ReadOnly)
        .safety("kernel_read", SafetyTier::ReadOnly)
        .safety("kernel_touch", SafetyTier::Token)
        .safety("kernel_sensor", SafetyTier::Token)
        .safety("kernel_write", SafetyTier::Token)
        .safety("kernel_bp", SafetyTier::NeverAuto)
        .safety("kernel_monitor", SafetyTier::NeverAuto)
        .safety("kernel_env", SafetyTier::NeverAuto)
        .default_command("list")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schemas_and_safety_are_registered() {
        let registry = router().try_into_registry().unwrap();
        assert_eq!(
            registry.get("list").unwrap().schema.safety,
            SafetyTier::ReadOnly
        );
        assert_eq!(
            registry.get("maps").unwrap().schema.safety,
            SafetyTier::ReadOnly
        );
        assert_eq!(
            registry.get("probe").unwrap().schema.safety,
            SafetyTier::Confirm
        );
        assert_eq!(
            registry.get("scan_i32").unwrap().schema.safety,
            SafetyTier::Confirm
        );
        assert_eq!(
            registry.get("mem_write").unwrap().schema.safety,
            SafetyTier::Token
        );
        assert_eq!(
            registry.get("module_resolve").unwrap().schema.safety,
            SafetyTier::ReadOnly
        );
        assert_eq!(
            registry.get("scan_regions").unwrap().schema.safety,
            SafetyTier::ReadOnly
        );
        assert_eq!(
            registry.get("target_find").unwrap().schema.safety,
            SafetyTier::ReadOnly
        );
        assert_eq!(
            registry.get("signature_match").unwrap().schema.safety,
            SafetyTier::Confirm
        );
        assert_eq!(
            registry.get("inject_so").unwrap().schema.safety,
            SafetyTier::NeverAuto
        );
        assert_eq!(
            registry.get("kernel_info").unwrap().schema.safety,
            SafetyTier::ReadOnly
        );
        assert_eq!(
            registry.get("kernel_read").unwrap().schema.safety,
            SafetyTier::ReadOnly
        );
        assert_eq!(
            registry.get("kernel_write").unwrap().schema.safety,
            SafetyTier::Token
        );
        assert_eq!(
            registry.get("kernel_touch").unwrap().schema.safety,
            SafetyTier::Token
        );
        assert_eq!(
            registry.get("kernel_sensor").unwrap().schema.safety,
            SafetyTier::Token
        );
        assert_eq!(
            registry.get("kernel_bp").unwrap().schema.safety,
            SafetyTier::NeverAuto
        );
        assert_eq!(
            registry.get("kernel_monitor").unwrap().schema.safety,
            SafetyTier::NeverAuto
        );
        assert_eq!(
            registry.get("kernel_env").unwrap().schema.safety,
            SafetyTier::NeverAuto
        );
    }
}
