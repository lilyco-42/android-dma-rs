//! Lilyco Router adapter: one typed schema for CLI, MCP, TUI and Web frontends.
//! Enforces T0 (ReadOnly) / T1 (Confirm) / T2 (Token) / T3 (NeverAuto) safety tiers.

use crate::{list_heaps, probe_owned_buffer, HeapInfo, ProbeReport, DEFAULT_HEAP_ROOT};
use dma_inject::{PtraceInjector, RemoteInjectResult};
use dma_proc::{
    elf::ElfLayout, read_process_maps, summarize_modules, IoMode, LinuxProcessMemory, MemoryRegion,
    ModuleSummary, ProcessMemory, RegionFilter,
};
use dma_scan::{scan_exact, ExactQuery, ScanHit, TypedValue};
use dma_script::{inspect_capabilities, script::decode_hex_bytes, CapabilityReport};
use lilyco::prelude::{AppError, Router, SafetyTier};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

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

fn scan_i32(req: ScanI32Request) -> Result<Vec<ScanHit>, AppError> {
    let regions = read_process_maps(req.pid).map_err(|e| AppError::Runtime(e.to_string()))?;
    let filter = RegionFilter::readable_writable();
    let target: Vec<_> = regions.into_iter().filter(|r| filter.matches(r)).collect();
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

pub fn router() -> Router {
    Router::named("android-dma")
        .command("list", "枚举 Android/Linux DMA-BUF heaps", list)
        .command("probe", "分配自有 DMA-BUF 并执行 CPU SYNC 写读回环", probe)
        .command("policy", "检查当前进程 UID 与 Linux capabilities", policy)
        .command("maps", "解析目标进程 /proc/<pid>/maps 与 ELF 模块", maps)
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
        .safety("list", SafetyTier::ReadOnly)
        .safety("policy", SafetyTier::ReadOnly)
        .safety("maps", SafetyTier::ReadOnly)
        .safety("elf_offset", SafetyTier::ReadOnly)
        .safety("probe", SafetyTier::Confirm)
        .safety("scan_i32", SafetyTier::Confirm)
        .safety("mem_write", SafetyTier::Token)
        .safety("inject_so", SafetyTier::NeverAuto)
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
            registry.get("inject_so").unwrap().schema.safety,
            SafetyTier::NeverAuto
        );
    }
}
