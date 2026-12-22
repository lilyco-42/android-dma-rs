use android_dma_rs::{list_heaps, probe_owned_buffer, DEFAULT_HEAP_ROOT};
use clap::{Parser, Subcommand};
use dma_inject::query_hw_debug_caps;
use dma_kernel::{BreakPointSpec, KernelDriver, KernelOptions, MmapBackend, BP_SCOPE_ALL_THREADS};
use dma_proc::{
    collect_scan_regions, disassemble_aarch64, dump_module_to_file, dump_range_to_file,
    elf::{resolve_symbol_in_file, ElfLayout},
    find_pid_by_package, find_rwx_pseudo_modules, read_process_maps, resolve_module_address,
    summarize_modules, IoMode, LinuxProcessMemory, PointerWidth, ProcessMemory, RegionFilter,
};
use dma_scan::{
    create_signature_from_memory, filter_signature_from_memory, format_signature,
    read_signature_file_with_fallback, scan_exact, scan_pointer_chains, scan_signature,
    scan_signature_file, write_signature_file_with_fallback, BytePattern, ExactQuery, PointerMap,
    PointerScanConfig, TypedValue,
};
use dma_script::{
    inspect_capabilities, script::decode_hex_bytes, SecurityPolicy, SecurityTier, WorkflowScript,
};
use std::str::FromStr;

#[derive(Debug, Parser)]
#[command(
    name = "android-dma-rs",
    version,
    about = "Android/Linux DMA-BUF diagnostics, process memory scanner, ELF resolver, and TOML workflow runner"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Enumerate DMA-BUF heaps (T0).
    List {
        /// Heap root directory.
        #[arg(default_value = DEFAULT_HEAP_ROOT)]
        root: String,
    },
    /// Allocate an owned DMA-BUF and run CPU SYNC write/read loopback (T1).
    Probe {
        /// Exact heap device path, e.g. /dev/dma_heap/system.
        path: String,
        /// Allocation size in bytes (1..=64 MiB).
        size: usize,
        /// Byte pattern written and verified.
        #[arg(default_value_t = 165)]
        pattern: u8,
    },
    /// Validate a DMA diagnostic plan TOML without device I/O (T0).
    Check {
        /// Path to DMA plan TOML file.
        file: String,
    },
    /// Execute a DMA diagnostic plan TOML (T1).
    Run {
        /// Path to DMA plan TOML file.
        file: String,
    },
    /// Parse `/proc/<pid>/maps` and summarize ELF modules (T0).
    Maps {
        pid: u32,
        /// Optional substring filter on module path.
        module_contains: Option<String>,
    },
    /// Compute ELF PT_LOAD load bias, RVA/file offsets, and optional symbol VA (T0).
    Elf {
        path: String,
        runtime_base_hex: String,
        symbol: Option<String>,
    },
    /// Read target process memory via process_vm_readv / /proc/<pid>/mem (T0).
    Read {
        pid: u32,
        addr_hex: String,
        len: usize,
    },
    /// Write hex bytes into target process memory (T2).
    Write {
        pid: u32,
        addr_hex: String,
        hex_bytes: String,
    },
    /// Exact 32-bit signed integer memory scan across writable regions (T1).
    ScanI32 {
        pid: u32,
        value: i32,
        #[arg(default_value_t = 64)]
        max_hits: usize,
    },
    /// Masked AOB byte-sequence scan across readable regions (T1).
    ScanAob {
        pid: u32,
        pattern: String,
        #[arg(default_value_t = 64)]
        max_hits: usize,
    },
    /// Reverse multi-level pointer chain scan to static ELF modules (T1).
    PtrScan {
        pid: u32,
        target_hex: String,
        #[arg(default_value_t = 3)]
        max_depth: usize,
        #[arg(default_value = "0x1000")]
        max_offset_hex: String,
    },
    /// Validate a declarative TOML workflow script and report its required security tier (T0).
    ScriptCheck { file: String },
    /// Execute a declarative TOML workflow script under an explicit safety tier gate.
    ScriptRun {
        file: String,
        /// Maximum permitted security tier: T0, T1, T2, or T3.
        #[arg(long, default_value = "T0")]
        allow_tier: String,
    },
    /// Inspect current process UID and effective Linux capabilities (T0).
    Policy,
    /// Fault-tolerant dump of a memory range `[start, start + len)` to `.bin` with SHA-256 (T1).
    Dump {
        pid: u32,
        start_hex: String,
        len: usize,
        out_path: String,
    },
    /// Fault-tolerant dump of an ELF module (including contiguous BSS) to `.bin` (T1).
    DumpModule {
        pid: u32,
        module: String,
        out_path: String,
    },
    /// Disassemble AArch64 instructions from target process memory (T0).
    Disasm {
        pid: u32,
        addr_hex: String,
        #[arg(default_value_t = 16)]
        count: usize,
    },
    /// Query ARM64 hardware breakpoint (BRP) and watchpoint (WRP) slot counts via ptrace (T1).
    HwdbgCaps { pid: u32 },
    /// Find a process PID by `/proc/<pid>/cmdline` package/process name (T0).
    TargetFind { package_name: String },
    /// Resolve a normalized module segment start/end address by module name and index (T0).
    Resolve {
        pid: u32,
        module_name: String,
        segment_index: i32,
        /// `start` or `end`.
        #[arg(default_value = "start")]
        which: String,
    },
    /// Show the Android scan-region policy applied to `/proc/<pid>/maps` (T0).
    ScanRegions { pid: u32 },
    /// Create a centered memory signature file compatible with the Linux Signature.txt format (T1).
    SignatureCreate {
        pid: u32,
        addr_hex: String,
        range: i32,
        #[arg(long, default_value = "Signature.txt")]
        file: String,
    },
    /// Re-read a signature window and wildcard changed bytes, updating the signature file (T1).
    SignatureFilter {
        pid: u32,
        addr_hex: String,
        #[arg(long, default_value = "Signature.txt")]
        file: String,
    },
    /// Scan memory using a saved signature file, appending results like the Linux tool (T1).
    SignatureScan {
        pid: u32,
        #[arg(long, default_value = "Signature.txt")]
        file: String,
        #[arg(default_value_t = 256)]
        max_hits: usize,
    },
    /// Scan memory with an inline AOB/`XXh`/`??` signature plus range offset (T1).
    SignatureMatch {
        pid: u32,
        pattern: String,
        #[arg(default_value_t = 0)]
        range_offset: i64,
        #[arg(default_value_t = 256)]
        max_hits: usize,
    },
    /// Interact with the LSDriver kernel module (`kernel/lsdriver`, Linux-android-arm64 parity).
    Kernel {
        /// Target PID/TGID used by vmem/BP/monitor/env requests.
        #[arg(long, global = true)]
        pid: Option<u32>,
        /// Virtual touch slots initialized during connect (1..=9; 0 disables).
        #[arg(long, global = true, default_value_t = 0)]
        touch_slots: i32,
        /// Initialize virtual gyroscope in the kernel during connect.
        #[arg(long, global = true)]
        init_gyro: bool,
        /// Initialize virtual GNSS in the kernel during connect.
        #[arg(long, global = true)]
        init_gnss: bool,
        /// Kernel handshake timeout in milliseconds.
        #[arg(long, global = true, default_value_t = 8000)]
        connect_timeout_ms: u64,
        /// Per-request kernel reply timeout in milliseconds (0 = unbounded).
        #[arg(long, global = true, default_value_t = 10000)]
        request_timeout_ms: u64,
        #[command(subcommand)]
        command: KernelCommands,
    },
}

#[derive(Debug, Subcommand)]
enum KernelCommands {
    /// Query `virtual_memory` modules/regions and merged scan regions.
    Info,
    /// Kernel virtual memory read (chunked 0x1000, driver.h semantics).
    Read {
        addr_hex: String,
        len: usize,
    },
    /// Kernel virtual memory write (chunked 0x1000).
    Write {
        addr_hex: String,
        hex_bytes: String,
    },
    /// Kernel virtual memory NUL-terminated string read.
    ReadString {
        addr_hex: String,
        #[arg(default_value_t = 128)]
        max_len: usize,
    },
    /// Initialize virtual touch (`touch_init`).
    TouchInit {
        slots: i32,
    },
    /// Report virtual touch down (`touch_down`).
    TouchDown {
        slot: i32,
        x: i32,
        y: i32,
        screen_w: i32,
        screen_h: i32,
    },
    /// Report virtual touch move (`touch_move`).
    TouchMove {
        slot: i32,
        x: i32,
        y: i32,
        screen_w: i32,
        screen_h: i32,
    },
    /// Report virtual touch up (`touch_up`, dummy 1x1 geometry).
    TouchUp {
        slot: i32,
    },
    /// Initialize virtual gyroscope hook (`gyro_init`).
    GyroInit,
    /// Report virtual gyroscope data in milli-radians/s (`gyro_report`).
    GyroReport {
        x: i32,
        y: i32,
        z: i32,
    },
    /// Initialize virtual GNSS hook (`gnss_init`).
    GnssInit,
    /// Report virtual GNSS coordinates in degrees*1e7 (`gnss_report`).
    GnssReport {
        latitude_e7: i32,
        longitude_e7: i32,
    },
    /// Set hardware breakpoints (`hwbp_set`), each `--point ADDR[:BT:BL:BS]`.
    HwbpSet {
        #[arg(long = "point", value_parser = parse_bp_spec)]
        points: Vec<BreakPointSpec>,
    },
    HwbpRemove,
    /// Set PTE UXN breakpoints (`ptebp_set`).
    PtebpSet {
        #[arg(long = "point", value_parser = parse_bp_spec)]
        points: Vec<BreakPointSpec>,
    },
    PtebpRemove,
    /// Set single-step PC breakpoints (`stepbp_set`).
    StepbpSet {
        #[arg(long = "point", value_parser = parse_bp_spec)]
        points: Vec<BreakPointSpec>,
    },
    StepbpRemove,
    /// Read `req->bp_info` hit records snapshot.
    BpSnapshot,
    /// Start syscall monitor (`syscall_monitor_set`).
    SyscallStart {
        #[arg(long)]
        tgid: i32,
    },
    /// Stop syscall monitor (`syscall_monitor_remove`).
    SyscallStop {
        #[arg(long)]
        tgid: i32,
    },
    /// Start CNTVCT_EL0 read monitor (`cntvct_monitor_set`).
    CntvctStart {
        #[arg(long)]
        tgid: i32,
    },
    /// Stop CNTVCT_EL0 read monitor (`cntvct_monitor_remove`).
    CntvctStop {
        #[arg(long)]
        tgid: i32,
    },
    /// Query thread `tpidr_el0` and PACGA key (`env_get_params`).
    EnvGet {
        thread_name: String,
    },
    /// Send `request_op_none`.
    Null,
    /// Send `kernel_exit` (stop kernel dispatch/connect threads).
    Exit,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    match cli.command {
        Commands::List { root } => print_json(&list_heaps(root)?),
        Commands::Probe {
            path,
            size,
            pattern,
        } => print_json(&probe_owned_buffer(path, size, pattern)?),
        Commands::Check { file } => print_json(&android_dma_rs::plan::Plan::load(&file)?),
        Commands::Run { file } => print_json(&android_dma_rs::plan::Plan::load(&file)?.run()?),
        Commands::Policy => print_json(&inspect_capabilities()?),
        Commands::Maps {
            pid,
            module_contains,
        } => {
            let regions = read_process_maps(pid)?;
            let filter = RegionFilter {
                module_contains,
                ..RegionFilter::default()
            };
            let matched: Vec<_> = regions.into_iter().filter(|r| filter.matches(r)).collect();
            let modules = summarize_modules(&matched);
            let rwx_pseudo_modules = find_rwx_pseudo_modules(&matched);
            print_json(&serde_json::json!({
                "pid": pid,
                "modules": modules,
                "rwx_pseudo_modules": rwx_pseudo_modules,
                "regions": matched,
            }))
        }
        Commands::Elf {
            path,
            runtime_base_hex,
            symbol,
        } => {
            let base = parse_hex_u64(&runtime_base_hex)?;
            let layout = ElfLayout::from_file(&path, base)?;
            let sym_info = match symbol {
                Some(name) => resolve_symbol_in_file(&path, base, &name)?,
                None => None,
            };
            print_json(&serde_json::json!({
                "layout": layout,
                "symbol": sym_info,
            }))
        }
        Commands::Read { pid, addr_hex, len } => {
            let addr = parse_hex_u64(&addr_hex)?;
            let mem = LinuxProcessMemory::new(pid, IoMode::Auto);
            let bytes = mem.read_bytes(addr, len)?;
            print_json(&serde_json::json!({
                "pid": pid,
                "addr": format!("{addr:#x}"),
                "len": bytes.len(),
                "hex": hex::encode(&bytes),
            }))
        }
        Commands::Write {
            pid,
            addr_hex,
            hex_bytes,
        } => {
            let addr = parse_hex_u64(&addr_hex)?;
            let bytes = decode_hex_bytes(&hex_bytes)?;
            let mem = LinuxProcessMemory::new(pid, IoMode::Auto);
            mem.write_exact_at(addr, &bytes)?;
            print_json(&serde_json::json!({
                "pid": pid,
                "addr": format!("{addr:#x}"),
                "written": bytes.len(),
            }))
        }
        Commands::ScanI32 {
            pid,
            value,
            max_hits,
        } => {
            let regions = read_process_maps(pid)?;
            let target = collect_scan_regions(&regions);
            let mem = LinuxProcessMemory::open_auto(pid);
            let hits = scan_exact(
                &mem,
                &target,
                &ExactQuery::Value {
                    value: TypedValue::I32(value),
                    align: Some(4),
                },
                max_hits,
            )?;
            print_json(&hits)
        }
        Commands::ScanAob {
            pid,
            pattern,
            max_hits,
        } => {
            let regions = read_process_maps(pid)?;
            let target = collect_scan_regions(&regions);
            let mem = LinuxProcessMemory::open_auto(pid);
            let hits = scan_exact(&mem, &target, &ExactQuery::Pattern { pattern }, max_hits)?;
            print_json(&hits)
        }
        Commands::PtrScan {
            pid,
            target_hex,
            max_depth,
            max_offset_hex,
        } => {
            let target = parse_hex_u64(&target_hex)?;
            let max_offset = parse_hex_u64(&max_offset_hex)?;
            let regions = read_process_maps(pid)?;
            let rw_regions = collect_scan_regions(&regions);
            let mem = LinuxProcessMemory::open_auto(pid);
            let pmap = PointerMap::build(&mem, &rw_regions, PointerWidth::Bits64);
            let chains = scan_pointer_chains(
                &pmap,
                &rw_regions,
                target,
                &PointerScanConfig {
                    max_depth,
                    max_offset,
                    max_results: 128,
                    ptr_width: PointerWidth::Bits64,
                },
            );
            print_json(&chains)
        }
        Commands::ScriptCheck { file } => {
            let script = WorkflowScript::load(&file)?;
            print_json(&serde_json::json!({
                "valid": true,
                "target_pid": script.target_pid,
                "steps": script.step.len(),
                "required_tier": script.required_tier(),
            }))
        }
        Commands::ScriptRun { file, allow_tier } => {
            let script = WorkflowScript::load(&file)?;
            let policy = SecurityPolicy::with_max_tier(SecurityTier::from_str(&allow_tier)?);
            print_json(&script.execute(&policy)?)
        }
        Commands::Dump {
            pid,
            start_hex,
            len,
            out_path,
        } => {
            let start = parse_hex_u64(&start_hex)?;
            let mem = LinuxProcessMemory::open_auto(pid);
            print_json(&dump_range_to_file(&mem, start, len, out_path)?)
        }
        Commands::DumpModule {
            pid,
            module,
            out_path,
        } => {
            let regions = read_process_maps(pid)?;
            let mem = LinuxProcessMemory::open_auto(pid);
            print_json(&dump_module_to_file(&mem, &regions, &module, out_path)?)
        }
        Commands::Disasm {
            pid,
            addr_hex,
            count,
        } => {
            let addr = parse_hex_u64(&addr_hex)?;
            let mem = LinuxProcessMemory::open_auto(pid);
            let bytes = mem.read_fault_tolerant(addr, count.saturating_mul(4));
            print_json(&disassemble_aarch64(addr, &bytes.data, count))
        }
        Commands::HwdbgCaps { pid } => print_json(&query_hw_debug_caps(pid)?),
        Commands::TargetFind { package_name } => {
            let pid = find_pid_by_package(&package_name)?.ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!("process `{package_name}` not found"),
                )
            })?;
            print_json(&serde_json::json!({ "package_name": package_name, "pid": pid }))
        }
        Commands::Resolve {
            pid,
            module_name,
            segment_index,
            which,
        } => {
            let is_start = match which.to_ascii_lowercase().as_str() {
                "start" => true,
                "end" => false,
                _ => return Err("which must be `start` or `end`".into()),
            };
            let regions = read_process_maps(pid)?;
            let address = resolve_module_address(&regions, &module_name, segment_index, is_start)?;
            print_json(&serde_json::json!({
                "pid": pid,
                "module_name": module_name,
                "segment_index": segment_index,
                "which": which.to_ascii_lowercase(),
                "address": address,
                "address_hex": format!("{address:#X}"),
            }))
        }
        Commands::ScanRegions { pid } => {
            let regions = read_process_maps(pid)?;
            let selected = collect_scan_regions(&regions);
            print_json(
                &serde_json::json!({ "pid": pid, "count": selected.len(), "regions": selected }),
            )
        }
        Commands::SignatureCreate {
            pid,
            addr_hex,
            range,
            file,
        } => {
            let addr = parse_hex_u64(&addr_hex)?;
            let mem = LinuxProcessMemory::open_auto(pid);
            let sig = create_signature_from_memory(&mem, addr, range)?;
            let resolved_file = write_signature_file_with_fallback(&file, &sig)?;
            print_json(&serde_json::json!({
                "saved": true,
                "file": file,
                "resolved_file": resolved_file,
                "target_addr_hex": format!("{addr:#X}"),
                "range": sig.range,
                "byte_len": sig.byte_len(),
                "signature": format_signature(&sig.signature),
            }))
        }
        Commands::SignatureFilter {
            pid,
            addr_hex,
            file,
        } => {
            let addr = parse_hex_u64(&addr_hex)?;
            let sig = read_signature_file_with_fallback(&file)?;
            let mem = LinuxProcessMemory::open_auto(pid);
            let result = filter_signature_from_memory(&mem, addr, &sig)?;
            let resolved_file = write_signature_file_with_fallback(&file, &result.signature_file)?;
            print_json(&serde_json::json!({
                "success": result.success,
                "changed_count": result.changed_count,
                "total_count": result.total_count,
                "old_signature": result.old_signature,
                "new_signature": result.new_signature,
                "file": file,
                "resolved_file": resolved_file,
            }))
        }
        Commands::SignatureScan {
            pid,
            file,
            max_hits,
        } => {
            let sig = read_signature_file_with_fallback(&file)?;
            let regions = read_process_maps(pid)?;
            let target = collect_scan_regions(&regions);
            let mem = LinuxProcessMemory::open_auto(pid);
            let hits = scan_signature_file(&mem, &target, &sig, max_hits)?;
            let append_path = dma_scan::resolve_signature_path(&file);
            let _ = dma_scan::append_signature_results(std::path::Path::new(&append_path), &hits);
            print_json(&serde_json::json!({
                "file": file,
                "resolved_file": append_path,
                "range_offset": sig.range,
                "count": hits.len(),
                "matches": hits,
            }))
        }
        Commands::SignatureMatch {
            pid,
            pattern,
            range_offset,
            max_hits,
        } => {
            let parsed = BytePattern::parse(&pattern)?;
            let regions = read_process_maps(pid)?;
            let target = collect_scan_regions(&regions);
            let mem = LinuxProcessMemory::open_auto(pid);
            let hits = scan_signature(&mem, &target, &parsed, range_offset, max_hits)?;
            print_json(&serde_json::json!({
                "pattern": pattern,
                "range_offset": range_offset,
                "count": hits.len(),
                "matches": hits,
            }))
        }
        Commands::Kernel {
            pid,
            touch_slots,
            init_gyro,
            init_gnss,
            connect_timeout_ms,
            request_timeout_ms,
            command,
        } => {
            let options = KernelOptions {
                touch_slots,
                init_gyro,
                init_gnss,
                connect_timeout: std::time::Duration::from_millis(connect_timeout_ms),
                request_timeout: if request_timeout_ms == 0 {
                    None
                } else {
                    Some(std::time::Duration::from_millis(request_timeout_ms))
                },
                target_pid: pid,
            };
            let mut driver: KernelDriver<MmapBackend> = KernelDriver::open(options)?;
            run_kernel_command(&mut driver, command)
        }
    }
}

fn parse_bp_spec(input: &str) -> Result<BreakPointSpec, String> {
    let parts: Vec<&str> = input.split(':').collect();
    let parse_addr = |s: &str| -> Result<u64, String> {
        let t = s.trim().trim_start_matches("0x").trim_start_matches("0X");
        u64::from_str_radix(t, 16).map_err(|e| format!("invalid address `{s}`: {e}"))
    };
    if parts.len() == 1 {
        return Ok(BreakPointSpec::execute(
            parse_addr(parts[0])?,
            BP_SCOPE_ALL_THREADS,
        ));
    }
    if parts.len() != 4 {
        return Err("expected `ADDR[:BT:BL:BS]` e.g. 0x70001234:4:4:2".into());
    }
    let hit_addr = parse_addr(parts[0])?;
    let bt = parts[1]
        .parse::<i32>()
        .map_err(|e| format!("invalid bt `{}`: {e}", parts[1]))?;
    let bl = parts[2]
        .parse::<i32>()
        .map_err(|e| format!("invalid bl `{}`: {e}", parts[2]))?;
    let bs = parts[3]
        .parse::<i32>()
        .map_err(|e| format!("invalid bs `{}`: {e}", parts[3]))?;
    Ok(BreakPointSpec::new(hit_addr, bt, bl, bs))
}

fn run_kernel_command(
    driver: &mut KernelDriver<MmapBackend>,
    command: KernelCommands,
) -> Result<(), Box<dyn std::error::Error>> {
    use dma_kernel::RequestOp;
    match command {
        KernelCommands::Info => {
            let info = driver.memory_info()?;
            let scan_regions = info.scan_regions();
            print_json(&serde_json::json!({
                "pid": driver.target_pid(),
                "module_count": info.modules.len(),
                "region_count": info.regions.len(),
                "modules": info.modules,
                "regions": info.regions,
                "scan_regions": scan_regions,
            }))
        }
        KernelCommands::Read { addr_hex, len } => {
            let addr = parse_hex_u64(&addr_hex)?;
            let (bytes, bytes_read) = driver.read_bytes_with_count(addr, len)?;
            print_json(&serde_json::json!({
                "pid": driver.target_pid(),
                "addr": format!("{addr:#x}"),
                "len": len,
                "bytes_read": bytes_read,
                "hex": hex::encode(&bytes),
            }))
        }
        KernelCommands::Write {
            addr_hex,
            hex_bytes,
        } => {
            let addr = parse_hex_u64(&addr_hex)?;
            let bytes = decode_hex_bytes(&hex_bytes)?;
            let written = driver.vmem_write(addr, &bytes)?;
            print_json(&serde_json::json!({
                "pid": driver.target_pid(),
                "addr": format!("{addr:#x}"),
                "written": written,
            }))
        }
        KernelCommands::ReadString { addr_hex, max_len } => {
            let addr = parse_hex_u64(&addr_hex)?;
            let value = driver.read_string(addr, max_len)?;
            print_json(&serde_json::json!({
                "pid": driver.target_pid(),
                "addr": format!("{addr:#x}"),
                "value": value,
            }))
        }
        KernelCommands::TouchInit { slots } => {
            let res = driver.init_touch(slots)?;
            print_json(&serde_json::json!({
                "op": "touch_init",
                "status": res.status,
                "slots": res.slots,
                "position_x": res.position_x,
                "position_y": res.position_y,
            }))
        }
        KernelCommands::TouchDown {
            slot,
            x,
            y,
            screen_w,
            screen_h,
        } => print_json(&driver.touch_down(slot, x, y, screen_w, screen_h)?),
        KernelCommands::TouchMove {
            slot,
            x,
            y,
            screen_w,
            screen_h,
        } => print_json(&driver.touch_move(slot, x, y, screen_w, screen_h)?),
        KernelCommands::TouchUp { slot } => print_json(&driver.touch_up(slot)?),
        KernelCommands::GyroInit => {
            let status = driver.init_gyro()?;
            print_json(&serde_json::json!({ "op": "gyro_init", "status": status }))
        }
        KernelCommands::GyroReport { x, y, z } => {
            let status = driver.report_gyro(x, y, z)?;
            print_json(&serde_json::json!({
                "op": "gyro_report",
                "status": status,
                "x_mrad_s": x,
                "y_mrad_s": y,
                "z_mrad_s": z,
            }))
        }
        KernelCommands::GnssInit => {
            let status = driver.init_gnss()?;
            print_json(&serde_json::json!({ "op": "gnss_init", "status": status }))
        }
        KernelCommands::GnssReport {
            latitude_e7,
            longitude_e7,
        } => {
            let status = driver.report_gnss(latitude_e7, longitude_e7)?;
            print_json(&serde_json::json!({
                "op": "gnss_report",
                "status": status,
                "latitude_e7": latitude_e7,
                "longitude_e7": longitude_e7,
            }))
        }
        KernelCommands::HwbpSet { points } => {
            let status = driver.set_hwbp(&points)?;
            print_json(&serde_json::json!({
                "op": RequestOp::HwbpSet.name(),
                "status": status,
                "point_count": points.len(),
            }))
        }
        KernelCommands::HwbpRemove => {
            let status = driver.remove_hwbp()?;
            print_json(&serde_json::json!({ "op": RequestOp::HwbpRemove.name(), "status": status }))
        }
        KernelCommands::PtebpSet { points } => {
            let status = driver.set_ptebp(&points)?;
            print_json(&serde_json::json!({
                "op": RequestOp::PtebpSet.name(),
                "status": status,
                "point_count": points.len(),
            }))
        }
        KernelCommands::PtebpRemove => {
            let status = driver.remove_ptebp()?;
            print_json(
                &serde_json::json!({ "op": RequestOp::PtebpRemove.name(), "status": status }),
            )
        }
        KernelCommands::StepbpSet { points } => {
            let status = driver.set_stepbp(&points)?;
            print_json(&serde_json::json!({
                "op": RequestOp::StepbpSet.name(),
                "status": status,
                "point_count": points.len(),
            }))
        }
        KernelCommands::StepbpRemove => {
            let status = driver.remove_stepbp()?;
            print_json(
                &serde_json::json!({ "op": RequestOp::StepbpRemove.name(), "status": status }),
            )
        }
        KernelCommands::BpSnapshot => print_json(&driver.breakpoint_snapshot()),
        KernelCommands::SyscallStart { tgid } => print_json(&driver.start_syscall_monitor(tgid)?),
        KernelCommands::SyscallStop { tgid } => print_json(&driver.stop_syscall_monitor(tgid)?),
        KernelCommands::CntvctStart { tgid } => print_json(&driver.start_cntvct_monitor(tgid)?),
        KernelCommands::CntvctStop { tgid } => print_json(&driver.stop_cntvct_monitor(tgid)?),
        KernelCommands::EnvGet { thread_name } => print_json(&driver.get_env_params(&thread_name)?),
        KernelCommands::Null => {
            driver.null_io()?;
            print_json(&serde_json::json!({ "op": "none", "ok": true }))
        }
        KernelCommands::Exit => {
            driver.kernel_exit()?;
            print_json(&serde_json::json!({ "op": "kernel_exit", "ok": true }))
        }
    }
}

fn parse_hex_u64(s: &str) -> Result<u64, Box<dyn std::error::Error>> {
    let trimmed = s.trim().trim_start_matches("0x").trim_start_matches("0X");
    Ok(u64::from_str_radix(trimmed, 16)?)
}

fn print_json<T: serde::Serialize>(value: &T) -> Result<(), Box<dyn std::error::Error>> {
    use std::io::Write;
    let json = serde_json::to_string_pretty(value)?;
    let mut out = std::io::stdout().lock();
    if let Err(e) = writeln!(out, "{json}") {
        if e.kind() != std::io::ErrorKind::BrokenPipe {
            return Err(e.into());
        }
    }
    Ok(())
}
