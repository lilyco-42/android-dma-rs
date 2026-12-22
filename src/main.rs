use android_dma_rs::{list_heaps, probe_owned_buffer, DEFAULT_HEAP_ROOT};
use clap::{Parser, Subcommand};
use dma_inject::query_hw_debug_caps;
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
