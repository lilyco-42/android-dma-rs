use android_dma_rs::offsets::{probe_offsets, DEFAULT_OFFSET_TABLE, MAX_READ_BYTES};
use android_dma_rs::skvm::inspect_skvm;
use android_dma_rs::sy::{load_sy_config, DEFAULT_SY_CONFIG};
use android_dma_rs::{list_heaps, probe_owned_buffer, DEFAULT_HEAP_ROOT};
use clap::{Parser, Subcommand};
use dma_inject::query_hw_debug_caps;
use dma_proc::{
    disassemble_aarch64, dump_module_to_file, dump_range_to_file,
    elf::{resolve_symbol_in_file, ElfLayout},
    find_rwx_pseudo_modules, read_process_maps, summarize_modules, IoMode, LinuxProcessMemory,
    PointerWidth, ProcessMemory, RegionFilter,
};
use dma_scan::{
    scan_exact, scan_pointer_chains, ExactQuery, PointerMap, PointerScanConfig, TypedValue,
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
    /// Resolve Sy offline RVA offsets against a module mapping base and read values (T0).
    Offsets {
        pid: u32,
        /// Target module name or path substring, e.g. libil2cpp.so; omit to auto-select the best matching executable module.
        module: Option<String>,
        /// Offset table file with comma/whitespace-separated hex RVAs.
        #[arg(long, default_value = DEFAULT_OFFSET_TABLE)]
        table: String,
        /// Bytes to read at each resolved address (1..=4096).
        #[arg(long, default_value_t = 8, value_parser = clap::value_parser!(u64).range(1..=MAX_READ_BYTES as u64))]
        len: u64,
    },
    /// Parse `Sy其他配置.py` key/value entries into JSON (T0).
    SyConfig {
        /// Path to the Sy configuration file.
        #[arg(default_value = DEFAULT_SY_CONFIG)]
        file: String,
    },
    /// Inspect a SkVM-protected ELF and extract its VM sections/bytecode blob (T0).
    Skvm {
        /// Path to the protected ELF file.
        file: String,
        /// Optional directory to write extracted `.skvmp*` sections and bytecode blob.
        #[arg(long)]
        extract_dir: Option<String>,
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
            let filter = RegionFilter::readable_writable();
            let target: Vec<_> = regions.into_iter().filter(|r| filter.matches(r)).collect();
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
            let filter = RegionFilter {
                readable_only: true,
                exclude_special: true,
                ..RegionFilter::default()
            };
            let target: Vec<_> = regions.into_iter().filter(|r| filter.matches(r)).collect();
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
            let filter = RegionFilter::readable_writable();
            let rw_regions: Vec<_> = regions.into_iter().filter(|r| filter.matches(r)).collect();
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
        Commands::Offsets {
            pid,
            module,
            table,
            len,
        } => print_json(&probe_offsets(
            pid,
            module.as_deref(),
            &table,
            len as usize,
        )?),
        Commands::SyConfig { file } => {
            let entries = load_sy_config(&file)?;
            print_json(&serde_json::json!({
                "file": file,
                "count": entries.len(),
                "entries": entries,
            }))
        }
        Commands::Skvm { file, extract_dir } => {
            print_json(&inspect_skvm(&file, extract_dir.as_deref())?)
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
