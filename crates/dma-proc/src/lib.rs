//! Android/Linux process memory primitives:
//! - Strict `/proc/<pid>/maps` parser with Android region classification
//! - Cross-process memory I/O via `process_vm_readv/writev` with `/proc/<pid>/mem` fallback
//! - ELF `PT_LOAD` load-bias, RVA/file-offset conversion, Build-ID, and symbol resolution

pub mod disasm;
pub mod dump;
pub mod elf;
pub mod io;
pub mod maps;

use std::path::PathBuf;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ProcError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("malformed /proc/<pid>/maps line {line}: {detail}")]
    MalformedMapsLine { line: usize, detail: String },
    #[error("process {pid} memory access at {addr:#x} ({len} bytes) failed: {source}")]
    MemoryAccess {
        pid: u32,
        addr: u64,
        len: usize,
        #[source]
        source: std::io::Error,
    },
    #[error(
        "short memory transfer at {addr:#x}: requested {requested} bytes, transferred {actual}"
    )]
    ShortTransfer {
        addr: u64,
        requested: usize,
        actual: usize,
    },
    #[error("address {addr:#x} is outside mapped ranges")]
    UnmappedAddress { addr: u64 },
    #[error("pointer chain dereference failed at step {step} (addr {addr:#x})")]
    PointerChainFailed { step: usize, addr: u64 },
    #[error("ELF parse error ({path:?}): {detail}")]
    ElfParse {
        path: Option<PathBuf>,
        detail: String,
    },
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
}

pub use disasm::{disassemble_aarch64, DisasmInsn};
pub use dump::{dump_module_to_file, dump_range_to_file, DumpReport};
pub use elf::{ElfLayout, LoadSegment, SymbolAddress};
pub use io::{
    BufferMemory, FaultTolerantRead, IoMode, LinuxProcessMemory, PointerWidth, ProcessMemory,
};
pub use maps::{
    find_rwx_pseudo_modules, parse_maps, read_process_maps, summarize_modules, MemoryRegion,
    ModuleSummary, Permissions, RegionFilter, RegionKind,
};
