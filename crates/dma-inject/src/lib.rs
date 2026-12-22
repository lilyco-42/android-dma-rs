//! Dynamic Rust `.so` (`cdylib`) loader, ptrace remote linker/dlopen injector,
//! and time syscall/library hook engine (`clock_gettime`, `gettimeofday`, `nanosleep`).

pub mod hwdbg;
pub mod loader;
pub mod ptrace;
pub mod time_hook;

use std::path::PathBuf;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum InjectError {
    #[error("process error: {0}")]
    Proc(#[from] dma_proc::ProcError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("dlopen/dlsym failed for {target}: {detail}")]
    DynamicLoad { target: String, detail: String },
    #[error("remote symbol `{symbol}` not found in target process {pid}")]
    RemoteSymbolNotFound { pid: u32, symbol: String },
    #[error("ptrace operation `{op}` failed on pid {pid}: {source}")]
    Ptrace {
        op: &'static str,
        pid: u32,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid library path: {0}")]
    InvalidPath(PathBuf),
    #[error("invalid time scale: {0} (must be finite and > 0.0)")]
    InvalidTimeScale(f64),
}

pub use hwdbg::{encode_arm64_dbg_ctrl, query_hw_debug_caps, HwBreakpointKind, HwDebugCaps};
pub use loader::{LocalRustModule, PluginContext};
pub use ptrace::{plan_remote_dlopen, PtraceInjector, RemoteInjectPlan, RemoteInjectResult};
pub use time_hook::{
    encode_aarch64_abs_jump, TimeHookConfig, TimeScaleController, TimespecValue, TimevalValue,
};
