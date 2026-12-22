//! Declarative TOML workflow engine and T0-T3 security policy gate.

pub mod policy;
pub mod script;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum ScriptError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("TOML parse error: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("process error: {0}")]
    Proc(#[from] dma_proc::ProcError),
    #[error("scan error: {0}")]
    Scan(#[from] dma_scan::ScanError),
    #[error("inject error: {0}")]
    Inject(#[from] dma_inject::InjectError),
    #[error("kernel error: {0}")]
    Kernel(#[from] dma_kernel::KernelError),
    #[error("validation error: {0}")]
    Validation(String),
    #[error("policy denied `{action}` (requires {required:?}, max allowed is {allowed:?})")]
    PolicyDenied {
        action: String,
        required: policy::SecurityTier,
        allowed: policy::SecurityTier,
    },
    #[error("protected target denied: {0}")]
    ProtectedTarget(String),
}

pub use policy::{inspect_capabilities, CapabilityReport, SecurityPolicy, SecurityTier};
pub use script::{StepAction, StepOutcome, WorkflowReport, WorkflowScript};
