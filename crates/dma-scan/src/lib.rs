//! Memory scanning engine for Android/Linux processes:
//! - Exact value & masked AOB byte-sequence scanning
//! - Stateful fuzzy scanning (increased/decreased/changed/unchanged/range/tolerance + undo)
//! - XOR value search (known key, adjacent struct key, unknown static key via differential sampling)
//! - Encrypted value search (paired/checksum fields, affine encoding solver, change-correlation tracker)
//! - Multi-level pointer chain reverse scanner with snapshot serialization & restart revalidation

pub mod encrypted;
pub mod exact;
pub mod fuzzy;
pub mod pointer;
pub(crate) mod scanbuf;
pub mod signature;
pub mod value;
pub mod xor;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum ScanError {
    #[error("process memory error: {0}")]
    Proc(#[from] dma_proc::ProcError),
    #[error("invalid pattern: {0}")]
    InvalidPattern(String),
    #[error("invalid scan parameter: {0}")]
    InvalidParam(String),
    #[error("snapshot history is empty")]
    NoSnapshot,
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
}

pub use encrypted::{
    scan_affine_encoded, scan_paired_checksum, AffineMatch, CorrelationHit, CorrelationTracker,
    PairedMatch, PairedRule, Trend,
};
pub use exact::{scan_exact, ExactQuery, ScanHit};
pub use fuzzy::{FuzzyCondition, FuzzySession};
pub use pointer::{
    scan_pointer_chains, PointerChain, PointerMap, PointerScanConfig, PointerSnapshot,
};
pub use signature::{
    append_signature_results, create_signature_from_memory, filter_signature_from_memory,
    format_signature, read_signature_file_with_fallback, resolve_signature_path, scan_signature,
    scan_signature_file, write_signature_file_with_fallback, SignatureFile, SignatureFilterResult,
    SIG_DEFAULT_FILE, SIG_MAX_RANGE,
};
pub use value::{BytePattern, TypedValue, ValueType};
pub use xor::{
    scan_xor_adjacent_key, scan_xor_known_u32, scan_xor_known_u64, XorDiffSession, XorMatch,
};
