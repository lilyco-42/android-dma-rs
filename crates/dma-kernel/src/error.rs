//! Error types for the LSDriver userspace client.

use crate::protocol::{RequestOp, EOVERFLOW};

#[derive(Debug, thiserror::Error)]
pub enum KernelError {
    /// Mapping the fixed shared request block failed (e.g. address already used).
    #[error("mmap shared request at {addr:#x} ({size} bytes) failed: {source}")]
    Mmap {
        addr: usize,
        size: usize,
        #[source]
        source: std::io::Error,
    },
    /// `prctl(PR_SET_NAME, "LS")` failed.
    #[error("prctl(PR_SET_NAME, \"LS\") failed: {0}")]
    SetName(#[source] std::io::Error),
    /// The kernel module did not connect within the timeout.
    #[error("timed out after {0:?} waiting for lsdriver to connect (is the module loaded?)")]
    ConnectTimeout(std::time::Duration),
    /// The kernel did not answer a request within the timeout.
    #[error("timed out after {0:?} waiting for kernel reply to {1}")]
    RequestTimeout(std::time::Duration, RequestOp),
    /// The kernel answered with a negative Linux errno.
    #[error("kernel returned -{errno} ({name}) for {op}")]
    Errno {
        op: RequestOp,
        errno: i32,
        name: &'static str,
    },
    /// A wrapper-level validation failed before sending a request.
    #[error("invalid request: {0}")]
    Invalid(String),
    /// The driver was asked to perform an operation that needs target_pid > 0.
    #[error("target tgid/pid is not set or invalid: {0}")]
    InvalidTargetPid(i32),
    /// Kernel returned unexpected data/opcode.
    #[error("protocol error: {0}")]
    Protocol(String),
}

impl KernelError {
    pub fn errno(op: RequestOp, errno: i32) -> Self {
        Self::Errno {
            op,
            errno,
            name: errno_name(errno),
        }
    }

    /// Negative errno view, mirroring C driver return values.
    pub fn raw_errno(&self) -> i32 {
        match self {
            Self::Errno { errno, .. } => {
                if *errno < 0 {
                    *errno
                } else {
                    -*errno
                }
            }
            Self::InvalidTargetPid(_) => -crate::protocol::EINVAL,
            Self::Invalid(_) => -crate::protocol::EINVAL,
            Self::Protocol(_) => -crate::protocol::EIO,
            Self::RequestTimeout(..) | Self::ConnectTimeout(..) => -crate::protocol::EIO,
            Self::Mmap { .. } | Self::SetName(_) => -crate::protocol::ENOMEM,
        }
    }
}

impl From<std::io::Error> for KernelError {
    fn from(e: std::io::Error) -> Self {
        KernelError::Invalid(e.to_string())
    }
}

pub fn errno_name(errno: i32) -> &'static str {
    let errno = errno.abs();
    match errno {
        0 => "OK",
        1 => "EPERM",
        2 => "ENOENT",
        3 => "ESRCH",
        4 => "EINTR",
        5 => "EIO",
        6 => "ENXIO",
        7 => "E2BIG",
        8 => "ENOEXEC",
        9 => "EBADF",
        10 => "ECHILD",
        11 => "EAGAIN",
        12 => "ENOMEM",
        13 => "EACCES",
        14 => "EFAULT",
        16 => "EBUSY",
        17 => "EEXIST",
        19 => "ENODEV",
        20 => "ENOTDIR",
        21 => "EISDIR",
        22 => "EINVAL",
        28 => "ENOSPC",
        34 => "ERANGE",
        38 => "ENOSYS",
        75 => "EOVERFLOW",
        95 => "EOPNOTSUPP",
        _ => "EUNKNOWN",
    }
}

/// Convert a C `int` status into `Ok(bytes)` / `Err(errno)`.
/// Upstream returns positive successful byte counts, negative errno, or 0.
pub fn status_to_result(op: RequestOp, status: i32) -> Result<usize, KernelError> {
    if status < 0 {
        let e = status.checked_neg().unwrap_or(EOVERFLOW);
        Err(KernelError::errno(op, e))
    } else {
        Ok(status as usize)
    }
}
