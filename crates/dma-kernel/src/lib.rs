//! Userspace protocol client and driver wrappers for the ARM64 `lsdriver`
//! kernel module vendored at `kernel/lsdriver` (from Linux-android-arm64).
//!
//! The shared-memory ABI is defined in [`protocol`] and matches
//! `kernel/lsdriver/io_struct.h` byte-for-byte. [`driver::KernelDriver`] mirrors
//! every wrapper in upstream `android/jni/driver/driver.h`, while
//! [`mock::MockBackend`] provides deterministic tests without the kernel module.

pub mod backend;
pub mod driver;
pub mod error;
pub mod mock;
pub mod protocol;

pub use backend::{set_current_thread_comm, Backend, MmapBackend};
pub use driver::{KernelDriver, KernelOptions};
pub use error::{errno_name, status_to_result, KernelError};
pub use mock::MockBackend;
pub use protocol::*;
