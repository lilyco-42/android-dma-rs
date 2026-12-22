//! Low-level transports for the shared request block.

use crate::error::KernelError;
use crate::protocol::{RequestObj, RequestOp, REQUEST_ADDRESS};
use std::sync::atomic::{fence, Ordering};
use std::time::{Duration, Instant};

/// Backend abstraction: real fixed `mmap` transport or deterministic mock.
///
/// # Safety
/// Implementations must return a valid, aligned pointer to a zeroed/initialized
/// `RequestObj` that stays live for the lifetime of the backend, and must
/// synchronize `kernel`/`user` flags with acquire/release semantics.
pub trait Backend {
    fn request_ptr(&mut self) -> *mut RequestObj;
    /// Wait until the peer sets `req->user` after handshake/mapping, then consume it.
    fn wait_connected(&mut self, timeout: Duration) -> Result<(), KernelError>;
    /// Publish an already-filled request (`kernel=true`), wait for `user=true`,
    /// then consume `user=false`.
    fn commit_and_wait(
        &mut self,
        op: RequestOp,
        timeout: Option<Duration>,
    ) -> Result<(), KernelError>;
}

/// Real LSDriver transport using the fixed shared mapping at 0x2025827000.
pub struct MmapBackend {
    ptr: *mut RequestObj,
    len: usize,
    connected: bool,
    original_name: [u8; 16],
}

// The raw mapping is exclusively owned and only accessed through &mut self.
unsafe impl Send for MmapBackend {}

fn map_shared(addr: Option<usize>, len: usize) -> std::io::Result<*mut RequestObj> {
    let mut flags = libc::MAP_SHARED | libc::MAP_ANONYMOUS;
    if addr.is_some() {
        flags |= libc::MAP_FIXED_NOREPLACE;
    }
    let raw = unsafe {
        libc::mmap(
            addr.unwrap_or(0) as *mut libc::c_void,
            len,
            libc::PROT_READ | libc::PROT_WRITE,
            flags,
            -1,
            0,
        )
    };
    if raw == libc::MAP_FAILED {
        return Err(std::io::Error::last_os_error());
    }
    // Anonymous mappings are zero-filled by the kernel; zero explicitly for clarity.
    unsafe {
        std::ptr::write_bytes(raw as *mut u8, 0, len);
    }
    Ok(raw as *mut RequestObj)
}

fn get_thread_name() -> [u8; 16] {
    let mut name = [0u8; 16];
    unsafe {
        libc::prctl(
            libc::PR_GET_NAME,
            name.as_mut_ptr() as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        );
    }
    name
}

/// Set the calling thread's `comm` (used by `dma-server --kernel-handshake` to
/// name the process leader `"LS"` before a worker thread opens the driver).
pub fn set_current_thread_comm(name: &str) -> std::io::Result<()> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() >= 16 || bytes.contains(&0) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "thread name must be 1..=15 bytes without NUL",
        ));
    }
    let mut buf = [0u8; 16];
    buf[..bytes.len()].copy_from_slice(bytes);
    let rc = unsafe { libc::prctl(libc::PR_SET_NAME, buf.as_ptr() as libc::c_ulong, 0, 0, 0) };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

fn set_thread_name(name: &[u8; 16]) {
    let _ = unsafe {
        libc::prctl(
            libc::PR_SET_NAME,
            name.as_ptr() as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        )
    };
}

impl MmapBackend {
    /// Map `sizeof(struct request_obj)` at the fixed address expected by
    /// `lsdriver.c` and set `comm` to `"LS"` via `prctl(PR_SET_NAME)`.
    /// The caller then waits for ConnectThread via `Backend::wait_connected`.
    pub fn map() -> Result<Self, KernelError> {
        let len = core::mem::size_of::<RequestObj>();
        let original_name = get_thread_name();
        let comm = b"LS\0";
        let rc = unsafe {
            libc::prctl(
                libc::PR_SET_NAME,
                comm.as_ptr() as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
            )
        };
        if rc != 0 {
            return Err(KernelError::SetName(std::io::Error::last_os_error()));
        }
        let ptr = map_shared(Some(REQUEST_ADDRESS), len).map_err(|source| KernelError::Mmap {
            addr: REQUEST_ADDRESS,
            size: len,
            source,
        })?;
        Ok(Self {
            ptr,
            len,
            connected: false,
            original_name,
        })
    }
}

impl Backend for MmapBackend {
    fn request_ptr(&mut self) -> *mut RequestObj {
        self.ptr
    }

    fn wait_connected(&mut self, timeout: Duration) -> Result<(), KernelError> {
        let deadline = Instant::now() + timeout;
        let mut spins = 0u32;
        loop {
            fence(Ordering::SeqCst);
            let req = unsafe { &mut *self.ptr };
            if req.user_flag() {
                fence(Ordering::SeqCst);
                self.connected = true;
                return Ok(());
            }
            spins = spins.wrapping_add(1);
            if spins < 4096 {
                std::hint::spin_loop();
            } else {
                std::thread::sleep(Duration::from_millis(1));
            }
            if Instant::now() >= deadline {
                return Err(KernelError::ConnectTimeout(timeout));
            }
        }
    }

    fn commit_and_wait(
        &mut self,
        op: RequestOp,
        timeout: Option<Duration>,
    ) -> Result<(), KernelError> {
        let deadline = timeout.map(|t| Instant::now() + t);
        let req = unsafe { &mut *self.ptr };
        fence(Ordering::SeqCst);
        req.set_kernel_flag(true);
        fence(Ordering::SeqCst);
        let mut spins = 0u32;
        loop {
            if req.user_flag() {
                fence(Ordering::SeqCst);
                req.set_user_flag(false);
                fence(Ordering::SeqCst);
                return Ok(());
            }
            spins = spins.wrapping_add(1);
            if spins < 10_000 {
                std::hint::spin_loop();
            } else {
                std::thread::sleep(Duration::from_micros(50));
            }
            if let Some(deadline) = deadline {
                if Instant::now() >= deadline {
                    return Err(KernelError::RequestTimeout(timeout.unwrap_or_default(), op));
                }
            }
        }
    }
}

impl Drop for MmapBackend {
    fn drop(&mut self) {
        // If handshake never completed, restore original comm so a late kernel
        // ConnectThread won't attach to an unrelated process that keeps running.
        if !self.connected {
            set_thread_name(&self.original_name);
        }
        if !self.ptr.is_null() {
            unsafe {
                libc::munmap(self.ptr as *mut libc::c_void, self.len);
            }
            self.ptr = std::ptr::null_mut();
        }
    }
}

/// Allocate an anonymous non-fixed shared mapping (used by MockBackend and tests).
pub(crate) fn allocate_anonymous(len: usize) -> Result<*mut RequestObj, std::io::Error> {
    map_shared(None, len)
}

pub(crate) fn free_anonymous(ptr: *mut RequestObj, len: usize) {
    if !ptr.is_null() {
        unsafe {
            libc::munmap(ptr as *mut libc::c_void, len);
        }
    }
}

/// Helper for tests/CLI that only wants to ensure the fixed mapping is free.
pub fn fixed_address_in_use() -> bool {
    let len = crate::protocol::PAGE_SIZE;
    let raw = unsafe {
        libc::mmap(
            REQUEST_ADDRESS as *mut libc::c_void,
            len,
            libc::PROT_NONE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED_NOREPLACE,
            -1,
            0,
        )
    };
    if raw == libc::MAP_FAILED {
        return true;
    }
    unsafe {
        libc::munmap(raw, len);
    }
    false
}
