//! Standalone `LD_PRELOAD` / `dlopen` shared library (`libdma_time_shim.so`).
//! Uses direct kernel syscalls (`SYS_clock_gettime`, `SYS_gettimeofday`, `SYS_nanosleep`)
//! and lock-free atomics (zero `dlsym`, zero heap allocation, zero `Mutex` inside hooks)
//! so it is 100% safe during early Android bionic linker initialization.

#![allow(clippy::unnecessary_cast)]

use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};

const NS_PER_SEC: i64 = 1_000_000_000;

static INITIALIZED: AtomicBool = AtomicBool::new(false);
static SCALE_BITS: AtomicU64 = AtomicU64::new(1.0_f64.to_bits());
static ANCHOR_REAL_NS: AtomicI64 = AtomicI64::new(0);
static ANCHOR_VIRT_NS: AtomicI64 = AtomicI64::new(0);

fn ensure_init() {
    if INITIALIZED
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
    {
        // Read `DMA_TIME_SCALE` via raw `libc::getenv` (no Rust std::env allocation).
        let ptr = unsafe { libc::getenv(c"DMA_TIME_SCALE".as_ptr()) };
        if !ptr.is_null() {
            let cstr = unsafe { std::ffi::CStr::from_ptr(ptr) };
            if let Ok(s) = cstr.to_str() {
                if let Ok(v) = s.trim().parse::<f64>() {
                    if v.is_finite() && v > 0.0 && v <= 1000.0 {
                        SCALE_BITS.store(v.to_bits(), Ordering::Release);
                    }
                }
            }
        }
    }
}

fn current_scale() -> f64 {
    ensure_init();
    f64::from_bits(SCALE_BITS.load(Ordering::Acquire))
}

fn scale_monotonic_ns(real_ns: i64) -> i64 {
    let scale = current_scale();
    if (scale - 1.0).abs() <= f64::EPSILON {
        return real_ns;
    }
    let prev_real = ANCHOR_REAL_NS.load(Ordering::Acquire);
    if prev_real == 0 {
        let _ = ANCHOR_REAL_NS.compare_exchange(0, real_ns, Ordering::AcqRel, Ordering::Acquire);
        let _ = ANCHOR_VIRT_NS.compare_exchange(0, real_ns, Ordering::AcqRel, Ordering::Acquire);
        return real_ns;
    }
    let prev_virt = ANCHOR_VIRT_NS.load(Ordering::Acquire);
    let delta_real = real_ns.saturating_sub(prev_real).max(0);
    let delta_virt = (delta_real as f64 * scale) as i64;
    let virt_ns = prev_virt.saturating_add(delta_virt);
    ANCHOR_REAL_NS.store(real_ns, Ordering::Release);
    ANCHOR_VIRT_NS.store(virt_ns, Ordering::Release);
    virt_ns
}

#[no_mangle]
pub extern "C" fn dma_time_hook_set_scale(scale: f64) -> libc::c_int {
    if !scale.is_finite() || scale <= 0.0 || scale > 1000.0 {
        return -1;
    }
    INITIALIZED.store(true, Ordering::Release);
    SCALE_BITS.store(scale.to_bits(), Ordering::Release);
    0
}

/// # Safety
/// Matches the POSIX `clock_gettime(2)` C ABI; `tp` must be null or point to writable `timespec`.
#[no_mangle]
pub unsafe extern "C" fn clock_gettime(
    clk_id: libc::clockid_t,
    tp: *mut libc::timespec,
) -> libc::c_int {
    let rc = libc::syscall(libc::SYS_clock_gettime, clk_id, tp) as libc::c_int;
    if rc == 0 && !tp.is_null() {
        let real_ns = ((*tp).tv_sec as i64)
            .saturating_mul(NS_PER_SEC)
            .saturating_add((*tp).tv_nsec as i64);
        let virt_ns = scale_monotonic_ns(real_ns);
        (*tp).tv_sec = virt_ns.div_euclid(NS_PER_SEC) as libc::time_t;
        (*tp).tv_nsec = virt_ns.rem_euclid(NS_PER_SEC) as libc::c_long;
    }
    rc
}

/// # Safety
/// Matches the POSIX `gettimeofday(2)` C ABI; `tv` must be null or point to writable `timeval`.
#[no_mangle]
pub unsafe extern "C" fn gettimeofday(
    tv: *mut libc::timeval,
    tz: *mut libc::c_void,
) -> libc::c_int {
    let rc = libc::syscall(libc::SYS_gettimeofday, tv, tz) as libc::c_int;
    if rc == 0 && !tv.is_null() {
        let real_ns = ((*tv).tv_sec as i64)
            .saturating_mul(NS_PER_SEC)
            .saturating_add(((*tv).tv_usec as i64).saturating_mul(1000));
        let virt_ns = scale_monotonic_ns(real_ns);
        (*tv).tv_sec = virt_ns.div_euclid(NS_PER_SEC) as libc::time_t;
        (*tv).tv_usec = (virt_ns.rem_euclid(NS_PER_SEC) / 1000) as libc::suseconds_t;
    }
    rc
}

/// # Safety
/// Matches the POSIX `nanosleep(2)` C ABI; `req` and `rem` must be null or valid pointers.
#[no_mangle]
pub unsafe extern "C" fn nanosleep(
    req: *const libc::timespec,
    rem: *mut libc::timespec,
) -> libc::c_int {
    if req.is_null() {
        return libc::syscall(libc::SYS_nanosleep, req, rem) as libc::c_int;
    }
    let scale = current_scale();
    let req_ns = ((*req).tv_sec as i64)
        .saturating_mul(NS_PER_SEC)
        .saturating_add((*req).tv_nsec as i64)
        .max(0);
    let scaled_ns = ((req_ns as f64) / scale).max(0.0) as i64;
    let adj = libc::timespec {
        tv_sec: scaled_ns.div_euclid(NS_PER_SEC) as libc::time_t,
        tv_nsec: scaled_ns.rem_euclid(NS_PER_SEC) as libc::c_long,
    };
    libc::syscall(libc::SYS_nanosleep, &adj as *const libc::timespec, rem) as libc::c_int
}
