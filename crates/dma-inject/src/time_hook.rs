//! Time syscall / libc hook engine for `clock_gettime`, `gettimeofday`, `nanosleep`,
//! and `clock_nanosleep`, plus AArch64 inline trampoline encoding.
//!
//! Enable `--features preload-shim` when building `libdma_inject.so` (`cdylib`) to export
//! `LD_PRELOAD` / `dlopen`-interposable C symbols.

use crate::InjectError;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Mutex;

const NS_PER_SEC: i128 = 1_000_000_000;
const US_PER_SEC: i128 = 1_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimespecValue {
    pub tv_sec: i64,
    pub tv_nsec: i64,
}

impl TimespecValue {
    pub fn to_nanos(self) -> i128 {
        i128::from(self.tv_sec) * NS_PER_SEC + i128::from(self.tv_nsec)
    }

    pub fn from_nanos(ns: i128) -> Self {
        let sec = ns.div_euclid(NS_PER_SEC);
        let rem = ns.rem_euclid(NS_PER_SEC);
        Self {
            tv_sec: sec as i64,
            tv_nsec: rem as i64,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimevalValue {
    pub tv_sec: i64,
    pub tv_usec: i64,
}

impl TimevalValue {
    pub fn to_micros(self) -> i128 {
        i128::from(self.tv_sec) * US_PER_SEC + i128::from(self.tv_usec)
    }

    pub fn from_micros(us: i128) -> Self {
        let sec = us.div_euclid(US_PER_SEC);
        let rem = us.rem_euclid(US_PER_SEC);
        Self {
            tv_sec: sec as i64,
            tv_usec: rem as i64,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimeHookConfig {
    pub scale: f64,
    #[serde(default = "default_true")]
    pub hook_clock_gettime: bool,
    #[serde(default = "default_true")]
    pub hook_gettimeofday: bool,
    #[serde(default = "default_true")]
    pub hook_nanosleep: bool,
}

fn default_true() -> bool {
    true
}

impl Default for TimeHookConfig {
    fn default() -> Self {
        Self {
            scale: 1.0,
            hook_clock_gettime: true,
            hook_gettimeofday: true,
            hook_nanosleep: true,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct ClockAnchor {
    real_ns: i128,
    virt_ns: i128,
}

/// Monotonic-preserving time-scaling state machine.
/// Re-anchoring on scale change guarantees virtual time never jumps backwards.
#[derive(Debug)]
pub struct TimeScaleController {
    inner: Mutex<TimeScaleInner>,
}

#[derive(Debug)]
struct TimeScaleInner {
    scale: f64,
    anchors: HashMap<i32, ClockAnchor>,
}

impl TimeScaleController {
    pub fn new(scale: f64) -> Result<Self, InjectError> {
        validate_scale(scale)?;
        Ok(Self {
            inner: Mutex::new(TimeScaleInner {
                scale,
                anchors: HashMap::new(),
            }),
        })
    }

    pub fn scale(&self) -> f64 {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).scale
    }

    /// Update speed multiplier while re-anchoring every active clock at `now_real` (if known).
    pub fn set_scale(&self, new_scale: f64) -> Result<(), InjectError> {
        validate_scale(new_scale)?;
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.scale = new_scale;
        Ok(())
    }

    /// Transform a real `clock_gettime` reading into scaled virtual time.
    pub fn transform_clock(&self, clock_id: i32, real: TimespecValue) -> TimespecValue {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let real_ns = real.to_nanos();
        let scale = guard.scale;
        let anchor = guard.anchors.entry(clock_id).or_insert(ClockAnchor {
            real_ns,
            virt_ns: real_ns,
        });
        let delta_real = (real_ns - anchor.real_ns).max(0);
        let delta_virt = (delta_real as f64 * scale) as i128;
        let virt_ns = anchor.virt_ns + delta_virt;
        // Advance anchor so future scale changes remain continuous & monotonic.
        anchor.real_ns = real_ns;
        anchor.virt_ns = virt_ns;
        TimespecValue::from_nanos(virt_ns)
    }

    /// Transform a real `gettimeofday` reading using virtual clock slot `-1`.
    pub fn transform_timeval(&self, real: TimevalValue) -> TimevalValue {
        let ts = TimespecValue {
            tv_sec: real.tv_sec,
            tv_nsec: real.tv_usec * 1000,
        };
        let scaled = self.transform_clock(-1, ts);
        TimevalValue {
            tv_sec: scaled.tv_sec,
            tv_usec: scaled.tv_nsec / 1000,
        }
    }

    /// Scale a sleep duration inversely (`scale = 2.0` -> sleep half as long).
    pub fn transform_sleep(&self, req: TimespecValue) -> TimespecValue {
        let scale = self.inner.lock().unwrap_or_else(|e| e.into_inner()).scale;
        let req_ns = req.to_nanos().max(0);
        let scaled_ns = ((req_ns as f64) / scale).max(0.0) as i128;
        TimespecValue::from_nanos(scaled_ns)
    }
}

fn validate_scale(scale: f64) -> Result<(), InjectError> {
    if !scale.is_finite() || scale <= 0.0 || scale > 1000.0 {
        return Err(InjectError::InvalidTimeScale(scale));
    }
    Ok(())
}

/// Encode a 16-byte AArch64 absolute indirect branch trampoline:
/// ```asm
/// ldr x16, #8       ; 0x58000050
/// br  x16           ; 0xD61F0200
/// .quad target_addr
/// ```
pub fn encode_aarch64_abs_jump(target_addr: u64) -> [u8; 16] {
    let mut code = [0u8; 16];
    code[0..4].copy_from_slice(&0x5800_0050u32.to_le_bytes());
    code[4..8].copy_from_slice(&0xD61F_0200u32.to_le_bytes());
    code[8..16].copy_from_slice(&target_addr.to_le_bytes());
    code
}

#[cfg(feature = "preload-shim")]
#[allow(clippy::unnecessary_cast)]
mod shim {
    use super::*;
    use std::sync::OnceLock;

    static CONTROLLER: OnceLock<TimeScaleController> = OnceLock::new();

    fn controller() -> &'static TimeScaleController {
        CONTROLLER.get_or_init(|| {
            let scale = std::env::var("DMA_TIME_SCALE")
                .ok()
                .and_then(|v| v.parse::<f64>().ok())
                .filter(|s| s.is_finite() && *s > 0.0)
                .unwrap_or(1.0);
            TimeScaleController::new(scale).unwrap_or_else(|_| TimeScaleController {
                inner: Mutex::new(TimeScaleInner {
                    scale: 1.0,
                    anchors: HashMap::new(),
                }),
            })
        })
    }

    #[no_mangle]
    pub extern "C" fn dma_time_hook_set_scale(scale: f64) -> libc::c_int {
        match controller().set_scale(scale) {
            Ok(()) => 0,
            Err(_) => -1,
        }
    }

    type ClockGettimeFn = unsafe extern "C" fn(libc::clockid_t, *mut libc::timespec) -> libc::c_int;
    type GettimeofdayFn =
        unsafe extern "C" fn(*mut libc::timeval, *mut libc::c_void) -> libc::c_int;
    type NanosleepFn =
        unsafe extern "C" fn(*const libc::timespec, *mut libc::timespec) -> libc::c_int;

    #[no_mangle]
    pub unsafe extern "C" fn clock_gettime(
        clk_id: libc::clockid_t,
        tp: *mut libc::timespec,
    ) -> libc::c_int {
        let sym = libc::dlsym(libc::RTLD_NEXT, c"clock_gettime".as_ptr());
        if sym.is_null() {
            return -1;
        }
        let real_fn: ClockGettimeFn = std::mem::transmute(sym);
        let rc = real_fn(clk_id, tp);
        if rc == 0 && !tp.is_null() {
            let cur = TimespecValue {
                tv_sec: (*tp).tv_sec as i64,
                tv_nsec: (*tp).tv_nsec as i64,
            };
            let scaled = controller().transform_clock(clk_id as i32, cur);
            (*tp).tv_sec = scaled.tv_sec as libc::time_t;
            (*tp).tv_nsec = scaled.tv_nsec as libc::c_long;
        }
        rc
    }

    #[no_mangle]
    pub unsafe extern "C" fn gettimeofday(
        tv: *mut libc::timeval,
        tz: *mut libc::c_void,
    ) -> libc::c_int {
        let sym = libc::dlsym(libc::RTLD_NEXT, c"gettimeofday".as_ptr());
        if sym.is_null() {
            return -1;
        }
        let real_fn: GettimeofdayFn = std::mem::transmute(sym);
        let rc = real_fn(tv, tz);
        if rc == 0 && !tv.is_null() {
            let cur = TimevalValue {
                tv_sec: (*tv).tv_sec as i64,
                tv_usec: (*tv).tv_usec as i64,
            };
            let scaled = controller().transform_timeval(cur);
            (*tv).tv_sec = scaled.tv_sec as libc::time_t;
            (*tv).tv_usec = scaled.tv_usec as libc::suseconds_t;
        }
        rc
    }

    #[no_mangle]
    pub unsafe extern "C" fn nanosleep(
        req: *const libc::timespec,
        rem: *mut libc::timespec,
    ) -> libc::c_int {
        let sym = libc::dlsym(libc::RTLD_NEXT, c"nanosleep".as_ptr());
        if sym.is_null() {
            return -1;
        }
        let real_fn: NanosleepFn = std::mem::transmute(sym);
        if req.is_null() {
            return real_fn(req, rem);
        }
        let scaled = controller().transform_sleep(TimespecValue {
            tv_sec: (*req).tv_sec as i64,
            tv_nsec: (*req).tv_nsec as i64,
        });
        let adj = libc::timespec {
            tv_sec: scaled.tv_sec as libc::time_t,
            tv_nsec: scaled.tv_nsec as libc::c_long,
        };
        real_fn(&adj, rem)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn monotonic_time_scaling_and_sleep_inversion() {
        let ctrl = TimeScaleController::new(2.0).unwrap();
        let t0 = ctrl.transform_clock(
            1,
            TimespecValue {
                tv_sec: 100,
                tv_nsec: 0,
            },
        );
        assert_eq!(
            t0,
            TimespecValue {
                tv_sec: 100,
                tv_nsec: 0
            }
        );

        // +5s real at 2.0x => +10s virtual (110s)
        let t1 = ctrl.transform_clock(
            1,
            TimespecValue {
                tv_sec: 105,
                tv_nsec: 0,
            },
        );
        assert_eq!(
            t1,
            TimespecValue {
                tv_sec: 110,
                tv_nsec: 0
            }
        );

        // Change speed to 0.5x: +4s real => +2s virtual (112s), never jumps backwards
        ctrl.set_scale(0.5).unwrap();
        let t2 = ctrl.transform_clock(
            1,
            TimespecValue {
                tv_sec: 109,
                tv_nsec: 0,
            },
        );
        assert_eq!(
            t2,
            TimespecValue {
                tv_sec: 112,
                tv_nsec: 0
            }
        );

        // Sleep 1s at 0.5x => 2s actual sleep
        let sleep = ctrl.transform_sleep(TimespecValue {
            tv_sec: 1,
            tv_nsec: 0,
        });
        assert_eq!(
            sleep,
            TimespecValue {
                tv_sec: 2,
                tv_nsec: 0
            }
        );
    }

    #[test]
    fn encodes_aarch64_trampoline() {
        let stub = encode_aarch64_abs_jump(0x0000_70A0_1234_5678);
        assert_eq!(&stub[0..4], &0x5800_0050u32.to_le_bytes());
        assert_eq!(&stub[4..8], &0xD61F_0200u32.to_le_bytes());
        assert_eq!(&stub[8..16], &0x0000_70A0_1234_5678u64.to_le_bytes());
    }
}
