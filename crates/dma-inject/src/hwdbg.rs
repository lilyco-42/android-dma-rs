//! User-space ARM64 hardware breakpoint & watchpoint inspection (`NT_ARM_HW_BREAK` / `NT_ARM_HW_WATCH`)
//! and ARMv8 `DBGBCR_EL1` / `DBGWCR_EL1` control register encoder.

use crate::InjectError;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HwBreakpointKind {
    Exec,
    Read,
    Write,
    ReadWrite,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HwDebugCaps {
    pub supported: bool,
    pub arch: String,
    pub breakpoint_slots: u8,
    pub watchpoint_slots: u8,
    pub debug_arch_version: u8,
}

/// Encode ARMv8 `DBGBCR_EL1` / `DBGWCR_EL1` control word for `PTRACE_SETREGSET`:
/// - bit 0: `E = 1` (enable)
/// - bits 2:1: `PMC = 0b10` (EL0 user-space only)
/// - bits 4:3: `LSC` (`0b01` load/read, `0b10` store/write, `0b11` load+store; `0b00` for exec)
/// - bits 12:5: `BAS` (byte address select bitmask for 1..=8 bytes; 4 bytes for AArch64 exec)
pub fn encode_arm64_dbg_ctrl(kind: HwBreakpointKind, len_bytes: u8) -> Result<u32, InjectError> {
    let effective_len = match kind {
        HwBreakpointKind::Exec => 4u8,
        _ => {
            if !(1..=8).contains(&len_bytes) {
                return Err(InjectError::InvalidTimeScale(f64::from(len_bytes)));
            }
            len_bytes
        }
    };
    let bas: u32 = ((1u32 << effective_len) - 1) & 0xff;
    let lsc: u32 = match kind {
        HwBreakpointKind::Exec => 0b00,
        HwBreakpointKind::Read => 0b01,
        HwBreakpointKind::Write => 0b10,
        HwBreakpointKind::ReadWrite => 0b11,
    };
    let pmc: u32 = 0b10; // EL0 only
    Ok(1u32 | (pmc << 1) | (lsc << 3) | (bas << 5))
}

#[cfg(target_arch = "aarch64")]
#[repr(C)]
#[derive(Clone, Copy)]
struct UserHwdebugState {
    dbg_info: u32,
    pad: u32,
    dbg_regs: [UserHwdebugReg; 16],
}

#[cfg(target_arch = "aarch64")]
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct UserHwdebugReg {
    addr: u64,
    ctrl: u32,
    pad: u32,
}

#[cfg(target_arch = "aarch64")]
impl Default for UserHwdebugState {
    fn default() -> Self {
        Self {
            dbg_info: 0,
            pad: 0,
            dbg_regs: [UserHwdebugReg::default(); 16],
        }
    }
}

/// Query hardware breakpoint (BRP) and watchpoint (WRP) slot counts via standard Linux `ptrace`.
#[cfg(target_arch = "aarch64")]
pub fn query_hw_debug_caps(pid: u32) -> Result<HwDebugCaps, InjectError> {
    use nix::sys::ptrace as nix_ptrace;
    use nix::sys::wait::waitpid;
    use nix::unistd::Pid;

    const NT_ARM_HW_BREAK: usize = 0x402;
    const NT_ARM_HW_WATCH: usize = 0x403;

    let nix_pid = Pid::from_raw(pid as i32);
    nix_ptrace::attach(nix_pid).map_err(|e| InjectError::Ptrace {
        op: "PTRACE_ATTACH",
        pid,
        source: std::io::Error::from_raw_os_error(e as i32),
    })?;
    let _ = waitpid(nix_pid, None);

    let read_regset = |note: usize| -> Result<u32, InjectError> {
        let mut st = UserHwdebugState::default();
        let mut iov = libc::iovec {
            iov_base: (&mut st as *mut UserHwdebugState).cast(),
            iov_len: std::mem::size_of::<UserHwdebugState>(),
        };
        #[cfg(target_env = "gnu")]
        let rc = unsafe {
            libc::ptrace(
                libc::PTRACE_GETREGSET,
                pid as libc::pid_t,
                note as *mut libc::c_void,
                (&mut iov as *mut libc::iovec).cast::<libc::c_void>(),
            )
        };
        #[cfg(not(target_env = "gnu"))]
        let rc = unsafe {
            libc::ptrace(
                libc::PTRACE_GETREGSET,
                pid as libc::pid_t,
                note as *mut libc::c_void,
                (&mut iov as *mut libc::iovec).cast::<libc::c_void>(),
            )
        };
        if rc < 0 {
            Err(InjectError::Ptrace {
                op: "PTRACE_GETREGSET(HWDBG)",
                pid,
                source: std::io::Error::last_os_error(),
            })
        } else {
            Ok(st.dbg_info)
        }
    };

    let brp_info = read_regset(NT_ARM_HW_BREAK);
    let wrp_info = read_regset(NT_ARM_HW_WATCH);
    let _ = nix_ptrace::detach(nix_pid, None);

    let brp = brp_info?;
    let wrp = wrp_info?;
    Ok(HwDebugCaps {
        supported: true,
        arch: "aarch64".into(),
        breakpoint_slots: (brp & 0xff) as u8,
        watchpoint_slots: (wrp & 0xff) as u8,
        debug_arch_version: ((brp >> 8) & 0xff) as u8,
    })
}

#[cfg(not(target_arch = "aarch64"))]
pub fn query_hw_debug_caps(_pid: u32) -> Result<HwDebugCaps, InjectError> {
    Ok(HwDebugCaps {
        supported: false,
        arch: std::env::consts::ARCH.into(),
        breakpoint_slots: 0,
        watchpoint_slots: 0,
        debug_arch_version: 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_arm64_exec_and_watchpoint_control_words() {
        // Exec: E=1, PMC=0b10 (EL0), LSC=0, BAS=0x0f (4 bytes) -> 0x1E5
        let exec_ctrl = encode_arm64_dbg_ctrl(HwBreakpointKind::Exec, 1).unwrap();
        assert_eq!(exec_ctrl, 0x01E5);

        // ReadWrite 8 bytes: E=1, PMC=0b10, LSC=0b11, BAS=0xff -> 0x1FFD
        let rw8_ctrl = encode_arm64_dbg_ctrl(HwBreakpointKind::ReadWrite, 8).unwrap();
        assert_eq!(rw8_ctrl, 0x1FFD);
    }
}
