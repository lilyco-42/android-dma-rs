//! Remote `.so` injection via `nix::sys::ptrace` + `nix::sys::wait` and remote `dlopen` resolution.

use crate::InjectError;
use dma_proc::{
    elf::resolve_symbol_in_file, read_process_maps, summarize_modules, IoMode, LinuxProcessMemory,
    ProcessMemory,
};
use nix::sys::ptrace as nix_ptrace;
use nix::sys::wait::waitpid;
use nix::unistd::Pid;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteInjectPlan {
    pub pid: u32,
    pub so_path: PathBuf,
    pub dlopen_module: String,
    pub dlopen_symbol: String,
    pub dlopen_va: u64,
    pub arch: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteInjectResult {
    pub plan: RemoteInjectPlan,
    pub dry_run: bool,
    pub remote_handle: Option<u64>,
}

/// Inspect target `/proc/<pid>/maps` and ELF tables to resolve remote `dlopen` address.
pub fn plan_remote_dlopen(
    pid: u32,
    so_path: impl AsRef<Path>,
) -> Result<RemoteInjectPlan, InjectError> {
    let so_path = so_path.as_ref().to_path_buf();
    if so_path.as_os_str().is_empty() {
        return Err(InjectError::InvalidPath(so_path));
    }

    let regions = read_process_maps(pid)?;
    let modules = summarize_modules(&regions);

    // Covers Android bionic (`libdl.so`, `linker64`) and Linux glibc (`libc.so.6`, `libdl.so.2`).
    let candidate_modules = ["libdl.so", "linker64", "libc.so"];
    let candidate_symbols = ["dlopen", "__loader_dlopen", "android_dlopen_ext"];

    for mod_hint in candidate_modules {
        for module in modules.iter().filter(|m| m.name.contains(mod_hint)) {
            let clean_path = module
                .path
                .strip_suffix(" (deleted)")
                .unwrap_or(&module.path);
            for sym in candidate_symbols {
                if let Ok(Some(resolved)) = resolve_symbol_in_file(clean_path, module.base, sym) {
                    return Ok(RemoteInjectPlan {
                        pid,
                        so_path,
                        dlopen_module: module.path.clone(),
                        dlopen_symbol: sym.to_string(),
                        dlopen_va: resolved.runtime_va,
                        arch: std::env::consts::ARCH.to_string(),
                    });
                }
            }
        }
    }

    Err(InjectError::RemoteSymbolNotFound {
        pid,
        symbol: "dlopen".into(),
    })
}

pub struct PtraceInjector;

impl PtraceInjector {
    /// Plan (and optionally execute) remote `.so` loading into `pid`.
    /// When `dry_run` is true, validates remote `dlopen` resolution without attaching via `ptrace`.
    pub fn inject_so(
        pid: u32,
        so_path: impl AsRef<Path>,
        dry_run: bool,
    ) -> Result<RemoteInjectResult, InjectError> {
        let plan = plan_remote_dlopen(pid, so_path)?;
        if dry_run {
            return Ok(RemoteInjectResult {
                plan,
                dry_run: true,
                remote_handle: None,
            });
        }
        let handle = execute_ptrace_dlopen(&plan)?;
        Ok(RemoteInjectResult {
            plan,
            dry_run: false,
            remote_handle: Some(handle),
        })
    }
}

#[cfg(target_env = "gnu")]
unsafe fn raw_ptrace_regset(
    req: libc::c_uint,
    pid: libc::pid_t,
    iov: *mut libc::iovec,
) -> libc::c_long {
    libc::ptrace(
        req,
        pid,
        NT_PRSTATUS as *mut libc::c_void,
        iov.cast::<libc::c_void>(),
    )
}

#[cfg(not(target_env = "gnu"))]
unsafe fn raw_ptrace_regset(
    req: libc::c_int,
    pid: libc::pid_t,
    iov: *mut libc::iovec,
) -> libc::c_long {
    libc::ptrace(
        req,
        pid,
        NT_PRSTATUS as *mut libc::c_void,
        iov.cast::<libc::c_void>(),
    )
}

const NT_PRSTATUS: usize = 1;

#[cfg(target_arch = "aarch64")]
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Regs {
    regs: [u64; 31],
    sp: u64,
    pc: u64,
    pstate: u64,
}

#[cfg(target_arch = "x86_64")]
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Regs {
    r15: u64,
    r14: u64,
    r13: u64,
    r12: u64,
    rbp: u64,
    rbx: u64,
    r11: u64,
    r10: u64,
    r9: u64,
    r8: u64,
    rax: u64,
    rcx: u64,
    rdx: u64,
    rsi: u64,
    rdi: u64,
    orig_rax: u64,
    rip: u64,
    cs: u64,
    eflags: u64,
    rsp: u64,
    ss: u64,
    fs_base: u64,
    gs_base: u64,
    ds: u64,
    es: u64,
    fs: u64,
    gs: u64,
}

fn map_nix_err(op: &'static str, pid: u32, errno: nix::errno::Errno) -> InjectError {
    InjectError::Ptrace {
        op,
        pid,
        source: std::io::Error::from_raw_os_error(errno as i32),
    }
}

fn get_regs(pid: u32) -> Result<Regs, InjectError> {
    let mut regs = Regs::default();
    let mut iov = libc::iovec {
        iov_base: (&mut regs as *mut Regs).cast(),
        iov_len: std::mem::size_of::<Regs>(),
    };
    if unsafe { raw_ptrace_regset(libc::PTRACE_GETREGSET, pid as libc::pid_t, &mut iov) } < 0 {
        return Err(InjectError::Ptrace {
            op: "PTRACE_GETREGSET",
            pid,
            source: std::io::Error::last_os_error(),
        });
    }
    Ok(regs)
}

fn set_regs(pid: u32, regs: &mut Regs) -> Result<(), InjectError> {
    let mut iov = libc::iovec {
        iov_base: (regs as *mut Regs).cast(),
        iov_len: std::mem::size_of::<Regs>(),
    };
    if unsafe { raw_ptrace_regset(libc::PTRACE_SETREGSET, pid as libc::pid_t, &mut iov) } < 0 {
        return Err(InjectError::Ptrace {
            op: "PTRACE_SETREGSET",
            pid,
            source: std::io::Error::last_os_error(),
        });
    }
    Ok(())
}

fn execute_ptrace_dlopen(plan: &RemoteInjectPlan) -> Result<u64, InjectError> {
    let pid = plan.pid;
    let nix_pid = Pid::from_raw(pid as i32);
    let so_bytes = format!("{}\0", plan.so_path.display()).into_bytes();

    nix_ptrace::attach(nix_pid).map_err(|e| map_nix_err("PTRACE_ATTACH", pid, e))?;
    waitpid(nix_pid, None).map_err(|e| map_nix_err("waitpid", pid, e))?;

    let mut saved = match get_regs(pid) {
        Ok(r) => r,
        Err(e) => {
            let _ = nix_ptrace::detach(nix_pid, None);
            return Err(e);
        }
    };

    let mut call_regs = saved;
    let mem = LinuxProcessMemory::new(pid, IoMode::Auto);

    #[cfg(target_arch = "aarch64")]
    let str_addr = (saved.sp.saturating_sub(0x200)) & !0xf;
    #[cfg(target_arch = "x86_64")]
    let str_addr = (saved.rsp.saturating_sub(0x200)) & !0xf;

    mem.write_exact_at(str_addr, &so_bytes)?;

    #[cfg(target_arch = "aarch64")]
    {
        call_regs.sp = str_addr.saturating_sub(0x40) & !0xf;
        call_regs.regs[0] = str_addr;
        call_regs.regs[1] = libc::RTLD_NOW as u64;
        call_regs.regs[30] = 0;
        call_regs.pc = plan.dlopen_va;
    }

    #[cfg(target_arch = "x86_64")]
    {
        let ret_slot = (str_addr.saturating_sub(0x40) & !0xf) - 8;
        mem.write_u64_le(ret_slot, 0)?;
        call_regs.rsp = ret_slot;
        call_regs.rdi = str_addr;
        call_regs.rsi = libc::RTLD_NOW as u64;
        call_regs.rip = plan.dlopen_va;
    }

    if let Err(e) = set_regs(pid, &mut call_regs) {
        let _ = nix_ptrace::detach(nix_pid, None);
        return Err(e);
    }

    nix_ptrace::cont(nix_pid, None).map_err(|e| map_nix_err("PTRACE_CONT", pid, e))?;
    waitpid(nix_pid, None).map_err(|e| map_nix_err("waitpid", pid, e))?;

    let ret_regs = get_regs(pid).unwrap_or_default();
    #[cfg(target_arch = "aarch64")]
    let handle = ret_regs.regs[0];
    #[cfg(target_arch = "x86_64")]
    let handle = ret_regs.rax;

    let _ = set_regs(pid, &mut saved);
    let _ = nix_ptrace::detach(nix_pid, None);

    Ok(handle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plans_remote_dlopen_on_self_process() {
        let res = PtraceInjector::inject_so(std::process::id(), "/tmp/libdemo.so", true).unwrap();
        assert!(res.dry_run);
        assert_ne!(res.plan.dlopen_va, 0);
        assert!(res.remote_handle.is_none());
    }
}
