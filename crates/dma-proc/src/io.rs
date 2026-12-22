//! Cross-process memory read/write via safe `nix::sys::uio::{process_vm_readv, process_vm_writev}`
//! with `/proc/<pid>/mem` fallback and an in-memory mock for deterministic tests.

use crate::ProcError;
use nix::errno::Errno;
use nix::sys::uio::{process_vm_readv, process_vm_writev, RemoteIoVec};
use nix::unistd::Pid;
use serde::{Deserialize, Serialize};
use std::fs::{File, OpenOptions};
use std::io::{IoSlice, IoSliceMut};
use std::os::unix::fs::FileExt;

const MAX_IO_CHUNK: usize = 4 * 1024 * 1024;
const PAGE_SIZE: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FaultTolerantRead {
    pub data: Vec<u8>,
    pub ok_bytes: usize,
    pub failed_pages: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IoMode {
    /// Use `process_vm_readv` / `process_vm_writev` only.
    ProcessVm,
    /// Use `/proc/<pid>/mem` `pread` / `pwrite` only.
    ProcMem,
    /// Prefer `process_vm_readv/writev`, fallback to `/proc/<pid>/mem` on ENOSYS/EPERM.
    Auto,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PointerWidth {
    Bits32,
    Bits64,
}

impl PointerWidth {
    pub fn bytes(self) -> usize {
        match self {
            Self::Bits32 => 4,
            Self::Bits64 => 8,
        }
    }
}

pub trait ProcessMemory: Send + Sync {
    fn pid(&self) -> u32;
    fn read_exact_at(&self, addr: u64, buf: &mut [u8]) -> Result<(), ProcError>;
    fn write_exact_at(&self, addr: u64, data: &[u8]) -> Result<(), ProcError>;

    fn read_bytes(&self, addr: u64, len: usize) -> Result<Vec<u8>, ProcError> {
        let mut buf = vec![0u8; len];
        self.read_exact_at(addr, &mut buf)?;
        Ok(buf)
    }

    /// Page-by-page fault-tolerant read: unreadable/guard pages are zero-filled instead of aborting.
    fn read_fault_tolerant(&self, addr: u64, len: usize) -> FaultTolerantRead {
        let mut data = vec![0u8; len];
        let mut ok_bytes = 0usize;
        let mut failed_pages = 0usize;
        let mut offset = 0usize;

        while offset < len {
            let cur = addr.wrapping_add(offset as u64);
            let page_rem = PAGE_SIZE - (cur as usize % PAGE_SIZE);
            let step = (len - offset).min(page_rem);
            if self
                .read_exact_at(cur, &mut data[offset..offset + step])
                .is_ok()
            {
                ok_bytes += step;
            } else {
                failed_pages += 1;
            }
            offset += step;
        }
        FaultTolerantRead {
            data,
            ok_bytes,
            failed_pages,
        }
    }

    /// Read a NUL-terminated UTF-8/ASCII C-string up to `max_len` bytes.
    fn read_cstring(&self, addr: u64, max_len: usize) -> Result<String, ProcError> {
        if max_len == 0 {
            return Ok(String::new());
        }
        let res = self.read_fault_tolerant(addr, max_len);
        if res.ok_bytes == 0 {
            return Err(ProcError::UnmappedAddress { addr });
        }
        let end = res
            .data
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(res.data.len());
        Ok(String::from_utf8_lossy(&res.data[..end]).into_owned())
    }

    /// Read a NUL-terminated UTF-16LE string (e.g. Unity/IL2CPP `System.String`) up to `max_units` code units.
    fn read_utf16le(&self, addr: u64, max_units: usize) -> Result<String, ProcError> {
        if max_units == 0 {
            return Ok(String::new());
        }
        let res = self.read_fault_tolerant(addr, max_units.saturating_mul(2));
        if res.ok_bytes < 2 {
            return Err(ProcError::UnmappedAddress { addr });
        }
        let mut units = Vec::with_capacity(max_units);
        for chunk in res.data.chunks_exact(2) {
            let u = u16::from_le_bytes([chunk[0], chunk[1]]);
            if u == 0 {
                break;
            }
            units.push(u);
        }
        Ok(String::from_utf16_lossy(&units))
    }

    fn read_u32_le(&self, addr: u64) -> Result<u32, ProcError> {
        let mut buf = [0u8; 4];
        self.read_exact_at(addr, &mut buf)?;
        Ok(u32::from_le_bytes(buf))
    }

    fn read_u64_le(&self, addr: u64) -> Result<u64, ProcError> {
        let mut buf = [0u8; 8];
        self.read_exact_at(addr, &mut buf)?;
        Ok(u64::from_le_bytes(buf))
    }

    fn write_u32_le(&self, addr: u64, value: u32) -> Result<(), ProcError> {
        self.write_exact_at(addr, &value.to_le_bytes())
    }

    fn write_u64_le(&self, addr: u64, value: u64) -> Result<(), ProcError> {
        self.write_exact_at(addr, &value.to_le_bytes())
    }

    fn read_ptr(&self, addr: u64, width: PointerWidth) -> Result<u64, ProcError> {
        match width {
            PointerWidth::Bits32 => self.read_u32_le(addr).map(u64::from),
            PointerWidth::Bits64 => self.read_u64_le(addr),
        }
    }

    /// Follow a multi-level pointer chain:
    /// `addr_0 = base`, then for each offset `off_i` in `offsets`:
    /// `ptr = *addr_i`, `addr_{i+1} = ptr + off_i`.
    fn resolve_pointer_chain(
        &self,
        base: u64,
        offsets: &[i64],
        width: PointerWidth,
    ) -> Result<u64, ProcError> {
        let mut current = base;
        for (step, &off) in offsets.iter().enumerate() {
            let ptr = self
                .read_ptr(current, width)
                .map_err(|_| ProcError::PointerChainFailed {
                    step,
                    addr: current,
                })?;
            if ptr == 0 {
                return Err(ProcError::PointerChainFailed {
                    step,
                    addr: current,
                });
            }
            current = (ptr as i128 + i128::from(off))
                .try_into()
                .map_err(|_| ProcError::PointerChainFailed { step, addr: ptr })?;
        }
        Ok(current)
    }
}

#[derive(Debug, Clone)]
pub struct LinuxProcessMemory {
    pid: u32,
    mode: IoMode,
}

impl LinuxProcessMemory {
    pub fn new(pid: u32, mode: IoMode) -> Self {
        Self { pid, mode }
    }

    pub fn open_auto(pid: u32) -> Self {
        Self::new(pid, IoMode::Auto)
    }

    fn read_via_process_vm(&self, addr: u64, buf: &mut [u8]) -> Result<(), ProcError> {
        let pid = Pid::from_raw(self.pid as i32);
        let mut done = 0usize;
        while done < buf.len() {
            let chunk_len = (buf.len() - done).min(MAX_IO_CHUNK);
            let cur_addr = addr.wrapping_add(done as u64);
            let mut local = [IoSliceMut::new(&mut buf[done..done + chunk_len])];
            let remote = [RemoteIoVec {
                base: cur_addr as usize,
                len: chunk_len,
            }];
            let n = process_vm_readv(pid, &mut local, &remote).map_err(|errno| {
                ProcError::MemoryAccess {
                    pid: self.pid,
                    addr: cur_addr,
                    len: chunk_len,
                    source: std::io::Error::from_raw_os_error(errno as i32),
                }
            })?;
            if n == 0 {
                return Err(ProcError::ShortTransfer {
                    addr: cur_addr,
                    requested: buf.len(),
                    actual: done,
                });
            }
            done += n;
        }
        Ok(())
    }

    fn write_via_process_vm(&self, addr: u64, data: &[u8]) -> Result<(), ProcError> {
        let pid = Pid::from_raw(self.pid as i32);
        let mut done = 0usize;
        while done < data.len() {
            let chunk_len = (data.len() - done).min(MAX_IO_CHUNK);
            let cur_addr = addr.wrapping_add(done as u64);
            let local = [IoSlice::new(&data[done..done + chunk_len])];
            let remote = [RemoteIoVec {
                base: cur_addr as usize,
                len: chunk_len,
            }];
            let n = process_vm_writev(pid, &local, &remote).map_err(|errno| {
                ProcError::MemoryAccess {
                    pid: self.pid,
                    addr: cur_addr,
                    len: chunk_len,
                    source: std::io::Error::from_raw_os_error(errno as i32),
                }
            })?;
            if n == 0 {
                return Err(ProcError::ShortTransfer {
                    addr: cur_addr,
                    requested: data.len(),
                    actual: done,
                });
            }
            done += n;
        }
        Ok(())
    }

    fn read_via_proc_mem(&self, addr: u64, buf: &mut [u8]) -> Result<(), ProcError> {
        let file = File::open(format!("/proc/{}/mem", self.pid)).map_err(|source| {
            ProcError::MemoryAccess {
                pid: self.pid,
                addr,
                len: buf.len(),
                source,
            }
        })?;
        file.read_exact_at(buf, addr)
            .map_err(|source| ProcError::MemoryAccess {
                pid: self.pid,
                addr,
                len: buf.len(),
                source,
            })
    }

    fn write_via_proc_mem(&self, addr: u64, data: &[u8]) -> Result<(), ProcError> {
        let file = OpenOptions::new()
            .write(true)
            .open(format!("/proc/{}/mem", self.pid))
            .map_err(|source| ProcError::MemoryAccess {
                pid: self.pid,
                addr,
                len: data.len(),
                source,
            })?;
        file.write_all_at(data, addr)
            .map_err(|source| ProcError::MemoryAccess {
                pid: self.pid,
                addr,
                len: data.len(),
                source,
            })
    }
}

fn should_fallback(err: &ProcError) -> bool {
    if let ProcError::MemoryAccess { source, .. } = err {
        let code = source.raw_os_error();
        code == Some(Errno::ENOSYS as i32) || code == Some(Errno::EPERM as i32)
    } else {
        false
    }
}

impl ProcessMemory for LinuxProcessMemory {
    fn pid(&self) -> u32 {
        self.pid
    }

    fn read_exact_at(&self, addr: u64, buf: &mut [u8]) -> Result<(), ProcError> {
        if buf.is_empty() {
            return Ok(());
        }
        match self.mode {
            IoMode::ProcessVm => self.read_via_process_vm(addr, buf),
            IoMode::ProcMem => self.read_via_proc_mem(addr, buf),
            IoMode::Auto => match self.read_via_process_vm(addr, buf) {
                Ok(()) => Ok(()),
                Err(e) if should_fallback(&e) => self.read_via_proc_mem(addr, buf),
                Err(e) => Err(e),
            },
        }
    }

    fn write_exact_at(&self, addr: u64, data: &[u8]) -> Result<(), ProcError> {
        if data.is_empty() {
            return Ok(());
        }
        match self.mode {
            IoMode::ProcessVm => self.write_via_process_vm(addr, data),
            IoMode::ProcMem => self.write_via_proc_mem(addr, data),
            IoMode::Auto => match self.write_via_process_vm(addr, data) {
                Ok(()) => Ok(()),
                Err(e) if should_fallback(&e) => self.write_via_proc_mem(addr, data),
                Err(e) => Err(e),
            },
        }
    }
}

/// Thread-safe in-memory segmented address space for offline analysis and unit tests.
#[derive(Debug, Default)]
pub struct BufferMemory {
    pid: u32,
    segments: std::sync::RwLock<Vec<(u64, Vec<u8>)>>,
}

impl BufferMemory {
    pub fn new(pid: u32) -> Self {
        Self {
            pid,
            segments: std::sync::RwLock::new(Vec::new()),
        }
    }

    pub fn add_segment(&self, base: u64, data: Vec<u8>) {
        if let Ok(mut segs) = self.segments.write() {
            segs.push((base, data));
        }
    }
}

impl ProcessMemory for BufferMemory {
    fn pid(&self) -> u32 {
        self.pid
    }

    fn read_exact_at(&self, addr: u64, buf: &mut [u8]) -> Result<(), ProcError> {
        let segs = self
            .segments
            .read()
            .map_err(|_| ProcError::InvalidArgument("buffer memory lock poisoned".into()))?;
        for (base, data) in segs.iter() {
            let end = base.saturating_add(data.len() as u64);
            if addr >= *base && addr.saturating_add(buf.len() as u64) <= end {
                let off = (addr - *base) as usize;
                buf.copy_from_slice(&data[off..off + buf.len()]);
                return Ok(());
            }
        }
        Err(ProcError::UnmappedAddress { addr })
    }

    fn write_exact_at(&self, addr: u64, input: &[u8]) -> Result<(), ProcError> {
        let mut segs = self
            .segments
            .write()
            .map_err(|_| ProcError::InvalidArgument("buffer memory lock poisoned".into()))?;
        for (base, data) in segs.iter_mut() {
            let end = base.saturating_add(data.len() as u64);
            if addr >= *base && addr.saturating_add(input.len() as u64) <= end {
                let off = (addr - *base) as usize;
                data[off..off + input.len()].copy_from_slice(input);
                return Ok(());
            }
        }
        Err(ProcError::UnmappedAddress { addr })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn process_vm_rw_self_roundtrip() {
        let mut target: u64 = 0x1122_3344_5566_7788;
        let addr = (&mut target as *mut u64) as u64;
        let mem = LinuxProcessMemory::open_auto(std::process::id());
        assert_eq!(mem.read_u64_le(addr).unwrap(), 0x1122_3344_5566_7788);
        mem.write_u64_le(addr, 0xCAFE_BABE_DEAD_BEEF).unwrap();
        assert_eq!(target, 0xCAFE_BABE_DEAD_BEEF);
    }

    #[test]
    fn buffer_memory_pointer_chain() {
        let mem = BufferMemory::new(42);
        mem.add_segment(0x1000, vec![0; 0x200]);
        mem.add_segment(0x2000, vec![0; 0x200]);
        mem.write_u64_le(0x1010, 0x2000).unwrap();
        mem.write_u64_le(0x2020, 0x1080).unwrap();
        mem.write_u32_le(0x1084, 9999).unwrap();

        let resolved = mem
            .resolve_pointer_chain(0x1010, &[0x20, 0x4], PointerWidth::Bits64)
            .unwrap();
        assert_eq!(resolved, 0x1084);
        assert_eq!(mem.read_u32_le(resolved).unwrap(), 9999);
    }
}
