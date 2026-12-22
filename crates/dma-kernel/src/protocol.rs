//! Exact shared-memory ABI shared with `kernel/lsdriver/io_struct.h`.
//!
//! All structures use the LP64 AArch64 C layout emitted by the kernel module
//! (`bool`=1, `enum`=4, `int`=4, `short`=2, pointers=8, `__uint128_t`=16/16).
//! Layout is unit-tested against the values computed from the C headers.

use serde::{Deserialize, Serialize};
use std::ptr;

/// Address where the kernel module looks for `struct request_obj`.
/// `lsdriver.c`: `get_user_pages_remote(mm, 0x2025827000, ...)`.
pub const REQUEST_ADDRESS: usize = 0x2025827000;
pub const PAGE_SIZE: usize = 0x1000;
pub const MAX_MODULES: usize = 1024;
pub const MAX_SCAN_REGIONS: usize = 16534;
pub const MOD_NAME_LEN: usize = 256;
pub const MAX_SEGS_PER_MODULE: usize = 512;
pub const BP_CONFIG_MAX: usize = 16;
pub const BP_RECORD_MAX: usize = 0x10;
pub const BP_MASK_BYTES: usize = 18;
pub const TLS_THREAD_NAME_LEN: usize = 16;
pub const VINPUT_MAX_SLOTS: i32 = 9;

/// Register indices used by the two-bit per-register mask in `bp_record`.
pub const IDX_PC: usize = 0;
pub const IDX_HIT_COUNT: usize = 1;
pub const IDX_LR: usize = 2;
pub const IDX_SP: usize = 3;
pub const IDX_ORIG_X0: usize = 4;
pub const IDX_SYSCALLNO: usize = 5;
pub const IDX_PSTATE: usize = 6;
pub const IDX_X0: usize = 7;
pub const IDX_FPSR: usize = 37;
pub const IDX_FPCR: usize = 38;
pub const IDX_Q0: usize = 39;
pub const IDX_Q31: usize = 70;
pub const MAX_REG_COUNT: usize = 71;

pub const BP_OP_NONE: u8 = 0;
pub const BP_OP_READ: u8 = 1;
pub const BP_OP_WRITE: u8 = 2;

pub const BP_BREAKPOINT_EMPTY: i32 = 0;
pub const BP_BREAKPOINT_R: i32 = 1;
pub const BP_BREAKPOINT_W: i32 = 2;
pub const BP_BREAKPOINT_RW: i32 = 3;
pub const BP_BREAKPOINT_X: i32 = 4;
pub const BP_BREAKPOINT_INVALID: i32 = 7;

pub const BP_SCOPE_MAIN_THREAD: i32 = 0;
pub const BP_SCOPE_OTHER_THREADS: i32 = 1;
pub const BP_SCOPE_ALL_THREADS: i32 = 2;

/// Kernel `<linux/types.h>` errno values used by the protocol.
pub const EPERM: i32 = 1;
pub const ENOENT: i32 = 2;
pub const ESRCH: i32 = 3;
pub const EINTR: i32 = 4;
pub const EIO: i32 = 5;
pub const ENXIO: i32 = 6;
pub const E2BIG: i32 = 7;
pub const ENOEXEC: i32 = 8;
pub const EBADF: i32 = 9;
pub const ECHILD: i32 = 10;
pub const EAGAIN: i32 = 11;
pub const ENOMEM: i32 = 12;
pub const EACCES: i32 = 13;
pub const EFAULT: i32 = 14;
pub const EBUSY: i32 = 16;
pub const EEXIST: i32 = 17;
pub const ENODEV: i32 = 19;
pub const ENOTDIR: i32 = 20;
pub const EISDIR: i32 = 21;
pub const EINVAL: i32 = 22;
pub const ENOSPC: i32 = 28;
pub const ESPIPE: i32 = 29;
pub const EMLINK: i32 = 31;
pub const ERANGE: i32 = 34;
pub const ENOSYS: i32 = 38;
pub const EOVERFLOW: i32 = 75;
pub const EOPNOTSUPP: i32 = 95;
pub const EFAULT_STR: &str = "bad user address";

#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RequestOp {
    None = 0,
    VmemRead = 1,
    VmemWrite = 2,
    VmemInfo = 3,
    TouchInit = 4,
    TouchDown = 5,
    TouchMove = 6,
    TouchUp = 7,
    GyroInit = 8,
    GyroReport = 9,
    GnssInit = 10,
    GnssReport = 11,
    HwbpSet = 12,
    HwbpRemove = 13,
    PtebpSet = 14,
    PtebpRemove = 15,
    StepbpSet = 16,
    StepbpRemove = 17,
    SyscallMonitorSet = 18,
    SyscallMonitorRemove = 19,
    CntvctMonitorSet = 20,
    CntvctMonitorRemove = 21,
    EnvGetParams = 22,
    KernelExit = 23,
}

impl std::fmt::Display for RequestOp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl RequestOp {
    pub const ALL: [RequestOp; 24] = [
        Self::None,
        Self::VmemRead,
        Self::VmemWrite,
        Self::VmemInfo,
        Self::TouchInit,
        Self::TouchDown,
        Self::TouchMove,
        Self::TouchUp,
        Self::GyroInit,
        Self::GyroReport,
        Self::GnssInit,
        Self::GnssReport,
        Self::HwbpSet,
        Self::HwbpRemove,
        Self::PtebpSet,
        Self::PtebpRemove,
        Self::StepbpSet,
        Self::StepbpRemove,
        Self::SyscallMonitorSet,
        Self::SyscallMonitorRemove,
        Self::CntvctMonitorSet,
        Self::CntvctMonitorRemove,
        Self::EnvGetParams,
        Self::KernelExit,
    ];

    pub fn from_i32(value: i32) -> Option<Self> {
        match value {
            0 => Some(Self::None),
            1 => Some(Self::VmemRead),
            2 => Some(Self::VmemWrite),
            3 => Some(Self::VmemInfo),
            4 => Some(Self::TouchInit),
            5 => Some(Self::TouchDown),
            6 => Some(Self::TouchMove),
            7 => Some(Self::TouchUp),
            8 => Some(Self::GyroInit),
            9 => Some(Self::GyroReport),
            10 => Some(Self::GnssInit),
            11 => Some(Self::GnssReport),
            12 => Some(Self::HwbpSet),
            13 => Some(Self::HwbpRemove),
            14 => Some(Self::PtebpSet),
            15 => Some(Self::PtebpRemove),
            16 => Some(Self::StepbpSet),
            17 => Some(Self::StepbpRemove),
            18 => Some(Self::SyscallMonitorSet),
            19 => Some(Self::SyscallMonitorRemove),
            20 => Some(Self::CntvctMonitorSet),
            21 => Some(Self::CntvctMonitorRemove),
            22 => Some(Self::EnvGetParams),
            23 => Some(Self::KernelExit),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::VmemRead => "vmem_read",
            Self::VmemWrite => "vmem_write",
            Self::VmemInfo => "vmem_info",
            Self::TouchInit => "touch_init",
            Self::TouchDown => "touch_down",
            Self::TouchMove => "touch_move",
            Self::TouchUp => "touch_up",
            Self::GyroInit => "gyro_init",
            Self::GyroReport => "gyro_report",
            Self::GnssInit => "gnss_init",
            Self::GnssReport => "gnss_report",
            Self::HwbpSet => "hwbp_set",
            Self::HwbpRemove => "hwbp_remove",
            Self::PtebpSet => "ptebp_set",
            Self::PtebpRemove => "ptebp_remove",
            Self::StepbpSet => "stepbp_set",
            Self::StepbpRemove => "stepbp_remove",
            Self::SyscallMonitorSet => "syscall_monitor_set",
            Self::SyscallMonitorRemove => "syscall_monitor_remove",
            Self::CntvctMonitorSet => "cntvct_monitor_set",
            Self::CntvctMonitorRemove => "cntvct_monitor_remove",
            Self::EnvGetParams => "env_get_params",
            Self::KernelExit => "kernel_exit",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "none" => Some(Self::None),
            "vmem_read" => Some(Self::VmemRead),
            "vmem_write" => Some(Self::VmemWrite),
            "vmem_info" => Some(Self::VmemInfo),
            "touch_init" => Some(Self::TouchInit),
            "touch_down" => Some(Self::TouchDown),
            "touch_move" => Some(Self::TouchMove),
            "touch_up" => Some(Self::TouchUp),
            "gyro_init" => Some(Self::GyroInit),
            "gyro_report" => Some(Self::GyroReport),
            "gnss_init" => Some(Self::GnssInit),
            "gnss_report" => Some(Self::GnssReport),
            "hwbp_set" => Some(Self::HwbpSet),
            "hwbp_remove" => Some(Self::HwbpRemove),
            "ptebp_set" => Some(Self::PtebpSet),
            "ptebp_remove" => Some(Self::PtebpRemove),
            "stepbp_set" => Some(Self::StepbpSet),
            "stepbp_remove" => Some(Self::StepbpRemove),
            "syscall_monitor_set" => Some(Self::SyscallMonitorSet),
            "syscall_monitor_remove" => Some(Self::SyscallMonitorRemove),
            "cntvct_monitor_set" => Some(Self::CntvctMonitorSet),
            "cntvct_monitor_remove" => Some(Self::CntvctMonitorRemove),
            "env_get_params" => Some(Self::EnvGetParams),
            "kernel_exit" => Some(Self::KernelExit),
            _ => None,
        }
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnvParamsRaw {
    pub thread_name: [u8; TLS_THREAD_NAME_LEN],
    pub tpidr_el0: u64,
    pub pacga_lo: u64,
    pub pacga_hi: u64,
    pub tls_status: i32,
    pub pacga_status: i32,
}

impl Default for EnvParamsRaw {
    fn default() -> Self {
        Self {
            thread_name: [0; TLS_THREAD_NAME_LEN],
            tpidr_el0: 0,
            pacga_lo: 0,
            pacga_hi: 0,
            tls_status: 0,
            pacga_status: 0,
        }
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BpRecordRaw {
    pub mask: [u8; BP_MASK_BYTES],
    pub hit_count: u64,
    pub pc: u64,
    pub lr: u64,
    pub sp: u64,
    pub orig_x0: u64,
    pub syscallno: i32,
    pub pstate: u64,
    pub x: [u64; 30],
    pub fpsr: u32,
    pub fpcr: u32,
    pub q: [u128; 32],
}

impl Default for BpRecordRaw {
    fn default() -> Self {
        // SAFETY: BpRecordRaw is a plain-old-data C layout with no invalid bit patterns.
        unsafe { core::mem::zeroed() }
    }
}

impl BpRecordRaw {
    /// Mirror of `BP_SET_MASK(record, reg, op)` in `io_struct.h`.
    pub fn set_mask(&mut self, reg_idx: usize, op: u8) {
        let byte_idx = reg_idx >> 2;
        let bit_offset = (reg_idx & 0x3) << 1;
        if byte_idx < self.mask.len() {
            self.mask[byte_idx] &= !(0x3 << bit_offset);
            self.mask[byte_idx] |= (op & 0x3) << bit_offset;
        }
    }

    /// Mirror of `BP_GET_MASK(record, reg)` in `io_struct.h`.
    pub fn get_mask(&self, reg_idx: usize) -> u8 {
        let byte_idx = reg_idx >> 2;
        let bit_offset = (reg_idx & 0x3) << 1;
        if byte_idx < self.mask.len() {
            (self.mask[byte_idx] >> bit_offset) & 0x3
        } else {
            0
        }
    }
}

#[repr(C)]
#[derive(Debug, Copy, Clone)]
pub struct BpPointRaw {
    /// Kernel writes a function pointer here; never invoked from userspace.
    pub on_hit: u64,
    pub bt: i32,
    pub bl: i32,
    pub bs: i32,
    pub hit_addr: u64,
    pub record_count: i32,
    pub records: [BpRecordRaw; BP_RECORD_MAX],
}

impl Default for BpPointRaw {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Debug, Copy, Clone)]
pub struct BreakPointRaw {
    pub num_brps: u64,
    pub num_wrps: u64,
    pub tgid: i32,
    pub points: [BpPointRaw; BP_CONFIG_MAX],
}

impl Default for BreakPointRaw {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VirtualGnssRaw {
    pub latitude_e7: i32,
    pub longitude_e7: i32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VirtualGyroRaw {
    pub gyro_x_mrad_s: i32,
    pub gyro_y_mrad_s: i32,
    pub gyro_z_mrad_s: i32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VirtualInputRaw {
    pub request_virtual_slots: i32,
    pub position_x: i32,
    pub position_y: i32,
    pub slot: i32,
    pub x: i32,
    pub y: i32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SegmentInfoRaw {
    pub index: i16,
    pub prot: u8,
    pub start: u64,
    pub end: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct ModuleInfoRaw {
    pub name: [u8; MOD_NAME_LEN],
    pub seg_count: i32,
    pub segs: [SegmentInfoRaw; MAX_SEGS_PER_MODULE],
}

impl Default for ModuleInfoRaw {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RegionInfoRaw {
    pub start: u64,
    pub end: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct VirtualMemoryRaw {
    pub module_count: i32,
    pub modules: [ModuleInfoRaw; MAX_MODULES],
    pub region_count: i32,
    pub regions: [RegionInfoRaw; MAX_SCAN_REGIONS],
}

impl Default for VirtualMemoryRaw {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct VirtualMemoryRwRaw {
    pub rw_addr: u64,
    pub user_buffer: [u8; PAGE_SIZE],
    pub size: i32,
}

impl Default for VirtualMemoryRwRaw {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}

/// Shared request/response block mapped at [`REQUEST_ADDRESS`].
#[repr(C)]
#[derive(Debug, Copy, Clone)]
pub struct RequestObj {
    pub kernel: u8,
    pub user: u8,
    /// Raw `enum request_op` value. Kept as i32 so arbitrary kernel bytes are not UB.
    pub op: i32,
    pub status: i32,
    pub tgid: i32,
    pub vmemrw_info: VirtualMemoryRwRaw,
    pub vmem_info: VirtualMemoryRaw,
    pub vinput_info: VirtualInputRaw,
    pub vgyro_info: VirtualGyroRaw,
    pub vgnss_info: VirtualGnssRaw,
    pub bp_info: BreakPointRaw,
    pub env_info: EnvParamsRaw,
}

impl RequestObj {
    #[inline]
    pub fn kernel_flag(&self) -> bool {
        unsafe { ptr::read_volatile(ptr::addr_of!(self.kernel)) != 0 }
    }

    #[inline]
    pub fn set_kernel_flag(&mut self, value: bool) {
        unsafe { ptr::write_volatile(ptr::addr_of_mut!(self.kernel), value as u8) }
    }

    #[inline]
    pub fn user_flag(&self) -> bool {
        unsafe { ptr::read_volatile(ptr::addr_of!(self.user)) != 0 }
    }

    #[inline]
    pub fn set_user_flag(&mut self, value: bool) {
        unsafe { ptr::write_volatile(ptr::addr_of_mut!(self.user), value as u8) }
    }

    #[inline]
    pub fn status_value(&self) -> i32 {
        unsafe { ptr::read_volatile(ptr::addr_of!(self.status)) }
    }

    #[inline]
    pub fn set_status_value(&mut self, value: i32) {
        unsafe { ptr::write_volatile(ptr::addr_of_mut!(self.status), value) }
    }

    #[inline]
    pub fn op_value(&self) -> i32 {
        unsafe { ptr::read_volatile(ptr::addr_of!(self.op)) }
    }

    #[inline]
    pub fn set_op_value(&mut self, op: RequestOp) {
        unsafe { ptr::write_volatile(ptr::addr_of_mut!(self.op), op as i32) }
    }

    #[inline]
    pub fn op_enum(&self) -> Option<RequestOp> {
        RequestOp::from_i32(self.op_value())
    }
}

/// Safe snapshot of `virtual_memory` returned by `vmem_info`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KernelSegment {
    pub index: i16,
    pub prot: u8,
    pub start: u64,
    pub end: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KernelModule {
    pub name: String,
    pub segments: Vec<KernelSegment>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct KernelRegion {
    pub start: u64,
    pub end: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct KernelMemoryInfo {
    pub modules: Vec<KernelModule>,
    pub regions: Vec<KernelRegion>,
}

impl KernelMemoryInfo {
    /// Mirror of `Driver::GetScanRegions()`: anonymous rw regions plus every
    /// module segment, sorted and merged when overlapping/touching.
    pub fn scan_regions(&self) -> Vec<KernelRegion> {
        let mut regions: Vec<KernelRegion> = Vec::with_capacity(
            self.regions.len() + self.modules.iter().map(|m| m.segments.len()).sum::<usize>(),
        );
        for r in &self.regions {
            if r.end > r.start {
                regions.push(*r);
            }
        }
        for m in &self.modules {
            for seg in &m.segments {
                if seg.end > seg.start {
                    regions.push(KernelRegion {
                        start: seg.start,
                        end: seg.end,
                    });
                }
            }
        }
        regions.sort_by(|a, b| a.start.cmp(&b.start).then(a.end.cmp(&b.end)));
        let mut merged: Vec<KernelRegion> = Vec::with_capacity(regions.len());
        for region in regions {
            match merged.last_mut() {
                Some(last) if region.start <= last.end => {
                    if region.end > last.end {
                        last.end = region.end;
                    }
                }
                _ => merged.push(region),
            }
        }
        merged
    }

    /// Mirror of `Driver::GetModuleAddress`: module name must match a full
    /// path suffix at a `/` boundary; segment index `-1` selects a BSS tail.
    pub fn module_address(
        &self,
        module_name: &str,
        segment_index: i16,
        is_start: bool,
    ) -> Option<u64> {
        for module in &self.modules {
            let matches = if module.name.len() < module_name.len() {
                false
            } else {
                let pos = module.name.len() - module_name.len();
                (pos == 0 || module.name.as_bytes()[pos - 1] == b'/')
                    && &module.name[pos..] == module_name
            };
            if !matches {
                continue;
            }
            for seg in &module.segments {
                if seg.index == segment_index {
                    return Some(if is_start { seg.start } else { seg.end });
                }
            }
            return None;
        }
        None
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TouchInitResult {
    pub status: i32,
    pub slots: i32,
    pub position_x: i32,
    pub position_y: i32,
}

impl TouchInitResult {
    pub fn is_ok(&self) -> bool {
        self.status == 0
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TouchOutcome {
    /// False when userspace validation rejected the event (same silent return as driver.h).
    pub sent: bool,
    pub slot: i32,
    pub mapped_x: Option<i32>,
    pub mapped_y: Option<i32>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct BreakPointSpec {
    pub hit_addr: u64,
    /// `enum bp_type`: 0 empty, 1 R, 2 W, 3 RW, 4 X.
    pub bt: i32,
    /// `enum bp_len`: 1..=8 bytes.
    pub bl: i32,
    /// `enum bp_scope`: 0 main thread, 1 other threads, 2 all threads.
    pub bs: i32,
}

impl BreakPointSpec {
    pub fn new(hit_addr: u64, bt: i32, bl: i32, bs: i32) -> Self {
        Self {
            hit_addr,
            bt,
            bl,
            bs,
        }
    }

    pub fn execute(hit_addr: u64, scope: i32) -> Self {
        Self::new(hit_addr, BP_BREAKPOINT_X, 4, scope)
    }

    pub fn read(hit_addr: u64, len: i32, scope: i32) -> Self {
        Self::new(hit_addr, BP_BREAKPOINT_R, len, scope)
    }

    pub fn write(hit_addr: u64, len: i32, scope: i32) -> Self {
        Self::new(hit_addr, BP_BREAKPOINT_W, len, scope)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BpRecordSnapshot {
    pub mask_hex: String,
    pub hit_count: u64,
    pub pc: u64,
    pub lr: u64,
    pub sp: u64,
    pub orig_x0: u64,
    pub syscallno: i32,
    pub pstate: u64,
    pub x: Vec<u64>,
    pub fpsr: u32,
    pub fpcr: u32,
    /// Q0..Q31 as `[low64, high64]` pairs.
    pub q: Vec<[u64; 2]>,
}

impl BpRecordSnapshot {
    pub fn from_raw(raw: &BpRecordRaw) -> Self {
        Self {
            mask_hex: hex_bytes(&raw.mask),
            hit_count: raw.hit_count,
            pc: raw.pc,
            lr: raw.lr,
            sp: raw.sp,
            orig_x0: raw.orig_x0,
            syscallno: raw.syscallno,
            pstate: raw.pstate,
            x: raw.x.to_vec(),
            fpsr: raw.fpsr,
            fpcr: raw.fpcr,
            q: raw
                .q
                .iter()
                .map(|v| [*v as u64, (*v >> 64) as u64])
                .collect(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BpPointSnapshot {
    pub slot: usize,
    pub on_hit: u64,
    pub bt: i32,
    pub bl: i32,
    pub bs: i32,
    pub hit_addr: u64,
    pub record_count: i32,
    pub records: Vec<BpRecordSnapshot>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BreakPointSnapshot {
    pub num_brps: u64,
    pub num_wrps: u64,
    pub tgid: i32,
    pub points: Vec<BpPointSnapshot>,
}

impl BreakPointSnapshot {
    pub fn from_raw(raw: &BreakPointRaw) -> Self {
        let points = raw
            .points
            .iter()
            .enumerate()
            .map(|(slot, point)| {
                let count = if point.record_count < 0 {
                    0
                } else {
                    (point.record_count as usize).min(BP_RECORD_MAX)
                };
                let records = (0..count)
                    .map(|i| BpRecordSnapshot::from_raw(&point.records[i]))
                    .collect();
                BpPointSnapshot {
                    slot,
                    on_hit: point.on_hit,
                    bt: point.bt,
                    bl: point.bl,
                    bs: point.bs,
                    hit_addr: point.hit_addr,
                    record_count: point.record_count,
                    records,
                }
            })
            .collect();
        Self {
            num_brps: raw.num_brps,
            num_wrps: raw.num_wrps,
            tgid: raw.tgid,
            points,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct EnvParamsSnapshot {
    pub thread_name: String,
    pub tpidr_el0: u64,
    pub pacga_lo: u64,
    pub pacga_hi: u64,
    pub tls_status: i32,
    pub pacga_status: i32,
}

impl EnvParamsSnapshot {
    pub fn from_raw(raw: &EnvParamsRaw) -> Self {
        Self {
            thread_name: c_string_from_bytes(&raw.thread_name),
            tpidr_el0: raw.tpidr_el0,
            pacga_lo: raw.pacga_lo,
            pacga_hi: raw.pacga_hi,
            tls_status: raw.tls_status,
            pacga_status: raw.pacga_status,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EnvQueryResult {
    pub status: i32,
    pub params: EnvParamsSnapshot,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MonitorResult {
    pub op: RequestOp,
    pub tgid: i32,
    pub status: i32,
    pub sent: bool,
}

fn hex_bytes(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0xf) as usize] as char);
    }
    out
}

pub fn c_string_from_bytes(raw: &[u8]) -> String {
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    String::from_utf8_lossy(&raw[..end]).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{align_of, offset_of, size_of};

    #[test]
    fn request_op_values_match_kernel_enum() {
        assert_eq!(RequestOp::ALL.len(), 24);
        for (i, op) in RequestOp::ALL.iter().enumerate() {
            assert_eq!(*op as i32, i as i32);
            assert_eq!(RequestOp::from_i32(i as i32), Some(*op));
            assert_eq!(RequestOp::from_name(op.name()), Some(*op));
        }
        assert_eq!(RequestOp::from_i32(24), None);
    }

    #[test]
    fn raw_struct_layout_matches_arm64_lp64_c() {
        assert_eq!(size_of::<EnvParamsRaw>(), 48);
        assert_eq!(align_of::<EnvParamsRaw>(), 8);
        assert_eq!(offset_of!(EnvParamsRaw, tpidr_el0), 16);
        assert_eq!(offset_of!(EnvParamsRaw, pacga_lo), 24);
        assert_eq!(offset_of!(EnvParamsRaw, pacga_hi), 32);
        assert_eq!(offset_of!(EnvParamsRaw, tls_status), 40);
        assert_eq!(offset_of!(EnvParamsRaw, pacga_status), 44);

        assert_eq!(size_of::<BpRecordRaw>(), 848);
        assert_eq!(align_of::<BpRecordRaw>(), 16);
        assert_eq!(offset_of!(BpRecordRaw, hit_count), 24);
        assert_eq!(offset_of!(BpRecordRaw, pc), 32);
        assert_eq!(offset_of!(BpRecordRaw, lr), 40);
        assert_eq!(offset_of!(BpRecordRaw, sp), 48);
        assert_eq!(offset_of!(BpRecordRaw, orig_x0), 56);
        assert_eq!(offset_of!(BpRecordRaw, syscallno), 64);
        assert_eq!(offset_of!(BpRecordRaw, pstate), 72);
        assert_eq!(offset_of!(BpRecordRaw, x), 80);
        assert_eq!(offset_of!(BpRecordRaw, fpsr), 320);
        assert_eq!(offset_of!(BpRecordRaw, fpcr), 324);
        assert_eq!(offset_of!(BpRecordRaw, q), 336);

        assert_eq!(size_of::<BpPointRaw>(), 13616);
        assert_eq!(align_of::<BpPointRaw>(), 16);
        assert_eq!(offset_of!(BpPointRaw, on_hit), 0);
        assert_eq!(offset_of!(BpPointRaw, bt), 8);
        assert_eq!(offset_of!(BpPointRaw, bl), 12);
        assert_eq!(offset_of!(BpPointRaw, bs), 16);
        assert_eq!(offset_of!(BpPointRaw, hit_addr), 24);
        assert_eq!(offset_of!(BpPointRaw, record_count), 32);
        assert_eq!(offset_of!(BpPointRaw, records), 48);

        assert_eq!(size_of::<BreakPointRaw>(), 217888);
        assert_eq!(align_of::<BreakPointRaw>(), 16);
        assert_eq!(offset_of!(BreakPointRaw, num_brps), 0);
        assert_eq!(offset_of!(BreakPointRaw, num_wrps), 8);
        assert_eq!(offset_of!(BreakPointRaw, tgid), 16);
        assert_eq!(offset_of!(BreakPointRaw, points), 32);

        assert_eq!(size_of::<SegmentInfoRaw>(), 24);
        assert_eq!(offset_of!(SegmentInfoRaw, index), 0);
        assert_eq!(offset_of!(SegmentInfoRaw, prot), 2);
        assert_eq!(offset_of!(SegmentInfoRaw, start), 8);
        assert_eq!(offset_of!(SegmentInfoRaw, end), 16);

        assert_eq!(size_of::<ModuleInfoRaw>(), 12552);
        assert_eq!(offset_of!(ModuleInfoRaw, name), 0);
        assert_eq!(offset_of!(ModuleInfoRaw, seg_count), 256);
        assert_eq!(offset_of!(ModuleInfoRaw, segs), 264);

        assert_eq!(size_of::<RegionInfoRaw>(), 16);
        assert_eq!(size_of::<VirtualMemoryRaw>(), 13117808);
        assert_eq!(offset_of!(VirtualMemoryRaw, module_count), 0);
        assert_eq!(offset_of!(VirtualMemoryRaw, modules), 8);
        assert_eq!(offset_of!(VirtualMemoryRaw, region_count), 12853256);
        assert_eq!(offset_of!(VirtualMemoryRaw, regions), 12853264);

        assert_eq!(size_of::<VirtualMemoryRwRaw>(), 4112);
        assert_eq!(offset_of!(VirtualMemoryRwRaw, rw_addr), 0);
        assert_eq!(offset_of!(VirtualMemoryRwRaw, user_buffer), 8);
        assert_eq!(offset_of!(VirtualMemoryRwRaw, size), 4104);

        assert_eq!(size_of::<VirtualInputRaw>(), 24);
        assert_eq!(size_of::<VirtualGyroRaw>(), 12);
        assert_eq!(size_of::<VirtualGnssRaw>(), 8);

        assert_eq!(size_of::<RequestObj>(), 13339920);
        assert_eq!(align_of::<RequestObj>(), 16);
        assert_eq!(offset_of!(RequestObj, kernel), 0);
        assert_eq!(offset_of!(RequestObj, user), 1);
        assert_eq!(offset_of!(RequestObj, op), 4);
        assert_eq!(offset_of!(RequestObj, status), 8);
        assert_eq!(offset_of!(RequestObj, tgid), 12);
        assert_eq!(offset_of!(RequestObj, vmemrw_info), 16);
        assert_eq!(offset_of!(RequestObj, vmem_info), 4128);
        assert_eq!(offset_of!(RequestObj, vinput_info), 13121936);
        assert_eq!(offset_of!(RequestObj, vgyro_info), 13121960);
        assert_eq!(offset_of!(RequestObj, vgnss_info), 13121972);
        assert_eq!(offset_of!(RequestObj, bp_info), 13121984);
        assert_eq!(offset_of!(RequestObj, env_info), 13339872);
    }

    #[test]
    fn bp_mask_roundtrip_matches_c_macros() {
        let mut rec = BpRecordRaw::default();
        rec.set_mask(IDX_PC, BP_OP_READ);
        rec.set_mask(IDX_X0 + 23, BP_OP_WRITE);
        assert_eq!(rec.get_mask(IDX_PC), BP_OP_READ);
        assert_eq!(rec.get_mask(IDX_X0 + 23), BP_OP_WRITE);
        assert_eq!(rec.get_mask(MAX_REG_COUNT - 1), BP_OP_NONE);
        assert_eq!(rec.mask[0], 0b01);
    }
}
