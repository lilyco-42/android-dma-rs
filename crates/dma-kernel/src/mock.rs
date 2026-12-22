//! Deterministic userspace mock of the lsdriver dispatch loop.
//!
//! Used by unit tests and CLI dry-runs without a kernel module. It executes the
//! same request layout and key kernel-side semantics (chunk/page faults, touch
//! init validation, breakpoint field copy, monitor status handling, env query).

use crate::backend::{allocate_anonymous, free_anonymous, Backend};
use crate::error::KernelError;
use crate::protocol::*;
use std::collections::BTreeMap;
use std::time::Duration;

/// `(name, segments)` tuple used to configure mock `vmem_info` responses.
pub type MockModuleSpec = (String, Vec<(i16, u8, u64, u64)>);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MockTouchEvent {
    pub op: RequestOp,
    pub slot: i32,
    pub x: i32,
    pub y: i32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MockEnv {
    pub tpidr_el0: u64,
    pub pacga_lo: u64,
    pub pacga_hi: u64,
    pub tls_status: i32,
    pub pacga_status: i32,
}

impl Default for MockEnv {
    fn default() -> Self {
        Self {
            tpidr_el0: 0x7f00_1234_5678,
            pacga_lo: 0x1122_3344_5566_7788,
            pacga_hi: 0x99aa_bbcc_ddee_ff00,
            tls_status: 0,
            pacga_status: 0,
        }
    }
}

/// Userspace mock backend. Construct with [`MockBackend::new`], configure
/// pages/touch/env fields, then pass to `KernelDriver::with_backend`.
pub struct MockBackend {
    ptr: *mut RequestObj,
    len: usize,
    pub memory: BTreeMap<u64, Vec<u8>>,
    pub touch_abs: (i32, i32),
    pub touch_initialized: bool,
    pub touch_events: Vec<MockTouchEvent>,
    pub gyro_events: Vec<(i32, i32, i32)>,
    pub gnss_events: Vec<(i32, i32)>,
    pub gyro_init_calls: Vec<i32>,
    pub gnss_init_calls: Vec<i32>,
    pub bp_set_calls: Vec<(RequestOp, Vec<BreakPointSpec>)>,
    pub bp_remove_calls: Vec<RequestOp>,
    pub monitor_calls: Vec<(RequestOp, i32)>,
    pub env_threads: BTreeMap<String, MockEnv>,
    pub env_queries: Vec<String>,
    pub modules: Vec<MockModuleSpec>,
    pub regions: Vec<(u64, u64)>,
    pub kernel_exit_called: bool,
    pub requests: Vec<RequestOp>,
}

// The raw mapping is exclusively owned and only accessed through &mut self.
unsafe impl Send for MockBackend {}

impl MockBackend {
    pub fn new() -> Self {
        let len = core::mem::size_of::<RequestObj>();
        let ptr = allocate_anonymous(len).expect("mock anonymous mmap failed");
        Self {
            ptr,
            len,
            memory: BTreeMap::new(),
            touch_abs: (1080, 2400),
            touch_initialized: false,
            touch_events: Vec::new(),
            gyro_events: Vec::new(),
            gnss_events: Vec::new(),
            gyro_init_calls: Vec::new(),
            gnss_init_calls: Vec::new(),
            bp_set_calls: Vec::new(),
            bp_remove_calls: Vec::new(),
            monitor_calls: Vec::new(),
            env_threads: BTreeMap::new(),
            env_queries: Vec::new(),
            modules: Vec::new(),
            regions: Vec::new(),
            kernel_exit_called: false,
            requests: Vec::new(),
        }
    }

    /// Populate mock target memory pages around `addr`.
    pub fn map_memory(&mut self, addr: u64, data: &[u8]) {
        let mut cur = addr;
        let mut left = data;
        while !left.is_empty() {
            let page_base = cur & !(PAGE_SIZE as u64 - 1);
            let off = (cur & (PAGE_SIZE as u64 - 1)) as usize;
            let take = (PAGE_SIZE - off).min(left.len());
            let page = self
                .memory
                .entry(page_base)
                .or_insert_with(|| vec![0u8; PAGE_SIZE]);
            page[off..off + take].copy_from_slice(&left[..take]);
            cur += take as u64;
            left = &left[take..];
        }
    }

    /// Read mock target memory bytes back (missing pages become zero bytes).
    pub fn peek_memory(&self, addr: u64, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        let mut cur = addr;
        let mut pos = 0usize;
        while pos < len {
            let page_base = cur & !(PAGE_SIZE as u64 - 1);
            let off = (cur & (PAGE_SIZE as u64 - 1)) as usize;
            let take = (PAGE_SIZE - off).min(len - pos);
            if let Some(page) = self.memory.get(&page_base) {
                out[pos..pos + take].copy_from_slice(&page[off..off + take]);
            }
            cur += take as u64;
            pos += take;
        }
        out
    }

    fn mock_vmem_rw(&mut self, req: &mut RequestObj, op: RequestOp) -> i32 {
        let size = req.vmemrw_info.size;
        if size <= 0 || size as usize > PAGE_SIZE {
            return -EINVAL;
        }
        let size = size as usize;
        let mut current = req.vmemrw_info.rw_addr;
        let mut remaining = size;
        let mut copied = 0usize;
        let mut done = 0usize;
        let mut status = 0i32;
        while remaining > 0 {
            let page_off = (current & (PAGE_SIZE as u64 - 1)) as usize;
            let this_page = (PAGE_SIZE - page_off).min(remaining);
            let vpn = current & !(PAGE_SIZE as u64 - 1);
            match self.memory.get_mut(&vpn) {
                Some(page) => {
                    if op == RequestOp::VmemRead {
                        req.vmemrw_info.user_buffer[copied..copied + this_page]
                            .copy_from_slice(&page[page_off..page_off + this_page]);
                    } else {
                        page[page_off..page_off + this_page].copy_from_slice(
                            &req.vmemrw_info.user_buffer[copied..copied + this_page],
                        );
                    }
                    done += this_page;
                }
                None => {
                    status = -EFAULT;
                    if op == RequestOp::VmemRead && size > 8 {
                        req.vmemrw_info.user_buffer[copied..copied + this_page].fill(0);
                    }
                }
            }
            remaining -= this_page;
            copied += this_page;
            current += this_page as u64;
        }
        if done > 0 {
            done as i32
        } else {
            status
        }
    }

    fn mock_vmem_info(&self, req: &mut RequestObj) {
        let vm = &mut req.vmem_info;
        let module_count = self.modules.len().min(MAX_MODULES);
        let region_count = self.regions.len().min(MAX_SCAN_REGIONS);
        vm.module_count = module_count as i32;
        vm.region_count = region_count as i32;
        for (mi, (name, segs)) in self.modules.iter().take(module_count).enumerate() {
            let module = &mut vm.modules[mi];
            module.name.fill(0);
            let bytes = name.as_bytes();
            let n = bytes.len().min(MOD_NAME_LEN - 1);
            module.name[..n].copy_from_slice(&bytes[..n]);
            let count = segs.len().min(MAX_SEGS_PER_MODULE);
            module.seg_count = count as i32;
            for (si, (index, prot, start, end)) in segs.iter().take(count).enumerate() {
                module.segs[si] = SegmentInfoRaw {
                    index: *index,
                    prot: *prot,
                    start: *start,
                    end: *end,
                };
            }
        }
        for (ri, (start, end)) in self.regions.iter().take(region_count).enumerate() {
            vm.regions[ri] = RegionInfoRaw {
                start: *start,
                end: *end,
            };
        }
    }

    fn mock_touch_init(&mut self, req: &mut RequestObj) -> i32 {
        let requested = req.vinput_info.request_virtual_slots;
        // Kernel v_touch_init returns cached ABS maxima once initialized, before
        // validating the new slot request.
        if self.touch_initialized {
            req.vinput_info.position_x = self.touch_abs.0;
            req.vinput_info.position_y = self.touch_abs.1;
            return 0;
        }
        if requested <= 0 {
            req.vinput_info.position_x = 0;
            req.vinput_info.position_y = 0;
            return 0;
        }
        if requested > VINPUT_MAX_SLOTS {
            return -EINVAL;
        }
        req.vinput_info.position_x = self.touch_abs.0;
        req.vinput_info.position_y = self.touch_abs.1;
        self.touch_initialized = true;
        0
    }

    fn mock_bp_set(&mut self, req: &mut RequestObj, op: RequestOp) {
        let points = req
            .bp_info
            .points
            .iter()
            .map(|p| BreakPointSpec {
                hit_addr: p.hit_addr,
                bt: p.bt,
                bl: p.bl,
                bs: p.bs,
            })
            .collect();
        self.bp_set_calls.push((op, points));
        req.status = 0;
    }

    fn mock_env(&mut self, req: &mut RequestObj) -> i32 {
        let name = c_string_from_bytes(&req.env_info.thread_name);
        self.env_queries.push(name.clone());
        if req.tgid <= 0 {
            return -EINVAL;
        }
        match self.env_threads.get(&name).copied() {
            Some(env) => {
                req.env_info.tpidr_el0 = env.tpidr_el0;
                req.env_info.pacga_lo = env.pacga_lo;
                req.env_info.pacga_hi = env.pacga_hi;
                req.env_info.tls_status = env.tls_status;
                req.env_info.pacga_status = env.pacga_status;
                0
            }
            None => {
                req.env_info.tpidr_el0 = 0;
                req.env_info.pacga_lo = 0;
                req.env_info.pacga_hi = 0;
                req.env_info.tls_status = -ESRCH;
                req.env_info.pacga_status = -ESRCH;
                -ESRCH
            }
        }
    }
}

impl Default for MockBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl Backend for MockBackend {
    fn request_ptr(&mut self) -> *mut RequestObj {
        self.ptr
    }

    fn wait_connected(&mut self, _timeout: Duration) -> Result<(), KernelError> {
        let req = unsafe { &mut *self.ptr };
        req.set_user_flag(true);
        Ok(())
    }

    fn commit_and_wait(
        &mut self,
        op: RequestOp,
        _timeout: Option<Duration>,
    ) -> Result<(), KernelError> {
        let req = unsafe { &mut *self.ptr };
        // The real kernel dispatch clears `kernel` on entry.
        req.set_kernel_flag(false);
        self.requests.push(op);
        match op {
            RequestOp::None => {}
            RequestOp::VmemRead | RequestOp::VmemWrite => {
                let status = self.mock_vmem_rw(req, op);
                req.status = status;
            }
            RequestOp::VmemInfo => {
                self.mock_vmem_info(req);
                req.status = 0;
            }
            RequestOp::TouchInit => {
                let status = self.mock_touch_init(req);
                req.status = status;
            }
            RequestOp::TouchDown | RequestOp::TouchMove | RequestOp::TouchUp => {
                self.touch_events.push(MockTouchEvent {
                    op,
                    slot: req.vinput_info.slot,
                    x: req.vinput_info.x,
                    y: req.vinput_info.y,
                });
                // Kernel dispatch does not assign req->status for touch events.
            }
            RequestOp::GyroInit => {
                self.gyro_init_calls.push(req.tgid);
                req.status = 0;
            }
            RequestOp::GyroReport => {
                self.gyro_events.push((
                    req.vgyro_info.gyro_x_mrad_s,
                    req.vgyro_info.gyro_y_mrad_s,
                    req.vgyro_info.gyro_z_mrad_s,
                ));
                req.status = 0;
            }
            RequestOp::GnssInit => {
                self.gnss_init_calls.push(req.tgid);
                req.status = 0;
            }
            RequestOp::GnssReport => {
                self.gnss_events
                    .push((req.vgnss_info.latitude_e7, req.vgnss_info.longitude_e7));
                req.status = 0;
            }
            RequestOp::HwbpSet | RequestOp::PtebpSet | RequestOp::StepbpSet => {
                self.mock_bp_set(req, op);
            }
            RequestOp::HwbpRemove | RequestOp::PtebpRemove | RequestOp::StepbpRemove => {
                self.bp_remove_calls.push(op);
                // Kernel dispatch does not assign req->status for remove ops.
            }
            RequestOp::SyscallMonitorSet => {
                self.monitor_calls.push((op, req.tgid));
                req.status = if req.tgid > 0 { 0 } else { -EINVAL };
            }
            RequestOp::SyscallMonitorRemove => {
                self.monitor_calls.push((op, req.tgid));
            }
            RequestOp::CntvctMonitorSet => {
                self.monitor_calls.push((op, req.tgid));
                req.status = if req.tgid > 0 { 0 } else { -EINVAL };
            }
            RequestOp::CntvctMonitorRemove => {
                self.monitor_calls.push((op, req.tgid));
            }
            RequestOp::EnvGetParams => {
                let status = self.mock_env(req);
                req.status = status;
            }
            RequestOp::KernelExit => {
                self.kernel_exit_called = true;
            }
        }
        req.set_user_flag(true);
        Ok(())
    }
}

impl Drop for MockBackend {
    fn drop(&mut self) {
        free_anonymous(self.ptr, self.len);
        self.ptr = std::ptr::null_mut();
    }
}
