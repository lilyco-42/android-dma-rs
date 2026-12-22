//! High-level Rust wrappers mirroring `android/jni/driver/driver.h`.

use crate::backend::{Backend, MmapBackend};
use crate::error::{status_to_result, KernelError};
use crate::protocol::*;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct KernelOptions {
    /// `InitTouch(requested_slots)`: 0 disables virtual touch (no request is sent).
    pub touch_slots: i32,
    pub init_gyro: bool,
    pub init_gnss: bool,
    /// How long to wait for ConnectThread to map the shared request page.
    pub connect_timeout: Duration,
    /// Per-request reply timeout. `None` keeps upstream's unbounded spin.
    pub request_timeout: Option<Duration>,
    /// Optional initial target pid for `req->tgid` operations.
    pub target_pid: Option<u32>,
}

impl Default for KernelOptions {
    fn default() -> Self {
        Self {
            touch_slots: 0,
            init_gyro: false,
            init_gnss: false,
            connect_timeout: Duration::from_secs(8),
            request_timeout: Some(Duration::from_secs(10)),
            target_pid: None,
        }
    }
}

/// Userspace client for the LSDriver kernel module (`kernel/lsdriver`).
///
/// Generic over [`Backend`] so protocol/wrapper behavior can be tested with
/// [`crate::mock::MockBackend`] on hosts without the ARM64 module.
pub struct KernelDriver<B: Backend = MmapBackend> {
    backend: B,
    target_pid: i32,
    request_timeout: Option<Duration>,
}

impl KernelDriver<MmapBackend> {
    /// Map the fixed shared block, set thread name `"LS"`, wait for the kernel
    /// handshake, then run requested init operations (touch/gyro/GNSS).
    pub fn open(options: KernelOptions) -> Result<Self, KernelError> {
        let backend = MmapBackend::map()?;
        Self::with_backend(backend, options)
    }
}

impl<B: Backend> KernelDriver<B> {
    /// Wrap an existing backend (real or mock), perform the handshake and
    /// optional initialization. Mirror of `Driver::Driver(Vslot, initGyro, initGnss)`.
    pub fn with_backend(mut backend: B, options: KernelOptions) -> Result<Self, KernelError> {
        backend.wait_connected(options.connect_timeout)?;
        // Consume the handshake completion flag.
        unsafe {
            let req = &mut *backend.request_ptr();
            req.set_user_flag(false);
        }
        let mut driver = Self {
            backend,
            target_pid: options.target_pid.unwrap_or(0) as i32,
            request_timeout: options.request_timeout,
        };
        if options.touch_slots > 0 {
            // Upstream Driver ignores the touch init status; callers can query
            // `init_touch` / `touch_init_status` separately if needed.
            let _ = driver.init_touch(options.touch_slots)?;
        }
        if options.init_gyro {
            let _ = driver.init_gyro()?;
        }
        if options.init_gnss {
            let _ = driver.init_gnss()?;
        }
        Ok(driver)
    }

    #[inline]
    fn req(&mut self) -> &mut RequestObj {
        unsafe { &mut *self.backend.request_ptr() }
    }

    #[inline]
    fn commit(&mut self, op: RequestOp) -> Result<(), KernelError> {
        self.backend.commit_and_wait(op, self.request_timeout)
    }

    pub fn target_pid(&self) -> i32 {
        self.target_pid
    }

    /// Access the underlying transport (useful for inspecting mock state).
    pub fn backend(&self) -> &B {
        &self.backend
    }

    pub fn backend_mut(&mut self) -> &mut B {
        &mut self.backend
    }

    /// Set `global_pid` used by subsequent `vmem_*`, breakpoint and env requests.
    pub fn set_target_pid(&mut self, pid: u32) {
        self.target_pid = pid as i32;
    }

    /// Set target tgid allowing signed values (0 clears it, negative is rejected by operations).
    pub fn set_target_tgid(&mut self, tgid: i32) {
        self.target_pid = tgid;
    }

    /// Mirror of `Driver::NullIo()`.
    pub fn null_io(&mut self) -> Result<(), KernelError> {
        {
            let req = self.req();
            req.set_op_value(RequestOp::None);
        }
        self.commit(RequestOp::None)
    }

    /// Mirror of `Driver::ExitKernel()`: tells the kernel dispatch thread to stop.
    pub fn kernel_exit(&mut self) -> Result<(), KernelError> {
        {
            let req = self.req();
            req.set_op_value(RequestOp::KernelExit);
        }
        self.commit(RequestOp::KernelExit)
    }

    // ------------------------------------------------------------------
    // Virtual memory read / write / info
    // ------------------------------------------------------------------

    /// Chunked virtual memory read with exact `driver.h` semantics.
    ///
    /// - Empty buffer returns `Invalid` (`-EINVAL`).
    /// - Processes in 0x1000-byte chunks through the shared `vmemrw_info` buffer.
    /// - For reads with `buffer.len() > 8`, each chunk buffer is zeroed before
    ///   the request; for short reads the current caller bytes are pre-copied so
    ///   bytes of failed pages survive.
    /// - After every read chunk the entire chunk buffer is copied back.
    /// - Returns total successfully processed bytes, or the last kernel status
    ///   when no chunk succeeded (negative => `Errno`).
    pub fn vmem_read(&mut self, addr: u64, buffer: &mut [u8]) -> Result<usize, KernelError> {
        self.vmem_rw(RequestOp::VmemRead, addr, buffer)
    }

    /// Chunked virtual memory write; same status/accumulation semantics as read.
    pub fn vmem_write(&mut self, addr: u64, buffer: &[u8]) -> Result<usize, KernelError> {
        self.vmem_write_inner(addr, buffer)
    }

    fn vmem_rw(
        &mut self,
        op: RequestOp,
        addr: u64,
        buffer: &mut [u8],
    ) -> Result<usize, KernelError> {
        if buffer.is_empty() {
            return Err(KernelError::Invalid("vmem buffer is empty".into()));
        }
        let total = buffer.len();
        let is_read = op == RequestOp::VmemRead;
        let mut processed = 0usize;
        let mut successful = 0usize;
        let mut last_status = -EIO;
        while processed < total {
            let chunk = (total - processed).min(PAGE_SIZE);
            {
                let target_pid = self.target_pid;
                let req = self.req();
                req.set_op_value(op);
                req.tgid = target_pid;
                req.vmemrw_info.rw_addr = addr.wrapping_add(processed as u64);
                req.vmemrw_info.size = chunk as i32;
                req.set_status_value(0);
                if is_read {
                    if total > 8 {
                        req.vmemrw_info.user_buffer[..chunk].fill(0);
                    } else {
                        req.vmemrw_info.user_buffer[..chunk]
                            .copy_from_slice(&buffer[processed..processed + chunk]);
                    }
                } else {
                    req.vmemrw_info.user_buffer[..chunk]
                        .copy_from_slice(&buffer[processed..processed + chunk]);
                }
            }
            self.commit(op)?;
            let req = self.req();
            let status = req.status_value();
            last_status = status;
            if status > 0 {
                successful = successful.saturating_add((status as usize).min(chunk));
            }
            if is_read {
                buffer[processed..processed + chunk]
                    .copy_from_slice(&req.vmemrw_info.user_buffer[..chunk]);
            }
            processed += chunk;
        }
        if successful == 0 {
            status_to_result(op, last_status)
        } else if successful > i32::MAX as usize {
            Err(KernelError::errno(op, EOVERFLOW))
        } else {
            Ok(successful)
        }
    }

    fn vmem_write_inner(&mut self, addr: u64, buffer: &[u8]) -> Result<usize, KernelError> {
        if buffer.is_empty() {
            return Err(KernelError::Invalid("vmem buffer is empty".into()));
        }
        let total = buffer.len();
        let mut processed = 0usize;
        let mut successful = 0usize;
        let mut last_status = -EIO;
        while processed < total {
            let chunk = (total - processed).min(PAGE_SIZE);
            {
                let target_pid = self.target_pid;
                let req = self.req();
                req.set_op_value(RequestOp::VmemWrite);
                req.tgid = target_pid;
                req.vmemrw_info.rw_addr = addr.wrapping_add(processed as u64);
                req.vmemrw_info.size = chunk as i32;
                req.set_status_value(0);
                req.vmemrw_info.user_buffer[..chunk]
                    .copy_from_slice(&buffer[processed..processed + chunk]);
            }
            self.commit(RequestOp::VmemWrite)?;
            let req = self.req();
            let status = req.status_value();
            last_status = status;
            if status > 0 {
                successful = successful.saturating_add((status as usize).min(chunk));
            }
            processed += chunk;
        }
        if successful == 0 {
            status_to_result(RequestOp::VmemWrite, last_status)
        } else if successful > i32::MAX as usize {
            Err(KernelError::errno(RequestOp::VmemWrite, EOVERFLOW))
        } else {
            Ok(successful)
        }
    }

    /// Convenience: read into a zeroed `Vec<u8>`; returns `(buffer, bytes_read)`.
    pub fn read_bytes_with_count(
        &mut self,
        addr: u64,
        len: usize,
    ) -> Result<(Vec<u8>, usize), KernelError> {
        if len == 0 {
            return Err(KernelError::Invalid("read length is zero".into()));
        }
        let mut buf = vec![0u8; len];
        let n = self.vmem_read(addr, &mut buf)?;
        Ok((buf, n))
    }

    /// Convenience: read `len` bytes (partial/zero-filled buffer on partial read).
    pub fn read_bytes(&mut self, addr: u64, len: usize) -> Result<Vec<u8>, KernelError> {
        self.read_bytes_with_count(addr, len).map(|(buf, _)| buf)
    }

    /// Mirror of `Driver::ReadString(address, max_length)`.
    pub fn read_string(&mut self, addr: u64, max_len: usize) -> Result<String, KernelError> {
        if addr == 0 || max_len == 0 {
            return Ok(String::new());
        }
        let mut buffer = vec![0u8; max_len + 1];
        let n = self.vmem_read(addr, &mut buffer[..max_len])?;
        if n > 0 {
            buffer[max_len] = 0;
            let end = buffer[..max_len + 1]
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(max_len);
            Ok(String::from_utf8_lossy(&buffer[..end]).into_owned())
        } else {
            Ok(String::new())
        }
    }

    /// Mirror of `Driver::HandleVirtualMemoryInfo()` + `GetMemoryInfoRef()`.
    pub fn memory_info(&mut self) -> Result<KernelMemoryInfo, KernelError> {
        {
            let target_pid = self.target_pid;
            let req = self.req();
            req.set_op_value(RequestOp::VmemInfo);
            req.tgid = target_pid;
            req.set_status_value(0);
        }
        self.commit(RequestOp::VmemInfo)?;
        let req = self.req();
        let status = req.status_value();
        if status < 0 {
            return Err(KernelError::errno(
                RequestOp::VmemInfo,
                status.checked_neg().unwrap_or(EFAULT),
            ));
        }
        Ok(parse_memory_info(&req.vmem_info))
    }

    /// Mirror of `Driver::GetScanRegions()`: merged anonymous regions + module segments.
    pub fn scan_regions(&mut self) -> Result<Vec<KernelRegion>, KernelError> {
        Ok(self.memory_info()?.scan_regions())
    }

    /// Mirror of `Driver::GetModuleAddress(moduleName, segmentIndex, isStart)`.
    pub fn module_address(
        &mut self,
        module_name: &str,
        segment_index: i16,
        is_start: bool,
    ) -> Result<Option<u64>, KernelError> {
        Ok(self
            .memory_info()?
            .module_address(module_name, segment_index, is_start))
    }

    // ------------------------------------------------------------------
    // Virtual touch
    // ------------------------------------------------------------------

    /// Mirror of `Driver::InitTouch(requested_slots)`.
    /// Slots <= 0 send no request and return current stored values (like driver.h);
    /// slots > 0 send `touch_init` and return kernel status plus ABS max values.
    pub fn init_touch(&mut self, requested_slots: i32) -> Result<TouchInitResult, KernelError> {
        if requested_slots <= 0 {
            let req = self.req();
            return Ok(TouchInitResult {
                status: 0,
                slots: requested_slots,
                position_x: req.vinput_info.position_x,
                position_y: req.vinput_info.position_y,
            });
        }
        {
            let req = self.req();
            req.set_op_value(RequestOp::TouchInit);
            req.set_status_value(0);
            req.vinput_info.request_virtual_slots = requested_slots;
        }
        self.commit(RequestOp::TouchInit)?;
        let req = self.req();
        Ok(TouchInitResult {
            status: req.status_value(),
            slots: requested_slots,
            position_x: req.vinput_info.position_x,
            position_y: req.vinput_info.position_y,
        })
    }

    fn touch_event(
        &mut self,
        op: RequestOp,
        slot: i32,
        x: i32,
        y: i32,
        screen_w: i32,
        screen_h: i32,
    ) -> Result<TouchOutcome, KernelError> {
        if !matches!(
            op,
            RequestOp::TouchDown | RequestOp::TouchMove | RequestOp::TouchUp
        ) {
            return Err(KernelError::Invalid("not a touch event op".into()));
        }
        let (pos_x, pos_y) = {
            let req = self.req();
            (req.vinput_info.position_x, req.vinput_info.position_y)
        };
        let rejected = || TouchOutcome {
            sent: false,
            slot,
            mapped_x: None,
            mapped_y: None,
        };
        if screen_w <= 0 || screen_h <= 0 || pos_x <= 0 || pos_y <= 0 {
            return Ok(rejected());
        }
        if x < 0 || y < 0 || x > screen_w || y > screen_h {
            return Ok(rejected());
        }
        let norm_x = f64::from(x) / f64::from(screen_w);
        let norm_y = f64::from(y) / f64::from(screen_h);
        let (mapped_x, mapped_y) = if screen_w > screen_h && pos_x < pos_y {
            (
                ((1.0 - norm_y) * f64::from(pos_x)) as i32,
                (norm_x * f64::from(pos_y)) as i32,
            )
        } else {
            (
                (norm_x * f64::from(pos_x)) as i32,
                (norm_y * f64::from(pos_y)) as i32,
            )
        };
        {
            let req = self.req();
            req.set_op_value(op);
            req.vinput_info.slot = slot;
            req.vinput_info.x = mapped_x;
            req.vinput_info.y = mapped_y;
        }
        self.commit(op)?;
        Ok(TouchOutcome {
            sent: true,
            slot,
            mapped_x: Some(mapped_x),
            mapped_y: Some(mapped_y),
        })
    }

    pub fn touch_down(
        &mut self,
        slot: i32,
        x: i32,
        y: i32,
        screen_w: i32,
        screen_h: i32,
    ) -> Result<TouchOutcome, KernelError> {
        self.touch_event(RequestOp::TouchDown, slot, x, y, screen_w, screen_h)
    }

    pub fn touch_move(
        &mut self,
        slot: i32,
        x: i32,
        y: i32,
        screen_w: i32,
        screen_h: i32,
    ) -> Result<TouchOutcome, KernelError> {
        self.touch_event(RequestOp::TouchMove, slot, x, y, screen_w, screen_h)
    }

    /// Mirror of `Driver::TouchUp(slot)`: sends dummy 1,1 with screen 1x1.
    pub fn touch_up(&mut self, slot: i32) -> Result<TouchOutcome, KernelError> {
        self.touch_event(RequestOp::TouchUp, slot, 1, 1, 1, 1)
    }

    // ------------------------------------------------------------------
    // Virtual gyro / GNSS
    // ------------------------------------------------------------------

    pub fn init_gyro(&mut self) -> Result<i32, KernelError> {
        {
            let req = self.req();
            req.set_op_value(RequestOp::GyroInit);
            req.set_status_value(0);
        }
        self.commit(RequestOp::GyroInit)?;
        Ok(self.req().status_value())
    }

    pub fn report_gyro(
        &mut self,
        x_mrad_s: i32,
        y_mrad_s: i32,
        z_mrad_s: i32,
    ) -> Result<i32, KernelError> {
        {
            let req = self.req();
            req.set_op_value(RequestOp::GyroReport);
            req.set_status_value(0);
            req.vgyro_info.gyro_x_mrad_s = x_mrad_s;
            req.vgyro_info.gyro_y_mrad_s = y_mrad_s;
            req.vgyro_info.gyro_z_mrad_s = z_mrad_s;
        }
        self.commit(RequestOp::GyroReport)?;
        Ok(self.req().status_value())
    }

    pub fn init_gnss(&mut self) -> Result<i32, KernelError> {
        {
            let req = self.req();
            req.set_op_value(RequestOp::GnssInit);
            req.set_status_value(0);
        }
        self.commit(RequestOp::GnssInit)?;
        Ok(self.req().status_value())
    }

    pub fn report_gnss(&mut self, latitude_e7: i32, longitude_e7: i32) -> Result<i32, KernelError> {
        {
            let req = self.req();
            req.set_op_value(RequestOp::GnssReport);
            req.set_status_value(0);
            req.vgnss_info.latitude_e7 = latitude_e7;
            req.vgnss_info.longitude_e7 = longitude_e7;
        }
        self.commit(RequestOp::GnssReport)?;
        Ok(self.req().status_value())
    }

    // ------------------------------------------------------------------
    // Breakpoints: hardware, PTE UXN, single-step
    // ------------------------------------------------------------------

    fn bp_set(&mut self, op: RequestOp, points: &[BreakPointSpec]) -> Result<i32, KernelError> {
        if !matches!(
            op,
            RequestOp::HwbpSet | RequestOp::PtebpSet | RequestOp::StepbpSet
        ) {
            return Err(KernelError::Invalid("not a breakpoint set op".into()));
        }
        {
            let target_pid = self.target_pid;
            let req = self.req();
            req.set_op_value(op);
            req.set_status_value(0);
            req.tgid = target_pid;
            req.bp_info.tgid = target_pid;
            let count = points.len().min(BP_CONFIG_MAX);
            for (i, spec) in points.iter().take(count).enumerate() {
                let point = &mut req.bp_info.points[i];
                point.hit_addr = spec.hit_addr;
                point.bt = spec.bt;
                point.bl = spec.bl;
                point.bs = spec.bs;
            }
        }
        self.commit(op)?;
        Ok(self.req().status_value())
    }

    fn bp_remove(&mut self, op: RequestOp) -> Result<i32, KernelError> {
        {
            let req = self.req();
            req.set_op_value(op);
            req.set_status_value(0);
        }
        self.commit(op)?;
        Ok(self.req().status_value())
    }

    pub fn set_hwbp(&mut self, points: &[BreakPointSpec]) -> Result<i32, KernelError> {
        self.bp_set(RequestOp::HwbpSet, points)
    }

    pub fn remove_hwbp(&mut self) -> Result<i32, KernelError> {
        self.bp_remove(RequestOp::HwbpRemove)
    }

    pub fn set_ptebp(&mut self, points: &[BreakPointSpec]) -> Result<i32, KernelError> {
        self.bp_set(RequestOp::PtebpSet, points)
    }

    pub fn remove_ptebp(&mut self) -> Result<i32, KernelError> {
        self.bp_remove(RequestOp::PtebpRemove)
    }

    pub fn set_stepbp(&mut self, points: &[BreakPointSpec]) -> Result<i32, KernelError> {
        self.bp_set(RequestOp::StepbpSet, points)
    }

    pub fn remove_stepbp(&mut self) -> Result<i32, KernelError> {
        self.bp_remove(RequestOp::StepbpRemove)
    }

    /// Snapshot of `req->bp_info` (breakpoint hit records filled by the kernel callback).
    pub fn breakpoint_snapshot(&mut self) -> BreakPointSnapshot {
        let req = self.req();
        BreakPointSnapshot::from_raw(&req.bp_info)
    }

    // ------------------------------------------------------------------
    // Syscall / CNTVCT monitors
    // ------------------------------------------------------------------

    fn monitor_op(
        &mut self,
        op: RequestOp,
        tgid: i32,
        invalid_status: i32,
    ) -> Result<MonitorResult, KernelError> {
        if tgid <= 0 {
            return Ok(MonitorResult {
                op,
                tgid,
                status: invalid_status,
                sent: false,
            });
        }
        {
            let req = self.req();
            req.set_op_value(op);
            req.tgid = tgid;
            req.set_status_value(0);
        }
        self.commit(op)?;
        Ok(MonitorResult {
            op,
            tgid,
            status: self.req().status_value(),
            sent: true,
        })
    }

    pub fn start_syscall_monitor(&mut self, tgid: i32) -> Result<MonitorResult, KernelError> {
        self.monitor_op(RequestOp::SyscallMonitorSet, tgid, -1)
    }

    pub fn stop_syscall_monitor(&mut self, tgid: i32) -> Result<MonitorResult, KernelError> {
        self.monitor_op(RequestOp::SyscallMonitorRemove, tgid, -1)
    }

    pub fn start_cntvct_monitor(&mut self, tgid: i32) -> Result<MonitorResult, KernelError> {
        self.monitor_op(RequestOp::CntvctMonitorSet, tgid, -EINVAL)
    }

    pub fn stop_cntvct_monitor(&mut self, tgid: i32) -> Result<MonitorResult, KernelError> {
        self.monitor_op(RequestOp::CntvctMonitorRemove, tgid, -EINVAL)
    }

    // ------------------------------------------------------------------
    // Env params (TLS tpidr_el0 + PACGA key)
    // ------------------------------------------------------------------

    /// Mirror of `Driver::HandleEnvGetParams(thread_name)`.
    /// Returns status -1 without sending when target pid is not set.
    pub fn get_env_params(&mut self, thread_name: &str) -> Result<EnvQueryResult, KernelError> {
        if self.target_pid <= 0 {
            return Ok(EnvQueryResult {
                status: -1,
                params: EnvParamsSnapshot::default(),
            });
        }
        {
            let target_pid = self.target_pid;
            let req = self.req();
            req.set_op_value(RequestOp::EnvGetParams);
            req.tgid = target_pid;
            req.set_status_value(0);
            req.env_info = EnvParamsRaw::default();
            let bytes = thread_name.as_bytes();
            let n = bytes.len().min(TLS_THREAD_NAME_LEN - 1);
            req.env_info.thread_name[..n].copy_from_slice(&bytes[..n]);
        }
        self.commit(RequestOp::EnvGetParams)?;
        let req = self.req();
        Ok(EnvQueryResult {
            status: req.status_value(),
            params: EnvParamsSnapshot::from_raw(&req.env_info),
        })
    }

    /// Snapshot of the last `req->env_info` without sending a request.
    pub fn env_params_snapshot(&mut self) -> EnvParamsSnapshot {
        let req = self.req();
        EnvParamsSnapshot::from_raw(&req.env_info)
    }
}

fn parse_memory_info(raw: &VirtualMemoryRaw) -> KernelMemoryInfo {
    let module_count = raw.module_count.clamp(0, MAX_MODULES as i32) as usize;
    let mut modules = Vec::with_capacity(module_count);
    for module in raw.modules.iter().take(module_count) {
        let seg_count = module.seg_count.clamp(0, MAX_SEGS_PER_MODULE as i32) as usize;
        let segments = module
            .segs
            .iter()
            .take(seg_count)
            .map(|seg| KernelSegment {
                index: seg.index,
                prot: seg.prot,
                start: seg.start,
                end: seg.end,
            })
            .collect();
        modules.push(KernelModule {
            name: c_string_from_bytes(&module.name),
            segments,
        });
    }
    let region_count = raw.region_count.clamp(0, MAX_SCAN_REGIONS as i32) as usize;
    let regions = raw
        .regions
        .iter()
        .take(region_count)
        .map(|r| KernelRegion {
            start: r.start,
            end: r.end,
        })
        .collect();
    KernelMemoryInfo { modules, regions }
}
