use dma_kernel::mock::MockEnv;
use dma_kernel::{
    BpRecordRaw, BreakPointSpec, KernelDriver, KernelError, KernelOptions, MockBackend, RequestOp,
    TouchOutcome, BP_BREAKPOINT_X, BP_OP_NONE, BP_OP_READ, BP_OP_WRITE, BP_SCOPE_ALL_THREADS,
    EFAULT, EINVAL, ESRCH,
};
use std::time::Duration;

fn options(touch_slots: i32) -> KernelOptions {
    KernelOptions {
        touch_slots,
        init_gyro: false,
        init_gnss: false,
        connect_timeout: Duration::from_millis(100),
        request_timeout: Some(Duration::from_secs(1)),
        target_pid: None,
    }
}

fn mock_driver(touch_slots: i32) -> KernelDriver<MockBackend> {
    let mock = MockBackend::new();
    KernelDriver::with_backend(mock, options(touch_slots)).expect("mock handshake")
}

#[test]
fn handshake_and_init_requests_hit_mock() {
    let mut opts = options(2);
    opts.init_gyro = true;
    opts.init_gnss = true;
    let mut driver = KernelDriver::with_backend(MockBackend::new(), opts).unwrap();
    assert_eq!(driver.target_pid(), 0);

    let reqs = driver.backend().requests.clone();
    assert_eq!(
        reqs,
        vec![
            RequestOp::TouchInit,
            RequestOp::GyroInit,
            RequestOp::GnssInit
        ]
    );

    let backend = driver.backend_mut();
    assert!(backend.touch_initialized);
    assert_eq!(backend.touch_abs, (1080, 2400));
    assert_eq!(backend.gyro_init_calls, vec![0]);
    assert_eq!(backend.gnss_init_calls, vec![0]);

    driver.null_io().unwrap();
    driver.kernel_exit().unwrap();
    assert!(driver.backend().kernel_exit_called);
    assert_eq!(
        *driver.backend().requests.last().unwrap(),
        RequestOp::KernelExit
    );
}

#[test]
fn touch_init_validation_and_mapping_match_driver_h() {
    let mut driver = mock_driver(0);
    // Slots <= 0 does not send touch_init (Driver::InitTouch early return).
    let res = driver.init_touch(0).unwrap();
    assert_eq!(res.status, 0);
    assert!(!driver.backend().requests.contains(&RequestOp::TouchInit));

    // Real kernel supports up to 9 virtual slots (physical_slots = 10 - requested > 0).
    let bad = driver.init_touch(10).unwrap();
    assert_eq!(bad.status, -EINVAL);
    assert!(driver.init_touch(2).unwrap().status == 0);
    let ok = driver.init_touch(2).unwrap();
    assert_eq!((ok.position_x, ok.position_y), (1080, 2400));

    // Portrait normal mapping: normX * POSITION_X, normY * POSITION_Y (truncated).
    let out = driver.touch_down(0, 540, 1200, 1080, 2400).unwrap();
    assert_eq!(
        out,
        TouchOutcome {
            sent: true,
            slot: 0,
            mapped_x: Some(540),
            mapped_y: Some(1200),
        }
    );

    // Landscape with POSITION_X < POSITION_Y swaps axes:
    // x=(1 - y/screenH)*POSITION_X, y=(x/screenW)*POSITION_Y.
    let out2 = driver.touch_down(1, 1200, 540, 2400, 1080).unwrap();
    assert_eq!(out2.mapped_x, Some(540));
    assert_eq!(out2.mapped_y, Some(1200));

    // Truncation (no rounding): 1/3 of 1000 -> 333.
    driver.backend_mut().touch_abs = (1000, 2000);
    let _ = driver.init_touch(2).unwrap();
    let out3 = driver.touch_move(1, 100, 100, 300, 300).unwrap();
    assert_eq!(out3.mapped_x, Some(333));
    assert_eq!(out3.mapped_y, Some(666));

    // Out-of-bounds and invalid geometry silently drop the event (sent=false).
    assert!(!driver.touch_down(0, -1, 0, 100, 100).unwrap().sent);
    assert!(!driver.touch_down(0, 101, 0, 100, 100).unwrap().sent);
    assert!(!driver.touch_down(0, 0, 0, 0, 100).unwrap().sent);
    assert!(!driver.touch_down(0, 0, 0, 100, 0).unwrap().sent);

    // TouchUp uses dummy (1,1,1,1) and still goes through validation/mapping.
    let up = driver.touch_up(1).unwrap();
    assert!(up.sent);
    assert_eq!(up.mapped_x, Some(1000));
    assert_eq!(up.mapped_y, Some(2000));

    let events = driver.backend().touch_events.clone();
    assert_eq!(events.len(), 4);
    assert_eq!(events.last().unwrap().op, RequestOp::TouchUp);
    assert_eq!(events.last().unwrap().slot, 1);
}

#[test]
fn gyro_and_gnss_reporting_forward_exact_values() {
    let mut driver = mock_driver(0);
    assert_eq!(driver.init_gyro().unwrap(), 0);
    assert_eq!(driver.report_gyro(1000, -2000, 3000).unwrap(), 0);
    assert_eq!(driver.init_gnss().unwrap(), 0);
    assert_eq!(driver.report_gnss(399_123_456, 1_161_234_567).unwrap(), 0);
    assert_eq!(driver.backend().gyro_events, vec![(1000, -2000, 3000)]);
    assert_eq!(
        driver.backend().gnss_events,
        vec![(399_123_456, 1_161_234_567)]
    );
}

#[test]
fn vmem_read_write_chunks_and_partial_fault_semantics() {
    let mut driver = mock_driver(0);
    driver.set_target_pid(4242);
    driver
        .backend_mut()
        .map_memory(0x10_0000, &vec![0u8; 0x3000]);

    // Multi-chunk write/read: 0x2500 bytes => 3 requests (0x1000, 0x1000, 0x500).
    let data: Vec<u8> = (0..0x2500).map(|i| (i % 251) as u8).collect();
    assert_eq!(driver.vmem_write(0x10_0800, &data).unwrap(), data.len());
    let writes = driver
        .backend()
        .requests
        .iter()
        .filter(|&&op| op == RequestOp::VmemWrite)
        .count();
    assert_eq!(writes, 3);
    assert_eq!(driver.backend().peek_memory(0x10_0800, data.len()), data);

    let mut out = vec![0u8; data.len()];
    assert_eq!(driver.vmem_read(0x10_0800, &mut out).unwrap(), data.len());
    assert_eq!(out, data);

    // Empty buffer is rejected before sending.
    let before = driver.backend().requests.len();
    assert!(matches!(
        driver.vmem_write(0x10_0000, &[]),
        Err(KernelError::Invalid(_))
    ));
    let mut empty = [];
    assert!(matches!(
        driver.vmem_read(0x10_0000, &mut empty),
        Err(KernelError::Invalid(_))
    ));
    assert_eq!(driver.backend().requests.len(), before);

    // Entirely faulting read returns lastStatus (-EFAULT) and zeroes >8-byte buffer.
    let mut fault = vec![0xAAu8; 16];
    let err = driver.vmem_read(0x20_0000, &mut fault).unwrap_err();
    assert!(matches!(err, KernelError::Errno { errno: 14, .. }));
    assert_eq!(fault, vec![0u8; 16]);

    // Short read (<=8) pre-copies caller bytes and preserves them on fault.
    let mut short = [1u8, 2, 3, 4];
    assert!(matches!(
        driver.vmem_read(0x20_0000, &mut short),
        Err(KernelError::Errno { errno: 14, .. })
    ));
    assert_eq!(short, [1, 2, 3, 4]);

    // Partial cross-page read: first page valid, second missing -> returns bytes read
    // from the first page, failed second page is zeroed.
    let mut partial = vec![0x55u8; 0x1200];
    let n = driver.vmem_read(0x10_2F00, &mut partial).unwrap();
    assert_eq!(n, 0x100);
    assert_eq!(
        driver.backend().requests.last().unwrap(),
        &RequestOp::VmemRead
    );
    assert_eq!(partial[0x101], 0);
}

#[test]
fn memory_info_regions_and_module_address_match_driver_h() {
    let mut driver = mock_driver(0);
    {
        let mock = driver.backend_mut();
        mock.modules = vec![
            (
                "/data/app/libfoo.so".into(),
                vec![
                    (0, 5, 0x7000_0000, 0x7000_1000),
                    (-1, 6, 0x7000_1000, 0x7000_2000),
                ],
            ),
            (
                "/system/lib/libbar.so".into(),
                vec![(0, 5, 0x7100_0000, 0x7100_1000)],
            ),
        ];
        mock.regions = vec![(0x7000_2000, 0x7000_3000), (0x6000_0000, 0x6000_1000)];
    }
    let info = driver.memory_info().unwrap();
    assert_eq!(info.modules.len(), 2);
    assert_eq!(info.modules[0].name, "/data/app/libfoo.so");
    assert_eq!(info.modules[0].segments.len(), 2);
    assert_eq!(info.modules[0].segments[1].index, -1);
    assert_eq!(info.regions.len(), 2);

    // Scan regions sorted and merged (adjacent 0x7000_0000..0x7000_3000).
    let regions = driver.scan_regions().unwrap();
    assert_eq!(regions.len(), 3);
    assert_eq!(
        (regions[0].start, regions[0].end),
        (0x6000_0000, 0x6000_1000)
    );
    assert_eq!(
        (regions[1].start, regions[1].end),
        (0x7000_0000, 0x7000_3000)
    );
    assert_eq!(
        (regions[2].start, regions[2].end),
        (0x7100_0000, 0x7100_1000)
    );

    // Module addressing: basename suffix at '/' boundary, segment index, start/end.
    assert_eq!(
        driver.module_address("libfoo.so", 0, true).unwrap(),
        Some(0x7000_0000)
    );
    assert_eq!(
        driver.module_address("libfoo.so", -1, false).unwrap(),
        Some(0x7000_2000)
    );
    assert_eq!(
        driver
            .module_address("/data/app/libfoo.so", 0, false)
            .unwrap(),
        Some(0x7000_1000)
    );
    assert_eq!(driver.module_address("foo.so", 0, true).unwrap(), None);
    assert_eq!(driver.module_address("libfoo.so", 99, true).unwrap(), None);
}

#[test]
fn breakpoints_forward_fields_and_return_kernel_status() {
    let mut driver = mock_driver(0);
    driver.set_target_pid(777);
    let points = vec![
        BreakPointSpec::new(0x7000_1234, BP_BREAKPOINT_X, 4, BP_SCOPE_ALL_THREADS),
        BreakPointSpec::read(0x7000_2000, 8, 0),
    ];
    assert_eq!(driver.set_hwbp(&points).unwrap(), 0);
    let calls = driver.backend().bp_set_calls.clone();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].0, RequestOp::HwbpSet);
    assert_eq!(calls[0].1[0].hit_addr, 0x7000_1234);
    assert_eq!(calls[0].1[0].bt, 4);
    assert_eq!(calls[0].1[0].bs, BP_SCOPE_ALL_THREADS);
    assert_eq!(calls[0].1[1].bl, 8);

    assert_eq!(driver.remove_hwbp().unwrap(), 0);
    assert_eq!(driver.set_ptebp(&points[..1]).unwrap(), 0);
    assert_eq!(driver.remove_ptebp().unwrap(), 0);
    assert_eq!(driver.set_stepbp(&points[..1]).unwrap(), 0);
    assert_eq!(driver.remove_stepbp().unwrap(), 0);
    assert_eq!(
        driver.backend().bp_remove_calls,
        vec![
            RequestOp::HwbpRemove,
            RequestOp::PtebpRemove,
            RequestOp::StepbpRemove
        ]
    );
    let snap = driver.breakpoint_snapshot();
    assert_eq!(snap.points.len(), 16);
    assert_eq!(snap.points[0].hit_addr, 0x7000_1234);
    assert_eq!(snap.points[0].bt, 4);
    assert_eq!(snap.points[1].hit_addr, 0x7000_2000);
}

#[test]
fn monitor_wrappers_keep_driver_validation_statuses() {
    let mut driver = mock_driver(0);
    let bad = driver.start_syscall_monitor(0).unwrap();
    assert!(!bad.sent);
    assert_eq!(bad.status, -1);
    let bad = driver.stop_syscall_monitor(-5).unwrap();
    assert!(!bad.sent);
    assert_eq!(bad.status, -1);
    let bad = driver.start_cntvct_monitor(0).unwrap();
    assert!(!bad.sent);
    assert_eq!(bad.status, -EINVAL);
    let bad = driver.stop_cntvct_monitor(-1).unwrap();
    assert!(!bad.sent);
    assert_eq!(bad.status, -EINVAL);

    assert_eq!(driver.start_syscall_monitor(123).unwrap().status, 0);
    assert_eq!(driver.stop_syscall_monitor(123).unwrap().status, 0);
    assert_eq!(driver.start_cntvct_monitor(123).unwrap().status, 0);
    assert_eq!(driver.stop_cntvct_monitor(123).unwrap().status, 0);
    let ops: Vec<_> = driver
        .backend()
        .requests
        .iter()
        .filter(|op| {
            matches!(
                op,
                RequestOp::SyscallMonitorSet
                    | RequestOp::SyscallMonitorRemove
                    | RequestOp::CntvctMonitorSet
                    | RequestOp::CntvctMonitorRemove
            )
        })
        .copied()
        .collect();
    assert_eq!(
        ops,
        vec![
            RequestOp::SyscallMonitorSet,
            RequestOp::SyscallMonitorRemove,
            RequestOp::CntvctMonitorSet,
            RequestOp::CntvctMonitorRemove
        ]
    );
    assert_eq!(
        driver.backend().monitor_calls[0],
        (RequestOp::SyscallMonitorSet, 123)
    );
}

#[test]
fn env_params_query_and_invalid_pid_status() {
    let mut driver = mock_driver(0);
    let no_pid = driver.get_env_params("main").unwrap();
    assert_eq!(no_pid.status, -1);
    assert_eq!(driver.backend().env_queries.len(), 0);

    driver.backend_mut().env_threads.insert(
        "RenderThread".into(),
        MockEnv {
            tpidr_el0: 0x1111_2222,
            pacga_lo: 0xAAAA,
            pacga_hi: 0xBBBB,
            tls_status: 0,
            pacga_status: 0,
        },
    );
    driver.set_target_pid(555);
    let res = driver.get_env_params("RenderThread").unwrap();
    assert_eq!(res.status, 0);
    assert_eq!(res.params.thread_name, "RenderThread");
    assert_eq!(res.params.tpidr_el0, 0x1111_2222);
    assert_eq!(res.params.pacga_lo, 0xAAAA);
    assert_eq!(res.params.pacga_hi, 0xBBBB);
    assert_eq!(res.params.tls_status, 0);
    assert_eq!(res.params.pacga_status, 0);
    assert_eq!(
        driver.backend().env_queries,
        vec!["RenderThread".to_string()]
    );

    let missing = driver.get_env_params("nope").unwrap();
    assert_eq!(missing.status, -ESRCH);
    assert_eq!(missing.params.tls_status, -ESRCH);
}

#[test]
fn read_string_and_status_to_result_behavior() {
    let mut driver = mock_driver(0);
    driver
        .backend_mut()
        .map_memory(0x3000, b"hello-kernel\0tail");
    assert_eq!(driver.read_string(0x3000, 32).unwrap(), "hello-kernel");
    assert_eq!(driver.read_string(0, 32).unwrap(), "");
    assert_eq!(driver.read_string(0x3000, 0).unwrap(), "");

    // Missing page -> kernel status -EFAULT => Errno(EFAULT).
    let err = driver.read_string(0x9000_0000, 8).unwrap_err();
    assert!(matches!(err, KernelError::Errno { errno, .. } if errno == EFAULT));
}

#[test]
fn bp_record_mask_helpers_and_snapshot_parse_records() {
    // Drive the raw record parser used for kernel hit records.
    let mut rec = BpRecordRaw::default();
    rec.set_mask(0, BP_OP_READ);
    rec.set_mask(1, BP_OP_WRITE);
    assert_eq!(rec.get_mask(0), BP_OP_READ);
    assert_eq!(rec.get_mask(1), BP_OP_WRITE);
    assert_eq!(rec.get_mask(70), BP_OP_NONE);
}
