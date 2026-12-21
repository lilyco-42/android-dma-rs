# 底层 Rust 生态候选（实时核验）

- 生成日期：2026-12-22；来源：crates.io API 精确 crate 端点；共 123 项。
- “存在”不等于适合 Android；维护日期是 registry 更新时间，不代替源码审计。
- 当前工程只采用 **dma-buf 0.5.0**、**dma-heap 0.4.1 + 上游 Android 修复**。
- UNKNOWN 表示 registry 未声明 SPDX（部分使用 license-file），不是断言无许可证。

| # | crate | 层级 | Android 适用性 | stable | license | 更新 | 下载 | 来源 |
|---:|---|---|---|---|---|---|---:|---|
| 1 | [aarch64-cpu](https://crates.io/crates/aarch64-cpu) | AArch64 / 页表 / MMIO | 内核/裸机；非普通 App | 12.0.0 | UNKNOWN | 2026-11-14 | 1214175 | [source](https://github.com/rust-embedded/aarch64-cpu) |
| 2 | [aarch64-paging](https://crates.io/crates/aarch64-paging) | AArch64 / 页表 / MMIO | 内核/裸机；非普通 App | 0.12.3 | UNKNOWN | 2026-10-22 | 253166 | [source](https://github.com/google/aarch64-paging) |
| 3 | [addr2line](https://crates.io/crates/addr2line) | 二进制与调试 | 开发/诊断工具 | 0.27.1 | UNKNOWN | 2026-08-01 | 639011492 | [source](https://github.com/gimli-rs/addr2line) |
| 4 | [aligned](https://crates.io/crates/aligned) | 基础类型 / 分配器 | 间接依赖或按需评估 | 0.4.3 | UNKNOWN | 2025-12-15 | 62849993 | [source](https://github.com/rust-embedded-community/aligned) |
| 5 | [aligned-vec](https://crates.io/crates/aligned-vec) | 基础类型 / 分配器 | 间接依赖或按需评估 | 0.6.4 | UNKNOWN | 2025-03-15 | 124105360 | [source](https://github.com/sarah-ek/aligned-vec/) |
| 6 | [android_logger](https://crates.io/crates/android_logger) | Android ABI | Android 用户态直接候选 | 0.15.1 | UNKNOWN | 2025-06-29 | 32550889 | [source](https://github.com/rust-mobile/android_logger-rs) |
| 7 | [android_system_properties](https://crates.io/crates/android_system_properties) | Android ABI | Android 用户态直接候选 | 0.1.7 | UNKNOWN | 2026-12-02 | 436952620 | [source](https://github.com/nical/android_system_properties) |
| 8 | [android_trace](https://crates.io/crates/android_trace) | Android ABI | 间接依赖或按需评估 | 0.1.1 | UNKNOWN | 2024-06-14 | 391766 | [source](https://github.com/linebender/android_trace) |
| 9 | [arc-swap](https://crates.io/crates/arc-swap) | 底层生态补充 | 间接依赖或按需评估 | 1.9.5 | UNKNOWN | 2026-11-09 | 485540320 | [source](https://github.com/vorner/arc-swap) |
| 10 | [arm-sysregs](https://crates.io/crates/arm-sysregs) | AArch64 / 页表 / MMIO | 内核/裸机；非普通 App | 0.6.1 | UNKNOWN | 2026-12-15 | 292318 | [source](https://git.trustedfirmware.org/arm-firmware-crates/arm-sysregs.git) |
| 11 | [atomic](https://crates.io/crates/atomic) | 基础类型 / 分配器 | 间接依赖或按需评估 | 0.6.1 | UNKNOWN | 2025-06-20 | 151809117 | [source](https://github.com/Amanieu/atomic-rs) |
| 12 | [aya](https://crates.io/crates/aya) | eBPF | 依赖内核 eBPF 与权限 | 0.16.0 | UNKNOWN | 2026-10-28 | 6834071 | [source](https://github.com/aya-rs/aya) |
| 13 | [aya-ebpf](https://crates.io/crates/aya-ebpf) | eBPF | 依赖内核 eBPF 与权限 | 0.3.0 | UNKNOWN | 2026-10-31 | 2070684 | [source](https://github.com/aya-rs/aya) |
| 14 | [aya-log](https://crates.io/crates/aya-log) | eBPF | 依赖内核 eBPF 与权限 | 0.4.0 | UNKNOWN | 2026-11-01 | 1529967 | [source](https://github.com/aya-rs/aya) |
| 15 | [aya-obj](https://crates.io/crates/aya-obj) | eBPF | 依赖内核 eBPF 与权限 | 0.6.0 | UNKNOWN | 2026-10-27 | 6783311 | [source](https://github.com/aya-rs/aya) |
| 16 | [backtrace](https://crates.io/crates/backtrace) | 二进制与调试 | 开发/诊断工具 | 0.3.77 | UNKNOWN | 2026-10-27 | 596735018 | [source](https://github.com/rust-lang/backtrace-rs) |
| 17 | [bad64](https://crates.io/crates/bad64) | 二进制与调试 | 开发/诊断工具 | 0.13.0 | UNKNOWN | 2026-09-30 | 61297 | [source](https://github.com/yrp604/bad64) |
| 18 | [bitfield](https://crates.io/crates/bitfield) | 基础类型 / 分配器 | 间接依赖或按需评估 | 0.21.0 | UNKNOWN | 2026-11-24 | 43858601 | [source](https://github.com/dzamlo/rust-bitfield) |
| 19 | [bitfield-struct](https://crates.io/crates/bitfield-struct) | 基础类型 / 分配器 | 间接依赖或按需评估 | 0.13.0 | UNKNOWN | 2026-04-04 | 28904984 | [source](https://github.com/wrenger/bitfield-struct-rs.git) |
| 20 | [bitflags](https://crates.io/crates/bitflags) | 基础类型 / 分配器 | 间接依赖或按需评估 | 2.13.2 | UNKNOWN | 2026-09-10 | 2623130740 | [source](https://github.com/bitflags/bitflags) |
| 21 | [bitmap-allocator](https://crates.io/crates/bitmap-allocator) | 基础类型 / 分配器 | 间接依赖或按需评估 | 0.4.6 | UNKNOWN | 2026-06-03 | 184746 | [source](https://github.com/rcore-os/bitmap-allocator) |
| 22 | [buddy_system_allocator](https://crates.io/crates/buddy_system_allocator) | 基础类型 / 分配器 | 间接依赖或按需评估 | 0.13.0 | UNKNOWN | 2026-03-30 | 4359941 | [source](https://github.com/rcore-os/buddy_system_allocator) |
| 23 | [bytemuck](https://crates.io/crates/bytemuck) | 基础类型 / 分配器 | 间接依赖或按需评估 | 1.25.2 | UNKNOWN | 2026-07-19 | 569084084 | [source](https://github.com/Lokathor/bytemuck) |
| 24 | [caps](https://crates.io/crates/caps) | 底层生态补充 | 间接依赖或按需评估 | 0.5.6 | UNKNOWN | 2025-10-17 | 32101031 | [source](https://github.com/lucab/caps-rs) |
| 25 | [capstone](https://crates.io/crates/capstone) | 二进制与调试 | 开发/诊断工具 | 0.14.0 | UNKNOWN | 2026-01-04 | 7281929 | [source](https://github.com/capstone-rust/capstone-rs) |
| 26 | [cortex-a](https://crates.io/crates/cortex-a) | AArch64 / 页表 / MMIO | 内核/裸机；非普通 App | 8.1.1 | UNKNOWN | 2022-11-06 | 435668 | [source](https://github.com/rust-embedded/cortex-a) |
| 27 | [cortex-m](https://crates.io/crates/cortex-m) | AArch64 / 页表 / MMIO | 内核/裸机；非普通 App | 0.7.10 | UNKNOWN | 2026-10-22 | 15797775 | [source](https://github.com/rust-embedded/cortex-m) |
| 28 | [crossbeam-epoch](https://crates.io/crates/crossbeam-epoch) | 底层生态补充 | 间接依赖或按需评估 | 0.9.21 | UNKNOWN | 2026-09-05 | 942343522 | [source](https://github.com/crossbeam-rs/crossbeam) |
| 29 | [dma-api](https://crates.io/crates/dma-api) | DMA-BUF / DMA-HEAP | 间接依赖或按需评估 | 0.10.2 | UNKNOWN | 2026-09-09 | 134847 | [source](https://github.com/rcore-os/tgoskits) |
| 30 | [dma-buf](https://crates.io/crates/dma-buf) | DMA-BUF / DMA-HEAP | Android 用户态直接候选 | 0.5.0 | UNKNOWN | 2025-05-26 | 19578 | [source](https://github.com/mripard/dma-buf/) |
| 31 | [dma-heap](https://crates.io/crates/dma-heap) | DMA-BUF / DMA-HEAP | Android 用户态直接候选 | 0.4.1 | UNKNOWN | 2025-05-26 | 331577 | [source](https://github.com/mripard/dma-heap/) |
| 32 | [dmabuf-allocator](https://crates.io/crates/dmabuf-allocator) | DMA-BUF / DMA-HEAP | DRM/udmabuf；Android 需设备核验 | 0.1.0 | UNKNOWN | 2026-11-25 | 562 | [source](https://github.com/mahkoh/dmabuf-allocator) |
| 33 | [dynasm](https://crates.io/crates/dynasm) | 二进制与调试 | 开发/诊断工具 | 5.1.0 | UNKNOWN | 2026-07-22 | 10346777 | [source](https://github.com/CensoredUsername/dynasm-rs) |
| 34 | [dynasmrt](https://crates.io/crates/dynasmrt) | 二进制与调试 | 开发/诊断工具 | 5.1.0 | UNKNOWN | 2026-07-22 | 10325794 | [source](https://github.com/CensoredUsername/dynasm-rs) |
| 35 | [elf](https://crates.io/crates/elf) | 二进制与调试 | 开发/诊断工具 | 0.8.0 | UNKNOWN | 2025-05-14 | 16165265 | [source](https://github.com/cole14/rust-elf/) |
| 36 | [elf-utilities](https://crates.io/crates/elf-utilities) | 二进制与调试 | 开发/诊断工具 | 0.2.20 | UNKNOWN | 2021-09-13 | 158639 | [source](https://github.com/Drumato/elf-utilities) |
| 37 | [elf_rs](https://crates.io/crates/elf_rs) | 二进制与调试 | 开发/诊断工具 | 0.3.1 | UNKNOWN | 2023-10-13 | 319144 | [source](https://github.com/vincenthouyi/elf_rs) |
| 38 | [embedded-dma](https://crates.io/crates/embedded-dma) | DMA-BUF / DMA-HEAP | 间接依赖或按需评估 | 0.2.0 | UNKNOWN | 2022-02-02 | 4935715 | [source](https://github.com/rust-embedded/embedded-dma) |
| 39 | [field-offset](https://crates.io/crates/field-offset) | 基础类型 / 分配器 | 间接依赖或按需评估 | 0.3.7 | UNKNOWN | 2026-12-17 | 65492982 | [source](https://github.com/Diggsey/rust-field-offset) |
| 40 | [framehop](https://crates.io/crates/framehop) | 二进制与调试 | 开发/诊断工具 | 0.17.3 | UNKNOWN | 2026-12-11 | 4805814 | [source](https://github.com/mstange/framehop/) |
| 41 | [gimli](https://crates.io/crates/gimli) | 二进制与调试 | 开发/诊断工具 | 0.34.1 | UNKNOWN | 2026-12-11 | 708480826 | [source](https://github.com/gimli-rs/gimli) |
| 42 | [goblin](https://crates.io/crates/goblin) | 二进制与调试 | 开发/诊断工具 | 0.10.7 | UNKNOWN | 2026-05-28 | 101615029 | [source](https://github.com/m4b/goblin) |
| 43 | [iced-x86](https://crates.io/crates/iced-x86) | 二进制与调试 | 开发/诊断工具 | 1.22.0 | UNKNOWN | 2026-10-31 | 6518412 | [source](https://github.com/icedland/iced) |
| 44 | [io-uring](https://crates.io/crates/io-uring) | 底层生态补充 | 间接依赖或按需评估 | 0.7.17 | UNKNOWN | 2026-11-30 | 82565693 | [source](https://github.com/tokio-rs/io-uring) |
| 45 | [io_uring_sys](https://crates.io/crates/io_uring_sys) | 底层生态补充 | 间接依赖或按需评估 | 0.1.0 | UNKNOWN | 2023-09-14 | 1606 | [source](https://github.com/zzwxh/io_uring_sys) |
| 46 | [jni](https://crates.io/crates/jni) | Android ABI | Android 用户态直接候选 | 0.22.5 | UNKNOWN | 2026-12-15 | 302381978 | [source](https://github.com/jni-rs/jni-rs) |
| 47 | [jni-sys](https://crates.io/crates/jni-sys) | Android ABI | Android 用户态直接候选 | 0.4.1 | UNKNOWN | 2026-03-22 | 320650591 | [source](https://github.com/jni-rs/jni-sys) |
| 48 | [jni_fn](https://crates.io/crates/jni_fn) | Android ABI | 间接依赖或按需评估 | 0.1.2 | UNKNOWN | 2023-08-14 | 442948 | [source](https://gitlab.com/antonok/jni_fn) |
| 49 | [jnix](https://crates.io/crates/jnix) | Android ABI | 间接依赖或按需评估 | 0.5.3 | UNKNOWN | 2025-04-02 | 296831 | [source](https://github.com/mullvad/jnix) |
| 50 | [keystone-engine](https://crates.io/crates/keystone-engine) | 二进制与调试 | 开发/诊断工具 | 0.1.0 | UNKNOWN | 2022-11-14 | 31267 | [source](https://github.com/impalabs/keystone-bindings) |
| 51 | [kvm-bindings](https://crates.io/crates/kvm-bindings) | VFIO / IOMMU / UIO | 依赖内核设备节点与策略 | 0.14.2 | UNKNOWN | 2026-10-08 | 6982371 | [source](https://github.com/rust-vmm/rust-vmm) |
| 52 | [kvm-ioctls](https://crates.io/crates/kvm-ioctls) | VFIO / IOMMU / UIO | 依赖内核设备节点与策略 | 0.25.1 | UNKNOWN | 2026-10-08 | 7790094 | [source](https://github.com/rust-vmm/rust-vmm) |
| 53 | [landlock](https://crates.io/crates/landlock) | 基础类型 / 分配器 | 间接依赖或按需评估 | 0.4.8 | UNKNOWN | 2026-11-20 | 26176551 | [source](https://github.com/landlock-lsm/rust-landlock) |
| 54 | [libbpf-rs](https://crates.io/crates/libbpf-rs) | eBPF | 依赖内核 eBPF 与权限 | 0.28.0 | UNKNOWN | 2026-12-14 | 10059566 | [source](https://github.com/libbpf/libbpf-rs) |
| 55 | [libbpf-sys](https://crates.io/crates/libbpf-sys) | eBPF | 依赖内核 eBPF 与权限 | 2.0.0+v1.8.0 | UNKNOWN | 2026-11-20 | 11061548 | [source](https://github.com/libbpf/libbpf-sys) |
| 56 | [libc](https://crates.io/crates/libc) | 内存与系统调用 | Android 用户态直接候选 | 0.2.192 | UNKNOWN | 2026-12-20 | 2276772027 | [source](https://github.com/rust-lang/libc) |
| 57 | [libunwind](https://crates.io/crates/libunwind) | 二进制与调试 | 开发/诊断工具 | 1.3.3 | UNKNOWN | 2023-10-13 | 2658361 | [source](https://github.com/bluefish43/libunwind-sys) |
| 58 | [linked_list_allocator](https://crates.io/crates/linked_list_allocator) | 基础类型 / 分配器 | 间接依赖或按需评估 | 0.10.6 | UNKNOWN | 2026-04-14 | 8160647 | [source](https://github.com/phil-opp/linked-list-allocator) |
| 59 | [linux-raw-sys](https://crates.io/crates/linux-raw-sys) | 内存与系统调用 | Android 用户态直接候选 | 0.12.1 | UNKNOWN | 2025-12-23 | 1537611044 | [source](https://github.com/sunfishcode/linux-raw-sys) |
| 60 | [lock_api](https://crates.io/crates/lock_api) | 基础类型 / 分配器 | 间接依赖或按需评估 | 0.5.0 | UNKNOWN | 2026-10-21 | 1368190751 | [source](https://github.com/Amanieu/parking_lot) |
| 61 | [memflow](https://crates.io/crates/memflow) | 二进制与调试 | 开发/诊断工具 | 0.2.4 | UNKNOWN | 2025-11-04 | 94596 | [source](https://github.com/memflow/memflow) |
| 62 | [memmap2](https://crates.io/crates/memmap2) | 内存与系统调用 | Android 用户态直接候选 | 0.9.12 | UNKNOWN | 2026-10-21 | 502983870 | [source](https://github.com/RazrFalcon/memmap2-rs) |
| 63 | [memoffset](https://crates.io/crates/memoffset) | 基础类型 / 分配器 | 间接依赖或按需评估 | 0.9.1 | UNKNOWN | 2024-03-26 | 933946712 | [source](https://github.com/Gilnaa/memoffset) |
| 64 | [mmap-fixed-fixed](https://crates.io/crates/mmap-fixed-fixed) | 内存与系统调用 | 间接依赖或按需评估 | 0.2.0 | UNKNOWN | 2025-04-20 | 392240 | [source](https://github.com/khang06/rust-mmap-fixed-fixed) |
| 65 | [mmap-guard](https://crates.io/crates/mmap-guard) | 内存与系统调用 | 间接依赖或按需评估 | 0.2.2 | UNKNOWN | 2026-07-05 | 798896 | [source](https://github.com/EvilBit-Labs/mmap-guard) |
| 66 | [mmap-rs](https://crates.io/crates/mmap-rs) | 内存与系统调用 | 间接依赖或按需评估 | 0.7.0 | UNKNOWN | 2025-09-25 | 2700008 | [source](https://github.com/StephanvanSchaik/mmap-rs) |
| 67 | [mmap-sync](https://crates.io/crates/mmap-sync) | 内存与系统调用 | 间接依赖或按需评估 | 2.0.4 | UNKNOWN | 2026-04-09 | 2365031 | [source](https://github.com/cloudflare/mmap-sync) |
| 68 | [mmarinus](https://crates.io/crates/mmarinus) | 内存与系统调用 | 间接依赖或按需评估 | 0.4.0 | UNKNOWN | 2022-04-27 | 274067 | [source](https://github.com/enarx/mmarinus) |
| 69 | [modular-bitfield](https://crates.io/crates/modular-bitfield) | 基础类型 / 分配器 | 间接依赖或按需评估 | 0.13.1 | UNKNOWN | 2025-12-06 | 15487308 | [source](https://github.com/modular-bitfield/modular-bitfield) |
| 70 | [ndk](https://crates.io/crates/ndk) | Android ABI | Android 用户态直接候选 | 0.9.0 | UNKNOWN | 2024-04-26 | 86510891 | [source](https://github.com/rust-mobile/ndk) |
| 71 | [ndk-sys](https://crates.io/crates/ndk-sys) | Android ABI | Android 用户态直接候选 | 0.6.0+11769913 | UNKNOWN | 2024-04-26 | 99933702 | [source](https://github.com/rust-mobile/ndk) |
| 72 | [nix](https://crates.io/crates/nix) | 内存与系统调用 | Android 用户态直接候选 | 0.32.0 | UNKNOWN | 2026-11-17 | 1132300414 | [source](https://github.com/nix-rust/nix) |
| 73 | [object](https://crates.io/crates/object) | 二进制与调试 | 开发/诊断工具 | 0.41.1 | UNKNOWN | 2026-12-08 | 810932202 | [source](https://github.com/gimli-rs/object) |
| 74 | [page-table](https://crates.io/crates/page-table) | AArch64 / 页表 / MMIO | 内核/裸机；非普通 App | 0.0.6 | UNKNOWN | 2022-09-06 | 176152 | [source](https://github.com/YdrMaster/page-table.git) |
| 75 | [page_size](https://crates.io/crates/page_size) | 内存与系统调用 | Android 用户态直接候选 | 0.6.0 | UNKNOWN | 2023-08-03 | 105309184 | [source](https://github.com/Elzair/page_size_rs) |
| 76 | [plain](https://crates.io/crates/plain) | 基础类型 / 分配器 | 间接依赖或按需评估 | 0.2.3 | UNKNOWN | 2017-11-24 | 157485951 | [source](https://github.com/randomites/plain) |
| 77 | [portable-atomic](https://crates.io/crates/portable-atomic) | 基础类型 / 分配器 | 间接依赖或按需评估 | 1.15.0 | UNKNOWN | 2026-08-09 | 707953820 | [source](https://github.com/taiki-e/portable-atomic) |
| 78 | [process-memory](https://crates.io/crates/process-memory) | 内存与系统调用 | 间接依赖或按需评估 | 0.5.0 | UNKNOWN | 2022-10-09 | 54898 | [source](https://github.com/Tommoa/rs-process-memory) |
| 79 | [process-reader](https://crates.io/crates/process-reader) | 内存与系统调用 | 间接依赖或按需评估 | 0.1.0 | UNKNOWN | 2026-07-20 | 388628 | [source](https://github.com/rust-minidump/minidump-writer) |
| 80 | [procfs](https://crates.io/crates/procfs) | 内存与系统调用 | Android 用户态直接候选 | 0.18.0 | UNKNOWN | 2025-08-30 | 111538981 | [source](https://github.com/eminence/procfs) |
| 81 | [procfs-core](https://crates.io/crates/procfs-core) | 内存与系统调用 | 间接依赖或按需评估 | 0.18.0 | UNKNOWN | 2025-08-30 | 96004351 | [source](https://github.com/eminence/procfs) |
| 82 | [ptr_meta](https://crates.io/crates/ptr_meta) | 基础类型 / 分配器 | 间接依赖或按需评估 | 0.3.2 | UNKNOWN | 2026-08-05 | 211852672 | [source](https://github.com/rkyv/ptr_meta) |
| 83 | [range-alloc](https://crates.io/crates/range-alloc) | 基础类型 / 分配器 | 间接依赖或按需评估 | 0.1.5 | UNKNOWN | 2026-02-27 | 32621245 | [source](https://github.com/gfx-rs/range-alloc) |
| 84 | [raw-cpuid](https://crates.io/crates/raw-cpuid) | AArch64 / 页表 / MMIO | 内核/裸机；非普通 App | 11.6.0 | UNKNOWN | 2025-09-05 | 236739732 | [source](https://github.com/gz/rust-cpuid) |
| 85 | [rbpf](https://crates.io/crates/rbpf) | eBPF | 依赖内核 eBPF 与权限 | 0.4.3 | UNKNOWN | 2026-11-20 | 307717 | [source](https://github.com/qmonnet/rbpf) |
| 86 | [read-process-memory](https://crates.io/crates/read-process-memory) | 内存与系统调用 | 间接依赖或按需评估 | 0.3.0 | UNKNOWN | 2026-10-19 | 2183480 | [source](https://github.com/rbspy/read-process-memory) |
| 87 | [redbpf](https://crates.io/crates/redbpf) | eBPF | 依赖内核 eBPF 与权限 | 2.3.0 | UNKNOWN | 2022-01-09 | 101269 | [source](https://github.com/foniod/redbpf) |
| 88 | [region](https://crates.io/crates/region) | 内存与系统调用 | 间接依赖或按需评估 | 4.0.2 | UNKNOWN | 2026-11-19 | 23928867 | [source](https://github.com/darfink/region-rs) |
| 89 | [remoteprocess](https://crates.io/crates/remoteprocess) | 内存与系统调用 | 间接依赖或按需评估 | 0.5.5 | UNKNOWN | 2026-10-23 | 1411319 | [source](https://github.com/benfred/remoteprocess) |
| 90 | [riscv](https://crates.io/crates/riscv) | AArch64 / 页表 / MMIO | 内核/裸机；非普通 App | 0.16.1 | UNKNOWN | 2026-05-28 | 12666023 | [source](https://github.com/rust-embedded/riscv) |
| 91 | [rlsf](https://crates.io/crates/rlsf) | 底层生态补充 | 间接依赖或按需评估 | 0.2.3 | UNKNOWN | 2026-07-27 | 2823298 | [source](https://github.com/yvt/rlsf) |
| 92 | [rustix](https://crates.io/crates/rustix) | 内存与系统调用 | Android 用户态直接候选 | 1.1.6 | UNKNOWN | 2026-10-27 | 1631726883 | [source](https://github.com/bytecodealliance/rustix) |
| 93 | [rustix-linux-procfs](https://crates.io/crates/rustix-linux-procfs) | 内存与系统调用 | 间接依赖或按需评估 | 0.1.1 | UNKNOWN | 2025-04-21 | 39709357 | [source](https://github.com/sunfishcode/rustix-linux-procfs) |
| 94 | [safe-mmio](https://crates.io/crates/safe-mmio) | AArch64 / 页表 / MMIO | 内核/裸机；非普通 App | 0.4.2 | UNKNOWN | 2026-12-10 | 709180 | [source](https://github.com/google/safe-mmio) |
| 95 | [safe-transmute](https://crates.io/crates/safe-transmute) | 基础类型 / 分配器 | 间接依赖或按需评估 | 0.11.3 | UNKNOWN | 2024-05-21 | 7311817 | [source](https://github.com/nabijaczleweli/safe-transmute-rs) |
| 96 | [scopeguard](https://crates.io/crates/scopeguard) | 基础类型 / 分配器 | 间接依赖或按需评估 | 1.2.0 | UNKNOWN | 2023-07-17 | 1314027876 | [source](https://github.com/bluss/scopeguard) |
| 97 | [seccomp](https://crates.io/crates/seccomp) | 底层生态补充 | 间接依赖或按需评估 | 0.1.2 | UNKNOWN | 2020-10-15 | 249679 | [source](https://github.com/polachok/seccomp) |
| 98 | [seccomp-sys](https://crates.io/crates/seccomp-sys) | 底层生态补充 | 间接依赖或按需评估 | 0.1.3 | UNKNOWN | 2019-09-22 | 492985 | [source](https://github.com/polachok/seccomp-sys) |
| 99 | [seccompiler](https://crates.io/crates/seccompiler) | 底层生态补充 | 间接依赖或按需评估 | 0.5.0 | UNKNOWN | 2025-03-07 | 41777013 | [source](https://github.com/rust-vmm/seccompiler) |
| 100 | [seize](https://crates.io/crates/seize) | 基础类型 / 分配器 | 间接依赖或按需评估 | 0.5.1 | UNKNOWN | 2025-09-13 | 28271371 | [source](https://github.com/ibraheemdev/seize) |
| 101 | [smccc](https://crates.io/crates/smccc) | AArch64 / 页表 / MMIO | 内核/裸机；非普通 App | 0.2.3 | UNKNOWN | 2026-05-28 | 184665 | [source](https://github.com/google/smccc) |
| 102 | [spin](https://crates.io/crates/spin) | 基础类型 / 分配器 | 间接依赖或按需评估 | 0.12.3 | UNKNOWN | 2026-08-17 | 935108104 | [source](https://codeberg.org/zesterer/spin) |
| 103 | [sptr](https://crates.io/crates/sptr) | 基础类型 / 分配器 | 间接依赖或按需评估 | 0.3.2 | UNKNOWN | 2022-06-27 | 20622117 | [source](https://github.com/Gankra/sptr) |
| 104 | [symbolic](https://crates.io/crates/symbolic) | 二进制与调试 | 开发/诊断工具 | 13.9.0 | UNKNOWN | 2026-12-18 | 2542531 | [source](https://github.com/getsentry/symbolic) |
| 105 | [sysinfo](https://crates.io/crates/sysinfo) | 内存与系统调用 | 间接依赖或按需评估 | 0.40.5 | UNKNOWN | 2026-11-30 | 279976963 | [source](https://github.com/GuillaumeGomez/sysinfo) |
| 106 | [talc](https://crates.io/crates/talc) | 底层生态补充 | 间接依赖或按需评估 | 5.2.0 | UNKNOWN | 2026-12-02 | 3102263 | [source](https://github.com/SFBdragon/talc) |
| 107 | [tock-registers](https://crates.io/crates/tock-registers) | AArch64 / 页表 / MMIO | 内核/裸机；非普通 App | 0.12.0 | UNKNOWN | 2026-11-04 | 2570406 | [source](https://github.com/tock/tock-registers) |
| 108 | [uio](https://crates.io/crates/uio) | VFIO / IOMMU / UIO | 依赖内核设备节点与策略 | 0.6.0 | UNKNOWN | 2026-06-06 | 563010 | [source](https://github.com/gz/rust-uio) |
| 109 | [unicorn-engine](https://crates.io/crates/unicorn-engine) | 二进制与调试 | 开发/诊断工具 | 2.1.5 | UNKNOWN | 2025-09-09 | 294375 | [source](https://github.com/unicorn-engine/unicorn) |
| 110 | [unwind](https://crates.io/crates/unwind) | 二进制与调试 | 开发/诊断工具 | 0.4.2 | UNKNOWN | 2023-12-22 | 813775 | [source](https://github.com/sfackler/rstack) |
| 111 | [userfaultfd](https://crates.io/crates/userfaultfd) | VFIO / IOMMU / UIO | 依赖内核设备节点与策略 | 0.9.0 | UNKNOWN | 2025-08-18 | 3985176 | [source](https://github.com/bytecodealliance/userfaultfd-rs) |
| 112 | [vcell](https://crates.io/crates/vcell) | AArch64 / 页表 / MMIO | 内核/裸机；非普通 App | 0.1.3 | UNKNOWN | 2021-01-01 | 15176251 | [source](https://github.com/japaric/vcell) |
| 113 | [vfio-bindings](https://crates.io/crates/vfio-bindings) | VFIO / IOMMU / UIO | 依赖内核设备节点与策略 | 0.7.0 | UNKNOWN | 2026-10-16 | 1838526 | [source](https://github.com/rust-vmm/vfio) |
| 114 | [vfio-ioctls](https://crates.io/crates/vfio-ioctls) | VFIO / IOMMU / UIO | 依赖内核设备节点与策略 | 0.11.0 | UNKNOWN | 2026-12-08 | 949601 | [source](https://github.com/rust-vmm/vfio) |
| 115 | [vm-memory](https://crates.io/crates/vm-memory) | 内存与系统调用 | 间接依赖或按需评估 | 0.18.0 | UNKNOWN | 2025-12-11 | 12789331 | [source](https://github.com/rust-vmm/vm-memory) |
| 116 | [vmm-sys-util](https://crates.io/crates/vmm-sys-util) | VFIO / IOMMU / UIO | 依赖内核设备节点与策略 | 0.15.0 | UNKNOWN | 2025-08-07 | 18136033 | [source](https://github.com/rust-vmm/vmm-sys-util) |
| 117 | [volatile](https://crates.io/crates/volatile) | AArch64 / 页表 / MMIO | 内核/裸机；非普通 App | 0.6.1 | UNKNOWN | 2024-06-06 | 8342672 | [source](https://github.com/rust-osdev/volatile) |
| 118 | [volatile-register](https://crates.io/crates/volatile-register) | AArch64 / 页表 / MMIO | 内核/裸机；非普通 App | 0.2.2 | UNKNOWN | 2023-10-20 | 13782664 | [source](https://github.com/rust-embedded/volatile-register) |
| 119 | [x86](https://crates.io/crates/x86) | AArch64 / 页表 / MMIO | 内核/裸机；非普通 App | 0.52.0 | UNKNOWN | 2022-10-18 | 4008400 | [source](https://github.com/gz/rust-x86) |
| 120 | [x86_64](https://crates.io/crates/x86_64) | AArch64 / 页表 / MMIO | 内核/裸机；非普通 App | 0.15.5 | UNKNOWN | 2026-09-24 | 6533821 | [source](https://github.com/rust-osdev/x86_64) |
| 121 | [xmas-elf](https://crates.io/crates/xmas-elf) | 二进制与调试 | 开发/诊断工具 | 0.10.0 | UNKNOWN | 2025-03-26 | 3794886 | [source](https://github.com/nrc/xmas-elf) |
| 122 | [yaxpeax-arm](https://crates.io/crates/yaxpeax-arm) | 二进制与调试 | 开发/诊断工具 | 0.5.0 | UNKNOWN | 2026-09-11 | 617754 | [source](http://git.iximeow.net/yaxpeax-arm/) |
| 123 | [zerocopy](https://crates.io/crates/zerocopy) | 基础类型 / 分配器 | 间接依赖或按需评估 | 0.8.66 | UNKNOWN | 2026-11-25 | 1347708177 | [source](https://github.com/google/zerocopy) |
