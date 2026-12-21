# 进程内存与 Android 插桩 crate 深度核验

- 核验日期：2026-12-22。
- 方法：按 24 个技术层构造候选集；对每个名称调用 crates.io 精确 `/api/v1/crates/<name>` 端点，而非搜索结果计数。
- 结果：122/122 个候选真实存在。版本、许可证、更新时间、下载量和源码仓库均来自 registry 元数据。
- 原则：候选数量不等于依赖数量；只采用能降低 ABI/解析风险且可在 Android ARM64 验证的库。

## 分层结果

| 层 | 数量 | 目标 |
|---|---:|---|
| `android` | 8 | Rust bindings to the JNI |
| `assembler` | 3 | Rust bindings for the Keystone Engine assembler library. |
| `codec` | 6 | Library for reading/writing numbers in big-endian and little-endian. |
| `config` | 8 | A native Rust encoder and decoder of TOML-formatted files and streams. Provides
implementations of the standard Serialize/Deserialize traits for TOML data to
facilitate deserializing and serializing Rust structures.
 |
| `disasm` | 5 | High level bindings to capstone disassembly engine (https://www.capstone-engine.org/) |
| `dma` | 4 | Linux DMA-Buf Abstraction Library |
| `ebpf` | 4 | An eBPF library with a focus on developer experience and operability. |
| `elf` | 6 | A unified interface for reading and writing object file formats. |
| `error` | 2 | derive(Error) |
| `hook` | 6 | Rust bindings for Frida |
| `index` | 8 | Addresses memory by bits, for packed collections and bitfields |
| `iommu` | 4 | Rust FFI bindings to vfio generated using bindgen. |
| `maps` | 5 | Interface to the linux procfs pseudo-filesystem |
| `memory-model` | 1 | Safe abstractions for accessing the VM physical memory |
| `mmap` | 7 | Cross-platform Rust API for memory-mapped file IO |
| `observability` | 3 | Application-level tracing for Rust.
 |
| `parallel` | 4 | Simple work-stealing parallelism for Rust |
| `parser` | 2 | A byte-oriented, zero-copy, parser combinators library |
| `remote-memory` | 7 | A rust library that can read/write the memory of other processes. |
| `scan` | 5 | Provides extremely fast (uses SIMD on x86_64, aarch64 and wasm32) routines for
1, 2 or 3 byte search and single substring search.
 |
| `scheduler` | 7 | A cron expression parser and schedule explorer. |
| `security` | 8 | A pure-Rust library to work with Linux capabilities |
| `symbol` | 5 | A cross-platform symbolication library written in Rust, using `gimli` |
| `syscall` | 4 | Raw FFI bindings to platform libraries like libc. |

## Build-vs-buy 决策

| 能力 | 首选 | 决策与原因 |
|---|---|---|
| `/proc/<pid>/maps` | `procfs` / 自有严格解析器 | `procfs` 成熟但 Android 裁剪 procfs 可能缺字段；核心格式采用小型严格解析器，procfs 用于扩展信息。 |
| 跨进程读写 | `libc` + `process_vm_readv/writev` | `process-memory` 可参考，但 Android 权限与短读语义需要本项目明确处理。 |
| 精确/模糊扫描 | `memchr`, `rayon`, `bitvec/roaring` | 无成熟 crate 同时覆盖 Android、快照过滤和类型语义；自研扫描状态机，采用成熟原语。 |
| 指针扫描 | `rayon`, `roaring`, `memmap2` | 自研离线反向索引；结果必须带映射身份、模块偏移和重启复验。 |
| ELF/偏移 | `object` | 相比手写 ELF，覆盖 program headers、symbols 和 build-id；只启用 read/elf/std。 |
| AArch64 反汇编 | `bad64` 或 `capstone` | 纯 AArch64 首选 `bad64`；多架构或细粒度元数据再启用 Capstone。 |
| 进程内 Hook | `frida-gum` / `dobby-rs` | Frida 成熟度高但体积与 wxWindows 许可需隔离；Dobby Android 友好但 Rust 包较薄。二者均作为可选 agent 后端。 |
| 远程装载 `.so` | Frida 运行时或受控 ptrace 后端 | 不重复造 linker ABI；先做可审计的 Frida backend，ptrace 后端单独隔离和实机验证。 |
| TOML 脚本 | `toml` + `serde` | 成熟、类型化、便于拒绝未知字段。配置只描述允许动作，不执行 shell。 |
| 调度 | `tokio` 或轻量同步循环 | 初版使用单调时钟同步调度，避免为简单间隔引入完整 cron；复杂 cron 可选 `tokio-cron-scheduler`。 |
| 权限 | `caps` + Lilyco SafetyTier | Linux capability 只做检测，不自动提权；动作分 T0/T1/T2/T3。 |

## 重点源码体检

- `procfs 0.18.0`：MIT/Apache-2.0，Linux procfs 完整模型；Android 仍需容忍隐藏节点与字段缺失。
- `proc-maps 0.6.0`：MIT，目标精确，但默认启用 bindgen；不适合作为 Android 交叉编译的无条件依赖。
- `process-memory 0.5.0`：MIT，提供读写抽象；维护与 Android 短读/权限诊断不足，因此只作行为参考。
- `read-process-memory 0.3.0`：MIT、MSRV 1.56，只读能力成熟；不能满足写入、扫描状态和 Android 策略。
- `memflow 0.2.4`：MIT，物理/虚拟内存 introspection 框架成熟，但面向 connector/OS plugin，不是 Android `/proc` 工具的最短路径。
- `object 0.41.1`：MIT/Apache-2.0、MSRV 1.85，ELF read feature 可裁剪，采用。
- `frida-gum 0.17.2`：官方 Frida Rust 绑定，支持 interceptor/stalker/script；wxWindows 许可与预编译 Gum 资产必须独立声明。
- `retour 0.4.0-alpha.4`：BSD-2，跨平台 detour，但 Android/AArch64 不是其已验证主路径，不采用为主后端。
- `dobby-rs 0.1.0`：Apache-2.0，Android Hook 方向吻合，但绑定层薄、发布版本少；作为实验性可选后端。
- `plthook 0.3.0`：Apache-2.0，仅 PLT/GOT 重绑定，适合动态符号而非 syscall 指令级 Hook。
- `toml 1.2.3`：MIT/Apache-2.0，类型化 serde 支持，采用。
- `caps 0.5.6`：MIT/Apache-2.0，纯 Rust Linux capabilities；用于报告权限，不隐式修改权限。

## 122 个已核验候选

| # | crate | 层 | stable | license | 更新 | 下载 | 源码 |
|---:|---|---|---|---|---|---:|---|
| 1 | [android-activity](https://crates.io/crates/android-activity) | `android` | 0.6.2 | UNKNOWN | 2026-12-18 | 39122433 | [source](https://github.com/rust-mobile/android-activity) |
| 2 | [android_logger](https://crates.io/crates/android_logger) | `android` | 0.15.1 | UNKNOWN | 2025-06-29 | 32550889 | [source](https://github.com/rust-mobile/android_logger-rs) |
| 3 | [android_system_properties](https://crates.io/crates/android_system_properties) | `android` | 0.1.7 | UNKNOWN | 2026-12-02 | 436952620 | [source](https://github.com/nical/android_system_properties) |
| 4 | [android_trace](https://crates.io/crates/android_trace) | `android` | 0.1.1 | UNKNOWN | 2024-06-14 | 391766 | [source](https://github.com/linebender/android_trace) |
| 5 | [jni](https://crates.io/crates/jni) | `android` | 0.22.5 | UNKNOWN | 2026-12-15 | 302381978 | [source](https://github.com/jni-rs/jni-rs) |
| 6 | [jni-sys](https://crates.io/crates/jni-sys) | `android` | 0.4.1 | UNKNOWN | 2026-03-22 | 320650591 | [source](https://github.com/jni-rs/jni-sys) |
| 7 | [ndk](https://crates.io/crates/ndk) | `android` | 0.9.0 | UNKNOWN | 2024-04-26 | 86510891 | [source](https://github.com/rust-mobile/ndk) |
| 8 | [ndk-sys](https://crates.io/crates/ndk-sys) | `android` | 0.6.0+11769913 | UNKNOWN | 2024-04-26 | 99933702 | [source](https://github.com/rust-mobile/ndk) |
| 9 | [dynasm](https://crates.io/crates/dynasm) | `assembler` | 5.1.0 | UNKNOWN | 2026-07-22 | 10346777 | [source](https://github.com/CensoredUsername/dynasm-rs) |
| 10 | [dynasmrt](https://crates.io/crates/dynasmrt) | `assembler` | 5.1.0 | UNKNOWN | 2026-07-22 | 10325794 | [source](https://github.com/CensoredUsername/dynasm-rs) |
| 11 | [keystone-engine](https://crates.io/crates/keystone-engine) | `assembler` | 0.1.0 | UNKNOWN | 2022-11-14 | 31267 | [source](https://github.com/impalabs/keystone-bindings) |
| 12 | [bytemuck](https://crates.io/crates/bytemuck) | `codec` | 1.25.2 | UNKNOWN | 2026-07-19 | 569084084 | [source](https://github.com/Lokathor/bytemuck) |
| 13 | [byteorder](https://crates.io/crates/byteorder) | `codec` | 1.5.1 | UNKNOWN | 2026-12-01 | 1086597345 | [source](https://github.com/BurntSushi/byteorder) |
| 14 | [plain](https://crates.io/crates/plain) | `codec` | 0.2.3 | UNKNOWN | 2017-11-24 | 157485951 | [source](https://github.com/randomites/plain) |
| 15 | [safe-transmute](https://crates.io/crates/safe-transmute) | `codec` | 0.11.3 | UNKNOWN | 2024-05-21 | 7311817 | [source](https://github.com/nabijaczleweli/safe-transmute-rs) |
| 16 | [scroll](https://crates.io/crates/scroll) | `codec` | 0.13.0 | UNKNOWN | 2025-05-26 | 118141099 | [source](https://github.com/m4b/scroll) |
| 17 | [zerocopy](https://crates.io/crates/zerocopy) | `codec` | 0.8.66 | UNKNOWN | 2026-11-25 | 1347708177 | [source](https://github.com/google/zerocopy) |
| 18 | [config](https://crates.io/crates/config) | `config` | 0.15.27 | UNKNOWN | 2026-09-30 | 141702405 | [source](https://github.com/rust-cli/config-rs) |
| 19 | [figment](https://crates.io/crates/figment) | `config` | 0.10.19 | UNKNOWN | 2024-05-17 | 54440252 | [source](https://github.com/SergioBenitez/Figment) |
| 20 | [humantime](https://crates.io/crates/humantime) | `config` | 2.4.0 | UNKNOWN | 2026-07-02 | 533575924 | [source](https://github.com/chronotope/humantime) |
| 21 | [humantime-serde](https://crates.io/crates/humantime-serde) | `config` | 1.1.1 | UNKNOWN | 2022-03-11 | 92716881 | [source](https://github.com/jean-airoldie/humantime-serde) |
| 22 | [serde](https://crates.io/crates/serde) | `config` | 1.0.230 | UNKNOWN | 2026-12-08 | 1979758388 | [source](https://github.com/serde-rs/serde) |
| 23 | [serde_json](https://crates.io/crates/serde_json) | `config` | 1.0.157 | UNKNOWN | 2026-12-07 | 1887335801 | [source](https://github.com/serde-rs/json) |
| 24 | [toml](https://crates.io/crates/toml) | `config` | 1.2.3+spec-1.1.0 | UNKNOWN | 2026-11-25 | 1330472706 | [source](https://github.com/toml-rs/toml) |
| 25 | [toml_edit](https://crates.io/crates/toml_edit) | `config` | 0.25.22+spec-1.1.0 | UNKNOWN | 2026-12-17 | 1201061069 | [source](https://github.com/toml-rs/toml) |
| 26 | [bad64](https://crates.io/crates/bad64) | `disasm` | 0.13.0 | UNKNOWN | 2026-09-30 | 61297 | [source](https://github.com/yrp604/bad64) |
| 27 | [capstone](https://crates.io/crates/capstone) | `disasm` | 0.14.0 | UNKNOWN | 2026-01-04 | 7281929 | [source](https://github.com/capstone-rust/capstone-rs) |
| 28 | [iced-x86](https://crates.io/crates/iced-x86) | `disasm` | 1.22.0 | UNKNOWN | 2026-10-31 | 6518412 | [source](https://github.com/icedland/iced) |
| 29 | [yaxpeax-arch](https://crates.io/crates/yaxpeax-arch) | `disasm` | 0.3.3 | UNKNOWN | 2026-10-19 | 1119585 | [source](https://git.iximeow.net/yaxpeax-arch/) |
| 30 | [yaxpeax-arm](https://crates.io/crates/yaxpeax-arm) | `disasm` | 0.5.0 | UNKNOWN | 2026-09-11 | 617754 | [source](http://git.iximeow.net/yaxpeax-arm/) |
| 31 | [dma-api](https://crates.io/crates/dma-api) | `dma` | 0.10.2 | UNKNOWN | 2026-09-09 | 134847 | [source](https://github.com/rcore-os/tgoskits) |
| 32 | [dma-buf](https://crates.io/crates/dma-buf) | `dma` | 0.5.0 | UNKNOWN | 2025-05-26 | 19578 | [source](https://github.com/mripard/dma-buf/) |
| 33 | [dma-heap](https://crates.io/crates/dma-heap) | `dma` | 0.4.1 | UNKNOWN | 2025-05-26 | 331577 | [source](https://github.com/mripard/dma-heap/) |
| 34 | [dmabuf-allocator](https://crates.io/crates/dmabuf-allocator) | `dma` | 0.1.0 | UNKNOWN | 2026-11-25 | 562 | [source](https://github.com/mahkoh/dmabuf-allocator) |
| 35 | [aya](https://crates.io/crates/aya) | `ebpf` | 0.16.0 | UNKNOWN | 2026-10-28 | 6834071 | [source](https://github.com/aya-rs/aya) |
| 36 | [aya-ebpf](https://crates.io/crates/aya-ebpf) | `ebpf` | 0.3.0 | UNKNOWN | 2026-10-31 | 2070684 | [source](https://github.com/aya-rs/aya) |
| 37 | [libbpf-rs](https://crates.io/crates/libbpf-rs) | `ebpf` | 0.28.0 | UNKNOWN | 2026-12-14 | 10059566 | [source](https://github.com/libbpf/libbpf-rs) |
| 38 | [libbpf-sys](https://crates.io/crates/libbpf-sys) | `ebpf` | 2.0.0+v1.8.0 | UNKNOWN | 2026-11-20 | 11061548 | [source](https://github.com/libbpf/libbpf-sys) |
| 39 | [elf](https://crates.io/crates/elf) | `elf` | 0.8.0 | UNKNOWN | 2025-05-14 | 16165265 | [source](https://github.com/cole14/rust-elf/) |
| 40 | [elf-utilities](https://crates.io/crates/elf-utilities) | `elf` | 0.2.20 | UNKNOWN | 2021-09-13 | 158639 | [source](https://github.com/Drumato/elf-utilities) |
| 41 | [elf_rs](https://crates.io/crates/elf_rs) | `elf` | 0.3.1 | UNKNOWN | 2023-10-13 | 319144 | [source](https://github.com/vincenthouyi/elf_rs) |
| 42 | [goblin](https://crates.io/crates/goblin) | `elf` | 0.10.7 | UNKNOWN | 2026-05-28 | 101615029 | [source](https://github.com/m4b/goblin) |
| 43 | [object](https://crates.io/crates/object) | `elf` | 0.41.1 | UNKNOWN | 2026-12-08 | 810932202 | [source](https://github.com/gimli-rs/object) |
| 44 | [xmas-elf](https://crates.io/crates/xmas-elf) | `elf` | 0.10.0 | UNKNOWN | 2025-03-26 | 3794886 | [source](https://github.com/nrc/xmas-elf) |
| 45 | [anyhow](https://crates.io/crates/anyhow) | `error` | 1.0.105 | UNKNOWN | 2026-11-23 | 1350877410 | [source](https://github.com/dtolnay/anyhow) |
| 46 | [thiserror](https://crates.io/crates/thiserror) | `error` | 2.0.21 | UNKNOWN | 2026-09-23 | 2183560776 | [source](https://github.com/dtolnay/thiserror) |
| 47 | [dobby-rs](https://crates.io/crates/dobby-rs) | `hook` | 0.1.0 | UNKNOWN | 2022-03-16 | 28251 | [source](https://github.com/black-binary/dobby-rs/) |
| 48 | [frida-gum](https://crates.io/crates/frida-gum) | `hook` | 0.17.2 | UNKNOWN | 2026-05-03 | 387330 | [source](https://github.com/frida/frida-rust) |
| 49 | [frida-gum-sys](https://crates.io/crates/frida-gum-sys) | `hook` | 0.17.2 | UNKNOWN | 2026-05-03 | 377384 | [source](https://github.com/frida/frida-rust) |
| 50 | [minhook](https://crates.io/crates/minhook) | `hook` | 0.9.0 | UNKNOWN | 2025-12-14 | 83501 | [source](https://github.com/Jakobzs/minhook) |
| 51 | [plthook](https://crates.io/crates/plthook) | `hook` | 0.3.0 | UNKNOWN | 2025-06-26 | 8328 | [source](https://github.com/ayosec/plthook-rust.git) |
| 52 | [retour](https://crates.io/crates/retour) | `hook` | 0.3.1 | UNKNOWN | 2025-09-11 | 304424 | [source](https://github.com/Hpmason/retour-rs) |
| 53 | [bitvec](https://crates.io/crates/bitvec) | `index` | 1.1.1 | UNKNOWN | 2026-06-18 | 369984623 | [source](https://github.com/bitvecto-rs/bitvec) |
| 54 | [boomphf](https://crates.io/crates/boomphf) | `index` | 0.6.0 | UNKNOWN | 2023-07-26 | 2005409 | [source](https://github.com/10XGenomics/rust-boomphf) |
| 55 | [croaring](https://crates.io/crates/croaring) | `index` | 2.9.1 | UNKNOWN | 2026-12-20 | 1877039 | [source](https://github.com/RoaringBitmap/croaring-rs.git) |
| 56 | [dashmap](https://crates.io/crates/dashmap) | `index` | 6.2.1 | UNKNOWN | 2026-05-17 | 514361171 | [source](https://github.com/xacrimon/dashmap) |
| 57 | [fst](https://crates.io/crates/fst) | `index` | 0.4.7 | UNKNOWN | 2021-06-06 | 39127347 | [source](https://github.com/BurntSushi/fst) |
| 58 | [hashbrown](https://crates.io/crates/hashbrown) | `index` | 0.17.2 | UNKNOWN | 2026-11-22 | 3651874483 | [source](https://github.com/rust-lang/hashbrown) |
| 59 | [indexmap](https://crates.io/crates/indexmap) | `index` | 2.15.0 | UNKNOWN | 2026-12-12 | 2183103682 | [source](https://github.com/indexmap-rs/indexmap) |
| 60 | [roaring](https://crates.io/crates/roaring) | `index` | 0.12.0 | UNKNOWN | 2026-10-28 | 74890641 | [source](https://github.com/RoaringBitmap/roaring-rs) |
| 61 | [uio](https://crates.io/crates/uio) | `iommu` | 0.6.0 | UNKNOWN | 2026-06-06 | 563010 | [source](https://github.com/gz/rust-uio) |
| 62 | [vfio-bindings](https://crates.io/crates/vfio-bindings) | `iommu` | 0.7.0 | UNKNOWN | 2026-10-16 | 1838526 | [source](https://github.com/rust-vmm/vfio) |
| 63 | [vfio-ioctls](https://crates.io/crates/vfio-ioctls) | `iommu` | 0.11.0 | UNKNOWN | 2026-12-08 | 949601 | [source](https://github.com/rust-vmm/vfio) |
| 64 | [vmm-sys-util](https://crates.io/crates/vmm-sys-util) | `iommu` | 0.15.0 | UNKNOWN | 2025-08-07 | 18136033 | [source](https://github.com/rust-vmm/vmm-sys-util) |
| 65 | [proc-maps](https://crates.io/crates/proc-maps) | `maps` | 0.6.0 | UNKNOWN | 2026-12-17 | 4253847 | [source](https://github.com/rbspy/proc-maps) |
| 66 | [procfs](https://crates.io/crates/procfs) | `maps` | 0.18.0 | UNKNOWN | 2025-08-30 | 111538981 | [source](https://github.com/eminence/procfs) |
| 67 | [procfs-core](https://crates.io/crates/procfs-core) | `maps` | 0.18.0 | UNKNOWN | 2025-08-30 | 96004351 | [source](https://github.com/eminence/procfs) |
| 68 | [rustix-linux-procfs](https://crates.io/crates/rustix-linux-procfs) | `maps` | 0.1.1 | UNKNOWN | 2025-04-21 | 39709357 | [source](https://github.com/sunfishcode/rustix-linux-procfs) |
| 69 | [sysinfo](https://crates.io/crates/sysinfo) | `maps` | 0.40.5 | UNKNOWN | 2026-11-30 | 279976963 | [source](https://github.com/GuillaumeGomez/sysinfo) |
| 70 | [vm-memory](https://crates.io/crates/vm-memory) | `memory-model` | 0.18.0 | UNKNOWN | 2025-12-11 | 12789331 | [source](https://github.com/rust-vmm/vm-memory) |
| 71 | [memmap2](https://crates.io/crates/memmap2) | `mmap` | 0.9.12 | UNKNOWN | 2026-10-21 | 502983870 | [source](https://github.com/RazrFalcon/memmap2-rs) |
| 72 | [mmap-fixed-fixed](https://crates.io/crates/mmap-fixed-fixed) | `mmap` | 0.2.0 | UNKNOWN | 2025-04-20 | 392240 | [source](https://github.com/khang06/rust-mmap-fixed-fixed) |
| 73 | [mmap-guard](https://crates.io/crates/mmap-guard) | `mmap` | 0.2.2 | UNKNOWN | 2026-07-05 | 798896 | [source](https://github.com/EvilBit-Labs/mmap-guard) |
| 74 | [mmap-rs](https://crates.io/crates/mmap-rs) | `mmap` | 0.7.0 | UNKNOWN | 2025-09-25 | 2700008 | [source](https://github.com/StephanvanSchaik/mmap-rs) |
| 75 | [page_size](https://crates.io/crates/page_size) | `mmap` | 0.6.0 | UNKNOWN | 2023-08-03 | 105309184 | [source](https://github.com/Elzair/page_size_rs) |
| 76 | [region](https://crates.io/crates/region) | `mmap` | 4.0.2 | UNKNOWN | 2026-11-19 | 23928867 | [source](https://github.com/darfink/region-rs) |
| 77 | [userfaultfd](https://crates.io/crates/userfaultfd) | `mmap` | 0.9.0 | UNKNOWN | 2025-08-18 | 3985176 | [source](https://github.com/bytecodealliance/userfaultfd-rs) |
| 78 | [log](https://crates.io/crates/log) | `observability` | 0.4.35 | UNKNOWN | 2026-10-30 | 1779175007 | [source](https://github.com/rust-lang/log) |
| 79 | [tracing](https://crates.io/crates/tracing) | `observability` | 0.1.45 | UNKNOWN | 2026-12-14 | 1226487540 | [source](https://github.com/tokio-rs/tracing) |
| 80 | [tracing-subscriber](https://crates.io/crates/tracing-subscriber) | `observability` | 0.3.24 | UNKNOWN | 2026-12-14 | 866262047 | [source](https://github.com/tokio-rs/tracing) |
| 81 | [crossbeam](https://crates.io/crates/crossbeam) | `parallel` | 0.8.5 | UNKNOWN | 2026-09-05 | 178355137 | [source](https://github.com/crossbeam-rs/crossbeam) |
| 82 | [crossbeam-channel](https://crates.io/crates/crossbeam-channel) | `parallel` | 0.5.17 | UNKNOWN | 2026-09-05 | 802079426 | [source](https://github.com/crossbeam-rs/crossbeam) |
| 83 | [parking_lot](https://crates.io/crates/parking_lot) | `parallel` | 0.13.0 | UNKNOWN | 2026-10-21 | 1457170037 | [source](https://github.com/Amanieu/parking_lot) |
| 84 | [rayon](https://crates.io/crates/rayon) | `parallel` | 1.12.0 | UNKNOWN | 2026-04-14 | 767344847 | [source](https://github.com/rayon-rs/rayon) |
| 85 | [nom](https://crates.io/crates/nom) | `parser` | 8.0.0 | UNKNOWN | 2025-01-26 | 1042124323 | [source](https://github.com/rust-bakery/nom) |
| 86 | [winnow](https://crates.io/crates/winnow) | `parser` | 1.0.5 | UNKNOWN | 2026-11-05 | 1405465193 | [source](https://github.com/winnow-rs/winnow) |
| 87 | [memflow](https://crates.io/crates/memflow) | `remote-memory` | 0.2.4 | UNKNOWN | 2025-11-04 | 94596 | [source](https://github.com/memflow/memflow) |
| 88 | [memflow-native](https://crates.io/crates/memflow-native) | `remote-memory` | 0.2.6 | UNKNOWN | 2024-09-26 | 26788 | [source](https://github.com/memflow/memflow-native) |
| 89 | [memflow-qemu](https://crates.io/crates/memflow-qemu) | `remote-memory` | 0.2.1 | UNKNOWN | 2023-12-28 | 15571 | [source](https://github.com/memflow/memflow-qemu) |
| 90 | [process-memory](https://crates.io/crates/process-memory) | `remote-memory` | 0.5.0 | UNKNOWN | 2022-10-09 | 54898 | [source](https://github.com/Tommoa/rs-process-memory) |
| 91 | [process-reader](https://crates.io/crates/process-reader) | `remote-memory` | 0.1.0 | UNKNOWN | 2026-07-20 | 388628 | [source](https://github.com/rust-minidump/minidump-writer) |
| 92 | [read-process-memory](https://crates.io/crates/read-process-memory) | `remote-memory` | 0.3.0 | UNKNOWN | 2026-10-19 | 2183480 | [source](https://github.com/rbspy/read-process-memory) |
| 93 | [remoteprocess](https://crates.io/crates/remoteprocess) | `remote-memory` | 0.5.5 | UNKNOWN | 2026-10-23 | 1411319 | [source](https://github.com/benfred/remoteprocess) |
| 94 | [aho-corasick](https://crates.io/crates/aho-corasick) | `scan` | 1.1.5 | UNKNOWN | 2026-08-03 | 1597798449 | [source](https://github.com/BurntSushi/aho-corasick) |
| 95 | [bstr](https://crates.io/crates/bstr) | `scan` | 1.14.0 | UNKNOWN | 2026-11-18 | 586215115 | [source](https://github.com/BurntSushi/bstr) |
| 96 | [memchr](https://crates.io/crates/memchr) | `scan` | 2.8.4 | UNKNOWN | 2026-12-06 | 2030028256 | [source](https://github.com/BurntSushi/memchr) |
| 97 | [regex](https://crates.io/crates/regex) | `scan` | 1.13.2 | UNKNOWN | 2026-11-19 | 1594820958 | [source](https://github.com/rust-lang/regex) |
| 98 | [regex-automata](https://crates.io/crates/regex-automata) | `scan` | 0.4.19 | UNKNOWN | 2026-11-19 | 1729951965 | [source](https://github.com/rust-lang/regex) |
| 99 | [async-std](https://crates.io/crates/async-std) | `scheduler` | 1.13.2 | UNKNOWN | 2025-08-15 | 105673891 | [source](https://github.com/async-rs/async-std) |
| 100 | [clokwerk](https://crates.io/crates/clokwerk) | `scheduler` | 0.4.0 | UNKNOWN | 2022-11-23 | 1596512 | [source](https://github.com/mdsherry/clokwerk) |
| 101 | [cron](https://crates.io/crates/cron) | `scheduler` | 0.17.0 | UNKNOWN | 2026-06-18 | 36434025 | [source](https://github.com/zslayton/cron) |
| 102 | [job_scheduler](https://crates.io/crates/job_scheduler) | `scheduler` | 1.2.1 | UNKNOWN | 2020-04-01 | 197488 | [source](https://github.com/lholden/job_scheduler) |
| 103 | [smol](https://crates.io/crates/smol) | `scheduler` | 2.0.2 | UNKNOWN | 2024-09-07 | 33374597 | [source](https://github.com/smol-rs/smol) |
| 104 | [tokio](https://crates.io/crates/tokio) | `scheduler` | 1.55.0 | UNKNOWN | 2026-12-20 | 1382320236 | [source](https://github.com/tokio-rs/tokio) |
| 105 | [tokio-cron-scheduler](https://crates.io/crates/tokio-cron-scheduler) | `scheduler` | 0.15.1 | UNKNOWN | 2025-10-28 | 8237845 | [source](https://github.com/mvniekerk/tokio-cron-scheduler) |
| 106 | [bitflags](https://crates.io/crates/bitflags) | `security` | 2.13.2 | UNKNOWN | 2026-09-10 | 2623130740 | [source](https://github.com/bitflags/bitflags) |
| 107 | [caps](https://crates.io/crates/caps) | `security` | 0.5.6 | UNKNOWN | 2025-10-17 | 32101031 | [source](https://github.com/lucab/caps-rs) |
| 108 | [landlock](https://crates.io/crates/landlock) | `security` | 0.4.8 | UNKNOWN | 2026-11-20 | 26176551 | [source](https://github.com/landlock-lsm/rust-landlock) |
| 109 | [seccomp](https://crates.io/crates/seccomp) | `security` | 0.1.2 | UNKNOWN | 2020-10-15 | 249679 | [source](https://github.com/polachok/seccomp) |
| 110 | [seccomp-sys](https://crates.io/crates/seccomp-sys) | `security` | 0.1.3 | UNKNOWN | 2019-09-22 | 492985 | [source](https://github.com/polachok/seccomp-sys) |
| 111 | [seccompiler](https://crates.io/crates/seccompiler) | `security` | 0.5.0 | UNKNOWN | 2025-03-07 | 41777013 | [source](https://github.com/rust-vmm/seccompiler) |
| 112 | [users](https://crates.io/crates/users) | `security` | 0.11.0 | UNKNOWN | 2020-10-08 | 22555567 | [source](https://github.com/ogham/rust-users) |
| 113 | [uzers](https://crates.io/crates/uzers) | `security` | 0.12.2 | UNKNOWN | 2025-12-16 | 8633372 | [source](https://github.com/rustadopt/uzers-rs) |
| 114 | [addr2line](https://crates.io/crates/addr2line) | `symbol` | 0.27.1 | UNKNOWN | 2026-08-01 | 639011492 | [source](https://github.com/gimli-rs/addr2line) |
| 115 | [backtrace](https://crates.io/crates/backtrace) | `symbol` | 0.3.77 | UNKNOWN | 2026-10-27 | 596735018 | [source](https://github.com/rust-lang/backtrace-rs) |
| 116 | [framehop](https://crates.io/crates/framehop) | `symbol` | 0.17.3 | UNKNOWN | 2026-12-11 | 4805814 | [source](https://github.com/mstange/framehop/) |
| 117 | [gimli](https://crates.io/crates/gimli) | `symbol` | 0.34.1 | UNKNOWN | 2026-12-11 | 708480826 | [source](https://github.com/gimli-rs/gimli) |
| 118 | [symbolic](https://crates.io/crates/symbolic) | `symbol` | 13.9.0 | UNKNOWN | 2026-12-18 | 2542531 | [source](https://github.com/getsentry/symbolic) |
| 119 | [libc](https://crates.io/crates/libc) | `syscall` | 0.2.192 | UNKNOWN | 2026-12-20 | 2276772027 | [source](https://github.com/rust-lang/libc) |
| 120 | [linux-raw-sys](https://crates.io/crates/linux-raw-sys) | `syscall` | 0.12.1 | UNKNOWN | 2025-12-23 | 1537611044 | [source](https://github.com/sunfishcode/linux-raw-sys) |
| 121 | [nix](https://crates.io/crates/nix) | `syscall` | 0.32.0 | UNKNOWN | 2026-11-17 | 1132300414 | [source](https://github.com/nix-rust/nix) |
| 122 | [rustix](https://crates.io/crates/rustix) | `syscall` | 1.1.6 | UNKNOWN | 2026-10-27 | 1631726883 | [source](https://github.com/bytecodealliance/rustix) |
