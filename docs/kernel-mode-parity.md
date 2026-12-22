# Linux-android-arm64 内核态功能对齐说明

对照上游：`Linux-android-arm64` 的 `lsdriver/` 内核模块与 `android/jni/driver/driver.h`
用户态协议客户端（commit `b972965965d8d35fe25ebaf14fbc6d8578adbd35`）。

此前 userspace 功能对齐见 `docs/parity-linux-android-arm64.md`；本文件记录新增的
**真实内核态**实现，不是模拟替代。

## 1. 内核模块

- 原样 vendored 到 `kernel/lsdriver/`，保留 MIT 声明（`kernel/LICENSE.lsdriver`）。
- 加入 Linux 5.4 兼容层 `compat_54.h`（GUP 参数、`mmap_sem`、`pmd_leaf/pud_leaf`、
  `copy_from_user_nofault`、折叠页表、SMCCC/PTE/ESR 常量），并将 `emulate_insn.h`
  的 LDAPR 编码改为 `.inst` 以兼容 Android Clang 11。
- 使用 Honor holi 5.4 源码树 + RMO 5.4.295 配置已实测编出
  `lsdriver.ko`（vermagic `5.4.295-qgki-g572a92298ad8 ... modversions aarch64`）。
- 构建与设备加载限制见 `kernel/lsdriver/README.md`。

## 2. Rust 协议客户端（`crates/dma-kernel`）

`protocol.rs` 的 `#[repr(C)]` 结构逐字段复刻 `io_struct.h`，布局单测核对
C LP64 结果：

| 结构 | size | 关键偏移 |
|---|---:|---|
| `env_params` | 48 | `tpidr_el0=16`, `tls_status=40`, `pacga_status=44` |
| `bp_record` | 848 | `hit_count=24`, `pc=32`, `syscallno=64`, `x0=80`, `fpsr=320`, `q0=336` |
| `bp_point` | 13616 | `bt=8`, `hit_addr=24`, `record_count=32`, `records=48` |
| `break_point` | 217888 | `num_brps=0`, `num_wrps=8`, `tgid=16`, `points=32` |
| `segment_info` | 24 | `index=0`, `prot=2`, `start=8`, `end=16` |
| `module_info` | 12552 | `name=0`, `seg_count=256`, `segs=264` |
| `virtual_memory` | 13117808 | `modules=8`, `region_count=12853256`, `regions=12853264` |
| `virtual_memoryrw` | 4112 | `rw_addr=0`, `user_buffer=8`, `size=4104` |
| `request_obj` | 13339920 | `op=4`, `status=8`, `tgid=12`, `vmemrw_info=16`, `vmem_info=4128`, `vinput_info=13121936`, `bp_info=13121984`, `env_info=13339872` |

`RequestOp` 全部 24 个值（含 `none=0`）与内核 `enum request_op` 一一对应并有单测。

`driver.rs` 的 `KernelDriver<B: Backend = MmapBackend>`：

- `MmapBackend`：`prctl(PR_SET_NAME,"LS")` → 在 `0x2025827000` 做
  `MAP_SHARED|MAP_ANONYMOUS|MAP_FIXED_NOREPLACE` → 清零 → 轮询握手
  `req->user`；每次请求通过 volatile 标志 + `SeqCst` 屏障提交并等待，带可配置超时。
- 所有 wrapper 与 `driver.h` 对齐：
  - `vmem_read/vmem_write`：0x1000 分块；读 `size>8` 先清零、短读预拷贝；
    每块回拷；按成功字节累计；全失败返回最后内核 errno；溢出返回 `-EOVERFLOW`。
  - `memory_info/scan_regions/module_address`：解析 `vmem_info`，区域排序合并，
    模块名 `/` 边界后缀匹配与段索引（含 `-1` BSS）。
  - 触摸：slot<=0 不发送；屏幕/坐标/slot 范围校验；横竖屏轴交换公式和 double 截断
    与驱动逐项一致；`touch_up` 使用 dummy `1,1,1,1`。
  - 陀螺仪/GNSS init 与 report。
  - `set_hwbp/remove_hwbp`、`set_ptebp/remove_ptebp`、`set_stepbp/remove_stepbp`：
    仅复制 `hit_addr/bt/bl/bs`，不覆盖内核 `on_hit/records`；提供 `breakpoint_snapshot`。
  - `start/stop_syscall_monitor`、`start/stop_cntvct_monitor`：非法 tgid 分别返回
    `-1` / `-EINVAL` 且不发送（与 `driver.h` 一致）。
  - `get_env_params`：tgid<=0 返回 status `-1` 不发送；清零 env_info、复制最多 15 字节线程名。
  - `null_io`、`kernel_exit`。
- `mock.rs` 提供确定性内核行为模拟（页级读写异常、touch init 校验、GP 记录、监控/环境状态），
  10 个集成测试覆盖分块、部分失败、横竖屏映射、断点字段、监控/环境状态等。

## 3. 入口接线

| 能力 | CLI (`android-dma-rs kernel ...`) | REST (`/api/kernel/*`) | TOML script (`action=...`) | Lilyco adapter |
|---|---|---|---|---|
| 会话/握手/退出 | `--pid/--touch-slots/--init-gyro/--init-gnss`, `exit`, `null` | `open`, `status`, `close`, `null` | 自动会话 + `kernel_null/kernel_exit` | `kernel_*` 共用常驻会话 |
| 内存读/写/info | `info`, `read`, `write`, `read-string` | `info`, `mem/read`, `mem/write`, `read-string` | `kernel_info`, `kernel_mem_read`, `kernel_mem_write`, `kernel_read_string` | `kernel_info`, `kernel_read`, `kernel_write` |
| 虚拟触摸 | `touch-init/down/move/up` | `touch/init`, `touch/event` | `kernel_touch_init/down/move/up` | `kernel_touch` |
| 陀螺仪/GNSS | `gyro-init/report`, `gnss-init/report` | `gyro/init`, `gyro/report`, `gnss/init`, `gnss/report` | `kernel_gyro_*`, `kernel_gnss_*` | `kernel_sensor` |
| 断点 | `hwbp-set/remove`, `ptebp-set/remove`, `stepbp-set/remove`, `bp-snapshot` | `bp/set`, `bp/remove`, `bp/snapshot` | `kernel_hwbp_*`, `kernel_ptebp_*`, `kernel_stepbp_*`, `kernel_bp_snapshot` | `kernel_bp` |
| syscall/CNTVCT 监控 | `syscall-start/stop`, `cntvct-start/stop` | `syscall/start|stop`, `cntvct/start|stop` | `kernel_syscall_*`, `kernel_cntvct_*` | `kernel_monitor` |
| TLS/PACGA 查询 | `env-get` | `env` | `kernel_env_get` | `kernel_env` |

- OpenAPI 3.1 已注册全部 22 条 `/api/kernel/*` 路径与 DTO schema；
  `android-dma-server --kernel-handshake`（或 `DMA_KERNEL_HANDSHAKE=1`）启动时把主线程
  comm 设为 `LS`，使 `lsdriver.c` 的 ConnectThread 能发现服务器进程（会话由
  `AppState.kernel` 常驻，避免同进程重复固定 mmap）。
- TOML 脚本安全分级：`kernel_info/kernel_mem_read/kernel_read_string/kernel_bp_snapshot/kernel_null`
  为 T0；`kernel_mem_write/touch/gyro/gnss/kernel_exit` 为 T2；
  断点/监控/env 为 T3。未知字段仍拒绝。
- Web UI 新增 `Kernel Driver` 标签页（`web/src/App.tsx`），覆盖 open/close/info、读写、
  touch、gyro/GNSS、断点/快照、syscall/CNTVCT 监控与 env 查询；中英文 i18n 同步在
  `config/i18n.toml` 与 `web/src/i18n.ts`。

## 4. 验证状态

本地验证（x86_64 host）：

- `make ... M=kernel/lsdriver modules`：用上述 5.4.295 树 / Clang 11.0.2 成功生成
  `lsdriver.ko`（存在缺失 `Module.symvers` 告警，见内核 README）。
- `cargo test -p dma-kernel`：布局/协议 3 项 + mock 集成 10 项通过。
- `cargo test --workspace`、`cargo clippy --workspace`、`cargo fmt --check`、Web
  `npm run build` 通过。
- 最终 `lsdriver.ko` 的 83 个未定义符号均可对应到 RMO-AN00 符号表；
  三个仅由内联汇编 `bl` 引用的 finish helper 已改为非 static 以避免 LTO 丢弃。
- 设备当前 ADB 处于 offline，且构建缺少设备原始 `Module.symvers`/签名链；
  未在自动流程中加载模块，以免 `panic_on_oops=1` 时造成设备重启。设备恢复在线后
  需在可恢复环境下验证 `insmod`/`load_ko` 与各 opcode。

## 5. 1:1 对齐审计（逐项）

### 5.1 共享内存 ABI 与 opcode：1:1
- `RequestObj` 及全部子结构体 `#[repr(C)]` 大小/偏移已按 C LP64 实测值逐个断言。
- `RequestOp` 24 个值（0..=23）与 `enum request_op` 完全一致；`OP_NONE` 与
  `KERNEL_EXIT` 均包含。
- 握手、固定地址 `0x2025827000`、`comm="LS"`、`req->user` 初始等待、每次请求
  `op/args -> kernel=true -> wait user -> user=false`、`status/tgid` 读取均一致；
  op/status/kernel/user 使用 volatile 访问，提交/完成加 `SeqCst` fence。

### 5.2 driver.h wrapper：语义 1:1，Rust 接口形态有差异
逐方法核对结果：

| driver.h | Rust (`crates/dma-kernel`) | 差异说明 |
|---|---|---|
| 构造/InitCommunication/InitTouch/InitGyro/InitGnss | `KernelDriver::open/with_backend` | 相同顺序与条件；mmap 失败/超时返回 `Result` 而不是继续空指针 |
| NullIo / ExitKernel | `null_io` / `kernel_exit` | 一致 |
| GetGlobalPid/SetGlobalPid | `target_pid` / `set_target_pid` | 一致（另提供 signed `set_target_tgid`） |
| Read/Write (分块 0x1000) | `vmem_read`/`vmem_write` | 分块、清零、短读预拷贝、回拷、成功字节累计、最后 status/EOF 规则一致；Rust 用 `Result<usize, KernelError>` 表达负 errno |
| Read\<T\> / Write\<T\> | `read_bytes`/`read_bytes_with_count` + 调用方解析 | 模板便利方法未逐一提供，底层语义一致 |
| ReadString | `read_string` | 0 地址/0 长度/截断/NUL 行为一致；内核/传输错误在 Rust 返回 `Err` 而不是静默 `""` |
| GetMemoryInfoRef | `memory_info` + `KernelMemoryInfo` | 成功时字段解析/截断计数一致；失败 Rust 返回 `Err` 而不是把共享字段清零后返回引用 |
| GetModuleAddress | `module_address` | `'/'` 边界后缀匹配、段索引（含 -1）一致 |
| GetScanRegions | `KernelMemoryInfo::scan_regions` | 只收 end>start、排序后合并相接/重叠区间，一致 |
| DumpMemory | 无同名 helper（`dma-proc` 的 dump 命令/Kernel read 可组合） | 属于 userspace 文件输出 helper，不是内核 opcode |
| TouchDown/Move/Up | `touch_down/move/up` | 校验顺序、横竖屏轴交换、double 截断、TouchUp dummy 1,1 一致；Rust 返回 `sent/mapped` 结构方便观测，驱动本身仍是 void 丢弃 |
| Gyro/GNSS init/report | `init_gyro/report_gyro/init_gnss/report_gnss` | 字段与数值一致；Rust 返回并上报 kernel status |
| Set/Remove Hwbp/Ptebp/Stepbp | `set_*/remove_*` | 仅写 hit_addr/bt/bl/bs、保留 on_hit/records、不清理未用槽位，全部一致；Rust 额外提供 `breakpoint_snapshot` 解析 records（C++ 返回裸引用） |
| GetHwbpInfoRef | `breakpoint_snapshot` | 解析 num_brps/num_wrps/tgid/points/records/mask/q 寄存器 |
| Start/StopSyscallMonitor | `start/stop_syscall_monitor` | tgid<=0 返回 -1 且不发送一致；返回 `MonitorResult` 可区分是否发送 |
| Start/StopCntvctMonitor | `start/stop_cntvct_monitor` | tgid<=0 返回 -EINVAL 且不发送一致 |
| GetEnvParams/Ref | `get_env_params/env_params_snapshot` | tgid<=0 返回 status -1 不发送、memset env_info、最多复制 15 字节线程名一致；Rust 返回结构化 status+params |
| GetPid | `dma-proc::find_pid_by_package` / CLI `target-find` | userspace /proc 扫描 helper，不是内核 opcode |

### 5.3 内核侧 5.4 运行期审计发现并修复
- 原 5.4 shim 将 `ESR_ELx_FSC_LEVEL` 误写为 `0x3C`（应为 `0x03`），会导致
  PTEBP 的 ESR 判断永远不命中；已改为 `0x03`，使 L3 permission fault FSC=`0x0f`。
- RMO 5.4 LTO 内核本地符号带 `$<hash>` 后缀（`breakpoint_handler`、
  `watchpoint_handler`、`cntvct_read_handler`、`call_step_hook`、`filldir64`）；
  原精确 `kallsyms_lookup_name` 找不到。已加 `kallsyms_on_each_symbol` 回退解析。
- 5.4 没有 `do_el0_svc` 与 `el0t_64_sync_handler`：
  syscall monitor 改用 `el0_svc_handler`，PTEBP 改用
  `do_el0_ia_bp_hardening` 并在 hook 包装中从 x1/x2 取 esr/用户 pt_regs。
- 5.4 设备无 `kgsl_process_init_debugfs` 符号：KGSL hook 改为可跳过缺失目标，
  保留 `kgsl_process_init_sysfs`、`sysfs_create_group` 两个可用 hook。
- 内联汇编 `bl` 引用的三个 finish helper 改为非 static，避免 LTO 丢弃。
- 83 个模块未定义符号全部可对应 RMO 设备符号表；已重新编译
  `lsdriver.ko`（vermagic 与设备一致）。

### 5.4 仍不能声称“设备实测通过”的部分
- 设备 ADB 目前 offline；未实机加载 `lsdriver.ko`。
- 缺少设备原始 `Module.symvers`（CRC 版本表）与签名链；设备开启
  `CONFIG_MODULE_SIG_FORCE=y`、CONFIG_CFI_CLANG、LTO，实机加载需
  匹配签名/KernelSU late-load 条件。
- 5.4 改写后的 hook 目标（`el0_svc_handler`、`do_el0_ia_bp_hardening`）前 4 条
  指令是否可被 inline hook 重定位（无 PC-relative 指令）需在设备上实测；
  若遇到 `-EOPNOTSUPP` 需按设备实际 disassembly 调整 hook 包装。
- 服务器 `POST /api/script/run` 中的 `kernel_*` 脚本动作会尝试在服务器进程内
  新建独立共享映射，与 `AppState.kernel` 常驻会话/固定地址冲突；内核相关脚本
  应在独立 CLI 进程 `android-dma-rs script-run` 中执行，或改走 `/api/kernel/*`。
  REST/CLI/adapter 各自的内核功能本身完整，但此交叉入口有限制。
