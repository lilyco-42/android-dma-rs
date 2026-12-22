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
