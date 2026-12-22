# android-dma-rs

Android/Linux **DMA-BUF heap diagnostics**, **process memory analysis & scanning**, **headless OpenAPI 3.1 + Scalar server**, **standalone Android ARM64 WebView App**, and **AI Agent (MCP / Skill)** toolkit in Rust.

## 快速入门 (Quickstart)

### 1. 一行安装预编译 CLI（`cargo-binstall`）

未发布到 crates.io 时，直接通过 `--git` 从 GitHub Release 拉取预编译二进制（不回退源码编译）：

```bash
cargo binstall --git https://github.com/lilyco-42/android-dma-rs --strategies crate-meta-data android-dma-rs
android-dma-rs --version
android-dma-rs policy
```

- **支持预编译 Target**：`x86_64-unknown-linux-gnu`、`aarch64-linux-android`（其余平台可 `cargo install --git https://github.com/lilyco-42/android-dma-rs` 源码编译）。
- **系统依赖**：Linux glibc 2.31+ 或 Android API 26+ (bionic)；跨进程内存扫描/写入需同 UID 或 `CAP_SYS_PTRACE` / root。
- **升级方式**：再次执行上述 `cargo binstall --git ... --force` 命令即可。

### 2. Android ARM64 独立 App（`lilyco-webview` APK）

从 [GitHub Releases](https://github.com/lilyco-42/android-dma-rs/releases) 下载 `Android-DMA-Workbench-arm64.apk`（附 `SHA256SUMS-apk.txt`，当前为测试用本地开发密钥签名，非 Google Play 正式发布签名），或本机一键构建：

```bash
bash android-app/build.sh
adb install -r target/apk/Android-DMA-Workbench-arm64.apk
adb shell am start -n dev.lilyco.dma.workbench/org.lilyco.webview.MainActivity
```

App 内置 `libandroid_dma_server.so`、`libdma_time_shim.so`、`@lyco-team/lilyco-ui` 前端与 `liblilyco_webview_android.so` JNI 清单校验，完全离线运行于本机回环 `127.0.0.1:8742`。

### 3. 本机桌面控制台（`android-dma-server` + `lilyco-webview`）

```bash
# 1) 启动无头 OpenAPI 3.1 + Scalar 后端（同时托管 web/dist）
cargo run -p dma-server --bin android-dma-server

# 2) 浏览器访问 Web 控制台与 Scalar API 文档
#    Web UI:      http://127.0.0.1:8742/
#    Scalar Docs: http://127.0.0.1:8742/scalar
#    OpenAPI 3.1: http://127.0.0.1:8742/openapi.json

# 3) 或注册进 lilyco-webview 桌面窗口
lilyco-webview-manager register apps/android-dma.toml
lilyco-webview-manager launch com.lilyco.android-dma
```

### 4. AI Agent 开箱即用（Skill · MCP · OpenAPI 3.1 · 无线 ADB）

- **Agent Skill**：将 [`skills/android-dma/SKILL.md`](skills/android-dma/SKILL.md) 链接至 `~/.agents/skills/android-dma/SKILL.md`。
- **MCP stdio 服务**：参考 [`mcp.example.json`](mcp.example.json) 运行 `android-dma-lilyco --mcp`（`android-dma-lilyco --schema` 导出完整 Schema；内置 T0 `ReadOnly` / T1 `Confirm` / T2 `Token` / T3 `NeverAuto` 门控）。
- **直连手机 App**：手机打开 **DMA Workbench** 后，电脑执行 `adb -s <SERIAL> forward tcp:8742 tcp:8742`，任意 OpenAPI/HTTP Agent 即可直接访问 `http://127.0.0.1:8742/openapi.json`。

### 5. 常用 CLI 与声明式 TOML 工作流

```bash
android-dma-rs list                                         # T0: 枚举 /dev/dma_heap/*
android-dma-rs probe /dev/dma_heap/system 4096              # T1: 自有 DMA-BUF CPU SYNC 回环
android-dma-rs maps <PID> libil2cpp                         # T0: 解析 /proc/<pid>/maps 与模块
android-dma-rs elf /system/lib64/libc.so 0x7000000000 clock_gettime  # T0: ELF load bias 与符号
android-dma-rs scan-i32 <PID> 100 32                        # T1: 精确 i32 扫描
android-dma-rs scan-aob <PID> "48 8B ?? 10" 32              # T1: 通配符 AOB 扫描
android-dma-rs ptr-scan <PID> 0x7000001000 3 0x1000         # T1: 多级指针链反向扫描
android-dma-rs target-find com.example.game                 # T0: 按包名/进程名查找 PID
android-dma-rs resolve <PID> libil2cpp.so 0 start           # T0: 归一化模块段地址解析
android-dma-rs scan-regions <PID>                           # T0: Android 扫描区域策略预览
android-dma-rs signature-create <PID> 0x7000001000 32 --file Signature.txt   # T1: 生成特征码
android-dma-rs signature-filter <PID> 0x7000001000 --file Signature.txt      # T1: 变化字节置 ??
android-dma-rs signature-scan <PID> --file Signature.txt                      # T1: 按特征码文件扫描
android-dma-rs signature-match <PID> "A0h A1h ?? A3h" 0                       # T1: 内联特征码匹配
android-dma-rs script-check examples/workflow.toml          # T0: 静态校验与定级
android-dma-rs script-run examples/workflow.toml --allow-tier T1

# LSDriver 内核模块（kernel/lsdriver + crates/dma-kernel）
android-dma-rs kernel --pid <PID> --touch-slots 2 info             # T0: vmem_info + scan regions
android-dma-rs kernel --pid <PID> read 0x70000000 64               # T0: 内核态分块读
android-dma-rs kernel --pid <PID> write 0x70000000 "00 00 00 00"   # T2: 内核态写
android-dma-rs kernel --touch-slots 2 --init-gyro --init-gnss --pid <PID> info
android-dma-rs kernel --pid <PID> hwbp-set --point 0x70001234:4:4:2  # T3: 执行断点
android-dma-rs kernel --pid <PID> env-get main                      # T3: tpidr_el0 + PACGA
```

## Workspace 架构与成熟 Rust 生态

- `android-dma-rs`: DMA-BUF 堆发现/回环（`dma-heap`、`dma-buf`）、`clap` CLI 与 `lilyco` 强类型 MCP 路由适配。
- `crates/dma-proc`: `/proc/<pid>/maps` 解析（`procfs-core`）、跨进程读写（`nix::sys::uio::{process_vm_readv, process_vm_writev}` + `/proc/<pid>/mem` 回退）、ELF `PT_LOAD` load bias/偏移/符号解析（`object`、`hex`）。
- `crates/dma-scan`: 精确/AOB（`memchr`、`rayon`、`byteorder`）、有状态模糊扫描（含撤销）、XOR（已知/相邻槽位/差分未知键）、加密关联/仿射/成对校验扫描、多级指针链扫描与重启复验。
- `crates/dma-inject`: 本地 Rust `cdylib` 装载（`libloading`）、远程 `dlopen` 规划与 `ptrace` 注入（`nix`）、单调时间缩放与 AArch64 跳转跳板编码。
- `crates/dma-time-shim`: 独立无锁 `LD_PRELOAD` 动态库（`libdma_time_shim.so`），直接调用内核 `SYS_clock_gettime` / `SYS_gettimeofday` / `SYS_nanosleep`，避免 Android bionic 早期初始化递归。
- `crates/dma-kernel`: LSDriver 共享内存协议客户端（`#[repr(C)]` 精确复刻 `io_struct.h`、23 个 opcode、volatile/fence 握手、分块内存 I/O、触摸/传感器/断点/监控/env 全部 wrapper、mock 后端与布局测试）。
- `crates/dma-script`: 声明式 TOML 工作流引擎（`toml`、`serde`、`hex`）与 T0–T3 权限/Capabilities 门控（`caps`、`nix`）。
- `crates/dma-server`: 无头回环 OpenAPI 3.1 REST 服务（`axum`、`utoipa`、`utoipa-scalar`、`tower-http`），托管 `web/`（`@lyco-team/lilyco-ui` + Clarity `CommandPalette`）。
- `android-app/`: 零 Gradle `lilyco-webview` Android ARM64 APK 构建链路。

## 实测矩阵与已知边界

| 平台 / 产物 | 测试状态 | 说明 |
|---|---|---|
| Linux `x86_64` (CLI / Server / Web) | **已实测** | 53 项单测通过（1 项 ignored；含 `dma-kernel` 布局与 mock 协议 13 项）、Clippy 0 警告、Web `tsc + vite build` 通过；Chromium 320/390/768/1440px 明暗双语零溢出、Fuzzy/ELF/Scalar 实测 |
| Android 16 `aarch64` (ReferenceDevice 无线 ADB) | **已实测** | `policy`/`list`/`probe`/`maps`/`elf`/`scan-i32`/`LD_PRELOAD libdma_time_shim.so`/`android-dma-server` + APK 安装启动全通过 |
| Windows / macOS / iOS / HarmonyOS | **未实测** | 依赖 Linux `/proc` 与 `dma-heap`，暂不面向非 Linux/Android 宿主 |

## 文档与许可

- [`docs/parity-linux-android-arm64.md`](docs/parity-linux-android-arm64.md) — 与 Linux-android-arm64 的功能对齐矩阵及内核专属能力说明
- [`docs/kernel-mode-parity.md`](docs/kernel-mode-parity.md) — 内核态（`kernel/lsdriver` + `crates/dma-kernel` + CLI/REST/脚本/Web）实现矩阵
- [`kernel/lsdriver/README.md`](kernel/lsdriver/README.md) — LSDriver 模块结构、5.4 兼容移植、构建与设备加载说明
- [`docs/research.md`](docs/research.md) — Build-vs-buy 调研
- [`docs/crate-ecosystem.md`](docs/crate-ecosystem.md) & [`docs/process-memory-crates.md`](docs/process-memory-crates.md) — crates.io 生态核验记录
- License: `MIT OR Apache-2.0`（`vendor/dma-heap` 保留原 MIT 许可）。
