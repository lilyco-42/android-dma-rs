# Linux-android-arm64 功能对齐说明

对照仓库：`https://github.com/lilyco-42/Linux-android-arm64`（内核驱动 + Android JNI C++ 封装）。

## 已对齐的 Userspace 等价能力

| Linux-android-arm64 能力 | android-dma-rs 实现 | 入口 |
|---|---|---|
| 模块布局归一化（`virtual_memory_enum.h`：物理地址排序、16 MiB 聚类抗诱饵、尾部 BSS/`-w-p` 兼容、拓扑标签、canonical `prot`、zipper 拼接、连续段号） | `crates/dma-proc/src/maps.rs` | `maps` / `POST /api/maps` |
| `/data/` 模块白名单、`/dev/` 等扫描区黑名单/关键字过滤、RWX 动态代码伪模块 | `crates/dma-proc/src/maps.rs` | `scan-regions` / `resolve` |
| `module.resolve`（按模块名 + 段索引解析 start/end） | `resolve_module_address` | `resolve` / `POST /api/module/resolve` |
| `target.find` / `target.select` / `target.get` | `crates/dma-proc/src/target.rs` | `target-find` / `/api/target/{find,select,attach,get}` |
| `Signature.txt` 特征码创建、变更字节过滤（`??`）、按文件/内联特征码扫描、结果追加、`/data/akernel/` 回退 | `crates/dma-scan/src/signature.rs` | `signature-create` / `signature-filter` / `signature-scan` / `signature-match` 与 `/api/signature/*` |
| 驱动读取失败页跳过并清零、大块分片读取 | `crates/dma-scan/src/scanbuf.rs` + 各扫描器 chunked traversal | exact / xor / fuzzy / pointer / encrypted / signature |
| 模块范围 fault-tolerant dump | `crates/dma-proc/src/dump.rs` | `dump` / `dump-module` |
| C 字符串 / UTF-16 读取、AArch64 反汇编、硬件断点能力查询 | `dma-proc` / `dma-inject` | `read` / `disasm` / `hwdbg-caps` |

CLI、OpenAPI REST、TOML 脚本 `StepAction`、Lilyco MCP 适配器与 Web UI 均已接入上述新增能力。

## 内核驱动专属能力（Parity Notes）

以下能力依赖内核模块、内核符号 hook 或驱动共享内存协议，Userspace 进程无等价安全实现，保留为明确差异记录，不在 Rust 侧伪造：

- 虚拟触摸注入（劫持 `input_dev->mt`、slot 9 虚拟手指、坐标范围查询）。
- ARM64 inline hook 框架（`kallsyms_lookup_name` + `aarch64_insn_patch_text_nosync`，用于 debug monitor 接管）。
- 内核硬件断点/观察点实际安装与命中现场记录（BVR/BCR/WVR/WCR、寄存器现场保存/回放）；Userspace 仅提供 `hwdbg-caps` 能力查询与时间跳板规划。
- `do_exit` kprobe 清理、模块链表/sysfs/vmalloc/线程隐藏。
- 内核 syscall / `cntvct` 监控与 `syscall.*` / `cntvct.*` 驱动请求。
- 固定地址共享内存握手（`0x2025827000`）与内核线程调度协议。

## 兼容性备注

- Android 目标存在 `/data/` 映射时，模块收集严格采用 `/data/` 白名单；桌面 Linux 宿主无 `/data/` 映射时回退到私有绝对路径（排除 `/dev/`），保证 libc 等模块可解析。
- 扫描区域在匿名 rw-p 区域之外合并归一化模块段（含 RX 代码段），与驱动 `GetScanRegions` 行为一致，并过滤 `/dev/`、`/system/`、`/vendor/`、`/apex/` 及 `.oat`/`.art`/`.odex`/`.vdex`/`.dex`/`.ttf`/`dalvik`/`gralloc`/`ashmem`。
- 特征码文本采用 `目标地址:` / `范围:` / `总字节:` / `特征码:`（`XXh` 与 `??` 记法），相对文件名读写失败时回退 `/data/akernel/<name>`。
