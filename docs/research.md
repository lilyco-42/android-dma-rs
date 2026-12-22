# Android 通用 DMA 预研与决策

## 需求基线

为自有 Android/Linux 设备提供用户态 DMA-BUF heap 枚举、自有缓冲区分配、CPU 映射与缓存同步诊断，并允许在系统权限范围内读取/修改其他进程内存（用于内存分析、扫描与注入）；不暴露物理地址、不切换页表、不探测受保护 heap。验收是 Android ARM64 编译通过，并在 ReferenceDevice 的普通 system heap 上完成写入/读取回环。

## 核心事实

1. Android 12 GKI 2.0 以 DMA-BUF heaps 取代 ION；每个 heap 是 `/dev/dma_heap/<name>`，标准 `system` heap 应支持 mmap。访问仍受 ueventd 与 SELinux 控制。[AOSP](https://source.android.com/docs/core/architecture/kernel/dma-buf-heaps)
2. heap 名是兼容接口但平台相关；CMA 名在旧内核可能是 `reserved`、`linux,cma` 或 `default-pool`，因此必须枚举，不能硬编码。[Linux heap 文档](https://kernel.org/doc/html/latest/userspace-api/dma-buf-heaps.html)
3. CPU mmap 访问必须由 `DMA_BUF_IOCTL_SYNC START/END` 包围；它只处理缓存一致性，不替代设备 fence。自己的新分配缓冲区回环不含设备工作，因此无需等待 fence。[Linux DMA-BUF 文档](https://www.kernel.org/doc/html/latest/driver-api/dma-buf.html)
4. 真正的驱动 DMA 映射、scatter-gather、IOMMU attachment 应使用内核 DMA API；用户态 DMA-BUF 与 VFIO/IOMMUFD 是不同边界。[Linux DMA API](https://www.kernel.org/doc/html/latest/core-api/dma-api.html)
5. Rust-for-Linux 的 DMA 抽象仍在演进；已有 coherent 与 streaming DMA 方向，但不是 Android 用户态 crate。[LWN](https://lwn.net/Articles/1006805/)

## Build vs buy

| 候选 | 覆盖 | 维护/许可 | 决策 |
|---|---:|---|---|
| `mripard/dma-heap` + `mripard/dma-buf` | 约 80%：分配、mmap、SYNC | 2025/2026 有提交，MIT | **采用**；补 Android heap 枚举和安全策略 |
| AOSP `libdmabufheap` | 约 90%，含 ION 兼容 | Android 官方 C++ | Android 平台组件优先；纯 Rust CLI 不直接绑定 |
| `mahkoh/dmabuf-allocator` | DRM/udmabuf 图形布局强 | 2026 活跃，MIT/Apache-2.0 | 不作为通用 heap 基座；图形 modifier 场景再接入 |
| `rust-vmm/vfio` | VFIO/IOMMU VM 场景 | 2026 活跃，Apache/BSD | 与 App DMA-HEAP 边界不同，不默认接入 |

## 已发现并修复的生态缺口

crates.io 的 `dma-heap 0.4.1` 将 ioctl opcode 常量写死成 `u32`，Android/Bionic 交叉编译时 `rustix` 要求 `i32`，实测编译失败。上游提交 `9a52c08cff3272e05810e52250a980798fc4af16` 已改用 `rustix::ioctl::Opcode`，但尚未形成更新发行版。本仓库保留该 MIT 上游源码并固定提交来源。

## ReferenceDevice 实证

Android 16 / Linux `6.1.118-android14` / AArch64；`CONFIG_DMA_SHARED_BUFFER=y`、`CONFIG_DMABUF_HEAPS=y`、`CONFIG_IOMMU_SUPPORT=y`；发现 12 个 Qualcomm/system heaps、DRM card/render node 和 3 个 SMMU。`system` 4096 字节与 `qcom,system` 8192 字节分配、mmap、SYNC、模式写读均通过；受保护 heap 被 CLI 拒绝。
