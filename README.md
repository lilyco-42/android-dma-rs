# android-dma-rs

Safe Android/Linux **DMA-BUF heap discovery and owned-buffer diagnostics** in Rust.

This project adopts the mature [`dma-heap`](https://crates.io/crates/dma-heap) and [`dma-buf`](https://crates.io/crates/dma-buf) abstractions, then adds Android vendor-heap discovery, JSON output, conservative protected-heap policy, bounded allocation, and an owned-buffer CPU write/read verification path.

## Scope

- Enumerate `/dev/dma_heap/*` without hard-coded Qualcomm heap names.
- Allocate only from a caller-selected heap.
- Map only the newly allocated DMA-BUF.
- Bracket CPU access with `DMA_BUF_IOCTL_SYNC` through `dma-buf`.
- Reject heap names containing `secure`, `qseecom`, or `protected` in the CLI.
- Never inspect another process, expose physical addresses, switch page tables, or bypass SELinux/IOMMU.

The protected-heap classification is intentionally conservative and name-based. Vendor policy remains authoritative. A successful CPU loopback proves allocation, mmap and CPU synchronization for that heap; it does **not** prove compatibility with a particular GPU/NPU/display importer.

## Build

```bash
export TMPDIR="$HOME/.buildtmp/tmp"
cargo test --locked --offline
cargo clippy --locked --offline -- -D warnings

export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$ANDROID_NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android26-clang"
cargo build --release --locked --target aarch64-linux-android
```

`dma-heap 0.4.1` from crates.io does not compile for Android because its ioctl opcode is fixed to `u32`. `vendor/dma-heap` is upstream commit `9a52c08cff3272e05810e52250a980798fc4af16`, which uses target-correct `rustix::ioctl::Opcode`. The original MIT license is retained.

## Usage

```bash
android-dma-rs list
android-dma-rs list /dev/dma_heap
android-dma-rs probe /dev/dma_heap/system 4096
android-dma-rs probe /dev/dma_heap/qcom,system 8192 90
```

Output is JSON. `probe` is capped at 64 MiB and rejects size zero.

## Verified device

ReferenceDevice, Android 16, Linux `6.1.118-android14`, AArch64:

- 12 DMA heaps discovered;
- `CONFIG_DMA_SHARED_BUFFER=y`, `CONFIG_DMABUF_HEAPS=y`, `CONFIG_IOMMU_SUPPORT=y`;
- `/dev/dma_heap/system`: 4096-byte pattern loopback passed;
- `/dev/dma_heap/qcom,system`: 8192-byte pattern loopback passed;
- Termux UID 10412 under the test device's KernelSU context: 16384-byte loopback passed;
- protected heap probe rejected before allocation;
- invalid size and missing heap root rejected.

See [`docs/research.md`](docs/research.md) for the build-vs-buy decision and [`docs/crate-ecosystem.md`](docs/crate-ecosystem.md) for 123 crates verified through exact crates.io API endpoints.

## License

`MIT OR Apache-2.0`. Vendored components retain their own license and notices.

## Reusable DMA-BUF

```rust
use android_dma_rs::{Access, OwnedBuffer};
use std::time::Duration;
let mut buf = OwnedBuffer::allocate("/dev/dma_heap/system", 4097)?;
buf.fill(0, buf.size(), 0)?;
buf.write(4095, &[42, 43])?;
let device_fd = buf.export()?; // independently owned, same backing storage
// Submit via your device API and wait for its explicit completion if needed.
if buf.wait(Access::Read, Duration::from_secs(1))? {
    assert_eq!(buf.read(4095, 2)?, [42, 43]);
}
# Ok::<(), android_dma_rs::Error>(())
```

`AsFd` borrows, `export` duplicates, `into_fd` transfers ownership. CPU access maps lazily and synchronizes each call. `unmap` releases the CPU mapping without freeing the allocation. Bounds exclude page padding. The library caller selects the trusted heap; the 64 MiB cap applies per allocation. `wait` observes implicit fences (read waits for writers, write waits for readers and writers); it does not prevent new submissions. Serialize access and handle explicit device fences separately. No hardware submission is performed by this crate.

Run `cargo test --locked -- --include-ignored` on a host with an accessible system heap.

## Android Adreno hardware probe

Set `ANDROID_NDK` to the NDK root on Linux x86_64. Requires arm64 Android 11+, shell access to the system heap and Qualcomm OpenCL with `cl_qcom_dmabuf_host_ptr`.

```sh
bash tools/android/build.sh
adb push target/aarch64-linux-android/debug/examples/device-probe /data/local/tmp/device-probe
adb shell 'chmod 700 /data/local/tmp/device-probe && /data/local/tmp/device-probe'
```

This submits a GPU-only XOR kernel over two imported DMA-BUFs and checks 1 MiB plus source integrity after completion. The OpenCL event measures kernel time only. This verifies shared-buffer operation, not absence of internal driver copies or use of a particular DMA engine. NNAPI devices are listed, not executed.
