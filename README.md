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

## Local diagnostic plans

`android-dma-rs check examples/system.toml` validates syntax, paths and limits without opening heaps. `android-dma-rs run examples/system.toml` executes the plan in order, stopping on the first error. Only character devices directly under `/dev/dma_heap` can be probed; custom roots are for listing only. Permission flags are access hints, not allocation guarantees.

Version 1 accepts `repeat`, optional `interval_ms` (0–1000 between rounds), and one or more `[[probe]]` entries with `heap`, `bytes`, `pattern`. Limits: 64 KiB input, 64 probes total, 64 MiB per probe and 256 MiB cumulative requested bytes. No shell commands.

`cargo run --features lilyco --bin android-dma-lilyco -- --schema` exports the optional router schema. `list`, `policy`, `maps`, and `elf_offset` are `T0` (`ReadOnly`); `probe` and `scan_i32` are `T1` (`Confirm`); `mem_write` is `T2` (`Token`); `inject_so` is `T3` (`NeverAuto`).

## Workspace crates & mature ecosystem dependencies

- `android-dma-rs`: DMA-BUF heap discovery/loopback (`dma-heap`, `dma-buf`), `clap` CLI, and optional `lilyco` typed router adapter.
- `crates/dma-proc`: `/proc/<pid>/maps` parser (`procfs-core`), cross-process memory I/O (`nix::sys::uio::{process_vm_readv, process_vm_writev}` + `/proc/<pid>/mem` fallback), and ELF `PT_LOAD` load-bias/offset/symbol resolver (`object`, `hex`).
- `crates/dma-scan`: Exact/AOB (`memchr`, `rayon`, `byteorder`), fuzzy with undo, XOR (known/adjacent/differential), encrypted correlation/paired/affine, and multi-level pointer chain scanner with snapshot restart revalidation.
- `crates/dma-inject`: Local Rust `cdylib` loader (`libloading`), remote `dlopen` planner & `ptrace` injector (`nix::sys::ptrace`, `nix::sys::wait`), monotonic time-scaling hook engine + AArch64 trampoline.
- `crates/dma-time-shim`: Standalone lock-free `LD_PRELOAD` `cdylib` (`libdma_time_shim.so`) using direct kernel syscalls (`SYS_clock_gettime`, `SYS_gettimeofday`, `SYS_nanosleep`) safe during early Android bionic init.
- `crates/dma-script`: Declarative TOML workflow engine (`toml`, `serde`, `hex`) with T0–T3 policy enforcement and Linux capability inspection (`caps`, `nix`).
- `crates/dma-server`: Headless loopback OpenAPI 3.1 REST server (`axum`, `utoipa`, `utoipa-scalar`, `tower-http`) serving `/openapi.json`, `/scalar`, and the `@lyco-team/lilyco-ui` web console (`web/`).
- `android-app/`: Zero-Gradle `lilyco-webview` Android ARM64 APK packager (`bash android-app/build.sh` → `target/apk/Android-DMA-Workbench-arm64.apk`).

## AI / Agent Out-of-the-Box Usage

Other AI agents (Claude, Codex, Cursor, Gemini CLI, DSH, or any MCP / OpenAPI client) can use this toolkit directly:

1. **Agent Skill**: Copy or symlink [`skills/android-dma/SKILL.md`](skills/android-dma/SKILL.md) into `~/.agents/skills/android-dma/SKILL.md`.
2. **MCP Server**: Use [`mcp.example.json`](mcp.example.json) (`android-dma-lilyco --mcp`) with built-in T0–T3 `SafetyTier` enforcement (`android-dma-lilyco --schema` prints all schemas).
3. **OpenAPI 3.1 + Scalar**: Point any HTTP/OpenAPI agent at `http://127.0.0.1:8742/openapi.json` (or `/scalar` for interactive docs). To target the Android App directly over wireless/USB ADB: `adb -s <SERIAL> forward tcp:8742 tcp:8742`.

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

`AsFd` borrows, `export` duplicates, `into_fd` transfers ownership. CPU access maps lazily and synchronizes each call. `unmap` releases the CPU mapping without freeing the allocation. Bounds exclude page padding. Only non-protected character devices directly under `/dev/dma_heap` are accepted; the 64 MiB cap applies per allocation. `wait` observes implicit fences (read waits for writers, write waits for readers and writers); it does not prevent new submissions. Serialize access and handle explicit device fences separately. No hardware submission is performed by this crate.

Run `cargo test --locked -- --include-ignored` on a host with an accessible system heap.

## Android Adreno hardware probe

Set `ANDROID_NDK` to the NDK root on Linux x86_64. Requires arm64 Android 11+, shell access to the system heap and Qualcomm OpenCL with `cl_qcom_dmabuf_host_ptr`.

```sh
bash tools/android/build.sh
adb push target/aarch64-linux-android/debug/examples/device-probe /data/local/tmp/device-probe
adb shell 'chmod 700 /data/local/tmp/device-probe && /data/local/tmp/device-probe'
```

This submits a GPU-only XOR kernel over two imported DMA-BUFs and checks 1 MiB plus source integrity after completion. The OpenCL event measures kernel time only. This verifies shared-buffer operation, not absence of internal driver copies or use of a particular DMA engine. NNAPI devices are listed, not executed.
