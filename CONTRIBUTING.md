# Contributing

Run `cargo fmt --check`, `cargo test --locked`, `cargo clippy --locked --all-targets -- -D warnings`, and `cargo check --locked --target aarch64-linux-android` before submitting changes. Hardware reports must include kernel version, heap name, SELinux context, allocation size, and whether CPU mmap/SYNC passed. Do not submit process-memory access, physical-address exposure, page-table manipulation, or protection-bypass features.
