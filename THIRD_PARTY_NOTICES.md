# Third-party notices

## dma-heap

Vendored from <https://github.com/mripard/dma-heap> commit `9a52c08cff3272e05810e52250a980798fc4af16` to include its upstream Android ioctl opcode fix not yet published in crates.io 0.4.1. Copyright 2020–2021 Cerno and contributors. Licensed under the MIT License; the original `vendor/dma-heap/LICENSE` and source headers are retained.

Other Rust dependencies are resolved by `Cargo.lock`; their package metadata and licenses remain with their respective authors.

## lsdriver (Linux-android-arm64)

Vendored from <https://github.com/lilyco-42/Linux-android-arm64> `lsdriver/` at commit `b972965965d8d35fe25ebaf14fbc6d8578adbd35` into `kernel/lsdriver/`. Copyright (c) 2025 LsLucky. Licensed under the MIT License; the upstream `LICENSE` is retained as `kernel/LICENSE.lsdriver`. The kernel module itself declares `MODULE_LICENSE("GPL")`. Local Linux 5.4 portability changes are documented in `kernel/lsdriver/README.md`.
