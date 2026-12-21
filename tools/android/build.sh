#!/usr/bin/env bash
set -eu
target=aarch64-linux-android
cc="$ANDROID_NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/${target}30-clang"
out=target/$target/debug
mkdir -p "$out"
"$cc" -Wall -Werror -c tools/android/gpu.c -o "$out/gpu.o"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$cc"
cargo rustc --locked --target "$target" --example device-probe -- --cfg device_probe -C link-arg="$PWD/$out/gpu.o" -l dl -l neuralnetworks
