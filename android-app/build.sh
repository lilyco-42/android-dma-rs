#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SDK="${ANDROID_HOME:-$HOME/Android/Sdk}"
BUILD_TOOLS="$SDK/build-tools/36.0.0"
ANDROID_JAR="$SDK/platforms/android-36/android.jar"
NDK="${ANDROID_NDK:-$SDK/ndk/28.2.13676358}"
WEBVIEW_JNI="${LILYCO_WEBVIEW_JNI:-$HOME/code/lilyco-webview/android/app/src/main/jniLibs/arm64-v8a/liblilyco_webview_android.so}"
TMP_BASE="${TMPDIR:-$HOME/.buildtmp/tmp}"
mkdir -p "$TMP_BASE" "$ROOT/target/apk"

echo "[1/5] Building @lyco-team/lilyco-ui web frontend..."
(cd "$ROOT/web" && pnpm run build)

echo "[2/5] Building Android ARM64 android-dma-server & libdma_time_shim.so..."
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android26-clang"
(cd "$ROOT" && cargo build --release -p dma-server --bin android-dma-server --target aarch64-linux-android && cargo build --release -p dma-time-shim --target aarch64-linux-android)

STAGE="$(mktemp -d "$TMP_BASE/dma-apk.XXXXXX")"
trap 'rm -rf "$STAGE"' EXIT
mkdir -p "$STAGE"/{classes,assets/web,assets/config,lib/arm64-v8a,compiled_res}

cp -r "$ROOT/web/dist/." "$STAGE/assets/web/"
cp "$ROOT/config/i18n.toml" "$STAGE/assets/config/"

STRIP="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-strip"
"$STRIP" -o "$STAGE/lib/arm64-v8a/libandroid_dma_server.so" \
  "$ROOT/target/aarch64-linux-android/release/android-dma-server"
"$STRIP" -o "$STAGE/lib/arm64-v8a/libdma_time_shim.so" \
  "$ROOT/target/aarch64-linux-android/release/libdma_time_shim.so"
cp "$WEBVIEW_JNI" "$STAGE/lib/arm64-v8a/liblilyco_webview_android.so"

echo "[3/5] Compiling resources and Java host..."
"$BUILD_TOOLS/aapt2" compile --dir "$ROOT/android-app/res" -o "$STAGE/res.zip"
"$BUILD_TOOLS/aapt2" link \
  -I "$ANDROID_JAR" \
  --manifest "$ROOT/android-app/AndroidManifest.xml" \
  -R "$STAGE/res.zip" \
  -A "$STAGE/assets" \
  --min-sdk-version 30 \
  --target-sdk-version 36 \
  --version-code 1 \
  --version-name 0.1.0 \
  -o "$STAGE/base.apk"

javac -source 8 -target 8 -cp "$ANDROID_JAR" -d "$STAGE/classes" "$ROOT/android-app/MainActivity.java"
"$BUILD_TOOLS/d8" --lib "$ANDROID_JAR" --min-api 30 --output "$STAGE" "$STAGE"/classes/org/lilyco/webview/*.class

echo "[4/5] Packaging, aligning, and signing APK..."
(cd "$STAGE" && zip -q -0 -r base.apk classes.dex lib)
"$BUILD_TOOLS/zipalign" -P 16 4 "$STAGE/base.apk" "$STAGE/aligned.apk"

KEYSTORE="$HOME/.buildtmp/lilyco-dma-sign.jks"
if [[ ! -f "$KEYSTORE" ]]; then
  (umask 077 && keytool -genkeypair -keystore "$KEYSTORE" -storepass android -keypass android \
    -alias dma -dname "CN=DMA" -keyalg RSA -validity 3650)
fi

APK_OUT="$ROOT/target/apk/Android-DMA-Workbench-arm64.apk"
"$BUILD_TOOLS/apksigner" sign --ks "$KEYSTORE" --ks-pass pass:android --out "$APK_OUT" "$STAGE/aligned.apk"

echo "[5/5] Verifying APK signature..."
"$BUILD_TOOLS/apksigner" verify "$APK_OUT"
ls -lh "$APK_OUT"
