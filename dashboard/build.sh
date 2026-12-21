#!/usr/bin/env bash
set -eu
export TMPDIR=$HOME/.buildtmp/tmp
sdk=${ANDROID_HOME:-$HOME/Android/Sdk}; b=$sdk/build-tools/36.0.0; j=$sdk/platforms/android-36/android.jar
u=${LILYCO_UI:-$HOME/code/lilyco-ui/web}; w=${LILYCO_WEBVIEW:-$HOME/code/lilyco-webview}
d=$(mktemp -d "$TMPDIR/panel.XXXXXX"); mkdir -p "$d"/{classes,assets,lib/arm64-v8a} target/panel
cp dashboard/{stats.sh,gpu.sh,page.html} "$d/assets/"
NODE_PATH="$u/node_modules" "$u/node_modules/.bin/esbuild" dashboard/app.jsx --bundle --minify --alias:lilyco="$u/dist-lib/index.js" --define:process.env.NODE_ENV='"production"' >> "$d/assets/page.html"
echo '</script></html>' >> "$d/assets/page.html"
export ANDROID_NDK=${ANDROID_NDK:-$sdk/ndk/android-ndk-r27d}
bash tools/android/build.sh
"$ANDROID_NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android30-clang" -O2 -Wall -Werror -I"${QNN_INCLUDE:?set QNN_INCLUDE to QNN 2.21 header directory}" dashboard/npu.c -ldl -o "$d/lib/arm64-v8a/libhtptest.so"
"$ANDROID_NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-strip" -o "$d/lib/arm64-v8a/libprobe.so" target/aarch64-linux-android/debug/examples/device-probe
cp "$w/android/app/src/main/jniLibs/arm64-v8a/liblilyco_webview_android.so" "$d/lib/arm64-v8a/"
"$b/aapt2" link -I "$j" --manifest dashboard/AndroidManifest.xml -A "$d/assets" --min-sdk-version 30 --target-sdk-version 36 --version-code 4 --version-name 0.4 -o "$d/base.apk"
javac -source 8 -target 8 -cp "$j" -d "$d/classes" dashboard/MainActivity.java
"$b/d8" --lib "$j" --min-api 30 --output "$d" "$d"/classes/org/lilyco/webview/*.class
(cd "$d"; zip -q -0 -r base.apk classes.dex lib)
"$b/zipalign" -P 16 4 "$d/base.apk" "$d/aligned.apk"
key=$HOME/.buildtmp/lilyco-dma-sign.jks
if ! test -f "$key"; then (umask 077; keytool -genkeypair -keystore "$key" -storepass android -keypass android -alias dma -dname CN=DMA -keyalg RSA -validity 3650); fi
apk=target/panel/Lilyco-DMA.apk
"$b/apksigner" sign --ks "$key" --ks-pass pass:android --out "$apk" "$d/aligned.apk"
"$b/apksigner" verify "$apk"
