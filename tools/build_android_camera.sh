#!/usr/bin/env bash
# Build the Stage 5 lab APK with the Android SDK and an owner-controlled signing key.
set -euo pipefail

if [[ $# != 3 && $# != 4 ]]; then
    printf 'Usage: bash tools/build_android_camera.sh ANDROID_SDK_ROOT KEYSTORE OUTPUT_DIR [PASSWORD_FILE]\n' >&2
    exit 2
fi
if [[ -z ${JAVA_HOME:-} ]]; then
    printf 'Set JAVA_HOME to an installed JDK 21.\n' >&2
    exit 2
fi

sdk_root="$(realpath "$1")"
signing_keystore="$(realpath "$2")"
destination="$3"
component="${CHAKRA_ANDROID_COMPONENT:-camera}"
case "$component" in camera|delegate|observer|compat) ;; *) exit 2 ;; esac
source_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../runtime/android/$component" && pwd)"
platform="$sdk_root/platforms/android-35/android.jar"
build_tools="$sdk_root/build-tools/35.0.0"
password_args=()
if [[ $# == 4 ]]; then
    password_args=(--ks-pass "file:$(realpath "$4")")
fi
mkdir -m 700 "$destination"
mkdir -m 700 "$destination/classes" "$destination/dex"

mapfile -t packages < <(rg --files "$source_root/src" -g '*.java' | sort)
"$JAVA_HOME/bin/javac" --release 11 -classpath "$platform" -d "$destination/classes" "${packages[@]}"
"$JAVA_HOME/bin/jar" --create --file "$destination/classes.jar" -C "$destination/classes" .
"$build_tools/d8" --lib "$platform" --min-api 30 --output "$destination/dex" "$destination/classes.jar"
assets=()
if [[ "$component" == compat && -n "${CHAKRA_ANDROID_DEMO_CONFIG:-}" ]]; then
    mkdir -m 700 "$destination/public-assets"
    cp -- "$CHAKRA_ANDROID_DEMO_CONFIG" "$destination/public-assets/demo.properties"
    assets=(-A "$destination/public-assets")
fi
"$build_tools/aapt2" link "${assets[@]}" -I "$platform" --manifest "$source_root/AndroidManifest.xml" \
    -o "$destination/camera-unsigned.apk"
"$JAVA_HOME/bin/jar" --update --file "$destination/camera-unsigned.apk" -C "$destination/dex" classes.dex
LD_LIBRARY_PATH="$build_tools/lib64" \
    "$build_tools/zipalign" 4 "$destination/camera-unsigned.apk" "$destination/camera-aligned.apk"
"$build_tools/apksigner" sign --ks "$signing_keystore" "${password_args[@]}" --out "$destination/$component-lab.apk" \
    "$destination/camera-aligned.apk"
"$build_tools/apksigner" verify --verbose --print-certs "$destination/$component-lab.apk"
