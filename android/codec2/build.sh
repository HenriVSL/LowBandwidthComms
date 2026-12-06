#!/usr/bin/env bash
# Build libcodec2.so for Android from the official codec2 release source.
#
#   android/codec2/build.sh [OUT_DIR] [ABI...]
#
# OUT_DIR defaults to android/codec2/build/jniLibs; it receives <abi>/libcodec2.so.
# ABIs default to "arm64-v8a x86_64" (the ABIs Chaquopy ships Python 3.13 for).
#
# Needs: curl, sha256sum, tar, a host C compiler (codec2's CMake builds its
# generate_codebook tool natively first), the Android NDK and CMake >= 3.13.
# Locations come from ANDROID_NDK_HOME / ANDROID_HOME / ANDROID_SDK_ROOT or
# android/local.properties (sdk.dir). The Gradle build runs this automatically.
set -euo pipefail

CODEC2_VERSION=1.2.0
CODEC2_URL="https://github.com/drowe67/codec2/archive/refs/tags/${CODEC2_VERSION}.tar.gz"
# sha256 of the GitHub tag archive; identical to the one in Homebrew's codec2 formula.
# (Arch's PKGBUILD pins the same file by sha512: a44e6eb3ec60b81e4dfefaa733c4f8a4...)
CODEC2_SHA256=cbccae52b2c2ecc5d2757e407da567eb681241ff8dadce39d779a7219dbcf449
NDK_VERSION="${NDK_VERSION:-28.2.13676358}"
API_LEVEL="${API_LEVEL:-26}"

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORK="$HERE/build"
OUT="${1:-$WORK/jniLibs}"
shift || true
ABIS=("$@")
[ ${#ABIS[@]} -eq 0 ] && ABIS=(arm64-v8a x86_64)
mkdir -p "$WORK" "$OUT"
OUT="$(cd "$OUT" && pwd)"

# --- locate SDK / NDK / CMake --------------------------------------------------------
SDK="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
if [ -z "$SDK" ] && [ -f "$HERE/../local.properties" ]; then
  SDK="$(sed -n 's/^sdk\.dir=//p' "$HERE/../local.properties" | tail -n1)"
fi
[ -z "$SDK" ] && [ -d "$HOME/Android/Sdk" ] && SDK="$HOME/Android/Sdk"
NDK="${ANDROID_NDK_HOME:-}"
[ -z "$NDK" ] && [ -n "$SDK" ] && NDK="$SDK/ndk/$NDK_VERSION"
if [ ! -f "$NDK/build/cmake/android.toolchain.cmake" ]; then
  echo "codec2/build.sh: Android NDK $NDK_VERSION not found (looked in '$NDK');" \
       "set ANDROID_NDK_HOME or install it with sdkmanager 'ndk;$NDK_VERSION'" >&2
  exit 1
fi
CMAKE=cmake
for d in "$SDK"/cmake/*/bin; do
  [ -x "$d/cmake" ] && { CMAKE="$d/cmake"; export PATH="$d:$PATH"; }   # bundled ninja too
done
GEN=()
command -v ninja >/dev/null && GEN=(-G Ninja)

# --- fetch + verify -------------------------------------------------------------------
TARBALL="$WORK/codec2-${CODEC2_VERSION}.tar.gz"
if [ ! -f "$TARBALL" ]; then
  curl -fsSL --retry 3 -o "$TARBALL.part" "$CODEC2_URL"
  mv "$TARBALL.part" "$TARBALL"
fi
echo "${CODEC2_SHA256}  ${TARBALL}" | sha256sum -c - >/dev/null || {
  echo "codec2/build.sh: sha256 mismatch for $TARBALL" >&2; rm -f "$TARBALL"; exit 1; }
SRC="$WORK/codec2-${CODEC2_VERSION}"
if [ ! -f "$SRC/CMakeLists.txt" ]; then
  rm -rf "$SRC"
  tar xzf "$TARBALL" -C "$WORK"
fi

# --- cross-compile per ABI ------------------------------------------------------------
# codec2's src/CMakeLists.txt notices CMAKE_CROSSCOMPILING and builds a native
# generate_codebook via ExternalProject (host cc) to generate the codebook sources.
STRIP="$(ls -d "$NDK"/toolchains/llvm/prebuilt/*/bin/llvm-strip | head -n1)"
for abi in "${ABIS[@]}"; do
  B="$WORK/out-$abi"
  "$CMAKE" -S "$SRC" -B "$B" "${GEN[@]}" \
    -DCMAKE_TOOLCHAIN_FILE="$NDK/build/cmake/android.toolchain.cmake" \
    -DANDROID_ABI="$abi" -DANDROID_PLATFORM="android-$API_LEVEL" \
    -DANDROID_SUPPORT_FLEXIBLE_PAGE_SIZES=ON \
    -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=ON -DUNITTEST=OFF -DLPCNET=OFF \
    >"$B.configure.log" 2>&1 || { cat "$B.configure.log" >&2; exit 1; }
  "$CMAKE" --build "$B" --target codec2 -j "$(nproc 2>/dev/null || echo 4)" \
    >"$B.build.log" 2>&1 || { tail -n 50 "$B.build.log" >&2; exit 1; }
  lib="$(find "$B/src" -maxdepth 1 -name 'libcodec2.so*' -type f | head -n1)"
  [ -n "$lib" ] || { echo "codec2/build.sh: libcodec2.so not produced for $abi" >&2; exit 1; }
  mkdir -p "$OUT/$abi"
  "$STRIP" --strip-unneeded -o "$OUT/$abi/libcodec2.so" "$lib"
  echo "codec2 ${CODEC2_VERSION}: $OUT/$abi/libcodec2.so ($(wc -c <"$OUT/$abi/libcodec2.so") bytes)"
done
