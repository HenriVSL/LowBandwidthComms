#!/usr/bin/env bash
# Build the standalone Linux bundle dist/LBC-linux-x64.tar.gz (no Python needed to run it).
#
#   packaging/linux/build.sh
#
# Needs: Python 3.11+ with tkinter, and libcodec2 installed (Debian/Ubuntu: libcodec2-1.0 or
# libcodec2-1.2, Arch: codec2). Uses the same PyInstaller spec as the Windows build, so the
# bundle has `LBC` (Tk control window) and `lbc-cli` (full command line) side by side.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PYTHON="${PYTHON:-python3}"
cd "$ROOT"

"$PYTHON" -c "import tkinter" || { echo "error: $PYTHON has no tkinter (needed for the LBC window)" >&2; exit 1; }

venv=build/venv-linux
"$PYTHON" -m venv "$venv"
"$venv/bin/pip" install --quiet --upgrade pip
"$venv/bin/pip" install --quiet . pyinstaller

lib="$(ldconfig -p | awk '/libcodec2\.so\.1/ && !f {print $NF; f=1}')"
[ -n "$lib" ] || { echo "error: libcodec2 not found (install libcodec2-1.0 / codec2)" >&2; exit 1; }
stage="$ROOT/build/bundle-libs-linux"   # absolute: the spec resolves relative paths against its own dir
rm -rf "$stage" && mkdir -p "$stage"
cp -L "$lib" "$stage/$(basename "$lib")"      # keep the soname, resolve the symlink
echo "bundling $lib"

LBC_BUNDLE_LIBS="$stage" "$venv/bin/pyinstaller" --noconfirm --log-level WARN \
    --distpath dist --workpath build/pyinstaller-linux packaging/windows/lbc.spec

dist/LBC/lbc-cli info --require-codec2
tar -czf dist/LBC-linux-x64.tar.gz -C dist LBC
echo "built dist/LBC-linux-x64.tar.gz ($(du -h dist/LBC-linux-x64.tar.gz | cut -f1))"
