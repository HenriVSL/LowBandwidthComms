# -*- mode: python ; coding: utf-8 -*-
# PyInstaller spec: one folder "LBC" with two programs sharing one runtime:
#   LBC.exe      windowed Tk control window (lbc.winapp): what most users start
#   lbc-cli.exe  console, the full `lbc` command line (client, server, keygen, invite, info)
# (Windows file names are case-insensitive, so "lbc.exe" next to "LBC.exe" is impossible.)
#
# Bundles lbc/web (the browser UI) and every shared library found in the directory named
# by $LBC_BUNDLE_LIBS (build.ps1 stages libcodec2.dll and its mingw runtime DLLs there).
#
#   pyinstaller --noconfirm --distpath dist --workpath build/pyinstaller packaging/windows/lbc.spec
#
# Also builds on Linux/macOS (same layout, native binaries) - handy as a smoke test.
import glob
import os
import sys

from PyInstaller.utils.hooks import collect_submodules, copy_metadata

HERE = os.path.abspath(SPECPATH)                       # noqa: F821 (set by PyInstaller)
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
WINDOWS = sys.platform == "win32"

datas = [(os.path.join(ROOT, "lbc", "web"), os.path.join("lbc", "web"))]
try:
    datas += copy_metadata("lbc")                      # `lbc info` shows the version
except Exception:
    pass

binaries = []
libdir = os.environ.get("LBC_BUNDLE_LIBS")
if libdir:
    pats = ("*.dll",) if WINDOWS else ("*.so", "*.so.*", "*.dylib")
    found = sorted({p for pat in pats for p in glob.glob(os.path.join(libdir, pat))})
    if not found:
        raise SystemExit(f"LBC_BUNDLE_LIBS={libdir!r} contains no shared libraries")
    # top level of the bundle (sys._MEIPASS), where lbc.codec2 looks first
    binaries += [(p, ".") for p in found]
    print("lbc.spec: bundling", ", ".join(os.path.basename(p) for p in found))

hiddenimports = collect_submodules("lbc")
excludes = ["pytest", "_pytest", "pip", "setuptools", "wheel"]


def analysis(script):
    return Analysis(                                   # noqa: F821
        [os.path.join(HERE, script)],
        pathex=[ROOT],
        binaries=binaries,
        datas=datas,
        hiddenimports=hiddenimports,
        excludes=excludes,
        noarchive=False,
    )


a_cli = analysis("entry_cli.py")
a_gui = analysis("entry_gui.py")

exe_cli = EXE(                                         # noqa: F821
    PYZ(a_cli.pure),                                   # noqa: F821
    a_cli.scripts,
    [],
    exclude_binaries=True,
    name="lbc-cli",
    console=True,
    upx=False,
)
exe_gui = EXE(                                         # noqa: F821
    PYZ(a_gui.pure),                                   # noqa: F821
    a_gui.scripts,
    [],
    exclude_binaries=True,
    name="LBC",
    console=False,
    upx=False,
)
coll = COLLECT(                                        # noqa: F821
    exe_cli, a_cli.binaries, a_cli.datas,
    exe_gui, a_gui.binaries, a_gui.datas,
    name="LBC",
    upx=False,
)
