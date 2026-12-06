"""Copy a DLL and, recursively, every DLL it imports that lives in the search directories
(e.g. MSYS2's mingw64/bin) into a destination directory. Imports not found there are
taken to be Windows system DLLs (KERNEL32, msvcrt, api-ms-win-*, ...) and are skipped.

    python collect_dlls.py --search C:/msys64/mingw64/bin --dest build/bundle-libs libcodec2.dll

Reads PE import tables with ``pefile`` (a PyInstaller dependency on Windows), so it runs
on any OS and needs no MSYS2 tools.
"""
from __future__ import annotations

import argparse
import os
import shutil
import sys


def pe_imports(path: str) -> list[str]:
    import pefile

    pe = pefile.PE(path, fast_load=True)
    try:
        pe.parse_data_directories(directories=[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT"]])
        names = []
        for attr in ("DIRECTORY_ENTRY_IMPORT", "DIRECTORY_ENTRY_DELAY_IMPORT"):
            for entry in getattr(pe, attr, []) or []:
                names.append(entry.dll.decode("ascii", "replace"))
        return names
    finally:
        pe.close()


def _index(dirs: list[str]) -> dict[str, str]:
    """lower-case file name -> path, first directory wins."""
    idx: dict[str, str] = {}
    for d in dirs:
        try:
            entries = os.listdir(d)
        except OSError:
            continue
        for n in entries:
            p = os.path.join(d, n)
            if n.lower().endswith(".dll") and os.path.isfile(p):
                idx.setdefault(n.lower(), p)
    return idx


def collect(roots: list[str], search: list[str], imports=pe_imports) -> tuple[list[str], set[str]]:
    """Returns (paths to bundle, in discovery order; names left to the system)."""
    idx = _index(search)
    todo, out, seen, system = [], [], set(), set()
    for r in roots:
        p = r if os.path.isfile(r) else idx.get(os.path.basename(r).lower())
        if p is None:
            raise FileNotFoundError(f"{r} not found (searched {', '.join(search)})")
        todo.append(p)
    while todo:
        p = todo.pop(0)
        key = os.path.basename(p).lower()
        if key in seen:
            continue
        seen.add(key)
        out.append(p)
        for name in imports(p):
            dep = idx.get(name.lower())
            if dep is None:
                system.add(name)
            elif name.lower() not in seen:
                todo.append(dep)
    return out, system


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--search", action="append", required=True, help="directory to resolve imports in")
    ap.add_argument("--dest", required=True, help="directory to copy the DLLs to")
    ap.add_argument("dll", nargs="+", help="root DLL (path, or a name found in --search)")
    a = ap.parse_args(argv)
    try:
        files, system = collect(a.dll, a.search)
    except (FileNotFoundError, OSError) as e:
        print(f"collect_dlls: {e}", file=sys.stderr)
        return 1
    os.makedirs(a.dest, exist_ok=True)
    for p in files:
        shutil.copy2(p, a.dest)
        print(f"  bundled {os.path.basename(p)}")
    print(f"  left to the system: {', '.join(sorted(system, key=str.lower)) or '-'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
