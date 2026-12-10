"""ctypes binding to the system libcodec2 (SPEC §6.1, §10.5).

Library lookup order: ``$LBC_CODEC2_LIB``, a PyInstaller bundle, ``find_library``, the
platform's usual names, plain ``libcodec2.so`` (see ``candidates()``).

Voice is optional: importing this module never fails. ``available()`` tells whether the
shared library could be loaded; ``Codec2(...)`` raises ``RuntimeError`` when it cannot.

All PCM is 8 kHz mono signed 16-bit little-endian.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import os
import sys
import threading

__all__ = ["available", "load_error", "candidates", "MODES", "MODE_NAMES", "MODE_INFO", "mode_number",
           "mode_name", "Codec2"]

SAMPLE_RATE = 8000

# Wire mode numbers are libcodec2's CODEC2_MODE_* constants.
MODES: dict[str, int] = {
    "3200": 0,
    "2400": 1,
    "1600": 2,
    "1400": 3,
    "1300": 4,
    "1200": 5,
    "700C": 8,
}
MODE_NAMES: dict[int, str] = {v: k for k, v in MODES.items()}

# Static table (SPEC §6.1) usable without the library: mode -> (frame_ms, bytes_per_frame).
# The library's own values are authoritative when it is loaded.
MODE_INFO: dict[int, tuple[int, int]] = {
    0: (20, 8),
    1: (20, 6),
    2: (40, 8),
    3: (40, 7),
    4: (40, 7),
    5: (40, 6),
    8: (40, 4),
}

ENV_LIB = "LBC_CODEC2_LIB"     # full path or library name; tried first

_POSIX_NAMES = ("libcodec2.so.1.2", "libcodec2.so.1.0", "libcodec2.so.1")
_WINDOWS_NAMES = ("libcodec2.dll", "codec2.dll", "libcodec2-1.dll")
_MAC_NAMES = ("libcodec2.dylib", "libcodec2.1.dylib")
_LAST_RESORT = ("libcodec2.so",)   # unversioned name (Android jniLibs, dev installs)

_lib = None
_load_error: str | None = None
_load_tried = False
_load_lock = threading.Lock()
_dll_dirs: list = []              # keep os.add_dll_directory handles alive


def _platform_names(platform: str) -> tuple[str, ...]:
    if platform == "win32":
        return _WINDOWS_NAMES
    if platform == "darwin":
        return _MAC_NAMES
    return _POSIX_NAMES


def _bundle_dirs() -> list[str]:
    """Directories of a frozen (PyInstaller) app: the unpack dir and the exe's directory."""
    if not getattr(sys, "frozen", False):
        return []
    dirs = []
    for d in (getattr(sys, "_MEIPASS", None), os.path.dirname(os.path.abspath(sys.executable))):
        if d and d not in dirs:
            dirs.append(d)
    return dirs


def _find_library(platform: str) -> list[str]:
    names = ["codec2"] + (["libcodec2"] if platform == "win32" else [])
    out = []
    for n in names:
        try:
            found = ctypes.util.find_library(n)
        except Exception:  # pragma: no cover - find_library can shell out and fail oddly
            found = None
        if found and found not in out:
            out.append(found)
    return out


def candidates(*, environ=None, platform: str | None = None, bundle_dirs=None,
               find_library=None) -> list[str]:
    """Library names / paths to try, in order:

    1. ``$LBC_CODEC2_LIB`` (full path or name)
    2. next to a frozen app (``sys._MEIPASS``, the exe's directory), platform names
    3. ``ctypes.util.find_library``
    4. platform names (Windows ``libcodec2.dll``, ``codec2.dll``; Linux ``libcodec2.so.1.2``…)
    5. plain ``libcodec2.so``

    Keyword arguments exist for tests."""
    environ = os.environ if environ is None else environ
    platform = sys.platform if platform is None else platform
    bundle_dirs = _bundle_dirs() if bundle_dirs is None else bundle_dirs
    found = _find_library(platform) if find_library is None else find_library(platform)
    names: list[str] = []

    def add(n):
        if n and n not in names:
            names.append(n)

    add(environ.get(ENV_LIB, "").strip())
    plat = _platform_names(platform)
    for d in bundle_dirs:
        for n in plat + _LAST_RESORT:
            path = os.path.join(d, n)
            if os.path.isfile(path):
                add(path)
    for n in found:
        add(n)
    for n in plat:
        add(n)
    for n in _LAST_RESORT:
        add(n)
    return names


def _add_dll_dir(d: str) -> None:
    """Windows: let DLLs in ``d`` (libcodec2's mingw runtime deps) resolve."""
    if not d or not hasattr(os, "add_dll_directory"):
        return
    try:
        _dll_dirs.append(os.add_dll_directory(d))
    except OSError:
        pass


def _try_load():
    global _lib, _load_error, _load_tried
    with _load_lock:
        if _load_tried:
            return _lib
        _load_tried = True
        if sys.platform == "win32":
            for d in _bundle_dirs():
                _add_dll_dir(d)
        errors = []
        try:
            names = candidates()
        except Exception as e:  # pragma: no cover - defensive
            names = []
            errors.append(f"candidate lookup: {e}")
        for name in names:
            _add_dll_dir(os.path.dirname(name))
            try:
                lib = ctypes.CDLL(name)
            except (OSError, ValueError) as e:
                errors.append(f"{name}: {e}")
                continue
            try:
                _setup(lib)
            except AttributeError as e:
                errors.append(f"{name}: {e}")
                continue
            _lib = lib
            _load_error = None
            return _lib
        _load_error = "libcodec2 not found (" + "; ".join(errors) + ")" if errors else \
            "libcodec2 not found"
        return None


def reset() -> None:
    """Forget a previous load attempt (tests; or after setting $LBC_CODEC2_LIB at runtime)."""
    global _lib, _load_error, _load_tried
    with _load_lock:
        _lib, _load_error, _load_tried = None, None, False


def _setup(lib) -> None:
    c_void_p, c_int = ctypes.c_void_p, ctypes.c_int
    lib.codec2_create.argtypes = [c_int]
    lib.codec2_create.restype = c_void_p
    lib.codec2_destroy.argtypes = [c_void_p]
    lib.codec2_destroy.restype = None
    lib.codec2_encode.argtypes = [c_void_p, ctypes.c_char_p, c_void_p]
    lib.codec2_encode.restype = None
    lib.codec2_decode.argtypes = [c_void_p, c_void_p, ctypes.c_char_p]
    lib.codec2_decode.restype = None
    for fn in ("codec2_samples_per_frame", "codec2_bytes_per_frame", "codec2_bits_per_frame"):
        f = getattr(lib, fn)
        f.argtypes = [c_void_p]
        f.restype = c_int


def available() -> bool:
    """True if libcodec2 is loadable. Never raises."""
    try:
        return _try_load() is not None
    except Exception as e:  # pragma: no cover - defensive
        global _load_error
        _load_error = str(e)
        return False


def load_error() -> str | None:
    """Human-readable reason why the library is unavailable (None if loaded / not tried)."""
    available()
    return _load_error


def mode_number(mode: str | int) -> int:
    """Map "1600" / "700c" / 1600 (bitrate) / 2 (libcodec2 mode number) to the mode number."""
    if isinstance(mode, bool):
        raise ValueError(f"invalid codec2 mode {mode!r}")
    if isinstance(mode, int):
        if mode in MODE_NAMES:
            return mode
        if str(mode) in MODES:
            return MODES[str(mode)]
        raise ValueError(f"unknown codec2 mode {mode!r}")
    if isinstance(mode, str):
        key = mode.strip().upper()
        if key in MODES:
            return MODES[key]
        if key.isdigit():
            return mode_number(int(key))
    raise ValueError(f"unknown codec2 mode {mode!r}")


def mode_name(mode: str | int) -> str:
    return MODE_NAMES[mode_number(mode)]


class Codec2:
    """One codec2 encoder/decoder instance (codec2 state is shared by both directions,
    so use separate instances for encoding and decoding)."""

    def __init__(self, mode: str | int):
        self.mode = mode_number(mode)
        self.mode_name = MODE_NAMES[self.mode]
        lib = _try_load()
        if lib is None:
            raise RuntimeError(_load_error or "libcodec2 not available")
        self._lib = lib
        self._c = lib.codec2_create(self.mode)
        if not self._c:
            raise ValueError(f"codec2_create failed for mode {self.mode_name} "
                             "(not compiled into this libcodec2?)")
        self.samples_per_frame = lib.codec2_samples_per_frame(self._c)
        self.bytes_per_frame = lib.codec2_bytes_per_frame(self._c)
        self.bits_per_frame = lib.codec2_bits_per_frame(self._c)
        self.frame_ms = self.samples_per_frame * 1000 // SAMPLE_RATE
        self._pcm_bytes = self.samples_per_frame * 2
        self._speech = (ctypes.c_short * self.samples_per_frame)()
        self._bits = ctypes.create_string_buffer(self.bytes_per_frame)

    def encode(self, pcm: bytes) -> bytes:
        """Encode exactly ``samples_per_frame`` s16le samples into ``bytes_per_frame`` bytes."""
        if self._c is None:
            raise ValueError("codec closed")
        if len(pcm) != self._pcm_bytes:
            raise ValueError(f"expected {self._pcm_bytes} PCM bytes, got {len(pcm)}")
        if sys.byteorder == "little":
            ctypes.memmove(self._speech, bytes(pcm), self._pcm_bytes)
        else:  # pragma: no cover
            import array
            a = array.array("h", bytes(pcm))
            a.byteswap()
            ctypes.memmove(self._speech, a.tobytes(), self._pcm_bytes)
        self._lib.codec2_encode(self._c, self._bits, self._speech)
        return self._bits.raw[: self.bytes_per_frame]

    def decode(self, bits: bytes) -> bytes:
        """Decode ``bytes_per_frame`` bytes into ``samples_per_frame`` s16le samples."""
        if self._c is None:
            raise ValueError("codec closed")
        if len(bits) != self.bytes_per_frame:
            raise ValueError(f"expected {self.bytes_per_frame} codec bytes, got {len(bits)}")
        self._lib.codec2_decode(self._c, self._speech, bytes(bits))
        out = bytes(self._speech)
        if sys.byteorder != "little":  # pragma: no cover
            import array
            a = array.array("h", out)
            a.byteswap()
            out = a.tobytes()
        return out

    def close(self) -> None:
        c, self._c = self._c, None
        if c:
            self._lib.codec2_destroy(c)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def __del__(self):
        try:
            self.close()
        except Exception:
            pass

    def __repr__(self) -> str:
        return f"Codec2({self.mode_name!r})"
