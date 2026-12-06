"""Small OS portability helpers (POSIX vs Windows).

- ``chmod_private`` / ``fchmod_private``: mode 0600 on POSIX. On Windows POSIX modes only
  toggle the read-only flag, so they are skipped there (files under %APPDATA% are already
  private to the user through the profile's ACLs).
- ``install_stop_handlers``: SIGINT/SIGTERM (and SIGBREAK on Windows) -> a stop callback,
  via ``loop.add_signal_handler`` where supported, else ``signal.signal``.
- ``disable_udp_connreset``: on Windows a UDP socket reports WSAECONNRESET on the next
  receive after an ICMP port-unreachable for something it sent. Turn that off
  (SIO_UDP_CONNRESET), so a vanished peer cannot disturb the receive path.
"""
from __future__ import annotations

import logging
import os
import signal
import sys
import threading
from typing import Callable

log = logging.getLogger(__name__)

IS_WINDOWS = sys.platform == "win32"

# _WSAIOW(IOC_VENDOR, 12) / (IOC_VENDOR, 15)
SIO_UDP_CONNRESET = 0x9800000C
SIO_UDP_NETRESET = 0x9800000F


def chmod_private(path) -> None:
    """chmod 0600 on POSIX; no-op on Windows."""
    if IS_WINDOWS:
        return
    os.chmod(path, 0o600)


def fchmod_private(fd: int) -> None:
    """fchmod 0600 on POSIX (where os.fchmod exists); no-op on Windows."""
    if IS_WINDOWS or not hasattr(os, "fchmod"):
        return
    os.fchmod(fd, 0o600)


def stop_signals() -> list[int]:
    """The signals that should stop a daemon on this platform."""
    return [s for s in (getattr(signal, n, None) for n in ("SIGINT", "SIGTERM", "SIGBREAK"))
            if s is not None]


def install_stop_handlers(loop, stop: Callable[[], None]) -> Callable[[], None]:
    """Make SIGINT / SIGTERM / SIGBREAK call ``stop()`` on ``loop``. Returns a function that
    restores the previous handlers. Never raises; does nothing outside the main thread (the
    Windows GUI runs the daemon in a worker thread and stops it itself).

    ``loop.add_signal_handler`` is used where available (POSIX). On Windows it raises
    NotImplementedError, so ``signal.signal`` is used instead: the handler hands ``stop`` to
    the loop with ``call_soon_threadsafe``. A second Ctrl+C there raises KeyboardInterrupt,
    in case the graceful shutdown hangs."""
    if threading.current_thread() is not threading.main_thread():
        return lambda: None
    undo: list[Callable[[], None]] = []
    hits = [0]

    def fallback(signum, frame):
        hits[0] += 1
        if hits[0] > 1 and signum == signal.SIGINT:
            raise KeyboardInterrupt
        try:
            loop.call_soon_threadsafe(stop)
        except RuntimeError:          # loop already closed
            pass

    for sig in stop_signals():
        try:
            loop.add_signal_handler(sig, stop)
            undo.append(lambda s=sig: loop.remove_signal_handler(s))
            continue
        except (NotImplementedError, RuntimeError, ValueError, OSError):
            pass
        try:
            prev = signal.signal(sig, fallback)
        except (ValueError, OSError, RuntimeError):
            continue
        undo.append(lambda s=sig, p=prev: signal.signal(s, p))

    def restore() -> None:
        for fn in reversed(undo):
            try:
                fn()
            except Exception:         # pragma: no cover - best effort
                pass
        undo.clear()
    return restore


def disable_udp_connreset(sock) -> bool:
    """Windows: stop ICMP unreachable / TTL-expired messages from surfacing as
    WSAECONNRESET / WSAENETRESET on ``sock``'s receive path. Returns True if applied;
    False elsewhere or on failure. Never raises."""
    if not IS_WINDOWS or sock is None:
        return False
    try:
        import ctypes
        from ctypes import wintypes

        ws2 = ctypes.WinDLL("ws2_32")
        wsa_ioctl = ws2.WSAIoctl
        wsa_ioctl.argtypes = [ctypes.c_size_t, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD,
                              ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
                              ctypes.c_void_p, ctypes.c_void_p]
        wsa_ioctl.restype = ctypes.c_int
        ok = True
        for code in (SIO_UDP_CONNRESET, SIO_UDP_NETRESET):
            flag = wintypes.BOOL(False)
            returned = wintypes.DWORD(0)
            rc = wsa_ioctl(sock.fileno(), code, ctypes.byref(flag), ctypes.sizeof(flag),
                           None, 0, ctypes.byref(returned), None, None)
            if rc != 0:
                ok = False
                log.debug("WSAIoctl(0x%08x) failed: WSA error %s", code, ws2.WSAGetLastError())
        return ok
    except Exception as e:  # pragma: no cover - Windows only
        log.debug("cannot disable UDP connreset: %s", e)
        return False
