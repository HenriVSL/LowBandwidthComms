"""LBC desktop launcher: a small Tk control window around the client daemon.

Built as ``LBC.exe`` for Windows (packaging/windows), but plain Python + Tk, so it also
runs elsewhere: ``python -m lbc.winapp [lbc client options] [--no-browser]``.

The daemon (``lbc.client.cli.ClientDaemon``: node + local web UI + optional LAN relay)
runs on an asyncio loop in a worker thread; ``DaemonController`` is the thread-safe
bridge, and the Tk window only talks to it (state arrives through a queue that the Tk
main loop polls). The chat itself is the browser UI, as with ``lbc client``.
"""
from __future__ import annotations

import argparse
import asyncio
import concurrent.futures
import logging
import logging.handlers
import queue
import sys
import threading
import time
import webbrowser

from lbc import paths

log = logging.getLogger("lbc.winapp")

APP_TITLE = "LBC - Low Bandwidth Comms"
POLL_MS = 150
STOP_TIMEOUT = 10.0


# ------------------------------------------------------------------------------ controller

class DaemonController:
    """Runs a ``ClientDaemon`` in a background thread with its own event loop.

    ``start()`` blocks until the daemon is up (or failed: ``error`` is then set). State
    snapshots (dicts, see ``state``) are put on ``updates`` whenever something the window
    shows changes. All public methods are safe to call from any thread."""

    def __init__(self, args):
        self.args = args
        self.updates: queue.Queue = queue.Queue()
        self.error: str | None = None
        self.daemon = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._stop: asyncio.Event | None = None
        self._ready = threading.Event()
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self._state = {"running": False, "url": None, "fp": None, "conn": "disconnected",
                       "server": "", "server_name": "", "conn_error": None,
                       "serving": False, "invite": None, "serve_open": False, "error": None}

    # -- state

    @property
    def state(self) -> dict:
        with self._lock:
            return dict(self._state)

    def _update(self, **kw) -> None:
        with self._lock:
            self._state.update(kw)
            snap = dict(self._state)
        self.updates.put(snap)

    def _on_event(self, ev: dict) -> None:            # daemon thread
        kind = ev.get("ev")
        if kind == "conn":
            c = ev.get("conn") or {}
            self._update(conn=c.get("state", "disconnected"), server=c.get("server", ""),
                         server_name=c.get("server_name", ""), conn_error=c.get("error"))
        elif kind == "serving":
            self._update(serving=bool(ev.get("invite")), invite=ev.get("invite"),
                         serve_open=bool(ev.get("open")))

    # -- lifecycle

    def start(self, timeout: float = 30.0) -> bool:
        """Start the daemon thread; True once the daemon is up, False on failure."""
        if self._thread is not None:
            raise RuntimeError("already started")
        self._thread = threading.Thread(target=self._thread_main, name="lbc-daemon",
                                        daemon=True)
        self._thread.start()
        if not self._ready.wait(timeout):
            self.error = self.error or "daemon did not start in time"
        return self.error is None

    def _thread_main(self) -> None:
        try:
            asyncio.run(self._main())
        except Exception as e:                       # pragma: no cover - defensive
            log.exception("daemon thread failed")
            self.error = self.error or f"internal error: {e}"
        finally:
            self._ready.set()
            self._update(running=False)

    async def _main(self) -> None:
        from lbc.client.cli import ClientDaemon, DaemonError

        self._loop = asyncio.get_running_loop()
        self._stop = asyncio.Event()
        daemon = self.daemon = ClientDaemon(self.args)
        try:
            try:
                await daemon.start()
            except DaemonError as e:
                self.error = str(e)
                self._update(error=self.error)
                return
            except Exception as e:
                log.exception("daemon start failed")
                self.error = f"{type(e).__name__}: {e}"
                self._update(error=self.error)
                return
            node = daemon.node
            unsub = node.subscribe(self._on_event)
            c = node.conn_view()
            srv = node.serving or {}
            self._update(running=True, url=daemon.url, fp=node.fp, conn=c["state"],
                         server=c["server"], server_name=c["server_name"],
                         conn_error=c["error"], serving=bool(srv.get("invite")),
                         invite=srv.get("invite"), serve_open=bool(srv.get("open")))
            self._ready.set()
            try:
                await self._stop.wait()
            finally:
                unsub()
        finally:
            await daemon.stop()
            log.info("daemon stopped")

    def _call(self, coro_fn) -> concurrent.futures.Future:
        loop = self._loop
        if loop is None or not self.alive:
            f: concurrent.futures.Future = concurrent.futures.Future()
            f.set_exception(RuntimeError("daemon is not running"))
            return f
        return asyncio.run_coroutine_threadsafe(coro_fn(), loop)

    def set_serving(self, on: bool) -> concurrent.futures.Future:
        """Start / stop the LAN relay; the future raises DaemonError on failure."""
        return self._call(lambda: self.daemon.set_serving(bool(on)))

    def request_stop(self) -> None:
        loop, stop = self._loop, self._stop
        if loop is not None and stop is not None:
            try:
                loop.call_soon_threadsafe(stop.set)
            except RuntimeError:                     # loop already closed
                pass

    @property
    def alive(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def stop(self, timeout: float = STOP_TIMEOUT) -> bool:
        """Stop and wait for the thread; True if it ended within ``timeout``."""
        self.request_stop()
        if self._thread is not None:
            self._thread.join(timeout)
        return not self.alive


# ------------------------------------------------------------------------------ arguments

def parse_args(argv: list[str] | None = None):
    """``lbc client`` options plus ``--no-browser`` (do not open the UI on start)."""
    from lbc.client import cli as client_cli

    argv = list(sys.argv[1:] if argv is None else argv)
    pre = argparse.ArgumentParser(add_help=False)
    pre.add_argument("--no-browser", action="store_true")
    pre.add_argument("-v", "--verbose", action="store_true")
    own, rest = pre.parse_known_args(argv)
    parser = argparse.ArgumentParser(prog="LBC")
    client_cli.register(parser.add_subparsers(dest="command", required=True))
    args = parser.parse_args(["client"] + rest)
    args.no_browser = own.no_browser
    args.verbose = own.verbose
    return args


def setup_logging(verbose: bool = False) -> str | None:
    """Log to ``<config dir>/lbc.log`` (small, rotated) and to stderr when there is one
    (a windowed exe has none). Returns the log file path, if it could be opened."""
    root = logging.getLogger()
    root.setLevel(logging.DEBUG if verbose else logging.INFO)
    fmt = logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
    path = None
    try:
        d = paths.config_dir()
        d.mkdir(parents=True, exist_ok=True)
        path = str(d / "lbc.log")
        fh = logging.handlers.RotatingFileHandler(path, maxBytes=512 * 1024, backupCount=1,
                                                  encoding="utf-8")
        fh.setFormatter(fmt)
        root.addHandler(fh)
    except OSError:
        path = None
    if sys.stderr is not None:
        sh = logging.StreamHandler()
        sh.setFormatter(fmt)
        root.addHandler(sh)
    return path


# ------------------------------------------------------------------------------ Tk window

CONN_TEXT = {"connected": "Connected", "connecting": "Connecting...",
             "disconnected": "Not connected"}


def describe_conn(st: dict) -> str:
    """One status line for the connection, from a controller state dict."""
    if not st.get("running"):
        return "Stopped" if not st.get("error") else f"Error: {st['error']}"
    text = CONN_TEXT.get(st.get("conn"), str(st.get("conn")))
    where = st.get("server_name") or st.get("server")
    if where and st.get("conn") != "disconnected":
        text += f" to {where}"
    if st.get("conn_error"):
        text += f" ({st['conn_error']})"
    if st.get("conn") == "disconnected" and not st.get("server"):
        text += " - paste an invite in the web UI"
    return text


class ControlWindow:
    def __init__(self, root, controller: DaemonController, *, log_path: str | None = None):
        import tkinter as tk
        from tkinter import ttk

        self.tk = tk
        self.root = root
        self.ctl = controller
        self.log_path = log_path
        self._closing = False
        self._busy = False
        self._done: queue.Queue = queue.Queue()     # finished set_serving futures
        self._stop_deadline = 0.0
        root.title(APP_TITLE)
        root.minsize(420, 0)
        root.protocol("WM_DELETE_WINDOW", self.quit)

        frm = ttk.Frame(root, padding=12)
        frm.grid(sticky="nsew")
        root.columnconfigure(0, weight=1)
        frm.columnconfigure(1, weight=1)

        self.url_var = tk.StringVar(value="starting...")
        self.fp_var = tk.StringVar(value="")
        self.conn_var = tk.StringVar(value="")
        self.relay_var = tk.StringVar(value="")
        self.serve_var = tk.BooleanVar(value=bool(controller.args.serve))

        def ro_entry(var, row, label):
            ttk.Label(frm, text=label).grid(row=row, column=0, sticky="w", padx=(0, 8), pady=2)
            e = ttk.Entry(frm, textvariable=var, state="readonly", width=44)
            e.grid(row=row, column=1, columnspan=2, sticky="ew", pady=2)
            return e

        ro_entry(self.url_var, 0, "Web UI")
        ro_entry(self.fp_var, 1, "Fingerprint")
        ttk.Label(frm, text="Status").grid(row=2, column=0, sticky="nw", padx=(0, 8), pady=2)
        ttk.Label(frm, textvariable=self.conn_var, wraplength=360, justify="left").grid(
            row=2, column=1, columnspan=2, sticky="w", pady=2)

        self.serve_chk = ttk.Checkbutton(frm, text="Host a LAN relay (others on this "
                                                   "network can join)",
                                         variable=self.serve_var, command=self._toggle_serve)
        self.serve_chk.grid(row=3, column=0, columnspan=3, sticky="w", pady=(10, 2))
        ttk.Label(frm, textvariable=self.relay_var, wraplength=360, justify="left").grid(
            row=4, column=0, columnspan=2, sticky="w")
        self.copy_btn = ttk.Button(frm, text="Copy invite", command=self._copy_invite)
        self.copy_btn.grid(row=4, column=2, sticky="e")

        btns = ttk.Frame(frm)
        btns.grid(row=5, column=0, columnspan=3, sticky="ew", pady=(12, 0))
        btns.columnconfigure(0, weight=1)
        self.open_btn = ttk.Button(btns, text="Open UI", command=self.open_ui)
        self.open_btn.grid(row=0, column=1, padx=4)
        ttk.Button(btns, text="Quit", command=self.quit).grid(row=0, column=2)
        self.render(controller.state)
        root.after(POLL_MS, self._poll)

    # -- state -> widgets

    def render(self, st: dict) -> None:
        running = bool(st.get("running"))
        self.url_var.set(st.get("url") or ("stopped" if not running else "starting..."))
        self.fp_var.set(st.get("fp") or "")
        self.conn_var.set(describe_conn(st) if not self._closing else "Shutting down...")
        if not self._busy:
            self.serve_var.set(bool(st.get("serving")))
        if st.get("serving"):
            port = getattr(self.ctl.daemon, "serve_port", "")
            self.relay_var.set(f"Hosting a relay on UDP {port}"
                               f"{' (open network, no PSK)' if st.get('serve_open') else ''}."
                               " Give the invite to the others.")
        else:
            self.relay_var.set("")
        state = "normal" if running and not self._closing else "disabled"
        self.open_btn.configure(state=state)
        self.serve_chk.configure(state="disabled" if self._busy or state == "disabled"
                                 else "normal")
        self.copy_btn.configure(state="normal" if st.get("invite") and state == "normal"
                                else "disabled")

    def _poll(self) -> None:
        st = None
        try:
            while True:
                st = self.ctl.updates.get_nowait()
        except queue.Empty:
            pass
        if st is not None and not self._closing:
            self.render(st)
        while not self._done.empty():
            self._serve_done(self._done.get_nowait())
        if self._closing:
            if not self.ctl.alive or self._deadline_passed():
                self.root.destroy()
                return
        elif not self.ctl.alive:
            self.render(self.ctl.state)
        self.root.after(POLL_MS, self._poll)

    # -- actions

    def open_ui(self) -> None:
        url = self.ctl.state.get("url")
        if url:
            webbrowser.open(url)

    def _copy_invite(self) -> None:
        inv = self.ctl.state.get("invite")
        if inv:
            self.root.clipboard_clear()
            self.root.clipboard_append(inv)

    def _toggle_serve(self) -> None:
        want = bool(self.serve_var.get())
        self._busy = True
        self.render(self.ctl.state)
        fut = self.ctl.set_serving(want)
        # completes on the daemon thread; Tk must only be touched from this one
        fut.add_done_callback(self._done.put)

    def _serve_done(self, fut) -> None:
        from tkinter import messagebox

        self._busy = False
        exc = fut.exception()
        if exc is not None and not self._closing:
            messagebox.showerror(APP_TITLE, f"Could not change the relay:\n{exc}",
                                 parent=self.root)
        self.render(self.ctl.state)

    def quit(self) -> None:
        if self._closing:
            return
        self._closing = True
        self._stop_deadline = time.monotonic() + STOP_TIMEOUT
        self.conn_var.set("Shutting down...")
        self.render(self.ctl.state)
        self.ctl.request_stop()

    def _deadline_passed(self) -> bool:
        return time.monotonic() > self._stop_deadline


def _windows_dpi_aware() -> None:
    if sys.platform != "win32":
        return
    try:
        import ctypes
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        pass


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    log_path = setup_logging(args.verbose)
    _windows_dpi_aware()
    import tkinter as tk
    from tkinter import messagebox

    root = tk.Tk()
    root.withdraw()
    ctl = DaemonController(args)
    if not ctl.start():
        hint = ""
        if "cannot listen" in (ctl.error or ""):
            hint = ("\n\nIs LBC already running? Its UI may already be open at "
                    f"http://127.0.0.1:{args.ui_port}/")
        messagebox.showerror(APP_TITLE, f"LBC could not start:\n{ctl.error}{hint}"
                             + (f"\n\nLog: {log_path}" if log_path else ""))
        ctl.stop()
        root.destroy()
        return 1
    win = ControlWindow(root, ctl, log_path=log_path)
    root.deiconify()
    if not args.no_browser:
        win.open_ui()
    try:
        root.mainloop()
    except KeyboardInterrupt:
        pass
    finally:
        if not ctl.stop():
            log.warning("daemon did not stop within %.0f s", STOP_TIMEOUT)
    return 0


if __name__ == "__main__":
    sys.exit(main())
