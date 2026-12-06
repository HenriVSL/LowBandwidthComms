"""Android entry point: runs the LBC client daemon (and optionally a LAN relay) in a
background thread of the app process. Called from LbcService via Chaquopy.

Mirrors ``lbc.client.cli.main`` (SPEC §8) with these differences:
- no signal handlers: the asyncio loop runs in its own thread and is stopped with ``stop()``;
- identity, config and ``--serve`` secrets live under the app's private files dir;
- the UI server additionally requires a per-start secret cookie (set by the app in the
  WebView's CookieManager), because on Android any other installed app can reach
  127.0.0.1 and fake the Origin header that the stock UI server checks.
"""
from __future__ import annotations

import asyncio
import hmac
import json
import logging
import os
import secrets
import threading
from pathlib import Path

log = logging.getLogger("lbc.android")

TOKEN_COOKIE = "lbc_t"
PORT_TRIES = 10

_lock = threading.Lock()
_daemon: "_Daemon | None" = None


def _setup_logging() -> None:
    root = logging.getLogger()
    if not root.handlers:   # Chaquopy sends stderr to logcat (tag python.stderr)
        logging.basicConfig(level=logging.INFO,
                            format="%(levelname)s %(name)s: %(message)s")


class _Daemon:
    def __init__(self, files_dir: str, ui_port: int, token: str, serve: bool, serve_open: bool,
                 serve_port: int, invite: str | None, listener):
        self.dir = Path(files_dir) / "lbc"
        self.ui_port = ui_port
        self.token = token
        self.serve = serve
        self.serve_open = serve_open
        self.serve_port = serve_port
        self.invite = invite
        self.listener = listener
        self.loop: asyncio.AbstractEventLoop | None = None
        self.node = None
        self.relay = None
        self.runner = None
        self.port: int | None = None
        self.serve_invite: str | None = None
        self.error: str | None = None
        self.voice_busy = False
        self._ready = threading.Event()
        self._stop: asyncio.Event | None = None
        self.thread = threading.Thread(target=self._run, name="lbc-daemon", daemon=True)

    # -------------------------------------------------------------- thread / loop

    def _run(self) -> None:
        loop = asyncio.new_event_loop()
        self.loop = loop
        asyncio.set_event_loop(loop)
        try:
            loop.run_until_complete(self._main())
        except Exception as e:  # pragma: no cover - reported via start()
            log.exception("daemon crashed")
            self.error = self.error or f"{type(e).__name__}: {e}"
        finally:
            self._ready.set()
            try:
                loop.run_until_complete(loop.shutdown_asyncgens())
            finally:
                loop.close()
            self._notify(running=False)

    async def _main(self) -> None:
        from lbc import identity
        from lbc.client.node import ClientConfig, ClientNode
        from lbc.transport import PROFILES

        self._stop = asyncio.Event()
        self.dir.mkdir(parents=True, exist_ok=True)
        priv = identity.load_or_create_key(self.dir / "identity.key")
        cfg = ClientConfig.load(self.dir / "client.json")
        node = self.node = ClientNode(priv, cfg)
        await node.start()
        try:
            if self.serve:
                from lbc.server.relay import Relay, RelayConfig
                key, psk = self._serve_secrets(identity)
                self.relay = Relay(RelayConfig(static_priv=key, psk=psk, port=self.serve_port,
                                               name=f"{cfg.name}'s relay", discovery=True,
                                               profile=PROFILES[cfg.profile]))
                try:
                    await self.relay.start()
                except OSError as e:
                    self.relay = None
                    self.error = f"cannot start relay on UDP {self.serve_port}: {e}"
                    raise
                self.serve_invite = self.relay.invite()
                log.info("serving relay on UDP %s (%s); invite: %s", self.serve_port,
                         "OPEN" if self.relay.open else "PSK", self.serve_invite)
                node.set_serving(self.serve_invite, self.relay.open)
                local = identity.decode_invite(self.serve_invite)
                local.host = "127.0.0.1"
                node.connect(local, persist=False)
            elif self.invite:
                try:
                    node.connect(self.invite)
                except ValueError as e:
                    node.error(f"invalid invite: {e}")
            elif cfg.invite and cfg.auto_connect:
                try:
                    node.connect(cfg.invite)
                except ValueError as e:
                    log.warning("ignoring saved invite: %s", e)

            node.subscribe(self._on_event)
            await self._start_ui(node)
            log.info("LBC UI on http://127.0.0.1:%s/ (fingerprint %s, voice %s)", self.port,
                     node.fp, "available" if node.voice_available else "UNAVAILABLE")
            self._ready.set()
            self._notify(running=True)
            await self._stop.wait()
            log.info("shutting down")
        finally:
            if self.runner is not None:
                await self.runner.cleanup()
            await node.stop()
            if self.relay is not None:
                await self.relay.stop()

    def _serve_secrets(self, identity) -> tuple[bytes, bytes]:
        """Relay key + PSK for the embedded relay, persisted so its invite stays stable."""
        key = identity.load_or_create_key(self.dir / "serve.key")
        if self.serve_open:
            return key, identity.OPEN_PSK
        psk_path = self.dir / "serve.psk"
        if psk_path.exists():
            return key, identity.load_key(psk_path)
        psk = secrets.token_bytes(32)
        identity.save_key(psk_path, psk)
        return key, psk

    async def _start_ui(self, node) -> None:
        from aiohttp import web
        from lbc.client.ui_server import create_app

        token = self.token

        @web.middleware
        async def require_token(request, handler):
            got = request.cookies.get(TOKEN_COOKIE, "")
            if not hmac.compare_digest(got.encode(), token.encode()):
                return web.Response(status=403, text="forbidden")
            return await handler(request)

        last: OSError | None = None
        for port in range(self.ui_port, self.ui_port + PORT_TRIES):
            app = create_app(node, port=port)
            if token:
                app.middlewares.append(require_token)
            runner = web.AppRunner(app, access_log=None)
            await runner.setup()
            try:
                await web.TCPSite(runner, "127.0.0.1", port).start()
            except OSError as e:
                last = e
                await runner.cleanup()
                continue
            self.runner, self.port = runner, port
            return
        self.error = f"cannot listen on 127.0.0.1:{self.ui_port}..{self.ui_port + PORT_TRIES - 1}: {last}"
        raise last or OSError(self.error)

    # -------------------------------------------------------------- events -> app

    def _on_event(self, ev: dict) -> None:
        if ev.get("ev") in ("call", "floor", "conn") and self._ready.is_set():
            self._notify(running=True)

    def status(self) -> dict:
        node = self.node
        st = {"running": self.loop is not None and self.port is not None and not self.thread_done,
              "port": self.port, "error": self.error, "serve_invite": self.serve_invite}
        if node is not None:
            st.update(conn=node.conn_state, server=node.server_name,
                      voice_available=node.voice_available,
                      voice_busy=bool(node.call is not None or node.transmitting or node.floors))
        return st

    @property
    def thread_done(self) -> bool:
        return not self.thread.is_alive()

    def _notify(self, running: bool) -> None:
        if self.listener is None:
            return
        try:
            st = self.status()
            st["running"] = running
            self.listener.onStatus(json.dumps(st))
        except Exception:
            log.exception("status listener failed")

    # -------------------------------------------------------------- control

    def call_soon(self, fn) -> None:
        loop = self.loop
        if loop is None or loop.is_closed():
            raise RuntimeError("daemon not running")
        loop.call_soon_threadsafe(fn)

    def request_stop(self) -> None:
        if self._stop is not None:
            try:
                self.call_soon(self._stop.set)
            except RuntimeError:
                pass


# ------------------------------------------------------------------ public API (Kotlin)

def start(files_dir: str, ui_port: int = 8765, token: str = "", serve: bool = False,
          serve_open: bool = False, serve_port: int = 47800, invite: str | None = None,
          codec2_lib: str | None = None, device_name: str | None = None, listener=None,
          timeout: float = 120.0) -> str:
    """Start the daemon (no-op if running). Returns the status JSON once the UI is up, or
    after ``timeout`` with ``running: false`` while it is still starting (``listener``
    then gets ``onStatus`` when it is up). Raises RuntimeError if startup failed."""
    global _daemon
    _setup_logging()
    if codec2_lib:
        os.environ["LBC_CODEC2_LIB"] = codec2_lib   # read by lbc.codec2 on first load
    if device_name and not any(os.environ.get(v) for v in ("LOGNAME", "USER", "LNAME", "USERNAME")):
        os.environ["USER"] = device_name           # default display name (getpass.getuser)
    with _lock:
        if _daemon is not None and not _daemon.thread_done:
            return json.dumps(_daemon.status())
        d = _Daemon(files_dir, int(ui_port), token or "", bool(serve), bool(serve_open),
                    int(serve_port), invite or None, listener)
        _daemon = d
        d.thread.start()
    if not d._ready.wait(timeout):
        log.warning("daemon still starting after %.0f s", timeout)
        return json.dumps({**d.status(), "running": False})
    if d.thread_done or d.port is None:
        raise RuntimeError(d.error or "daemon failed to start")
    return json.dumps(d.status())


def stop(timeout: float = 10.0) -> None:
    global _daemon
    with _lock:
        d, _daemon = _daemon, None
    if d is None:
        return
    d.request_stop()
    d.thread.join(timeout)


def status() -> str:
    d = _daemon
    if d is None:
        return json.dumps({"running": False})
    return json.dumps(d.status())


def connect(invite: str) -> None:
    """Connect to ``invite`` (lbc1:...) like the UI's connect op; result shows in the UI."""
    d = _daemon
    if d is None or d.node is None:
        raise RuntimeError("daemon not running")
    node = d.node
    d.call_soon(lambda: asyncio.ensure_future(node.handle_op({"op": "connect", "invite": invite})))


def codec2_info() -> str:
    from lbc import codec2
    return json.dumps({"available": codec2.available(), "error": codec2.load_error(),
                       "lib": os.environ.get("LBC_CODEC2_LIB")})
