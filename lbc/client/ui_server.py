"""Local UI server (SPEC §8): serves lbc/web/ and the ``/ws`` WebSocket API.

A thin layer over ``ClientNode``: one node subscription fans events out to every open UI
tab (each tab has its own bounded send queue, so a stuck tab cannot block the daemon).
"""
from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import sys
from pathlib import Path

from aiohttp import WSMsgType, web

log = logging.getLogger(__name__)

def _find_web_dir() -> Path:
    """lbc/web next to the package; in a PyInstaller bundle it is unpacked under
    ``sys._MEIPASS/lbc/web`` (normally the same path, but be explicit)."""
    here = Path(__file__).resolve().parent.parent / "web"
    if here.is_dir():
        return here
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass and (Path(meipass) / "lbc" / "web").is_dir():
        return Path(meipass) / "lbc" / "web"
    return here


WEB_DIR = _find_web_dir()
# Explicit types for the UI's files: on Windows, mimetypes consults the registry, where
# ".js" is often mapped to text/plain, and browsers refuse to load an AudioWorklet module
# served with a non-JavaScript type.
CONTENT_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".mjs": "text/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".json": "application/json",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".ico": "image/x-icon",
    ".webmanifest": "application/manifest+json",
    ".wasm": "application/wasm",
}
AUDIO_IN = 0x01
AUDIO_OUT = b"\x02"
QUEUE_MAX = 2000          # per-tab outbound backlog (events + audio)
AUDIO_BACKLOG = 50        # drop playback chunks (1 s) rather than let latency build up
MAX_MSG = 1 << 20

NODE_KEY = web.AppKey("node", object)
CLIENTS_KEY = web.AppKey("clients", set)
PORT_KEY = web.AppKey("port", object)
UNSUB_KEY = web.AppKey("unsub", list)


def is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class _Client:
    def __init__(self, ws: web.WebSocketResponse):
        self.ws = ws
        self.queue: asyncio.Queue = asyncio.Queue(QUEUE_MAX)
        self.task: asyncio.Task | None = None

    def put_text(self, text: str) -> None:
        try:
            self.queue.put_nowait(text)
        except asyncio.QueueFull:
            log.warning("UI tab is not reading; closing it")
            asyncio.ensure_future(self.ws.close())

    def put_audio(self, data: bytes) -> None:
        if self.queue.qsize() < AUDIO_BACKLOG:
            self.queue.put_nowait(data)

    async def pump(self) -> None:
        try:
            while True:
                item = await self.queue.get()
                if isinstance(item, str):
                    await self.ws.send_str(item)
                else:
                    await self.ws.send_bytes(item)
        except (ConnectionError, RuntimeError, asyncio.CancelledError):
            pass


def allowed_origins(port: int) -> set[str]:
    return {f"http://127.0.0.1:{port}", f"http://localhost:{port}"}


def _local_port(request: web.Request) -> int | None:
    sock = request.transport.get_extra_info("sockname") if request.transport else None
    if sock:
        return sock[1]
    return request.app[PORT_KEY]


async def ws_handler(request: web.Request) -> web.StreamResponse:
    node = request.app[NODE_KEY]
    origin = request.headers.get("Origin")
    port = request.app[PORT_KEY] or _local_port(request)
    if origin not in allowed_origins(port):
        log.warning("rejected WebSocket from origin %r", origin)
        return web.Response(status=403, text="forbidden origin")
    ws = web.WebSocketResponse(heartbeat=30, max_msg_size=MAX_MSG)
    await ws.prepare(request)
    client = _Client(ws)
    # No await between the snapshot and joining the broadcast set: no event is lost or
    # delivered ahead of the snapshot.
    client.put_text(json.dumps(node.snapshot()))
    request.app[CLIENTS_KEY].add(client)
    client.task = asyncio.ensure_future(client.pump())
    try:
        async for msg in ws:
            if msg.type == WSMsgType.TEXT:
                try:
                    op = json.loads(msg.data)
                except ValueError:
                    client.put_text(json.dumps({"ev": "error", "text": "bad json"}))
                    continue
                if not isinstance(op, dict):
                    client.put_text(json.dumps({"ev": "error", "text": "op must be an object"}))
                    continue
                await node.handle_op(op)
            elif msg.type == WSMsgType.BINARY:
                data = msg.data
                if len(data) > 1 and data[0] == AUDIO_IN:
                    node.push_pcm(bytes(data[1:]))
            elif msg.type == WSMsgType.ERROR:
                break
    finally:
        request.app[CLIENTS_KEY].discard(client)
        if client.task:
            client.task.cancel()
    return ws


def _static_handler(web_dir: Path):
    files = {p.name for p in web_dir.iterdir() if p.is_file()} if web_dir.is_dir() else set()

    async def handler(request: web.Request) -> web.StreamResponse:
        name = request.match_info.get("name") or "index.html"
        if name not in files:
            raise web.HTTPNotFound()
        headers = {"Cache-Control": "no-cache"}
        ctype = CONTENT_TYPES.get(Path(name).suffix.lower())
        if ctype:
            headers["Content-Type"] = ctype
        return web.FileResponse(web_dir / name, headers=headers)
    return handler


def create_app(node, *, port: int | None = None, web_dir: Path = WEB_DIR) -> web.Application:
    """``port``: the UI port used for the Origin check (None = the socket's local port)."""
    app = web.Application()
    app[NODE_KEY] = node
    app[CLIENTS_KEY] = set()
    app[PORT_KEY] = port
    static = _static_handler(Path(web_dir))
    app.router.add_get("/ws", ws_handler)
    app.router.add_get("/", static)
    app.router.add_get("/{name}", static)

    def on_event(ev: dict) -> None:
        text = json.dumps(ev)
        for c in list(app[CLIENTS_KEY]):
            c.put_text(text)

    def on_audio(pcm: bytes) -> None:
        data = AUDIO_OUT + pcm
        for c in list(app[CLIENTS_KEY]):
            c.put_audio(data)

    async def startup(app):
        app[UNSUB_KEY] = [node.subscribe(on_event), node.subscribe_audio(on_audio)]

    async def shutdown(app):
        for unsub in app.get(UNSUB_KEY, []):
            unsub()
        for c in list(app[CLIENTS_KEY]):
            await c.ws.close(code=1001, message=b"daemon shutting down")

    app.on_startup.append(startup)
    app.on_shutdown.append(shutdown)
    return app


class InsecureBindError(ValueError):
    """``start_ui`` was asked to bind a non-loopback address without ``insecure_bind``."""


async def start_ui(node, host: str = "127.0.0.1", port: int = 8765, *,
                   insecure_bind: bool = False) -> web.AppRunner:
    """Serve the UI. A non-loopback ``host`` is refused unless ``insecure_bind``: the Origin
    check only stops browsers, any other program that can reach the port can drive the
    daemon (and read the invite / PSK it shows in --serve mode)."""
    if not is_loopback(host):
        if not insecure_bind:
            raise InsecureBindError(
                f"refusing to serve the UI on non-loopback address {host!r} "
                "(anyone who can reach it can drive this daemon); pass --ui-insecure-bind "
                "to do it anyway")
        log.warning("UI bound to non-loopback address %s: anyone who can reach it and fake the "
                    "Origin header can drive this daemon", host)
    app = create_app(node, port=port)
    runner = web.AppRunner(app, access_log=None)
    await runner.setup()
    site = web.TCPSite(runner, host, port)
    await site.start()
    return runner
