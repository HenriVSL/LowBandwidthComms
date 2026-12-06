"""`lbc client` (SPEC §8): client daemon + local web UI, optionally with an embedded relay."""
from __future__ import annotations

import argparse
import asyncio
import logging
import secrets
import sys
import webbrowser
from pathlib import Path

from lbc import identity, oscompat, paths
from lbc.transport import PROFILES

log = logging.getLogger("lbc.client")


def register(sub) -> None:
    p = sub.add_parser("client", help="run the client daemon and local web UI",
                       description="Run the LBC client daemon; open the printed URL in a browser.")
    p.add_argument("--invite", help="invite string (lbc1:...) to connect to (saved for next time)")
    p.add_argument("--name", help="display name")
    p.add_argument("--profile", choices=list(PROFILES), help="link profile (saved)")
    p.add_argument("--rate", type=int, metavar="BPS", help="downlink / pacing rate override, 0 = unpaced")
    p.add_argument("--mtu", type=int, metavar="N", help="MTU override (UDP payload bytes)")
    p.add_argument("--ui-port", type=int, default=8765, help="local UI port (default 8765)")
    p.add_argument("--ui-host", default="127.0.0.1",
                   help="local UI bind address (default 127.0.0.1; a non-loopback address "
                        "also needs --ui-insecure-bind)")
    p.add_argument("--ui-insecure-bind", action="store_true",
                   help="allow --ui-host to be a non-loopback address (UNSAFE: anyone who can "
                        "reach the port can control the daemon and see the invite)")
    cfg_dir = paths.config_dir()
    p.add_argument("--identity", default=str(cfg_dir / "identity.key"),
                   help=f"identity key file, created if missing (default {cfg_dir / 'identity.key'})")
    p.add_argument("--config", default=str(cfg_dir / "client.json"),
                   help=f"settings file (default {cfg_dir / 'client.json'})")
    p.add_argument("--open-browser", action="store_true", help="open the UI in a web browser")
    p.add_argument("--serve", action="store_true",
                   help="also run a relay on this host (LAN fallback) and connect to it")
    p.add_argument("--open", action="store_true",
                   help="with --serve: open network (no PSK, joinable from the LAN beacon)")
    p.add_argument("--serve-port", type=int, default=47800, help="relay UDP port with --serve")
    p.set_defaults(func=run)


def run(args) -> int:
    try:
        return asyncio.run(main(args))
    except KeyboardInterrupt:
        return 0


def _serve_secrets(open_: bool, cfg_dir: Path | None = None) -> tuple[bytes, bytes]:
    """Relay key + PSK for --serve, persisted so the invite stays the same across runs."""
    cfg_dir = paths.config_dir() if cfg_dir is None else Path(cfg_dir)
    key = identity.load_or_create_key(cfg_dir / "serve.key")
    if open_:
        return key, identity.OPEN_PSK
    psk_path = (cfg_dir / "serve.psk").expanduser()
    if psk_path.exists():
        return key, identity.load_key(psk_path)
    psk = secrets.token_bytes(32)
    identity.save_key(psk_path, psk)
    return key, psk


class DaemonError(Exception):
    """Startup failure with a message for the user and a process exit code."""

    def __init__(self, msg: str, code: int = 1):
        super().__init__(msg)
        self.code = code


class ClientDaemon:
    """Client node + local UI server (+ optional embedded relay), as run by ``lbc client``
    and by the Windows GUI (lbc.winapp). All methods run on the daemon's event loop."""

    def __init__(self, args):
        self.args = args
        self.node = None
        self.relay = None
        self.runner = None
        self.url: str | None = None
        self.serve_port = getattr(args, "serve_port", 47800)
        self.serve_open = bool(getattr(args, "open", False))

    @property
    def fp(self) -> str | None:
        return self.node.fp if self.node is not None else None

    async def start(self) -> None:
        """Raises DaemonError (after undoing partial startup is left to ``stop()``)."""
        from lbc.client.node import ClientConfig, ClientNode, validate_settings
        from lbc.client.ui_server import is_loopback, start_ui

        args = self.args
        insecure = getattr(args, "ui_insecure_bind", False)
        if not is_loopback(args.ui_host) and not insecure:
            raise DaemonError(
                f"refusing to serve the UI on non-loopback address {args.ui_host!r}: anyone "
                f"who can reach it can drive this daemon (the Origin check only stops "
                f"browsers). Use --ui-insecure-bind to do it anyway.", 2)
        if args.open and not args.serve:
            log.warning("--open only has an effect together with --serve")
        priv = identity.load_or_create_key(args.identity)
        cfg = ClientConfig.load(args.config)
        cli_settings = {k: v for k, v in (("name", args.name), ("profile", args.profile),
                                          ("rate_bps", args.rate), ("mtu", args.mtu))
                        if v is not None}
        _, errs = validate_settings(cli_settings)
        if errs:
            raise DaemonError("; ".join(errs), 2)
        invite = None
        if args.invite:
            try:
                invite = identity.decode_invite(args.invite)
            except ValueError as e:
                raise DaemonError(f"invalid invite: {e}", 2) from None

        self.node = node = ClientNode(priv, cfg)
        await node.start()
        if cli_settings:
            node.apply_settings(cli_settings)
        if args.serve:
            await self.set_serving(True)
        elif invite is not None:
            node.connect(invite)
        elif cfg.invite and cfg.auto_connect:
            try:
                node.connect(cfg.invite)
            except ValueError as e:
                log.warning("ignoring saved invite: %s", e)

        try:
            self.runner = await start_ui(node, args.ui_host, args.ui_port,
                                         insecure_bind=insecure)
        except OSError as e:
            raise DaemonError(f"cannot listen on {args.ui_host}:{args.ui_port}: {e}", 1) from None
        host = "127.0.0.1" if args.ui_host in ("0.0.0.0", "::") else args.ui_host
        port = args.ui_port
        if not port:                          # --ui-port 0: whatever the OS picked
            addrs = self.runner.addresses
            port = addrs[0][1] if addrs else port
        if ":" in host:
            host = f"[{host}]"
        self.url = f"http://{host}:{port}/"

    @property
    def serving(self) -> bool:
        return self.relay is not None

    async def set_serving(self, on: bool) -> None:
        """Start / stop the embedded LAN relay (``--serve``). Starting connects this client
        to it over loopback; stopping reconnects to the saved invite (if auto-connect is
        on). Raises DaemonError if the relay's UDP port cannot be opened."""
        node = self.node
        if on and self.relay is None:
            from lbc.server.relay import Relay, RelayConfig
            key, psk = _serve_secrets(self.serve_open)
            relay = Relay(RelayConfig(static_priv=key, psk=psk, port=self.serve_port,
                                      name=f"{node.config.name}'s relay", discovery=True,
                                      profile=PROFILES[node.config.profile]))
            try:
                await relay.start()
            except OSError as e:
                await relay.stop()
                raise DaemonError(f"cannot start relay on UDP {self.serve_port}: {e}", 1) from None
            self.relay = relay
            self.serve_port = int(relay.local_addr[1])
            inv_str = relay.invite()
            print(f"Serving relay on UDP {self.serve_port} ({'OPEN' if relay.open else 'PSK'})."
                  f" Invite for others:\n  {inv_str}", flush=True)
            log.debug("serving relay on UDP %s; invite: %s", self.serve_port, inv_str)
            node.set_serving(inv_str, relay.open)
            local = identity.decode_invite(inv_str)
            local.host = "127.0.0.1"
            node.connect(local, persist=False)
        elif not on and self.relay is not None:
            relay, self.relay = self.relay, None
            node.clear_serving()
            node.disconnect()
            await relay.stop()
            cfg = node.config
            if cfg.invite and cfg.auto_connect:
                try:
                    node.connect(cfg.invite)
                except ValueError as e:
                    log.warning("ignoring saved invite: %s", e)
            log.info("stopped serving the LAN relay")

    async def stop(self) -> None:
        runner, self.runner = self.runner, None
        if runner is not None:
            await runner.cleanup()
        if self.node is not None:
            await self.node.stop()
        relay, self.relay = self.relay, None
        if relay is not None:
            await relay.stop()


async def main(args) -> int:
    daemon = ClientDaemon(args)
    try:
        try:
            await daemon.start()
        except DaemonError as e:
            print(f"lbc client: error: {e}", file=sys.stderr)
            return e.code
        print(f"LBC client UI: {daemon.url}  (fingerprint {daemon.fp})", flush=True)
        if args.open_browser:
            webbrowser.open(daemon.url)

        stop = asyncio.Event()
        restore = oscompat.install_stop_handlers(asyncio.get_running_loop(), stop.set)
        try:
            await stop.wait()
        finally:
            restore()
        log.info("shutting down")
        return 0
    finally:
        await daemon.stop()
