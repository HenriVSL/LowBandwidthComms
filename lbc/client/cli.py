"""`lbc client` (SPEC §8): client daemon + local web UI, optionally with an embedded relay."""
from __future__ import annotations

import argparse
import asyncio
import logging
import secrets
import signal
import sys
import webbrowser
from pathlib import Path

from lbc import identity
from lbc.transport import PROFILES

log = logging.getLogger("lbc.client")

CONFIG_DIR = Path("~/.config/lbc")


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
    p.add_argument("--identity", default=str(CONFIG_DIR / "identity.key"),
                   help="identity key file (created if missing)")
    p.add_argument("--config", default=str(CONFIG_DIR / "client.json"), help="settings file")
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


def _serve_secrets(open_: bool) -> tuple[bytes, bytes]:
    """Relay key + PSK for --serve, persisted so the invite stays the same across runs."""
    key = identity.load_or_create_key(CONFIG_DIR / "serve.key")
    if open_:
        return key, identity.OPEN_PSK
    psk_path = (CONFIG_DIR / "serve.psk").expanduser()
    if psk_path.exists():
        return key, identity.load_key(psk_path)
    psk = secrets.token_bytes(32)
    identity.save_key(psk_path, psk)
    return key, psk


async def main(args) -> int:
    from lbc.client.node import ClientConfig, ClientNode, validate_settings
    from lbc.client.ui_server import is_loopback, start_ui

    insecure = getattr(args, "ui_insecure_bind", False)
    if not is_loopback(args.ui_host) and not insecure:
        print(f"lbc client: error: refusing to serve the UI on non-loopback address "
              f"{args.ui_host!r}: anyone who can reach it can drive this daemon (the Origin "
              f"check only stops browsers). Use --ui-insecure-bind to do it anyway.",
              file=sys.stderr)
        return 2
    if args.open and not args.serve:
        log.warning("--open only has an effect together with --serve")
    priv = identity.load_or_create_key(args.identity)
    cfg = ClientConfig.load(args.config)
    node = ClientNode(priv, cfg)

    cli_settings = {k: v for k, v in (("name", args.name), ("profile", args.profile),
                                      ("rate_bps", args.rate), ("mtu", args.mtu)) if v is not None}
    _, errs = validate_settings(cli_settings)
    if errs:
        print(f"lbc client: error: {'; '.join(errs)}", file=sys.stderr)
        return 2
    invite = None
    if args.invite:
        try:
            invite = identity.decode_invite(args.invite)
        except ValueError as e:
            print(f"lbc client: error: invalid invite: {e}", file=sys.stderr)
            return 2

    relay = None
    runner = None
    await node.start()
    try:
        if cli_settings:
            node.apply_settings(cli_settings)
        if args.serve:
            from lbc.server.relay import Relay, RelayConfig
            key, psk = _serve_secrets(args.open)
            relay = Relay(RelayConfig(static_priv=key, psk=psk, port=args.serve_port,
                                      name=f"{cfg.name}'s relay", discovery=True,
                                      profile=PROFILES[cfg.profile]))
            try:
                await relay.start()
            except OSError as e:
                print(f"lbc client: error: cannot start relay on UDP {args.serve_port}: {e}",
                      file=sys.stderr)
                relay = None
                return 1
            inv_str = relay.invite()
            print(f"Serving relay on UDP {args.serve_port} ({'OPEN' if relay.open else 'PSK'})."
                  f" Invite for others:\n  {inv_str}", flush=True)
            node.set_serving(inv_str, relay.open)
            local = identity.decode_invite(inv_str)
            local.host = "127.0.0.1"
            node.connect(local, persist=False)
        elif invite is not None:
            node.connect(invite)
        elif cfg.invite and cfg.auto_connect:
            try:
                node.connect(cfg.invite)
            except ValueError as e:
                log.warning("ignoring saved invite: %s", e)

        try:
            runner = await start_ui(node, args.ui_host, args.ui_port, insecure_bind=insecure)
        except OSError as e:
            print(f"lbc client: error: cannot listen on {args.ui_host}:{args.ui_port}: {e}",
                  file=sys.stderr)
            return 1
        host = "127.0.0.1" if args.ui_host in ("0.0.0.0", "::") else args.ui_host
        url = f"http://{host}:{args.ui_port}/"
        print(f"LBC client UI: {url}  (fingerprint {node.fp})", flush=True)
        if args.open_browser:
            webbrowser.open(url)

        stop = asyncio.Event()
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                loop.add_signal_handler(sig, stop.set)
            except (NotImplementedError, RuntimeError):
                pass
        await stop.wait()
        log.info("shutting down")
        return 0
    finally:
        if runner is not None:
            await runner.cleanup()
        await node.stop()
        if relay is not None:
            await relay.stop()
