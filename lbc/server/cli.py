"""`lbc keygen`, `lbc server`, `lbc invite` (SPEC §3, §7)."""
from __future__ import annotations

import argparse
import asyncio
import base64
import logging
import os
import secrets
import signal
import sys
from pathlib import Path

from lbc import identity
from lbc.transport import PROFILES

log = logging.getLogger("lbc.server")

ENV_KEY = "LBC_SERVER_KEY"
ENV_PSK = "LBC_PSK"


def _err(msg: str) -> int:
    print(f"lbc: error: {msg}", file=sys.stderr)
    return 2


def _warn(msg: str) -> None:
    bar = "!" * 72
    print(f"{bar}\nWARNING: {msg}\n{bar}", file=sys.stderr, flush=True)


def _b64_32(text: str, what: str) -> bytes:
    try:
        raw = base64.b64decode(text.strip(), validate=True)
    except ValueError:
        raise ValueError(f"{what} is not valid base64") from None
    if len(raw) != 32:
        raise ValueError(f"{what} must decode to exactly 32 bytes")
    return raw


def load_secret(path: str | None, env: str, what: str) -> tuple[bytes | None, str]:
    """Load a base64 32-byte secret from a file (created with a fresh random value if it
    does not exist yet), else an env var. Returns (value|None, source)."""
    if path:
        p = Path(path).expanduser()
        if not p.exists():
            secret = secrets.token_bytes(32) if what == "psk" else identity.generate_private_key()
            identity.save_key(p, secret)
            print(f"created new {what} file {p}", file=sys.stderr, flush=True)
            return secret, f"new file {p}"
        return _b64_32(p.read_text(), f"{what} file {path}"), f"file {path}"
    val = os.environ.get(env)
    if val:
        return _b64_32(val, f"${env}"), f"${env}"
    return None, ""


def load_allowlist(path: str) -> set[bytes]:
    keys = set()
    for n, line in enumerate(Path(path).expanduser().read_text().splitlines(), 1):
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        try:
            keys.add(_b64_32(line, f"allowlist line {n}"))
        except ValueError as e:
            raise ValueError(f"{path}: {e}") from None
    return keys


# ---------------------------------------------------------------------------------------
def cmd_keygen(args) -> int:
    if args.psk:
        secret = secrets.token_bytes(32)
        text = base64.b64encode(secret).decode()
        if args.output:
            p = Path(args.output).expanduser()
            if p.exists() and not args.force:
                return _err(f"{p} exists (use --force to overwrite)")
            identity.save_key(p, secret)      # same format: base64 of 32 bytes, mode 0600
            print(f"psk written to {p}")
        else:
            print(f"psk: {text}")
        return 0
    priv = identity.generate_private_key()
    pub = identity.public_key(priv)
    if args.output:
        p = Path(args.output).expanduser()
        if p.exists() and not args.force:
            return _err(f"{p} exists (use --force to overwrite)")
        identity.save_key(p, priv)
        print(f"private key written to {p}")
    else:
        print(f"private:     {base64.b64encode(priv).decode()}")
    print(f"public:      {base64.b64encode(pub).decode()}")
    print(f"fingerprint: {identity.fingerprint(pub)}")
    return 0


def cmd_invite(args) -> int:
    try:
        priv = identity.load_key(args.key)
        psk = identity.OPEN_PSK if args.open else _b64_32(Path(args.psk).read_text(), "psk file")
    except (OSError, ValueError) as e:
        return _err(str(e))
    inv = identity.Invite(args.host, args.port, identity.public_key(priv), psk, args.name)
    print(identity.encode_invite(inv))
    return 0


def build_config(args):
    """Resolve key / psk / allowlist from args + env into a RelayConfig.

    Returns ``(config, generated)``; ``generated`` is True when the key or PSK was made up
    on the spot (the invite must then be printed or nobody could join). Raises ValueError /
    OSError for unreadable or invalid inputs.
    """
    from lbc.server.relay import RelayConfig

    key, key_src = load_secret(args.key, ENV_KEY, "key")
    psk, psk_src = (identity.OPEN_PSK, "--open") if args.open else load_secret(args.psk, ENV_PSK, "psk")
    allow = load_allowlist(args.allow) if args.allow else None
    generated = False
    if key is None:
        key = identity.generate_private_key()
        generated = True
        _warn("no server key given (--key / $LBC_SERVER_KEY): generated a temporary one.\n"
              "Invites and the fingerprint WILL CHANGE when the server restarts.\n"
              "Create a persistent key with: lbc keygen -o server.key")
    else:
        log.info("server key from %s", key_src)
    if psk is None:
        psk = secrets.token_bytes(32)
        generated = True
        _warn("no PSK given (--psk / $LBC_PSK / --open): generated a temporary one.\n"
              "Invites WILL CHANGE when the server restarts.\n"
              "Create a persistent PSK with: lbc keygen --psk -o server.psk")
    else:
        log.info("psk from %s", psk_src)
    channels = tuple(c.strip() for c in (args.channels or "").split(",") if c.strip())
    if args.profile not in PROFILES:
        raise ValueError(f"unknown profile {args.profile!r} (choose from {', '.join(PROFILES)})")
    profile = PROFILES[args.profile]
    sync_limit = args.sync_limit if args.sync_limit is not None else profile.sync_limit
    return RelayConfig(static_priv=key, psk=psk, host=args.host, port=args.port, name=args.name,
                       allow_keys=allow, default_channels=channels, history_limit=args.history,
                       sync_limit=sync_limit, profile=profile, discovery=args.discovery,
                       public_host=args.public_host, public_port=args.public_port), generated


async def run_server(cfg, print_invite: bool) -> None:
    from lbc.server.relay import Relay

    relay = Relay(cfg)
    await relay.start()
    host, port = relay.local_addr[:2]
    print(f"LBC relay '{cfg.name}' listening on udp {host}:{port}", flush=True)
    print(f"fingerprint: {relay.fingerprint}", flush=True)
    print(f"mode:        {'OPEN (no PSK)' if relay.open else 'PSK'}"
          f"{', allowlist of %d keys' % len(cfg.allow_keys) if cfg.allow_keys is not None else ''}",
          flush=True)
    if print_invite:
        if not cfg.public_host:
            print("note: --public-host not set; the invite uses a guessed local address",
                  file=sys.stderr, flush=True)
        print(f"invite:      {relay.invite()}", flush=True)

    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop.set)
        except (NotImplementedError, RuntimeError):
            pass
    try:
        await stop.wait()
    finally:
        print("shutting down", flush=True)
        await relay.stop()


def cmd_server(args) -> int:
    try:
        cfg, generated = build_config(args)
    except (OSError, ValueError) as e:
        return _err(str(e))
    try:
        asyncio.run(run_server(cfg, args.print_invite or generated))
    except OSError as e:
        return _err(f"cannot start server: {e}")
    except KeyboardInterrupt:
        pass
    return 0


# ---------------------------------------------------------------------------------------
def register(sub) -> None:
    p = sub.add_parser("keygen", help="generate a static key (or a PSK with --psk)")
    p.add_argument("-o", "--output", metavar="FILE", help="write to FILE (base64, mode 0600)")
    p.add_argument("--psk", action="store_true", help="generate a 32-byte network PSK instead")
    p.add_argument("--force", action="store_true", help="overwrite an existing file")
    p.set_defaults(func=cmd_keygen)

    p = sub.add_parser("server", help="run the relay server",
                       description="Run the LBC relay. Key and PSK come from --key/--psk files, "
                                   f"else ${ENV_KEY}/${ENV_PSK} (base64), else are generated "
                                   "(temporary: invites change on restart).")
    p.add_argument("--host", default="0.0.0.0", help="bind address (default 0.0.0.0)")
    p.add_argument("--port", type=int, default=47800, help="UDP port (default 47800)")
    p.add_argument("--key", metavar="FILE", help="server static key file (base64)")
    g = p.add_mutually_exclusive_group()
    g.add_argument("--psk", metavar="FILE", help="network PSK file (base64 of 32 bytes)")
    g.add_argument("--open", action="store_true", help="open mode: no PSK (LAN / ad hoc)")
    p.add_argument("--name", default="lbc", help="server name shown to clients")
    p.add_argument("--allow", metavar="FILE", help="allowlist: one base64 client pubkey per line")
    p.add_argument("--channels", default="general",
                   help="comma-separated default channels (default: general)")
    p.add_argument("--history", type=int, default=10000, help="event ring buffer size")
    p.add_argument("--sync-limit", type=int, default=None,
                   help="max events sent on sync (default: from profile)")
    p.add_argument("--profile", default="broadband", choices=sorted(PROFILES),
                   help="link profile / pacing default (default broadband)")
    p.add_argument("--discovery", action="store_true", help="send LAN discovery beacons")
    p.add_argument("--public-host", metavar="HOST", help="host name/IP put into invites")
    p.add_argument("--public-port", metavar="PORT", type=int,
                   help="UDP port put into invites, if NAT/docker maps a different one")
    p.add_argument("--print-invite", action="store_true", help="print the invite at startup")
    p.set_defaults(func=cmd_server)

    p = sub.add_parser("invite", help="print an invite string without running a server")
    p.add_argument("--key", metavar="FILE", required=True, help="server static key file")
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--psk", metavar="FILE", help="network PSK file")
    g.add_argument("--open", action="store_true", help="open-mode server (no PSK)")
    p.add_argument("--host", required=True, help="host name/IP clients connect to")
    p.add_argument("--port", type=int, default=47800)
    p.add_argument("--name", default="lbc")
    p.set_defaults(func=cmd_invite)


def main(argv=None) -> int:
    """Standalone entry (server subcommands only); `lbc` normally dispatches here."""
    parser = argparse.ArgumentParser(prog="lbc")
    parser.add_argument("-v", "--verbose", action="store_true")
    sub = parser.add_subparsers(dest="command", required=True)
    register(sub)
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    return args.func(args) or 0


if __name__ == "__main__":
    sys.exit(main())
