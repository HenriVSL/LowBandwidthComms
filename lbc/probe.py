"""`lbc probe`: check that an LBC relay is reachable and accepts our invite.

Connects with a throwaway identity (generated in memory, never saved), does a real Noise
handshake and, by default, a ``C_SYNC``, then prints the server name, fingerprint, epoch,
user / channel counts and round-trip time. Exit status: 0 = OK, 1 = the server did not
answer / refused / misbehaved, 2 = bad input (invite, key, PSK).

Footprint on the relay:

* ``--no-sync`` (handshake only): the relay only *reserves* a uid for the unconfirmed
  handshake; it expires on its own and no user is created (SPEC §5.5). The probe never
  sends a DATA packet, so the session is never confirmed. Use this for anything
  repeated (Docker HEALTHCHECK, monitoring).
* default (handshake + ``C_SYNC``): the relay registers the throwaway key as a user
  named ``lbc-probe``, auto-joins it to the default channels (a visible "joined" event)
  and keeps that offline user until it restarts. Fine for a one-off check; do not run it
  in a loop.

Usage:
    lbc probe --invite 'lbc1:...'            # from anywhere
    lbc probe --local                        # inside the server container / host
    lbc probe --healthcheck                  # Docker HEALTHCHECK preset (see below)
    python -m lbc.probe ...                  # same, without the `lbc` entry point
"""
from __future__ import annotations

import argparse
import asyncio
import base64
import json
import logging
import os
import socket
import sys
import time
from pathlib import Path

from lbc import identity, messages as M
from lbc.transport import PROFILES

ENV_KEY = "LBC_SERVER_KEY"          # same variables as `lbc server`
ENV_PSK = "LBC_PSK"
ENV_PORT = "LBC_PORT"               # local port override for --local (default 47800)
DEFAULT_PORT = 47800
# Where docker/docker-compose.yml "option B" mounts file-based secrets.
SECRET_FILES = ("/run/secrets/server.key", "/run/secrets/server.psk")
PROBE_NAME = "lbc-probe"

EXIT_OK, EXIT_FAIL, EXIT_USAGE = 0, 1, 2

NO_ANSWER_HINT = (
    "From the client side these causes look identical: the server is not running; a "
    "firewall / cloud security group blocks UDP {port} inbound; the host or port in the "
    "invite is wrong (or a NAT port mapping is missing); the PSK or server key does not "
    "match the running server (it silently drops handshakes it cannot authenticate); or "
    "the server refuses this key (allowlist, user limit).")


class ProbeError(Exception):
    def __init__(self, msg: str, code: int = EXIT_FAIL):
        super().__init__(msg)
        self.code = code


def _b64_32(text: str, what: str) -> bytes:
    try:
        raw = base64.b64decode(text.strip(), validate=True)
    except ValueError:
        raise ProbeError(f"{what} is not valid base64", EXIT_USAGE) from None
    if len(raw) != 32:
        raise ProbeError(f"{what} must decode to exactly 32 bytes", EXIT_USAGE)
    return raw


def _read_secret(path: str, what: str) -> bytes:
    try:
        text = Path(path).expanduser().read_text()
    except OSError as e:
        raise ProbeError(f"cannot read {what} file {path}: {e.strerror or e}", EXIT_USAGE) from None
    return _b64_32(text, f"{what} file {path}")


def local_credentials(key_file: str | None = None, psk_file: str | None = None,
                      open_mode: bool = False, try_secret_files: bool = False):
    """Server private key + PSK for --local: files, else $LBC_SERVER_KEY / $LBC_PSK, else
    (``try_secret_files``) the docker-compose secret mounts. Returns ``(priv, psk, source)``
    or ``(None, None, why)`` when nothing is configured. Raises ProbeError for bad input."""
    srcs = []

    def pick(flag_file, env, secret_file, what):
        if flag_file:
            srcs.append(f"{what} file {flag_file}")
            return _read_secret(flag_file, what)
        if os.environ.get(env):
            srcs.append(f"${env}")
            return _b64_32(os.environ[env], f"${env}")
        if try_secret_files and Path(secret_file).is_file():
            srcs.append(secret_file)
            return _read_secret(secret_file, what)
        return None

    key = pick(key_file, ENV_KEY, SECRET_FILES[0], "key")
    if open_mode:
        srcs.append("--open")
        psk = identity.OPEN_PSK
    else:
        psk = pick(psk_file, ENV_PSK, SECRET_FILES[1], "psk")
    if key is None or psk is None:
        missing = " and ".join(w for w, v in (("server key", key), ("PSK", psk)) if v is None)
        return None, None, (f"no {missing} configured (--key/--psk/--open or "
                            f"${ENV_KEY}/${ENV_PSK})")
    return key, psk, ", ".join(srcs)


def udp_port_bound(port: int) -> bool | None:
    """True if some socket in this network namespace is bound to UDP ``port`` (Linux
    /proc/net/udp*), False if not, None if that cannot be determined."""
    seen_any = False
    for path in ("/proc/net/udp", "/proc/net/udp6"):
        try:
            lines = Path(path).read_text().splitlines()[1:]
        except OSError:
            continue
        seen_any = True
        for line in lines:
            parts = line.split()
            if len(parts) > 1 and parts[1].rsplit(":", 1)[-1].upper() == f"{port:04X}":
                return True
    return False if seen_any else None


# ---------------------------------------------------------------------------------------
async def _pick_bind(host: str, port: int) -> tuple:
    """Bind address family matching the target (prefer IPv4, like the client)."""
    loop = asyncio.get_running_loop()
    try:
        infos = await loop.getaddrinfo(host, port, type=socket.SOCK_DGRAM)
    except socket.gaierror as e:
        raise ProbeError(f"cannot resolve host {host!r}: {e.strerror or e}") from None
    if not infos:
        raise ProbeError(f"cannot resolve host {host!r}")
    fams = [i[0] for i in infos]
    if socket.AF_INET in fams:
        return ("0.0.0.0", 0)
    return ("::", 0)


async def probe(inv: identity.Invite, *, timeout: float = 15.0, sync: bool = True,
                profile: str = "broadband", host_override: str | None = None,
                port_override: int | None = None) -> dict:
    """Probe the relay described by ``inv``. Returns a result dict; raises ProbeError."""
    from lbc.transport import Endpoint

    host = host_override or inv.host
    port = int(port_override or inv.port)
    prof = PROFILES[profile]
    loop = asyncio.get_running_loop()
    t0 = loop.time()
    deadline = t0 + timeout
    res = {"ok": False, "mode": "sync" if sync else "handshake", "host": host, "port": port,
           "invite_name": inv.name, "fingerprint": identity.fingerprint(inv.server_pubkey),
           "open": inv.psk == identity.OPEN_PSK}
    bind = await _pick_bind(host, port)
    priv = identity.generate_private_key()          # ephemeral: never written anywhere
    try:
        ep = await Endpoint.create(priv, bind=bind, profile=prof)
    except OSError as e:
        raise ProbeError(f"cannot open a local UDP socket: {e}") from None
    session = None
    try:
        hello = M.encode_hello(PROBE_NAME, 0)
        try:
            session, resp = await ep.connect((host, port), inv.server_pubkey, inv.psk, hello,
                                             timeout=max(0.1, deadline - loop.time()),
                                             profile=prof)
        except TimeoutError:
            raise ProbeError(f"no handshake response from {host}:{port} within {timeout:g} s. "
                             + NO_ANSWER_HINT.format(port=port)) from None
        except OSError as e:
            raise ProbeError(f"cannot reach {host}:{port}: {e}") from None
        hs_rtt = session.stats()["rtt_ms"]
        try:
            epoch, uid, server_name = M.decode_welcome(resp)
        except ValueError as e:
            raise ProbeError(f"handshake succeeded but the welcome is malformed: {e}") from None
        res.update(server_name=server_name, epoch=epoch, uid=uid, rtt_ms=hs_rtt)
        if not sync:
            # Drop the session without sending anything: any DATA packet (even CLOSE)
            # would confirm it and make the relay register a user.
            session._discard()
            session = None
        else:
            res.update(await _sync(session, uid, deadline, timeout))
        res["ok"] = True
        res["elapsed_ms"] = round((loop.time() - t0) * 1000, 1)
        return res
    finally:
        if session is not None and not session.closed:
            session.close()
            await asyncio.sleep(0)          # let the CLOSE datagram go out
        await ep.close()


async def _sync(session, my_uid: int, deadline: float, timeout: float) -> dict:
    loop = asyncio.get_running_loop()
    done = loop.create_future()
    out: dict = {"events": 0}
    errors: list[str] = []

    def on_message(data: bytes) -> None:
        try:
            msg = M.decode(data)
        except ValueError:
            return
        code = msg[0]
        if code == M.S_USERS and len(msg) > 1:
            out["users"] = msg[1]
        elif code == M.S_CHANNELS and len(msg) > 1:
            out["channel_rows"] = msg[1]
        elif code == M.S_EVENT:
            out["events"] += 1
        elif code == M.S_ERROR:
            errors.append(f"{msg[1] if len(msg) > 1 else '?'} {msg[2] if len(msg) > 2 else ''}")
        elif code == M.S_SYNC_DONE and not done.done():
            done.set_result(msg)

    def on_close(reason: str) -> None:
        if not done.done():
            done.set_exception(ProbeError(
                f"the server closed the session during sync ({reason or 'no reason'})"
                + ("; 'rejected' usually means its user limit is reached" if reason == "rejected"
                   else "")))

    session.on_message = on_message
    session.on_close = on_close
    t_sync = loop.time()
    session.send(M.encode([M.C_SYNC, 0, 0]))
    try:
        await asyncio.wait_for(done, max(0.1, deadline - loop.time()))
    except TimeoutError:
        raise ProbeError(f"handshake OK but no complete sync within {timeout:g} s"
                         + (f" (server errors: {'; '.join(errors)})" if errors else "")
                         + "; the link may be very slow or lossy (try a larger --timeout or "
                           "--profile satcom)") from None
    users = [u for u in out.get("users") or [] if isinstance(u, list) and len(u) > 3]
    rows = [r for r in out.get("channel_rows") or [] if isinstance(r, list) and len(r) > 1]
    others = [u for u in users if u[0] != my_uid]     # the probe itself is in S_USERS
    return {
        "sync_ms": round((loop.time() - t_sync) * 1000, 1),
        "users_known": len(others),
        "users_online": sum(1 for u in others if u[3]),
        "channels": len(rows),
        "channel_names": [str(r[1]) for r in rows],
        "last_eid": done.result()[2] if len(done.result()) > 2 else None,
        "errors": errors,
    }


# ---------------------------------------------------------------------------------------
def _resolve_target(args) -> tuple[identity.Invite | None, str | None, str]:
    """Returns (invite, skip_reason, source)."""
    if args.invite:
        try:
            return identity.decode_invite(args.invite.strip()), None, "invite"
        except ValueError as e:
            raise ProbeError(f"invalid invite: {e}", EXIT_USAGE) from None
    if args.local or args.healthcheck:
        key, psk, src = local_credentials(args.key, args.psk, args.open,
                                          try_secret_files=args.healthcheck)
        if key is None:
            return None, src, ""
        port = args.port or int(os.environ.get(ENV_PORT) or DEFAULT_PORT)
        inv = identity.Invite(args.host or "127.0.0.1", port, identity.public_key(key), psk,
                              "local")
        return inv, None, src
    raise ProbeError("give --invite 'lbc1:...' or --local", EXIT_USAGE)


def _print_human(res: dict) -> None:
    if res.get("mode") == "port-check":
        print(f"OK (unverified): {res['note']}")
        return
    print(f"OK  {res['host']}:{res['port']}  server '{res['server_name']}'")
    print(f"fingerprint: {res['fingerprint']}")
    print(f"mode:        {'OPEN (no PSK)' if res['open'] else 'PSK'}")
    print(f"epoch:       {res['epoch']}")
    print(f"rtt:         {res['rtt_ms']:.0f} ms (handshake)")
    if res["mode"] == "sync":
        print(f"users:       {res['users_known']} known, {res['users_online']} online "
              f"(not counting this probe)")
        names = ", ".join("#" + n for n in res["channel_names"][:10])
        more = " ..." if len(res["channel_names"]) > 10 else ""
        print(f"channels:    {res['channels']} ({names}{more})")
        print(f"sync:        {res['sync_ms']:.0f} ms")
    else:
        print("sync:        skipped (--no-sync: handshake only, nothing registered)")


def cmd_probe(args) -> int:
    if args.healthcheck:
        args.no_sync = True
    if args.profile not in PROFILES:
        return _fail(args, f"unknown profile {args.profile!r}", EXIT_USAGE)
    try:
        inv, skip, _src = _resolve_target(args)
        if inv is None:
            if not args.healthcheck:
                raise ProbeError(f"--local: {skip}", EXIT_USAGE)
            # Docker HEALTHCHECK without credentials in env/secret files (the server made
            # up a temporary key, or got it from a file we cannot see): we cannot speak
            # the protocol, so only check that the relay holds its UDP port.
            port = args.port or int(os.environ.get(ENV_PORT) or DEFAULT_PORT)
            bound = udp_port_bound(port)
            if bound is False:
                raise ProbeError(f"nothing is bound to UDP port {port} ({skip})")
            note = (f"{skip}; only checked that UDP port {port} is bound" if bound
                    else f"{skip}; cannot inspect sockets either, assuming healthy")
            res = {"ok": True, "mode": "port-check", "port": port, "note": note}
        else:
            res = asyncio.run(probe(inv, timeout=args.timeout, sync=not args.no_sync,
                                    profile=args.profile))
    except ProbeError as e:
        return _fail(args, str(e), e.code)
    except KeyboardInterrupt:
        return _fail(args, "interrupted", EXIT_FAIL)
    if args.json:
        print(json.dumps(res, sort_keys=True))
    else:
        _print_human(res)
    return EXIT_OK


def _fail(args, msg: str, code: int) -> int:
    if getattr(args, "json", False):
        print(json.dumps({"ok": False, "error": msg, "exit": code}, sort_keys=True))
    print(f"lbc probe: FAILED: {msg}", file=sys.stderr)
    return code


DESCRIPTION = ("Connect to an LBC relay with a throwaway identity: handshake + C_SYNC (or "
               "handshake only with --no-sync). Exit 0 = OK, 1 = no answer / refused, "
               "2 = bad input.")


def add_arguments(p: argparse.ArgumentParser) -> None:
    t = p.add_mutually_exclusive_group()
    t.add_argument("--invite", metavar="LBC1", help="invite string (lbc1:...) to test")
    t.add_argument("--local", action="store_true",
                   help=f"build the invite from the server key + PSK (--key/--psk files, else "
                        f"${ENV_KEY}/${ENV_PSK}) against 127.0.0.1")
    t.add_argument("--healthcheck", action="store_true",
                   help="Docker HEALTHCHECK preset: --local --no-sync; also reads "
                        f"{SECRET_FILES[0]} / {SECRET_FILES[1]}; without any credentials, "
                        "only checks that the UDP port is bound")
    p.add_argument("--key", metavar="FILE", help="--local: server private key file")
    g = p.add_mutually_exclusive_group()
    g.add_argument("--psk", metavar="FILE", help="--local: network PSK file")
    g.add_argument("--open", action="store_true", help="--local: server runs in open mode")
    p.add_argument("--host", help="--local: address to probe (default 127.0.0.1)")
    p.add_argument("--port", type=int, help=f"--local: UDP port (default ${ENV_PORT} or "
                                            f"{DEFAULT_PORT})")
    p.add_argument("--timeout", type=float, default=15.0,
                   help="give up after this many seconds (default 15)")
    p.add_argument("--no-sync", action="store_true",
                   help="handshake only: verifies reachability, key and PSK without "
                        "registering a user on the relay (use for repeated checks)")
    p.add_argument("--profile", default="broadband", choices=sorted(PROFILES),
                   help="link profile for retransmit timing (default broadband)")
    p.add_argument("--json", action="store_true", help="print one JSON object on stdout")
    p.set_defaults(func=cmd_probe)


def register(sub) -> None:
    """Add the `probe` subcommand to the `lbc` CLI."""
    p = sub.add_parser("probe", help="check that a relay is reachable and accepts an invite",
                       description=DESCRIPTION)
    add_arguments(p)


def main(argv=None) -> int:
    """`python -m lbc.probe [options]` (same options as `lbc probe`)."""
    parser = argparse.ArgumentParser(prog="python -m lbc.probe", description=DESCRIPTION)
    parser.add_argument("-v", "--verbose", action="store_true", help="debug logging")
    add_arguments(parser)
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.WARNING,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
