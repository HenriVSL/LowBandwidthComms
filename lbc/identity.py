"""Static identity keys, fingerprints and invite strings (SPEC §3, §10.1)."""
from __future__ import annotations

import base64
import binascii
import os
from dataclasses import dataclass
from pathlib import Path

import msgpack

from lbc import crypto
from lbc.oscompat import chmod_private

OPEN_PSK: bytes = bytes(32)
INVITE_PREFIX = "lbc1:"


def generate_private_key() -> bytes:
    return crypto.generate_private_key()


def public_key(priv: bytes) -> bytes:
    if len(priv) != 32:
        raise ValueError("private key must be 32 bytes")
    return crypto.public_key(priv)


def _decode_b64_key(text: str) -> bytes:
    try:
        raw = base64.b64decode(text.strip(), validate=True)
    except (binascii.Error, ValueError):
        raise ValueError("key is not valid base64") from None
    if len(raw) != 32:
        raise ValueError("key must decode to 32 bytes")
    return raw


def load_key(path) -> bytes:
    return _decode_b64_key(Path(path).read_text())


def save_key(path, priv: bytes) -> None:
    if len(priv) != 32:
        raise ValueError("private key must be 32 bytes")
    p = Path(path).expanduser()
    p.parent.mkdir(parents=True, exist_ok=True)
    # O_BINARY: no "\r\n" translation on Windows (0 elsewhere)
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0), 0o600)
    try:
        os.write(fd, base64.b64encode(priv) + b"\n")
    finally:
        os.close(fd)
    chmod_private(p)              # no-op on Windows (per-user ACLs on the profile dir)


def load_or_create_key(path: str | Path) -> bytes:
    p = Path(path).expanduser()
    if p.exists():
        return load_key(p)
    priv = generate_private_key()
    save_key(p, priv)
    return priv


def fingerprint(pub: bytes) -> str:
    """First 8 bytes of BLAKE2s-256(pubkey) as ``ab12-cd34-ef56-7890``."""
    hx = crypto.blake2s(pub)[:8].hex()
    return "-".join(hx[i:i + 4] for i in range(0, 16, 4))


def short_fp(pub: bytes) -> str:
    return crypto.blake2s(pub)[:4].hex()


@dataclass
class Invite:
    host: str
    port: int
    server_pubkey: bytes
    psk: bytes
    name: str


def encode_invite(inv: Invite) -> str:
    if len(inv.server_pubkey) != 32 or len(inv.psk) != 32:
        raise ValueError("server_pubkey and psk must be 32 bytes")
    body = msgpack.packb([inv.host, int(inv.port), bytes(inv.server_pubkey), bytes(inv.psk), inv.name],
                         use_bin_type=True)
    return INVITE_PREFIX + base64.urlsafe_b64encode(body).rstrip(b"=").decode("ascii")


def decode_invite(s: str) -> Invite:
    s = s.strip()
    if not s.startswith(INVITE_PREFIX):
        raise ValueError("invite must start with 'lbc1:'")
    b64 = s[len(INVITE_PREFIX):]
    try:
        body = base64.urlsafe_b64decode(b64 + "=" * (-len(b64) % 4))
        v = msgpack.unpackb(body, raw=False)
    except Exception:
        raise ValueError("invite is not valid base64url/msgpack") from None
    if not isinstance(v, list) or len(v) < 5:
        raise ValueError("invite has wrong structure")
    host, port, pub, psk, name = v[:5]
    if not (isinstance(host, str) and host and isinstance(port, int) and 0 < port < 65536
            and isinstance(pub, bytes) and len(pub) == 32
            and isinstance(psk, bytes) and len(psk) == 32 and isinstance(name, str)):
        raise ValueError("invite has invalid fields")
    return Invite(host, port, pub, psk, name)
