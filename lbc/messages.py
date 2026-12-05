"""Application message codes and encoding (SPEC §5, §10.4).

A message is ``flags:u8 || body``; body = msgpack array (raw-deflated when that is
shorter, flags bit0). Handshake payloads (hello / welcome) use the same encoding but are
never compressed and are capped at ``MAX_HELLO`` / ``MAX_WELCOME`` bytes.
"""
from __future__ import annotations

import zlib

import msgpack

# client -> server
C_SYNC = 1
C_JOIN = 2
C_LEAVE = 3
C_SEND = 4
C_LIST = 5
C_SET_NAME = 6
C_RATE = 7
C_CALL = 10
C_ANSWER = 11
C_HANGUP = 12
C_PTT = 13

# server -> client
S_USERS = 101
S_USER = 102
S_CHANNELS = 103
S_EVENT = 104
S_SEND_ACK = 105
S_SYNC_DONE = 106
S_CALL = 110
S_FLOOR = 111
S_ERROR = 199

# event kinds
EV_MSG = 1
EV_JOINED = 2
EV_LEFT = 3

# call states
CALL_OUTGOING = 1
CALL_INCOMING = 2
CALL_ACTIVE = 3
CALL_ENDED = 4

# target kinds (C_SEND / EV_MSG)
TARGET_CHANNEL = 0
TARGET_DM = 1

PROTO_VER = 1
FLAG_DEFLATE = 0x01

# --- size limits (SPEC §5) ------------------------------------------------------------
# Largest (decompressed) message body accepted by default. The largest legitimate
# messages are the S_USERS / S_CHANNELS lists: a row is ~45-60 bytes for typical names
# (<= ~145 bytes with 32 four-byte characters), so 256 KiB holds 4096 typical rows or
# ~1800 worst-case ones. Every msgpack object is >= 1 byte, so this also bounds the number
# of objects (and the CPU) a single message can cost, however well it compresses.
MAX_MESSAGE_SIZE = 256 * 1024
MAX_DECOMPRESSED = MAX_MESSAGE_SIZE        # backwards-compatible name
# Client -> server messages are small (C_SEND text <= 2000 chars <= 8 KB UTF-8). A server
# should decode them with ``decode(data, max_size=MAX_CLIENT_MESSAGE)``.
MAX_CLIENT_MESSAGE = 16 * 1024
# Per-container limits passed to the msgpack unpacker.
MAX_LIST_LEN = 4096          # S_USERS / S_CHANNELS rows
MAX_STR_LEN = 8192           # 2000-char text in 4-byte UTF-8 = 8000 bytes
MAX_BIN_LEN = 1024           # no message carries bin today
MAX_MAP_LEN = 64             # no message uses maps today
MAX_DEPTH = 3                # container levels: message -> list -> row (S_USERS rows)
# Handshake payloads (SPEC §5.1): never compressed, at most this many bytes.
MAX_HELLO = 256
MAX_WELCOME = 256


def _deflate(data: bytes) -> bytes:
    c = zlib.compressobj(9, zlib.DEFLATED, -15)
    return c.compress(data) + c.flush()


def encode(msg: list) -> bytes:
    raw = msgpack.packb(msg, use_bin_type=True)
    comp = _deflate(raw)
    if len(comp) < len(raw):
        return bytes([FLAG_DEFLATE]) + comp
    return b"\x00" + raw


def _too_deep(obj, depth: int) -> bool:
    """True if containers nest below ``depth`` levels (``obj`` itself is level 1). The
    per-level type scan runs in C (``set(map(type, ...))``), so a list of scalars is cheap."""
    vals = obj.values() if type(obj) is dict else obj
    kinds = set(map(type, vals))
    if list not in kinds and dict not in kinds:
        return False
    if depth <= 1:
        return True
    return any(_too_deep(v, depth - 1) for v in vals if type(v) is list or type(v) is dict)


def decode(data: bytes, max_size: int = MAX_MESSAGE_SIZE) -> list:
    """Decode one message; raises ``ValueError`` on garbage or anything over the limits.

    ``max_size`` caps the (decompressed) body; the msgpack unpacker additionally limits
    every list to ``MAX_LIST_LEN`` items, strings to ``MAX_STR_LEN`` bytes, bin to
    ``MAX_BIN_LEN``, maps to ``MAX_MAP_LEN`` and nesting to ``MAX_DEPTH`` levels.
    """
    if not data:
        raise ValueError("empty message")
    flags, body = data[0], data[1:]
    if flags & FLAG_DEFLATE:
        try:
            d = zlib.decompressobj(-15)
            body = d.decompress(body, max_size + 1)
        except zlib.error as e:
            raise ValueError(f"bad deflate data: {e}") from None
    if len(body) > max_size:
        raise ValueError("message too large")
    try:
        msg = msgpack.unpackb(body, raw=False, strict_map_key=False,
                              max_array_len=MAX_LIST_LEN, max_map_len=MAX_MAP_LEN,
                              max_str_len=MAX_STR_LEN, max_bin_len=MAX_BIN_LEN, max_ext_len=0)
    except Exception as e:
        raise ValueError(f"bad msgpack: {e}") from None
    if not isinstance(msg, list) or not msg or not isinstance(msg[0], int) or isinstance(msg[0], bool):
        raise ValueError("message must be a non-empty array starting with an int code")
    if _too_deep(msg, MAX_DEPTH):
        raise ValueError("message nested too deeply")
    return msg


def _encode_plain(msg: list) -> bytes:
    return b"\x00" + msgpack.packb(msg, use_bin_type=True)


def _encode_capped(prefix: list, name: str, suffix: list, limit: int) -> bytes:
    """Uncompressed ``prefix + [name] + suffix`` with ``name`` shortened to fit ``limit``."""
    name = str(name)
    while True:
        b = _encode_plain(prefix + [name] + suffix)
        if len(b) <= limit or not name:
            return b
        name = name[:max(0, len(name) - max(1, (len(b) - limit) // 4))]


def _decode_plain(b: bytes, limit: int, what: str) -> list:
    if len(b) > limit:
        raise ValueError(f"{what} too large")
    if not b or b[0] != 0:
        raise ValueError(f"{what} must be uncompressed")
    return decode(b, max_size=limit)


def encode_hello(name: str, down_bps: int) -> bytes:
    """Never compressed; ``name`` is truncated so the result fits ``MAX_HELLO``."""
    return _encode_capped([PROTO_VER], name, [int(down_bps)], MAX_HELLO)


def decode_hello(b: bytes) -> tuple[int, str, int]:
    m = _decode_plain(b, MAX_HELLO, "hello")
    if len(m) < 3 or not isinstance(m[1], str) or not isinstance(m[2], int):
        raise ValueError("bad hello")
    return m[0], m[1], m[2]


def encode_welcome(epoch: int, uid: int, server_name: str) -> bytes:
    """Never compressed; ``server_name`` is truncated so the result fits ``MAX_WELCOME``."""
    return _encode_capped([int(epoch), int(uid)], server_name, [], MAX_WELCOME)


def decode_welcome(b: bytes) -> tuple[int, int, str]:
    m = _decode_plain(b, MAX_WELCOME, "welcome")
    if len(m) < 3 or not isinstance(m[1], int) or not isinstance(m[2], str):
        raise ValueError("bad welcome")
    return m[0], m[1], m[2]
