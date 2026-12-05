"""Application message codes and encoding (SPEC §5, §10.4).

A message is ``flags:u8 || body``; body = msgpack array (raw-deflated when that is
shorter, flags bit0). Handshake payloads (hello / welcome) use the same encoding.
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
MAX_DECOMPRESSED = 1 << 20   # guard against decompression bombs


def _deflate(data: bytes) -> bytes:
    c = zlib.compressobj(9, zlib.DEFLATED, -15)
    return c.compress(data) + c.flush()


def encode(msg: list) -> bytes:
    raw = msgpack.packb(msg, use_bin_type=True)
    comp = _deflate(raw)
    if len(comp) < len(raw):
        return bytes([FLAG_DEFLATE]) + comp
    return b"\x00" + raw


def decode(data: bytes) -> list:
    if not data:
        raise ValueError("empty message")
    flags, body = data[0], data[1:]
    if flags & FLAG_DEFLATE:
        try:
            d = zlib.decompressobj(-15)
            body = d.decompress(body, MAX_DECOMPRESSED)
            if d.unconsumed_tail:
                raise ValueError("decompressed message too large")
        except zlib.error as e:
            raise ValueError(f"bad deflate data: {e}") from None
    try:
        msg = msgpack.unpackb(body, raw=False, strict_map_key=False)
    except Exception as e:
        raise ValueError(f"bad msgpack: {e}") from None
    if not isinstance(msg, list) or not msg or not isinstance(msg[0], int) or isinstance(msg[0], bool):
        raise ValueError("message must be a non-empty array starting with an int code")
    return msg


def encode_hello(name: str, down_bps: int) -> bytes:
    return encode([PROTO_VER, name, int(down_bps)])


def decode_hello(b: bytes) -> tuple[int, str, int]:
    m = decode(b)
    if len(m) < 3 or not isinstance(m[1], str) or not isinstance(m[2], int):
        raise ValueError("bad hello")
    return m[0], m[1], m[2]


def encode_welcome(epoch: int, uid: int, server_name: str) -> bytes:
    return encode([int(epoch), int(uid), server_name])


def decode_welcome(b: bytes) -> tuple[int, int, str]:
    m = decode(b)
    if len(m) < 3 or not isinstance(m[1], int) or not isinstance(m[2], str):
        raise ValueError("bad welcome")
    return m[0], m[1], m[2]
