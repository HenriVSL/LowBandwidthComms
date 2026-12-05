"""LBC wire format: varints, UDP packet headers and DATA frames (SPEC §4.1, §4.4).

Pure functions only. Decoders raise ``ValueError`` on malformed input.
"""
from __future__ import annotations

import hmac
import struct

import msgpack

from lbc import crypto

# --- packet types (first byte of every datagram) ---------------------------------
PT_HS_INIT = 0x01
PT_HS_RESP = 0x02
PT_DATA = 0x03
PT_BEACON = 0x05

BEACON_MAGIC = b"LBCD"

# --- frame types (inside DATA plaintext) -------------------------------------------
F_ACK = 0x01
F_REL = 0x02
F_VOICE = 0x03
F_PING = 0x04
F_PONG = 0x05
F_CLOSE = 0x06
KNOWN_FRAMES = frozenset({F_ACK, F_REL, F_VOICE, F_PING, F_PONG, F_CLOSE})

REL_MORE = 0x01  # REL flags bit0: message continues in seq+1

CLOSE_NORMAL = 0
CLOSE_REPLACED = 1
CLOSE_TIMEOUT = 2
CLOSE_REJECTED = 3

CLOSE_OVERFLOW = 4

MAX_VARINT_BYTES = 10  # enough for any u64

# Largest datagram a receiver accepts, whatever its own profile's MTU (peers may use a
# different profile). Larger datagrams are dropped before any processing.
MAX_DATAGRAM = 1500
MAC1_LEN = crypto.MAC1_LEN
MAX_BEACON = 1200       # well above any sane beacon; keeps decode cheap


# --- varint (unsigned LEB128) --------------------------------------------------------
def encode_varint(n: int) -> bytes:
    if n < 0:
        raise ValueError("varint must be non-negative")
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def decode_varint(buf: bytes, off: int = 0) -> tuple[int, int]:
    """Decode a varint at ``off``; returns ``(value, new_offset)``."""
    result = 0
    shift = 0
    for i in range(MAX_VARINT_BYTES):
        if off + i >= len(buf):
            raise ValueError("truncated varint")
        b = buf[off + i]
        result |= (b & 0x7F) << shift
        if not b & 0x80:
            return result, off + i + 1
        shift += 7
    raise ValueError("varint too long")


def varint_len(n: int) -> int:
    length = 1
    while n >= 0x80:
        n >>= 7
        length += 1
    return length


# --- packet headers -----------------------------------------------------------------
def encode_hs_init(sender_sid: int, noise_msg: bytes, mac1_key: bytes) -> bytes:
    """``type | sender_sid | noise_msg1 | mac1`` (SPEC §4.1). ``mac1_key`` comes from
    ``crypto.mac1_key(psk, server_pubkey)``."""
    head = struct.pack(">BH", PT_HS_INIT, sender_sid) + noise_msg
    return head + crypto.mac1(mac1_key, head)


def check_hs_init_mac1(pkt: bytes, mac1_key: bytes) -> bool:
    """Constant-time check of the trailing mac1 of an HS_INIT. Cheap (one BLAKE2s), so the
    responder runs it before any DH or allocation."""
    if len(pkt) < 3 + MAC1_LEN or pkt[0] != PT_HS_INIT:
        return False
    return hmac.compare_digest(crypto.mac1(mac1_key, pkt[:-MAC1_LEN]), pkt[-MAC1_LEN:])


def decode_hs_init(pkt: bytes) -> tuple[int, bytes]:
    """Returns ``(sender_sid, noise_msg1)``. Does *not* verify mac1 (``check_hs_init_mac1``)."""
    if len(pkt) < 3 + MAC1_LEN or pkt[0] != PT_HS_INIT:
        raise ValueError("not an HS_INIT packet")
    (sid,) = struct.unpack_from(">H", pkt, 1)
    return sid, pkt[3:-MAC1_LEN]


def encode_hs_resp(sender_sid: int, receiver_sid: int, noise_msg: bytes) -> bytes:
    return struct.pack(">BHH", PT_HS_RESP, sender_sid, receiver_sid) + noise_msg


def decode_hs_resp(pkt: bytes) -> tuple[int, int, bytes]:
    if len(pkt) < 5 or pkt[0] != PT_HS_RESP:
        raise ValueError("not an HS_RESP packet")
    sender, receiver = struct.unpack_from(">HH", pkt, 1)
    return sender, receiver, pkt[5:]


def encode_data_header(receiver_sid: int, counter: int) -> bytes:
    return struct.pack(">BH", PT_DATA, receiver_sid) + encode_varint(counter)


def data_header_len(counter: int) -> int:
    return 3 + varint_len(counter)


def decode_data_header(pkt: bytes) -> tuple[int, int, int]:
    """Returns ``(receiver_sid, counter, header_len)``; the header bytes are the AAD."""
    if len(pkt) < 4 or pkt[0] != PT_DATA:
        raise ValueError("not a DATA packet")
    (sid,) = struct.unpack_from(">H", pkt, 1)
    counter, off = decode_varint(pkt, 3)
    return sid, counter, off


def encode_beacon(ver: int, port: int, server_pubkey: bytes, name: str, open_: bool) -> bytes:
    body = msgpack.packb([ver, port, server_pubkey, name, bool(open_)], use_bin_type=True)
    return bytes([PT_BEACON]) + BEACON_MAGIC + body


def decode_beacon(pkt: bytes) -> tuple[int, int, bytes, str, bool]:
    if len(pkt) < 6 or pkt[0] != PT_BEACON or pkt[1:5] != BEACON_MAGIC:
        raise ValueError("not a BEACON packet")
    if len(pkt) > MAX_BEACON:
        raise ValueError("beacon too large")
    try:
        v = msgpack.unpackb(pkt[5:], raw=False, max_array_len=16, max_map_len=0,
                            max_str_len=MAX_BEACON, max_bin_len=64, max_ext_len=0)
    except Exception as e:  # msgpack raises a variety of exceptions
        raise ValueError(f"bad beacon body: {e}") from None
    if (not isinstance(v, list) or len(v) < 5 or not isinstance(v[0], int)
            or not isinstance(v[1], int) or not isinstance(v[2], bytes) or len(v[2]) != 32
            or not isinstance(v[3], str)):
        raise ValueError("bad beacon fields")
    return v[0], v[1], v[2], v[3], bool(v[4])


# --- frames -------------------------------------------------------------------------
def encode_frame(ftype: int, body: bytes) -> bytes:
    return bytes([ftype]) + encode_varint(len(body)) + body


def frame_len(body_len: int) -> int:
    return 1 + varint_len(body_len) + body_len


def decode_frames(plaintext: bytes, skip_unknown: bool = True) -> list[tuple[int, bytes]]:
    """Split a DATA plaintext into ``[(ftype, body), ...]``. Unknown types are skipped."""
    frames = []
    off = 0
    n = len(plaintext)
    while off < n:
        ftype = plaintext[off]
        length, off = decode_varint(plaintext, off + 1)
        if off + length > n:
            raise ValueError("truncated frame")
        if ftype in KNOWN_FRAMES or not skip_unknown:
            frames.append((ftype, plaintext[off:off + length]))
        off += length
    return frames


def _varints(body: bytes, count: int) -> list[int]:
    vals = []
    off = 0
    for _ in range(count):
        v, off = decode_varint(body, off)
        vals.append(v)
    return vals


def ack_frame(cum: int, sack: int, delay_ms: int) -> bytes:
    return encode_frame(F_ACK, encode_varint(cum) + encode_varint(sack) + encode_varint(delay_ms))


def parse_ack(body: bytes) -> tuple[int, int, int]:
    cum, sack, delay = _varints(body, 3)
    return cum, sack, delay


def rel_body_len(seq: int, data_len: int) -> int:
    return varint_len(seq) + 1 + data_len


def rel_frame(seq: int, flags: int, data: bytes) -> bytes:
    return encode_frame(F_REL, encode_varint(seq) + bytes([flags]) + data)


def parse_rel(body: bytes) -> tuple[int, int, bytes]:
    seq, off = decode_varint(body, 0)
    if off >= len(body):
        raise ValueError("REL frame without flags")
    return seq, body[off], body[off + 1:]


def voice_frame(data: bytes) -> bytes:
    return encode_frame(F_VOICE, data)


def ping_frame(ping_id: int) -> bytes:
    return encode_frame(F_PING, encode_varint(ping_id))


def pong_frame(ping_id: int) -> bytes:
    return encode_frame(F_PONG, encode_varint(ping_id))


def close_frame(reason: int) -> bytes:
    return encode_frame(F_CLOSE, encode_varint(reason))


def parse_varint_body(body: bytes) -> int:
    """Body of PING / PONG / CLOSE frames."""
    return decode_varint(body, 0)[0]
