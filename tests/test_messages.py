import zlib

import msgpack
import pytest

from lbc import messages as M


def test_codes():
    assert (M.C_SYNC, M.C_JOIN, M.C_LEAVE, M.C_SEND, M.C_LIST, M.C_SET_NAME, M.C_RATE) == (1, 2, 3, 4, 5, 6, 7)
    assert (M.C_CALL, M.C_ANSWER, M.C_HANGUP, M.C_PTT) == (10, 11, 12, 13)
    assert (M.S_USERS, M.S_USER, M.S_CHANNELS, M.S_EVENT, M.S_SEND_ACK, M.S_SYNC_DONE) == (101, 102, 103, 104, 105, 106)
    assert (M.S_CALL, M.S_FLOOR, M.S_ERROR) == (110, 111, 199)
    assert (M.EV_MSG, M.EV_JOINED, M.EV_LEFT) == (1, 2, 3)
    assert (M.CALL_OUTGOING, M.CALL_INCOMING, M.CALL_ACTIVE, M.CALL_ENDED) == (1, 2, 3, 4)


def test_small_message_uncompressed():
    msg = [M.C_SEND, 7, 0, 3, "hi"]
    b = M.encode(msg)
    assert b[0] == 0
    assert b[1:] == msgpack.packb(msg, use_bin_type=True)
    assert M.decode(b) == msg


def test_large_message_compressed():
    msg = [M.S_USERS, [[i, "user%d" % i, "ab12cd34ef567890", True] for i in range(50)]]
    b = M.encode(msg)
    raw = msgpack.packb(msg, use_bin_type=True)
    assert b[0] & M.FLAG_DEFLATE
    assert len(b) < len(raw)
    assert zlib.decompress(b[1:], -15) == raw
    assert M.decode(b) == msg


def test_bytes_and_nil_roundtrip():
    msg = [M.S_FLOOR, 3, None, None]
    assert M.decode(M.encode(msg)) == msg
    msg = [200, b"\x00\x01", {"a": 1}]
    assert M.decode(M.encode(msg)) == msg


@pytest.mark.parametrize("bad", [b"", b"\x00", b"\x00\xc1", b"\x01garbage-not-deflate",
                                 b"\x00" + msgpack.packb({"a": 1}), b"\x00" + msgpack.packb([]),
                                 b"\x00" + msgpack.packb(["x", 1]), b"\x00" + msgpack.packb(5),
                                 b"\x00" + msgpack.packb([True])])
def test_decode_garbage(bad):
    with pytest.raises(ValueError):
        M.decode(bad)


def test_decompression_bomb_rejected():
    c = zlib.compressobj(9, zlib.DEFLATED, -15)
    bomb = c.compress(b"\x00" * (4 << 20)) + c.flush()
    with pytest.raises(ValueError):
        M.decode(b"\x01" + bomb)


def test_hello_welcome():
    b = M.encode_hello("alice", 2400)
    assert M.decode_hello(b) == (1, "alice", 2400)
    assert M.decode(b) == [1, "alice", 2400]
    w = M.encode_welcome(0xDEADBEEF, 42, "relay")
    assert M.decode_welcome(w) == (0xDEADBEEF, 42, "relay")
    with pytest.raises(ValueError):
        M.decode_hello(M.encode([1, 2]))
    with pytest.raises(ValueError):
        M.decode_welcome(M.encode([1, "x", "y"]))
