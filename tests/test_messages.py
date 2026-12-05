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


def test_hello_welcome_never_compressed_and_capped():
    b = M.encode_hello("a" * 200, 2400)                 # very compressible, still plain
    assert b[0] == 0 and len(b) <= M.MAX_HELLO
    assert M.decode_hello(b) == (1, "a" * 200, 2400)
    long = M.encode_hello("\U0001F600" * 500, 1)        # truncated to fit
    assert len(long) <= M.MAX_HELLO
    ver, name, down = M.decode_hello(long)
    assert name and set(name) == {"\U0001F600"} and down == 1
    w = M.encode_welcome(1, 2, "s" * 1000)
    assert w[0] == 0 and len(w) <= M.MAX_WELCOME and M.decode_welcome(w)[2].startswith("sss")


def test_hello_welcome_reject_compressed_or_oversize():
    comp = M.encode([1, "b" * 100, 0])
    assert comp[0] == M.FLAG_DEFLATE
    with pytest.raises(ValueError):
        M.decode_hello(comp)
    with pytest.raises(ValueError):
        M.decode_welcome(M.encode([1, 2, "c" * 100]))
    with pytest.raises(ValueError):
        M.decode_hello(b"\x00" + msgpack.packb([1, "x" * 300, 0]))
    with pytest.raises(ValueError):
        M.decode_welcome(b"\x00" + msgpack.packb([1, 2, "x" * 300]))


@pytest.mark.parametrize("obj", [
    [1, list(range(M.MAX_LIST_LEN + 1))],              # list too long
    [1, "x" * (M.MAX_STR_LEN + 1)],                    # string too long
    [1, b"x" * (M.MAX_BIN_LEN + 1)],                   # bin too long
    [1, {i: i for i in range(M.MAX_MAP_LEN + 1)}],     # map too big
    [1, [[[1]]]],                                      # nested too deep
    [1, [[1, 2], [3, {1: 2}]]],
    [1, [[1, 2], [3, [4]]]],
])
def test_unpack_limits(obj):
    raw = b"\x00" + msgpack.packb(obj, use_bin_type=True)
    with pytest.raises(ValueError):
        M.decode(raw)
    with pytest.raises(ValueError):
        M.decode(M.encode(obj))                        # same when compressed


def test_unpack_limits_allow_legit_shapes():
    assert M.decode(M.encode([1, list(range(M.MAX_LIST_LEN))]))[1][-1] == M.MAX_LIST_LEN - 1
    text = "\U0001F600" * 2000                         # longest C_SEND text, 4-byte chars
    assert M.decode(M.encode([M.C_SEND, 1, 0, 1, text]))[4] == text
    assert M.decode(M.encode([1, [[1, "a"], [2, "b"]], [], 3])) == [1, [[1, "a"], [2, "b"]], [], 3]
    assert M.decode(M.encode([1, {1: [2]}])) == [1, {1: [2]}]


def test_size_cap_and_max_size_param():
    big = [M.S_EVENT, "y" * 8000]
    assert M.decode(M.encode(big)) == big
    over = [1] + ["z" * 8000] * (M.MAX_MESSAGE_SIZE // 8000 + 1)
    with pytest.raises(ValueError):
        M.decode(M.encode(over))                       # compressed: inflates past the cap
    with pytest.raises(ValueError):
        M.decode(b"\x00" + msgpack.packb(over))        # raw: too long as is
    msg = M.encode([M.C_SEND, 1, 0, 1, "q" * 3000])
    assert M.decode(msg, max_size=M.MAX_CLIENT_MESSAGE)[4] == "q" * 3000
    with pytest.raises(ValueError):
        M.decode(msg, max_size=1000)


def test_compressed_object_bomb_rejected_quickly():
    """~1M empty arrays compress to ~1 KB; must be rejected by the size cap, not parsed."""
    import struct
    import time
    n = 1_000_000
    body = b"\xdd" + struct.pack(">I", n) + b"\x01\xa1x\x00" + b"\x90" * (n - 3)
    c = zlib.compressobj(9, zlib.DEFLATED, -15)
    pkt = b"\x01" + c.compress(body) + c.flush()
    t = time.perf_counter()
    with pytest.raises(ValueError):
        M.decode(pkt)
    assert time.perf_counter() - t < 0.05


@pytest.mark.parametrize("name_len,char", [(12, "u"), (32, "n"), (32, "\u00e9"), (32, "\U0001F600")])
def test_large_user_list_decodes(name_len, char):
    """A 1000-user S_USERS list (the largest legitimate message) round-trips."""
    rows = [[uid, (char * name_len)[:-4] + "%04d" % uid, "%08x" % (uid * 2654435761 % 2**32),
             uid % 3 == 0] for uid in range(1, 1001)]
    msg = [M.S_USERS, rows]
    enc = M.encode(msg)
    assert M.decode(enc) == msg
    chans = [M.S_CHANNELS, [[cid, "chan-%d" % cid, cid % 50, cid % 2 == 0] for cid in range(1, 1001)]]
    assert M.decode(M.encode(chans)) == chans
