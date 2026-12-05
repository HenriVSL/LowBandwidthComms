import pytest

from lbc import crypto, wire


@pytest.mark.parametrize("n", [0, 1, 127, 128, 255, 300, 16383, 16384, 2**21, 2**32, 2**48, 2**64 - 1])
def test_varint_roundtrip(n):
    b = wire.encode_varint(n)
    assert len(b) == wire.varint_len(n)
    assert wire.decode_varint(b) == (n, len(b))
    # with prefix/suffix
    v, off = wire.decode_varint(b"\xff" + b + b"zz", 1)
    assert v == n and off == 1 + len(b)


def test_varint_known_encodings():
    assert wire.encode_varint(0) == b"\x00"
    assert wire.encode_varint(127) == b"\x7f"
    assert wire.encode_varint(128) == b"\x80\x01"
    assert wire.encode_varint(300) == b"\xac\x02"


def test_varint_errors():
    with pytest.raises(ValueError):
        wire.encode_varint(-1)
    with pytest.raises(ValueError):
        wire.decode_varint(b"")
    with pytest.raises(ValueError):
        wire.decode_varint(b"\x80\x80")          # truncated
    with pytest.raises(ValueError):
        wire.decode_varint(b"\x80" * 11 + b"\x00")  # too long


def test_hs_headers():
    key = crypto.mac1_key(b"\x11" * 32, b"\x22" * 32)
    pkt = wire.encode_hs_init(0x1234, b"noise1", key)
    assert pkt[:3] == b"\x01\x12\x34" and len(pkt) == 3 + 6 + wire.MAC1_LEN
    assert wire.decode_hs_init(pkt) == (0x1234, b"noise1")
    assert wire.check_hs_init_mac1(pkt, key)
    pkt = wire.encode_hs_resp(0xABCD, 0x0102, b"noise2")
    assert pkt[:5] == b"\x02\xab\xcd\x01\x02"
    assert wire.decode_hs_resp(pkt) == (0xABCD, 0x0102, b"noise2")
    with pytest.raises(ValueError):
        wire.decode_hs_init(b"\x01\x00")
    with pytest.raises(ValueError):
        wire.decode_hs_resp(pkt[:4])
    with pytest.raises(ValueError):
        wire.decode_hs_resp(wire.encode_hs_init(1, b"x", bytes(32)))


@pytest.mark.parametrize("counter", [0, 127, 128, 2**21 - 1, 2**21, 2**47])
def test_data_header(counter):
    hdr = wire.encode_data_header(0xBEEF, counter)
    assert len(hdr) == wire.data_header_len(counter)
    assert wire.decode_data_header(hdr + b"ciphertext") == (0xBEEF, counter, len(hdr))


def test_data_header_sizes():
    assert len(wire.encode_data_header(1, 0)) == 4
    assert len(wire.encode_data_header(1, 2**21 - 1)) == 6
    with pytest.raises(ValueError):
        wire.decode_data_header(b"\x03\x00\x01\x80")   # truncated counter


def test_beacon_roundtrip():
    pk = bytes(range(32))
    pkt = wire.encode_beacon(1, 47800, pk, "relay", True)
    assert pkt[:5] == b"\x05LBCD"
    assert wire.decode_beacon(pkt) == (1, 47800, pk, "relay", True)
    with pytest.raises(ValueError):
        wire.decode_beacon(b"\x05LBCX" + pkt[5:])
    with pytest.raises(ValueError):
        wire.decode_beacon(pkt[:5] + b"\xc1")


def test_frames_roundtrip():
    pt = (wire.ack_frame(5, 0b1011, 120) + wire.rel_frame(7, wire.REL_MORE, b"hello")
          + wire.voice_frame(b"\x01\x02") + wire.ping_frame(9) + wire.pong_frame(9)
          + wire.close_frame(wire.CLOSE_REPLACED))
    frames = wire.decode_frames(pt)
    assert [f[0] for f in frames] == [wire.F_ACK, wire.F_REL, wire.F_VOICE, wire.F_PING,
                                      wire.F_PONG, wire.F_CLOSE]
    assert wire.parse_ack(frames[0][1]) == (5, 0b1011, 120)
    assert wire.parse_rel(frames[1][1]) == (7, wire.REL_MORE, b"hello")
    assert frames[2][1] == b"\x01\x02"
    assert wire.parse_varint_body(frames[3][1]) == 9
    assert wire.parse_varint_body(frames[5][1]) == wire.CLOSE_REPLACED


def test_frame_len_matches():
    for n in (0, 1, 127, 128, 1000):
        assert len(wire.encode_frame(wire.F_VOICE, b"x" * n)) == wire.frame_len(n)
    f = wire.rel_frame(300, 0, b"abc")
    assert len(f) == wire.frame_len(wire.rel_body_len(300, 3))


def test_unknown_frames_skipped():
    pt = wire.encode_frame(0x7E, b"future stuff") + wire.ping_frame(1) + wire.encode_frame(0x20, b"")
    assert wire.decode_frames(pt) == [(wire.F_PING, b"\x01")]
    assert len(wire.decode_frames(pt, skip_unknown=False)) == 3


def test_truncated_frames():
    with pytest.raises(ValueError):
        wire.decode_frames(wire.rel_frame(1, 0, b"abcdef")[:-1])
    with pytest.raises(ValueError):
        wire.decode_frames(b"\x02")
    with pytest.raises(ValueError):
        wire.parse_rel(wire.encode_varint(5))   # no flags byte
    assert wire.decode_frames(b"") == []


def test_empty_rel_payload():
    seq, flags, data = wire.parse_rel(wire.decode_frames(wire.rel_frame(0, 0, b""))[0][1])
    assert (seq, flags, data) == (0, 0, b"")


def test_hs_init_mac1_checks():
    key = crypto.mac1_key(b"\x11" * 32, b"\x22" * 32)
    pkt = wire.encode_hs_init(7, b"n" * 120, key)
    assert wire.check_hs_init_mac1(pkt, key)
    # wrong key (other psk or server), any flipped bit, missing or truncated mac
    assert not wire.check_hs_init_mac1(pkt, crypto.mac1_key(b"\x12" * 32, b"\x22" * 32))
    for i in (0, 1, 3, 50, len(pkt) - 1):
        bad = bytearray(pkt)
        bad[i] ^= 0x01
        assert not wire.check_hs_init_mac1(bytes(bad), key)
    assert not wire.check_hs_init_mac1(pkt[:-wire.MAC1_LEN], key)
    assert not wire.check_hs_init_mac1(pkt[:-1], key)
    assert not wire.check_hs_init_mac1(b"\x01\x00\x07", key)
    assert not wire.check_hs_init_mac1(b"\x02" + pkt[1:], key)


def test_beacon_limits():
    pk = bytes(range(32))
    with pytest.raises(ValueError):
        wire.decode_beacon(wire.encode_beacon(1, 1, pk, "x" * 2000, True))   # too large
    bomb = b"\x05LBCD" + b"\xdc\x10\x00" + b"\x90" * 1000                    # 4096-item array
    with pytest.raises(ValueError):
        wire.decode_beacon(bomb)
