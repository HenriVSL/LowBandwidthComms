import pytest

from lbc import crypto
from lbc.crypto import CryptoError, HandshakeIKpsk2, PacketCipher, ReplayWindow

# Official test vector for Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s from the cacophony
# vector file (haskell-cryptography/cacophony, vectors/cacophony.txt).
VECTOR = {
    "init_prologue": "4a6f686e2047616c74",
    "psk": "54686973206973206d7920417573747269616e20706572737065637469766521",
    "init_static": "e61ef9919cde45dd5f82166404bd08e38bceb5dfdfded0a34c8df7ed542214d1",
    "init_ephemeral": "893e28b9dc6ca8d611ab664754b8ceb7bac5117349a4439a6b0569da977c464a",
    "init_remote_static": "31e0303fd6418d2f8c0e78b91f22e8caed0fbe48656dcf4767e4834f701b8f62",
    "resp_static": "4a3acbfdb163dec651dfa3194dece676d437029c62a408b4c5ea9114246e4893",
    "resp_ephemeral": "bbdb4cdbd309f1a1f2e1456967fe288cadd6f712d65dc7b7793d5e63da6b375b",
    "handshake_hash": "f5191b875290abcd41347ac3622d9679688a7e980229cb937ef748336cfde0e5",
    "messages": [
        ("4c756477696720766f6e204d69736573",
         "ca35def5ae56cec33dc2036731ab14896bc4c75dbb07a61f879f8e3afa4c7944001e21de9f98ddd8e2ad57527207feb56253c9c94a9e496782ecfcb2a75fbcaf1b52948cc48daefe660c62119ab5000980c84831215f2441eba616548e832985464cf17e51ee93109008399a21f7e13f"),
        ("4d757272617920526f746862617264",
         "95ebc60d2b1fa672c1f46a8aa265ef51bfe38e7ccb39ec5be34069f144808843cb765f2caef0751b8f007572dab0322217755c0632f365717edbf34d33e87a"),
        ("462e20412e20486179656b", "8153ca9833bc3c1b91a7e66e5f4d4f5b59bf9e64c2f20d15f0bba7"),
        ("4361726c204d656e676572", "07af0c9c86e1b4e80f36b04ff7688d51141af3debd0332f0a705ef"),
        ("4a65616e2d426170746973746520536179",
         "6ab1467c0448cc78394494abaaf23afce0e234315d6e2624dcbfa8a21c1c4d073d"),
        ("457567656e2042f6686d20766f6e2042617765726b",
         "dfc346c0d2296ae6cf1acf6f12b8456a1dba228cf8d8b774aacf1c47fc53aa80ebc7a4c292"),
    ],
}
h = bytes.fromhex


def test_noise_test_vector():
    v = VECTOR
    assert crypto.public_key(h(v["resp_static"])) == h(v["init_remote_static"])
    ini = HandshakeIKpsk2(True, h(v["init_static"]), h(v["psk"]), rs=h(v["init_remote_static"]),
                          prologue=h(v["init_prologue"]), e_priv=h(v["init_ephemeral"]))
    res = HandshakeIKpsk2(False, h(v["resp_static"]), h(v["psk"]),
                          prologue=h(v["init_prologue"]), e_priv=h(v["resp_ephemeral"]))
    msgs = v["messages"]
    m1 = ini.write_message1(h(msgs[0][0]))
    assert m1 == h(msgs[0][1])
    assert res.read_message1(m1) == h(msgs[0][0])
    assert res.rs == crypto.public_key(h(v["init_static"]))
    m2 = res.write_message2(h(msgs[1][0]))
    assert m2 == h(msgs[1][1])
    assert ini.read_message2(m2) == h(msgs[1][0])
    assert ini.handshake_hash == res.handshake_hash == h(v["handshake_hash"])
    # transport messages alternate initiator -> responder, responder -> initiator
    i_send, i_recv = ini.split()
    r_send, r_recv = res.split()
    for idx, (pt, ct) in enumerate(msgs[2:]):
        sender, receiver = (i_send, r_recv) if idx % 2 == 0 else (r_send, i_recv)
        out = sender.encrypt_with_ad(b"", h(pt))
        assert out == h(ct)
        assert receiver.decrypt_with_ad(b"", out) == h(pt)


def _pair(psk_i=b"p" * 32, psk_r=b"p" * 32):
    si, sr = crypto.generate_private_key(), crypto.generate_private_key()
    ini = HandshakeIKpsk2(True, si, psk_i, rs=crypto.public_key(sr))
    res = HandshakeIKpsk2(False, sr, psk_r)
    return si, sr, ini, res


def test_roundtrip_lbc_prologue():
    si, sr, ini, res = _pair()
    m1 = ini.write_message1(b"hello")
    assert len(m1) == HandshakeIKpsk2.MSG1_OVERHEAD + 5
    assert res.read_message1(m1) == b"hello"
    assert res.rs == crypto.public_key(si)
    m2 = res.write_message2(b"welcome")
    assert len(m2) == HandshakeIKpsk2.MSG2_OVERHEAD + 7
    assert ini.read_message2(m2) == b"welcome"
    ik_s, ik_r = ini.transport_keys()
    rk_s, rk_r = res.transport_keys()
    assert ik_s == rk_r and ik_r == rk_s and ik_s != ik_r


def test_prologue_mismatch_fails():
    si, sr = crypto.generate_private_key(), crypto.generate_private_key()
    ini = HandshakeIKpsk2(True, si, b"p" * 32, rs=crypto.public_key(sr), prologue=b"LBC1")
    res = HandshakeIKpsk2(False, sr, b"p" * 32, prologue=b"LBC2")
    with pytest.raises(CryptoError):
        res.read_message1(ini.write_message1(b"x"))


@pytest.mark.parametrize("pos", [0, 40, 70, -1])
def test_tampered_msg1(pos):
    _, _, ini, res = _pair()
    m1 = bytearray(ini.write_message1(b"payload"))
    m1[pos] ^= 0x01
    with pytest.raises(CryptoError):
        res.read_message1(bytes(m1))


@pytest.mark.parametrize("pos", [0, 33, -1])
def test_tampered_msg2(pos):
    _, _, ini, res = _pair()
    res.read_message1(ini.write_message1(b""))
    m2 = bytearray(res.write_message2(b"resp"))
    m2[pos] ^= 0x80
    with pytest.raises(CryptoError):
        ini.read_message2(bytes(m2))


def test_wrong_psk():
    _, _, ini, res = _pair(psk_i=b"a" * 32, psk_r=b"b" * 32)
    # psk2: message 1 does not depend on the psk, message 2 does
    assert res.read_message1(ini.write_message1(b"hi")) == b"hi"
    with pytest.raises(CryptoError):
        ini.read_message2(res.write_message2(b"x"))


def test_wrong_responder_key():
    si, sr = crypto.generate_private_key(), crypto.generate_private_key()
    other = crypto.generate_private_key()
    ini = HandshakeIKpsk2(True, si, b"p" * 32, rs=crypto.public_key(other))
    res = HandshakeIKpsk2(False, sr, b"p" * 32)
    with pytest.raises(CryptoError):
        res.read_message1(ini.write_message1(b"hi"))


def test_short_messages():
    _, _, ini, res = _pair()
    with pytest.raises(CryptoError):
        res.read_message1(b"\x00" * 50)


def test_packet_cipher():
    k = b"k" * 32
    a, b = PacketCipher(k), PacketCipher(k)
    aad = b"\x03\x12\x34\x05"
    ct = a.encrypt(5, aad, b"plaintext")
    assert len(ct) == 9 + 16
    assert b.decrypt(5, aad, ct) == b"plaintext"
    with pytest.raises(CryptoError):
        b.decrypt(6, aad, ct)                     # wrong counter / nonce
    with pytest.raises(CryptoError):
        b.decrypt(5, aad + b"x", ct)              # wrong AAD
    with pytest.raises(CryptoError):
        b.decrypt(5, aad, ct[:-1] + bytes([ct[-1] ^ 1]))
    with pytest.raises(CryptoError):
        PacketCipher(b"z" * 32).decrypt(5, aad, ct)


def test_packet_nonce_layout():
    k = b"q" * 32
    ct = PacketCipher(k).encrypt(0x0102030405, b"", b"x")
    assert crypto.aead_decrypt(k, 0x0102030405, b"", ct) == b"x"


def test_replay_window_basic():
    w = ReplayWindow()
    assert w.accept(0)
    assert not w.accept(0)
    assert w.accept(2)
    assert w.accept(1)          # reordered, still in window
    assert not w.accept(1)
    assert not w.accept(2)
    assert w.top == 2


def test_replay_window_edges():
    w = ReplayWindow(2048)
    assert w.accept(5000)
    assert w.check(5000 - 2047)
    assert w.accept(5000 - 2047)        # oldest acceptable
    assert not w.accept(5000 - 2047)
    assert not w.check(5000 - 2048)     # just outside
    assert not w.accept(5000 - 2048)
    assert not w.accept(0)
    # a huge jump clears the bitmap
    assert w.accept(5000 + 10_000)
    assert not w.accept(5000)           # now far behind
    assert w.accept(5000 + 10_000 - 1)
    assert w.accept(5000 + 10_000 + 2048)
    assert not w.accept(5000 + 10_000)  # fell exactly out of the window (diff 2048)


def test_replay_window_shift_exact_size():
    w = ReplayWindow(2048)
    w.accept(0)
    w.accept(2048)                      # shift == size
    assert not w.check(0)
    assert w.check(1)
    assert w.accept(1)


def test_replay_window_check_is_pure():
    w = ReplayWindow()
    w.accept(10)
    assert w.check(9) and w.check(9)
    assert w.top == 10


def test_mac1_matches_spec_formula():
    import hashlib
    psk, pub = bytes(range(32)), bytes(range(32, 64))
    key = hashlib.blake2s(b"mac1----" + psk + pub, digest_size=32).digest()
    assert crypto.mac1_key(psk, pub) == key
    data = b"\x01\x00\x07some handshake bytes"
    assert crypto.mac1(key, data) == hashlib.blake2s(data, digest_size=16, key=key).digest()
    assert len(crypto.mac1(key, data)) == crypto.MAC1_LEN == 16
    # depends on both the psk and the responder key
    assert crypto.mac1_key(bytes(32), pub) != key
    assert crypto.mac1_key(psk, bytes(32)) != key
