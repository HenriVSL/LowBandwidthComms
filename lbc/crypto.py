"""Crypto for LBC (SPEC §4.2, §4.3).

* ``Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`` per the Noise Protocol Framework rev 34
  (CipherState / SymmetricState / HandshakeState), on ``cryptography`` primitives
  (X25519, ChaCha20-Poly1305) and stdlib BLAKE2s / HMAC.
* Per-packet AEAD with explicit counters (``PacketCipher``) and a 2048-bit sliding
  replay window (``ReplayWindow``).
"""
from __future__ import annotations

import hashlib
import hmac

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

PROTOCOL_NAME = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"
PROLOGUE = b"LBC1"
DHLEN = 32
HASHLEN = 32
TAGLEN = 16
MAX_NONCE = 2**64 - 1


class CryptoError(Exception):
    """Decryption / authentication failure or misuse."""


# --- primitives ---------------------------------------------------------------------
def generate_private_key() -> bytes:
    from cryptography.hazmat.primitives import serialization
    return X25519PrivateKey.generate().private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())


def public_key(priv: bytes) -> bytes:
    from cryptography.hazmat.primitives import serialization
    return X25519PrivateKey.from_private_bytes(priv).public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def dh(priv: bytes, pub: bytes) -> bytes:
    try:
        return X25519PrivateKey.from_private_bytes(priv).exchange(X25519PublicKey.from_public_bytes(pub))
    except ValueError as e:  # e.g. all-zero shared secret (low-order point)
        raise CryptoError(f"DH failed: {e}") from None


def _nonce(n: int) -> bytes:
    return b"\x00\x00\x00\x00" + n.to_bytes(8, "little")


def aead_encrypt(k: bytes, n: int, ad: bytes, plaintext: bytes) -> bytes:
    return ChaCha20Poly1305(k).encrypt(_nonce(n), plaintext, ad)


def aead_decrypt(k: bytes, n: int, ad: bytes, ciphertext: bytes) -> bytes:
    try:
        return ChaCha20Poly1305(k).decrypt(_nonce(n), ciphertext, ad)
    except (InvalidTag, ValueError):
        raise CryptoError("authentication failed") from None


def blake2s(data: bytes) -> bytes:
    return hashlib.blake2s(data, digest_size=32).digest()


MAC1_LEN = 16
MAC1_LABEL = b"mac1----"


def mac1_key(psk: bytes, responder_pub: bytes) -> bytes:
    """Key for the HS_INIT ``mac1`` field (SPEC §4.1): BLAKE2s("mac1----" || psk || server_pub)."""
    return blake2s(MAC1_LABEL + psk + responder_pub)


def mac1(key: bytes, data: bytes) -> bytes:
    """Keyed BLAKE2s-128 over ``data`` (all HS_INIT bytes before the mac)."""
    return hashlib.blake2s(data, digest_size=MAC1_LEN, key=key).digest()


def hmac_hash(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.blake2s).digest()   # BLAKE2s block length 64


def hkdf(chaining_key: bytes, ikm: bytes, num_outputs: int) -> tuple[bytes, ...]:
    temp_key = hmac_hash(chaining_key, ikm)
    out1 = hmac_hash(temp_key, b"\x01")
    out2 = hmac_hash(temp_key, out1 + b"\x02")
    if num_outputs == 2:
        return out1, out2
    out3 = hmac_hash(temp_key, out2 + b"\x03")
    return out1, out2, out3


# --- Noise objects ------------------------------------------------------------------
class CipherState:
    def __init__(self, k: bytes | None = None):
        self.k = k
        self.n = 0

    def has_key(self) -> bool:
        return self.k is not None

    def encrypt_with_ad(self, ad: bytes, plaintext: bytes) -> bytes:
        if self.k is None:
            return plaintext
        if self.n >= MAX_NONCE:
            raise CryptoError("nonce exhausted")
        ct = aead_encrypt(self.k, self.n, ad, plaintext)
        self.n += 1
        return ct

    def decrypt_with_ad(self, ad: bytes, ciphertext: bytes) -> bytes:
        if self.k is None:
            return ciphertext
        if self.n >= MAX_NONCE:
            raise CryptoError("nonce exhausted")
        pt = aead_decrypt(self.k, self.n, ad, ciphertext)
        self.n += 1
        return pt


class SymmetricState:
    def __init__(self, protocol_name: bytes):
        if len(protocol_name) <= HASHLEN:
            self.h = protocol_name.ljust(HASHLEN, b"\x00")
        else:
            self.h = blake2s(protocol_name)
        self.ck = self.h
        self.cs = CipherState()

    def mix_key(self, ikm: bytes) -> None:
        self.ck, temp_k = hkdf(self.ck, ikm, 2)
        self.cs = CipherState(temp_k)

    def mix_hash(self, data: bytes) -> None:
        self.h = blake2s(self.h + data)

    def mix_key_and_hash(self, ikm: bytes) -> None:
        self.ck, temp_h, temp_k = hkdf(self.ck, ikm, 3)
        self.mix_hash(temp_h)
        self.cs = CipherState(temp_k)

    def encrypt_and_hash(self, plaintext: bytes) -> bytes:
        ct = self.cs.encrypt_with_ad(self.h, plaintext)
        self.mix_hash(ct)
        return ct

    def decrypt_and_hash(self, ciphertext: bytes) -> bytes:
        pt = self.cs.decrypt_with_ad(self.h, ciphertext)
        self.mix_hash(ciphertext)
        return pt

    def split(self) -> tuple[CipherState, CipherState]:
        k1, k2 = hkdf(self.ck, b"", 2)
        return CipherState(k1), CipherState(k2)


class HandshakeIKpsk2:
    """HandshakeState hard-wired to the IKpsk2 pattern::

        <- s
        ...
        -> e, es, s, ss
        <- e, ee, se, psk

    Initiator: ``write_message1`` then ``read_message2``.
    Responder: ``read_message1`` (learns ``rs``) then ``write_message2``.
    After message 2, ``split()`` gives ``(send, recv)`` CipherStates for this side.
    ``e_priv`` may be injected for test vectors; otherwise a fresh ephemeral is generated.
    """

    MSG1_OVERHEAD = DHLEN + DHLEN + TAGLEN + TAGLEN   # e, enc(s), payload tag
    MSG2_OVERHEAD = DHLEN + TAGLEN

    def __init__(self, initiator: bool, s_priv: bytes, psk: bytes, rs: bytes | None = None,
                 prologue: bytes = PROLOGUE, e_priv: bytes | None = None):
        if len(psk) != 32:
            raise ValueError("psk must be 32 bytes")
        if initiator and (rs is None or len(rs) != 32):
            raise ValueError("initiator needs the responder static public key")
        self.initiator = initiator
        self.s_priv = s_priv
        self.s_pub = public_key(s_priv)
        self.psk = psk
        self.rs = rs
        self.re: bytes | None = None
        self.e_priv = e_priv
        self.e_pub: bytes | None = None
        self.ss = SymmetricState(PROTOCOL_NAME)
        self.ss.mix_hash(prologue)
        # pre-message "<- s": responder's static key
        self.ss.mix_hash(rs if initiator else self.s_pub)
        self._step = 0
        self._split: tuple[CipherState, CipherState] | None = None

    @property
    def handshake_hash(self) -> bytes:
        return self.ss.h

    def _new_ephemeral(self) -> None:
        if self.e_priv is None:
            self.e_priv = generate_private_key()
        self.e_pub = public_key(self.e_priv)

    # -> e, es, s, ss
    def write_message1(self, payload: bytes) -> bytes:
        assert self.initiator and self._step == 0
        self._new_ephemeral()
        out = bytearray(self.e_pub)
        self.ss.mix_hash(self.e_pub)
        self.ss.mix_key(self.e_pub)                       # psk modifier: "e" also MixKey
        self.ss.mix_key(dh(self.e_priv, self.rs))         # es
        out += self.ss.encrypt_and_hash(self.s_pub)       # s
        self.ss.mix_key(dh(self.s_priv, self.rs))         # ss
        out += self.ss.encrypt_and_hash(payload)
        self._step = 1
        return bytes(out)

    def read_message1(self, msg: bytes) -> bytes:
        assert not self.initiator and self._step == 0
        if len(msg) < self.MSG1_OVERHEAD:
            raise CryptoError("message 1 too short")
        self.re = msg[:DHLEN]
        self.ss.mix_hash(self.re)
        self.ss.mix_key(self.re)
        self.ss.mix_key(dh(self.s_priv, self.re))         # es
        self.rs = self.ss.decrypt_and_hash(msg[DHLEN:DHLEN * 2 + TAGLEN])   # s
        self.ss.mix_key(dh(self.s_priv, self.rs))         # ss
        payload = self.ss.decrypt_and_hash(msg[DHLEN * 2 + TAGLEN:])
        self._step = 1
        return payload

    # <- e, ee, se, psk
    def write_message2(self, payload: bytes) -> bytes:
        assert not self.initiator and self._step == 1
        self._new_ephemeral()
        out = bytearray(self.e_pub)
        self.ss.mix_hash(self.e_pub)
        self.ss.mix_key(self.e_pub)
        self.ss.mix_key(dh(self.e_priv, self.re))         # ee
        self.ss.mix_key(dh(self.e_priv, self.rs))         # se
        self.ss.mix_key_and_hash(self.psk)                # psk
        out += self.ss.encrypt_and_hash(payload)
        self._step = 2
        self._split = self.ss.split()
        return bytes(out)

    def read_message2(self, msg: bytes) -> bytes:
        assert self.initiator and self._step == 1
        if len(msg) < self.MSG2_OVERHEAD:
            raise CryptoError("message 2 too short")
        self.re = msg[:DHLEN]
        self.ss.mix_hash(self.re)
        self.ss.mix_key(self.re)
        self.ss.mix_key(dh(self.e_priv, self.re))         # ee
        self.ss.mix_key(dh(self.s_priv, self.re))         # se
        self.ss.mix_key_and_hash(self.psk)                # psk
        payload = self.ss.decrypt_and_hash(msg[DHLEN:])
        self._step = 2
        self._split = self.ss.split()
        return payload

    def split(self) -> tuple[CipherState, CipherState]:
        """``(send, recv)`` for this side. c1 = initiator->responder, c2 = responder->initiator."""
        if self._split is None:
            raise CryptoError("handshake not finished")
        c1, c2 = self._split
        return (c1, c2) if self.initiator else (c2, c1)

    def transport_keys(self) -> tuple[bytes, bytes]:
        send, recv = self.split()
        return send.k, recv.k


# --- transport packets --------------------------------------------------------------
class PacketCipher:
    """ChaCha20-Poly1305 with nonce = 4 zero bytes || counter:u64 LE; counter explicit."""

    def __init__(self, key: bytes):
        self._aead = ChaCha20Poly1305(key)

    def encrypt(self, counter: int, aad: bytes, plaintext: bytes) -> bytes:
        return self._aead.encrypt(_nonce(counter), plaintext, aad)

    def decrypt(self, counter: int, aad: bytes, ciphertext: bytes) -> bytes:
        if counter > MAX_NONCE:
            raise CryptoError("counter out of range")
        try:
            return self._aead.decrypt(_nonce(counter), ciphertext, aad)
        except (InvalidTag, ValueError):
            raise CryptoError("authentication failed") from None


class ReplayWindow:
    """WireGuard-style sliding bitmap. Call ``accept`` only after AEAD verification."""

    def __init__(self, size: int = 2048):
        self.size = size
        self.top = -1          # highest accepted counter
        self.bitmap = 0        # bit i set => counter (top - i) seen
        self._mask = (1 << size) - 1

    def check(self, counter: int) -> bool:
        """Would ``counter`` be accepted? (does not modify state)"""
        if counter > self.top:
            return True
        diff = self.top - counter
        if diff >= self.size:
            return False
        return not (self.bitmap >> diff) & 1

    def accept(self, counter: int) -> bool:
        """Mark ``counter`` as seen; False if it is a replay or too old."""
        if counter > self.top:
            shift = counter - self.top
            self.bitmap = ((self.bitmap << shift) | 1) & self._mask if shift < self.size else 1
            self.top = counter
            return True
        diff = self.top - counter
        if diff >= self.size:
            return False
        bit = 1 << diff
        if self.bitmap & bit:
            return False
        self.bitmap |= bit
        return True
