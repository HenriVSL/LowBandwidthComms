import base64
import os
import stat
import sys

import pytest

from lbc import identity
from lbc.identity import Invite

POSIX_MODES = sys.platform != "win32"   # Windows has no POSIX file modes (ACLs instead)


def test_keys(tmp_path):
    priv = identity.generate_private_key()
    assert len(priv) == 32
    pub = identity.public_key(priv)
    assert len(pub) == 32 and pub != priv
    p = tmp_path / "sub" / "id.key"
    identity.save_key(p, priv)
    assert identity.load_key(p) == priv
    assert not POSIX_MODES or stat.S_IMODE(os.stat(p).st_mode) == 0o600
    assert base64.b64decode(p.read_text().strip()) == priv


def test_load_or_create(tmp_path):
    p = tmp_path / "cfg" / "identity.key"
    k1 = identity.load_or_create_key(p)
    assert p.exists()
    assert not POSIX_MODES or stat.S_IMODE(os.stat(p).st_mode) == 0o600
    assert identity.load_or_create_key(p) == k1
    assert identity.load_or_create_key(str(p)) == k1


def test_bad_key_file(tmp_path):
    p = tmp_path / "bad.key"
    p.write_text("not base64!!")
    with pytest.raises(ValueError):
        identity.load_key(p)
    p.write_text(base64.b64encode(b"short").decode())
    with pytest.raises(ValueError):
        identity.load_key(p)


def test_fingerprints():
    pub = bytes(32)
    fp = identity.fingerprint(pub)
    assert len(fp) == 19 and fp.count("-") == 3
    assert all(len(g) == 4 for g in fp.split("-"))
    from lbc.crypto import blake2s
    assert fp.replace("-", "") == blake2s(pub)[:8].hex()
    assert identity.short_fp(pub) == blake2s(pub)[:4].hex()
    assert fp.replace("-", "").startswith(identity.short_fp(pub))
    assert identity.fingerprint(b"\x01" * 32) != fp


def test_invite_roundtrip():
    inv = Invite("relay.example.org", 47800, os.urandom(32), os.urandom(32), "My Relay ✓")
    s = identity.encode_invite(inv)
    assert s.startswith("lbc1:") and "=" not in s and "+" not in s and "/" not in s
    assert identity.decode_invite(s) == inv
    assert identity.decode_invite("  " + s + "\n") == inv


def test_invite_open_psk():
    inv = Invite("10.0.0.1", 1, b"\x02" * 32, identity.OPEN_PSK, "")
    assert identity.decode_invite(identity.encode_invite(inv)).psk == bytes(32)


@pytest.mark.parametrize("bad", ["", "lbc2:abc", "lbc1:", "lbc1:!!!!", "lbc1:" + "A" * 10])
def test_invite_garbage(bad):
    with pytest.raises(ValueError):
        identity.decode_invite(bad)


def test_invite_wrong_fields():
    import msgpack
    for fields in ([1, 2, 3, 4, 5], ["h", 70000, b"x" * 32, b"y" * 32, "n"],
                   ["h", 1, b"x" * 31, b"y" * 32, "n"], ["h", 1]):
        s = "lbc1:" + base64.urlsafe_b64encode(msgpack.packb(fields)).rstrip(b"=").decode()
        with pytest.raises(ValueError):
            identity.decode_invite(s)
