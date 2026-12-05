"""libcodec2 binding tests. Real-codec tests skip cleanly when the library is missing."""

import math
import struct

import pytest

from lbc import codec2

needs_lib = pytest.mark.skipif(not codec2.available(),
                               reason="libcodec2 not installed (e.g. `sudo pacman -S codec2`)")


def voiced(ms, f0=125.0, amp=8000.0):
    """Harmonic 'vowel': harmonics of f0 shaped by two formant bumps, slow f0 wobble."""
    n = ms * 8
    harmonics = []
    k = 1
    while k * f0 < 3500:
        f = k * f0
        env = math.exp(-((f - 700) / 250) ** 2) + 0.6 * math.exp(-((f - 1200) / 300) ** 2) + 0.05
        harmonics.append((k, env))
        k += 1
    norm = sum(e for _, e in harmonics)
    out = bytearray()
    phase = 0.0
    for i in range(n):
        phase += 2 * math.pi * f0 * (1 + 0.03 * math.sin(2 * math.pi * 3 * i / 8000)) / 8000
        s = sum(e * math.sin(k * phase) for k, e in harmonics) / norm
        out += struct.pack("<h", int(amp * s))
    return bytes(out)


def rms(pcm):
    a = struct.unpack(f"<{len(pcm) // 2}h", pcm)
    return math.sqrt(sum(x * x for x in a) / max(1, len(a)))


def test_import_and_available_never_raise():
    assert isinstance(codec2.available(), bool)
    assert codec2.MODES == {"3200": 0, "2400": 1, "1600": 2, "1400": 3, "1300": 4, "1200": 5,
                            "700C": 8}


def test_mode_number():
    assert codec2.mode_number("1600") == 2
    assert codec2.mode_number("700c") == 8
    assert codec2.mode_number(3200) == 0       # bitrate
    assert codec2.mode_number(8) == 8          # libcodec2 mode number
    assert codec2.mode_number("5") == 5
    assert codec2.mode_name(2) == "1600"
    for bad in ("999", 7, "abc", None, True):
        with pytest.raises(ValueError):
            codec2.mode_number(bad)


def test_missing_library(monkeypatch):
    monkeypatch.setattr(codec2, "_lib", None)
    monkeypatch.setattr(codec2, "_load_tried", False)
    monkeypatch.setattr(codec2, "_load_error", None)
    monkeypatch.setattr(codec2.ctypes.util, "find_library", lambda name: None)

    def no_lib(name, *a, **kw):
        raise OSError(f"{name}: cannot open shared object file")
    monkeypatch.setattr(codec2.ctypes, "CDLL", no_lib)
    assert codec2.available() is False
    assert "libcodec2" in codec2.load_error()
    with pytest.raises(RuntimeError):
        codec2.Codec2("1600")


@needs_lib
@pytest.mark.parametrize("name", list(codec2.MODES))
def test_real_roundtrip(name):
    frame_ms, bpf = codec2.MODE_INFO[codec2.MODES[name]]
    enc, dec = codec2.Codec2(name), codec2.Codec2(name)
    try:
        assert enc.mode == codec2.MODES[name] and enc.mode_name == name
        assert enc.samples_per_frame == frame_ms * 8
        assert enc.bytes_per_frame == bpf
        assert enc.frame_ms == frame_ms
        pcm = voiced(1200)
        n = enc.samples_per_frame * 2
        nframes = len(pcm) // n
        bits = [enc.encode(pcm[i * n:(i + 1) * n]) for i in range(nframes)]
        assert all(len(b) == bpf for b in bits)
        assert len(set(bits)) > 1
        out = b"".join(dec.decode(b) for b in bits)
        assert len(out) == nframes * n
        tail_in = rms(pcm[len(pcm) // 3:nframes * n])
        tail_out = rms(out[len(out) // 3:])
        assert tail_out > 0.1 * tail_in, (tail_in, tail_out)
        assert tail_out < 4 * tail_in
        with pytest.raises(ValueError):
            enc.encode(b"\x00" * (n - 2))
        with pytest.raises(ValueError):
            dec.decode(b"\x00" * (bpf + 1))
    finally:
        enc.close()
        dec.close()
    enc.close()  # idempotent
    with pytest.raises(ValueError):
        enc.encode(bytes(n))


@needs_lib
@pytest.mark.parametrize("name,bundle", [("3200", 40), ("1600", 160), ("700C", 320)])
def test_real_voice_pipeline(name, bundle):
    from lbc.client.voice import VoiceRx, VoiceTx
    tx = VoiceTx(3, name, bundle, redundancy=True)
    rx = VoiceRx()
    pcm = voiced(2000)
    out = bytearray()
    for k in range(100 + 60):
        t = k * 0.02
        bodies = tx.push_pcm(pcm[k * 320:(k + 1) * 320]) if k < 100 else []
        if k == 100:
            bodies += tx.flush()
        for b in bodies:
            rx.push(b, t)
        chunk = rx.pull(t)
        assert len(chunk) == 320
        out += chunk
    assert rms(bytes(out)) > 0.1 * rms(pcm)
    tx.close()
    rx.close()
