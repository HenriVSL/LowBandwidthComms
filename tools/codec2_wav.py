#!/usr/bin/env python3
"""Encode + decode a WAV file through Codec2 for listening tests.

    python tools/codec2_wav.py in.wav out.wav --mode 1600
    python tools/codec2_wav.py in.wav out.wav --mode 700C --loss 0.1 --bundle 160

Input must be 8 kHz mono 16-bit PCM WAV (convert with e.g.
`sox in.wav -r 8000 -c 1 -b 16 in8k.wav` or `ffmpeg -i in.wav -ar 8000 -ac 1 in8k.wav`).
With --loss / --bundle the audio goes through the real VoiceTx/VoiceRx pipeline
(bundling, optional redundancy, jitter buffer, packet loss concealment).
"""

from __future__ import annotations

import argparse
import os
import random
import sys
import wave

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from lbc import codec2  # noqa: E402


def read_wav(path: str) -> bytes:
    with wave.open(path, "rb") as w:
        if w.getnchannels() != 1 or w.getsampwidth() != 2 or w.getframerate() != 8000:
            sys.exit(f"{path}: need 8 kHz mono s16 WAV, got {w.getframerate()} Hz, "
                     f"{w.getnchannels()} ch, {8 * w.getsampwidth()} bit")
        return w.readframes(w.getnframes())


def write_wav(path: str, pcm: bytes) -> None:
    with wave.open(path, "wb") as w:
        w.setnchannels(1)
        w.setsampwidth(2)
        w.setframerate(8000)
        w.writeframes(pcm)


def plain(pcm: bytes, mode: str) -> tuple[bytes, int]:
    enc, dec = codec2.Codec2(mode), codec2.Codec2(mode)
    n = enc.samples_per_frame * 2
    pcm += bytes(-len(pcm) % n)
    out = bytearray()
    nbytes = 0
    for i in range(0, len(pcm), n):
        bits = enc.encode(pcm[i:i + n])
        nbytes += len(bits)
        out += dec.decode(bits)
    return bytes(out), nbytes


def pipeline(pcm: bytes, mode: str, bundle: int, loss: float, redundancy: bool,
             vox: bool, seed: int) -> tuple[bytes, int]:
    from lbc.client.voice import VoiceRx, VoiceTx
    rng = random.Random(seed)
    tx = VoiceTx(1, mode, bundle, vox=vox, redundancy=redundancy)
    rx = VoiceRx()
    out = bytearray()
    nbytes = 0
    chunk = 320
    pcm += bytes(-len(pcm) % chunk)
    tail = int(1.0 / 0.02) + int(3 * bundle / 20)
    steps = len(pcm) // chunk
    for k in range(steps + tail):
        t = k * 0.02
        bodies = tx.push_pcm(pcm[k * chunk:(k + 1) * chunk]) if k < steps else []
        if k == steps:
            bodies += tx.flush()
        for b in bodies:
            nbytes += len(b)
            if rng.random() >= loss:
                rx.push(b, t)
        out += rx.pull(t)
    print("rx stats:", rx.stats())
    return bytes(out), nbytes


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("input")
    ap.add_argument("output")
    ap.add_argument("--mode", default="1600", choices=list(codec2.MODES))
    ap.add_argument("--bundle", type=int, default=0, help="bundle ms (enables VoiceTx/VoiceRx pipeline)")
    ap.add_argument("--loss", type=float, default=0.0, help="packet loss probability (pipeline)")
    ap.add_argument("--redundancy", action="store_true")
    ap.add_argument("--vox", action="store_true")
    ap.add_argument("--seed", type=int, default=1)
    a = ap.parse_args()
    if not codec2.available():
        sys.exit(f"libcodec2 not available: {codec2.load_error()}")
    pcm = read_wav(a.input)
    if a.bundle or a.loss or a.redundancy or a.vox:
        out, nbytes = pipeline(pcm, a.mode, a.bundle or 40, a.loss, a.redundancy, a.vox, a.seed)
        what = "VOICE body bytes"
    else:
        out, nbytes = plain(pcm, a.mode)
        what = "codec bytes"
    write_wav(a.output, out)
    secs = len(pcm) / 16000
    print(f"{a.mode}: {secs:.2f} s audio, {nbytes} {what} ({8 * nbytes / max(secs, 1e-9):.0f} bit/s)"
          f" -> {a.output}")


if __name__ == "__main__":
    main()
