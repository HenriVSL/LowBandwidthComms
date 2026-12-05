"""Voice pipeline: VOICE datagram format, VoiceTx (bundling, VOX, redundancy) and
VoiceRx (jitter buffer, PLC, mixing). See SPEC §6.3, §6.4, §10.6.

Pure stdlib. The codec is injectable (``codec_factory`` / ``decoder_factory``: a callable
``factory(mode_number) -> codec``) so the whole pipeline can be tested without libcodec2.
A codec object must provide ``samples_per_frame``, ``bytes_per_frame``,
``encode(pcm) -> bits``, ``decode(bits) -> pcm`` and ``close()``.

PCM everywhere is 8 kHz mono s16le.

Conventions resolved here (not spelled out in the spec):
- REDUNDANT payloads are ``current ‖ previous`` with the *same* number of frames in each
  half; the receiver splits ``n`` frames as ``current = n - n//2``. The sender pads a short
  final (END) bundle with encoded silence when redundancy is on so both halves match. The
  redundant copy only ever refers to the previous packet of the same talkspurt.
- An END packet always carries at least one frame (a VOX talkspurt ends with its last
  hangover frame; ``flush()`` with nothing pending encodes one silent frame).
- The jitter-buffer target is a depth: playout of a talkspurt starts once
  ``buffered audio + time waited since its first packet >= target`` (or the END packet is
  already buffered).
"""

from __future__ import annotations

import array
import logging
import math
import sys
from collections import deque
from typing import Any, Callable

from lbc import codec2 as _c2

log = logging.getLogger(__name__)

__all__ = ["FLAG_REDUNDANT", "FLAG_END", "parse_voice", "build_voice", "VoiceTx", "VoiceRx",
           "CHUNK_BYTES", "CHUNK_SAMPLES"]

FLAG_REDUNDANT = 0x01
FLAG_END = 0x02

SAMPLE_RATE = 8000
CHUNK_SAMPLES = 160          # 20 ms
CHUNK_BYTES = CHUNK_SAMPLES * 2
CHUNK_MS = 20

_BIG_ENDIAN = sys.byteorder == "big"

CodecFactory = Callable[[int], Any]


# ---------------------------------------------------------------------------- wire format

def _enc_varint(n: int) -> bytes:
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


def _dec_varint(buf: bytes, pos: int = 0) -> tuple[int, int]:
    n = shift = 0
    while True:
        if pos >= len(buf):
            raise ValueError("truncated varint")
        b = buf[pos]
        pos += 1
        n |= (b & 0x7F) << shift
        if not b & 0x80:
            return n, pos
        shift += 7
        if shift > 63:
            raise ValueError("varint too long")


def build_voice(stream_id: int, vseq: int, mode: int, flags: int, payload: bytes) -> bytes:
    """``stream_id:varint | vseq:u16 BE | mode:u8 | flags:u8 | payload``. vseq is wrapped."""
    if not 0 <= mode <= 0xFF or not 0 <= flags <= 0xFF:
        raise ValueError("mode/flags out of range")
    v = vseq & 0xFFFF
    return _enc_varint(stream_id) + bytes((v >> 8, v & 0xFF, mode, flags)) + bytes(payload)


def parse_voice(body: bytes) -> tuple[int, int, int, int, bytes]:
    """Inverse of build_voice -> (stream_id, vseq, mode, flags, payload). Raises ValueError."""
    body = bytes(body)
    sid, pos = _dec_varint(body, 0)
    if len(body) < pos + 4:
        raise ValueError("truncated VOICE header")
    vseq = (body[pos] << 8) | body[pos + 1]
    return sid, vseq, body[pos + 2], body[pos + 3], body[pos + 4:]


# ---------------------------------------------------------------------------- PCM helpers

def _samples(pcm: bytes) -> array.array:
    a = array.array("h")
    a.frombytes(bytes(pcm))
    if _BIG_ENDIAN:  # pragma: no cover
        a.byteswap()
    return a


def _pcm_bytes(a: array.array) -> bytes:
    if _BIG_ENDIAN:  # pragma: no cover
        a = array.array("h", a)
        a.byteswap()
    return a.tobytes()


def rms(pcm: bytes) -> float:
    a = _samples(pcm)
    if not a:
        return 0.0
    return math.sqrt(sum(s * s for s in a) / len(a))


def _default_codec_factory(mode: int):
    return _c2.Codec2(mode)


def _codec_frame_ms(codec) -> float:
    return codec.samples_per_frame * 1000.0 / SAMPLE_RATE


# ---------------------------------------------------------------------------- TX

class VoiceTx:
    """PCM in -> VOICE datagram bodies out (one per bundle)."""

    def __init__(self, stream_id: int, mode: str | int, bundle_ms: int, vox: bool = False,
                 redundancy: bool = False, *, codec_factory: CodecFactory | None = None,
                 vseq_start: int = 0, vox_hangover_ms: int = 300, vox_preroll_ms: int = 40,
                 vox_ratio: float = 3.0, vox_min_rms: float = 150.0):
        self.stream_id = stream_id
        self.mode = _c2.mode_number(mode)
        self.mode_name = _c2.MODE_NAMES[self.mode]
        self._codec = (codec_factory or _default_codec_factory)(self.mode)
        self.samples_per_frame = self._codec.samples_per_frame
        self.bytes_per_frame = self._codec.bytes_per_frame
        self.frame_ms = _codec_frame_ms(self._codec)
        self.frames_per_bundle = max(1, int(bundle_ms / self.frame_ms + 0.5))
        self.bundle_ms = self.frames_per_bundle * self.frame_ms
        self.max_age = 2.0 * self.bundle_ms / 1000.0
        self.vox = vox
        self.redundancy = redundancy
        self.vseq = vseq_start & 0xFFFF
        self._frame_bytes = self.samples_per_frame * 2
        self._pcm = bytearray()
        self._bundle: list[bytes] = []
        self._prev: bytes | None = None     # previous bundle of this talkspurt (redundancy)
        self._in_spurt = False              # packets sent since last END
        # VOX state
        self._hang_frames = max(1, math.ceil(vox_hangover_ms / self.frame_ms))
        self._preroll: deque[bytes] = deque(maxlen=max(0, math.ceil(vox_preroll_ms / self.frame_ms)))
        self._vox_ratio = vox_ratio
        self._vox_min = vox_min_rms
        self._alpha_scale = self.frame_ms / 20.0
        self.noise_floor = vox_min_rms / 3.0
        self.talking = not vox              # VOX gate open (incl. hangover)
        self._hang = 0
        self.last_rms = 0.0

    # -- public API

    def push_pcm(self, pcm: bytes) -> list[bytes]:
        self._pcm += pcm
        out: list[bytes] = []
        fb = self._frame_bytes
        while len(self._pcm) >= fb:
            frame = bytes(self._pcm[:fb])
            del self._pcm[:fb]
            self._process(frame, out)
        return out

    def flush(self) -> list[bytes]:
        """End of talkspurt: encode remaining PCM (zero padded), emit with END."""
        out: list[bytes] = []
        tail = bytes(self._pcm)
        self._pcm.clear()
        active = (not self.vox) or self.talking
        if active:
            if tail:
                tail += bytes(self._frame_bytes - len(tail))
                self._bundle.append(self._codec.encode(tail))
            self._end_spurt(out)
        self._preroll.clear()
        self._hang = 0
        self.talking = not self.vox
        return out

    def close(self) -> None:
        close = getattr(self._codec, "close", None)
        if close:
            close()

    # -- internals

    def _vox_gate(self, level: float) -> bool:
        thr = max(self.noise_floor * self._vox_ratio, self._vox_min)
        speech = level > thr
        f = self.noise_floor
        if level < f:
            a = 0.3          # follow the floor down quickly
        elif not speech:
            a = 0.02         # rise slowly on non-speech
        else:
            a = 0.005        # creep up during "speech" so steady loud noise is learned in ~1-2 s;
                             # real speech has dips that pull the floor back down quickly
        a = min(1.0, a * self._alpha_scale)
        self.noise_floor = max(1.0, f + (level - f) * a)
        return speech

    def _process(self, frame: bytes, out: list[bytes]) -> None:
        if not self.vox:
            self._add(self._codec.encode(frame), out)
            return
        self.last_rms = level = rms(frame)
        if self._vox_gate(level):
            if not self.talking:
                self.talking = True
                for f in self._preroll:
                    self._add(self._codec.encode(f), out)
                self._preroll.clear()
            self._hang = self._hang_frames
            self._add(self._codec.encode(frame), out)
        elif self.talking:
            if self._hang > 1:
                self._hang -= 1
                self._add(self._codec.encode(frame), out)
            else:
                # last hangover frame closes the talkspurt
                self._hang = 0
                self.talking = False
                self._bundle.append(self._codec.encode(frame))
                self._end_spurt(out)
        else:
            if self._preroll.maxlen:
                self._preroll.append(frame)

    def _add(self, bits: bytes, out: list[bytes]) -> None:
        self._bundle.append(bits)
        if len(self._bundle) >= self.frames_per_bundle:
            out.append(self._emit(0))

    def _end_spurt(self, out: list[bytes]) -> None:
        if not self._bundle:
            if not self._in_spurt:
                return
            self._bundle.append(self._codec.encode(bytes(self._frame_bytes)))
        out.append(self._emit(FLAG_END))

    def _emit(self, flags: int) -> bytes:
        frames = self._bundle
        self._bundle = []
        payload = cur = b"".join(frames)
        if self.redundancy and self._prev is not None:
            want = len(self._prev) // self.bytes_per_frame
            if len(frames) < want:
                silence = bytes(self._frame_bytes)
                pad = b"".join(self._codec.encode(silence) for _ in range(want - len(frames)))
                cur = payload = cur + pad
            payload = cur + self._prev
            flags |= FLAG_REDUNDANT
        body = build_voice(self.stream_id, self.vseq, self.mode, flags, payload)
        self.vseq = (self.vseq + 1) & 0xFFFF
        if flags & FLAG_END:
            self._prev = None
            self._in_spurt = False
        else:
            self._prev = cur
            self._in_spurt = True
        return body


# ---------------------------------------------------------------------------- RX

_PLC_GAINS = (0.7, 0.45, 0.25)      # 3 x 20 ms attenuated repeats, then silence
_RESYNC_DISTANCE = 1000             # vseq jump (packets) treated as a sender restart
_LATE_QUIET_S = 5.0                 # no late events for this long -> start shrinking target
_SHRINK_MS_PER_S = 4.0
_DROP_INTERVAL_S = 0.2
_MODE_SWITCH_PACKETS = 3            # consecutive packets in a new mode before a busy stream switches
_MODE_SWITCH_IDLE_S = 0.5           # ... unless the stream has been silent this long


class _Packet:
    __slots__ = ("frames", "end", "recovered")

    def __init__(self, frames: list[bytes], end: bool, recovered: bool = False):
        self.frames = frames
        self.end = end
        self.recovered = recovered


class _Stream:
    def __init__(self, sid: int, mode: int, decoder, now: float):
        self.sid = sid
        self.mode = mode
        self.decoder = decoder
        self.spf = decoder.samples_per_frame
        self.bpf = decoder.bytes_per_frame
        self.frame_ms = _codec_frame_ms(decoder)
        self.nominal_ms = 0.0
        self.target_ms = 0.0
        self.last_late = now
        self.last_decay = now
        self.last_drop = -1e9
        self.last_rx = now
        self.highest: int | None = None     # unwrapped vseq of newest packet seen
        self.skipped: deque[int] = deque(maxlen=64)
        self.stats = {"received": 0, "duplicate": 0, "late": 0, "lost": 0, "recovered": 0,
                      "concealed": 0, "dropped": 0, "mode_ignored": 0}
        self.next_mode: int | None = None   # candidate mode of a pending mode switch ...
        self.next_mode_count = 0            # ... and how many consecutive packets carried it
        self.clear()

    def clear(self) -> None:
        """Forget jitter-buffer / playout state (keeps decoder, target and stats)."""
        self.buffer: dict[int, _Packet] = {}
        self.done: int | None = None        # unwrapped vseq of last consumed packet
        self.playing = False
        self.ending = False
        self.prebuf_since: float | None = None
        self.out = bytearray()
        self.stall_ms = 0.0
        self.last_chunk: array.array | None = None
        self.plc_count = 0

    def close(self) -> None:
        close = getattr(self.decoder, "close", None)
        if close:
            try:
                close()
            except Exception:  # pragma: no cover
                pass


class VoiceRx:
    """VOICE bodies in (any order, any number of streams) -> 20 ms mixed PCM chunks out."""

    def __init__(self, decoder_factory: CodecFactory | None = None, *, idle_timeout: float = 2.0):
        self._factory = decoder_factory or _default_codec_factory
        self.idle_timeout = idle_timeout
        self._streams: dict[int, _Stream] = {}
        self._factory_warned = False

    # -- public API

    def push(self, body: bytes, now: float) -> None:
        try:
            sid, vseq, mode, flags, payload = parse_voice(body)
        except ValueError:
            return
        st = self._streams.get(sid)
        if st is not None and st.mode != mode:
            # A mode change on a busy stream is honoured only once it persists, so a hostile
            # talker flipping modes every packet cannot force decoder churn.
            idle = (not st.playing and not st.buffer) or now - st.last_rx >= _MODE_SWITCH_IDLE_S
            if not idle:
                if st.next_mode == mode:
                    st.next_mode_count += 1
                else:
                    st.next_mode, st.next_mode_count = mode, 1
                if st.next_mode_count < _MODE_SWITCH_PACKETS:
                    st.stats["mode_ignored"] += 1
                    return
            st.close()
            del self._streams[sid]
            st = None
        elif st is not None:
            st.next_mode, st.next_mode_count = None, 0
        if st is None:
            try:
                dec = self._factory(mode)
            except Exception as e:
                if not self._factory_warned:
                    log.warning("voice: cannot create decoder for mode %r: %s", mode, e)
                    self._factory_warned = True
                return
            st = self._streams[sid] = _Stream(sid, mode, dec, now)
        st.last_rx = now
        st.stats["received"] += 1

        bpf = st.bpf
        n = len(payload) // bpf
        frames = [payload[i * bpf:(i + 1) * bpf] for i in range(n)]
        prev: list[bytes] = []
        if flags & FLAG_REDUNDANT:
            ncur = n - n // 2
            frames, prev = frames[:ncur], frames[ncur:]
        end = bool(flags & FLAG_END)

        # unwrap vseq relative to the newest packet seen
        if st.highest is not None:
            diff = ((vseq - st.highest + 0x8000) & 0xFFFF) - 0x8000
            if abs(diff) > _RESYNC_DISTANCE:
                st.clear()
                st.highest = None
        ext = vseq if st.highest is None else st.highest + diff

        if st.done is not None and ext <= st.done:
            if ext in st.skipped:
                st.stats["late"] += 1
                self._grow(st, st.nominal_ms / 2, now)
            else:
                st.stats["duplicate"] += 1
            return
        old = st.buffer.get(ext)
        if old is not None and not old.recovered:
            st.stats["duplicate"] += 1
            return

        pkt_ms = len(frames) * st.frame_ms
        if pkt_ms > st.nominal_ms:
            st.nominal_ms = pkt_ms
            st.target_ms = max(st.target_ms, 1.5 * pkt_ms)

        if st.playing and st.stall_ms > 0 and st.done is not None and ext == st.done + 1:
            # the packet we are concealing for arrived late
            st.stats["late"] += 1
            self._grow(st, st.stall_ms, now)

        st.buffer[ext] = _Packet(frames, end)
        if prev and (ext - 1) not in st.buffer and (st.done is None or ext - 1 > st.done):
            st.buffer[ext - 1] = _Packet(prev, False, recovered=True)
            if st.playing and st.stall_ms > 0 and ext - 1 == st.done + 1:
                self._grow(st, st.stall_ms, now)   # redundancy filled a gap we stalled on
        if st.highest is None or ext > st.highest:
            st.highest = ext
        if not st.playing and st.prebuf_since is None:
            st.prebuf_since = now

    def pull(self, now: float) -> bytes:
        chunks = []
        for sid, st in list(self._streams.items()):
            if now - st.last_rx > self.idle_timeout and (
                    not st.playing or (not st.out and not st.buffer)):
                st.close()
                del self._streams[sid]
                continue
            c = self._pull_stream(st, now)
            if c is not None:
                chunks.append(c)
        if not chunks:
            return bytes(CHUNK_BYTES)
        if len(chunks) == 1:
            return _pcm_bytes(chunks[0])
        mixed = array.array("h", bytes(CHUNK_BYTES))
        for i in range(CHUNK_SAMPLES):
            s = 0
            for c in chunks:
                s += c[i]
            mixed[i] = 32767 if s > 32767 else (-32768 if s < -32768 else s)
        return _pcm_bytes(mixed)

    def active_streams(self) -> set[int]:
        return set(self._streams)

    def reset(self, stream_id: int | None = None) -> None:
        ids = list(self._streams) if stream_id is None else [stream_id]
        for sid in ids:
            st = self._streams.pop(sid, None)
            if st is not None:
                st.close()

    def close(self) -> None:
        self.reset()

    def stats(self) -> dict[int, dict]:
        return {sid: dict(st.stats, target_ms=round(st.target_ms), playing=st.playing,
                          mode=st.mode) for sid, st in self._streams.items()}

    def target_ms(self, stream_id: int) -> float:
        return self._streams[stream_id].target_ms

    # -- internals

    @staticmethod
    def _max_target(st: _Stream) -> float:
        return max(6 * st.nominal_ms, 1000.0)

    def _grow(self, st: _Stream, amount: float, now: float) -> None:
        st.target_ms = min(self._max_target(st), st.target_ms + max(amount, CHUNK_MS))
        st.last_late = now

    def _decay(self, st: _Stream, now: float) -> None:
        dt = now - st.last_decay
        st.last_decay = now
        if dt > 0 and now - st.last_late > _LATE_QUIET_S:
            st.target_ms = max(st.nominal_ms, st.target_ms - _SHRINK_MS_PER_S * dt)

    def _decode_into(self, st: _Stream, frames: list[bytes]) -> None:
        for bits in frames:
            try:
                pcm = st.decoder.decode(bits)
            except Exception:
                pcm = bytes(st.spf * 2)
            st.out += pcm

    def _end_spurt(self, st: _Stream, now: float) -> None:
        st.playing = False
        st.ending = False
        st.stall_ms = 0.0
        st.out.clear()
        st.last_chunk = None
        st.plc_count = 0
        st.prebuf_since = now if st.buffer else None

    def _buffered_ms(self, st: _Stream) -> float:
        return sum(len(p.frames) for p in st.buffer.values()) * st.frame_ms

    def _pull_stream(self, st: _Stream, now: float) -> array.array | None:
        self._decay(st, now)
        if not st.playing:
            if not st.buffer:
                return None
            waited = (now - st.prebuf_since) * 1000.0 if st.prebuf_since is not None else 0.0
            has_end = any(p.end for p in st.buffer.values())
            if not has_end and self._buffered_ms(st) + waited < st.target_ms:
                return None
            st.playing = True
            st.ending = False
            st.done = min(st.buffer) - 1
            st.stall_ms = 0.0
            st.plc_count = 0

        while len(st.out) < CHUNK_BYTES and not st.ending:
            n = st.done + 1
            pkt = st.buffer.pop(n, None)
            if pkt is not None:
                st.stall_ms = 0.0
                st.done = n
                if pkt.recovered:
                    st.stats["recovered"] += 1
                self._decode_into(st, pkt.frames)
                if pkt.end:
                    st.ending = True
                continue
            later = any(k > n for k in st.buffer)
            if later and st.stall_ms >= st.nominal_ms:
                # give up on n: it was lost (its slot has been concealed already)
                st.done = n
                st.skipped.append(n)
                st.stats["lost"] += 1
                st.stall_ms = 0.0
                continue
            break

        if len(st.out) >= CHUNK_BYTES or (st.ending and st.out):
            raw = bytes(st.out[:CHUNK_BYTES])
            del st.out[:CHUNK_BYTES]
            if len(raw) < CHUNK_BYTES:
                raw += bytes(CHUNK_BYTES - len(raw))
            chunk = _samples(raw)
            st.last_chunk = chunk
            st.plc_count = 0
            if st.ending and not st.out:
                self._end_spurt(st, now)
            else:
                self._maybe_drop(st, now)
            return chunk
        if st.ending:
            self._end_spurt(st, now)
            return None
        # underrun: conceal while waiting for packet done+1
        st.stall_ms += CHUNK_MS
        return self._plc(st)

    def _maybe_drop(self, st: _Stream, now: float) -> None:
        """Shrink latency that has built up beyond the target by dropping a 20 ms chunk."""
        if len(st.out) < CHUNK_BYTES or now - st.last_drop < _DROP_INTERVAL_S:
            return
        depth = len(st.out) / (2 * SAMPLE_RATE / 1000) + self._buffered_ms(st)
        if depth > st.target_ms + st.nominal_ms + 2 * CHUNK_MS:
            del st.out[:CHUNK_BYTES]
            st.last_drop = now
            st.stats["dropped"] += 1

    def _plc(self, st: _Stream) -> array.array | None:
        st.plc_count += 1
        st.stats["concealed"] += 1
        if st.last_chunk is None or st.plc_count > len(_PLC_GAINS):
            return None
        g = _PLC_GAINS[st.plc_count - 1]
        return array.array("h", (int(s * g) for s in st.last_chunk))
