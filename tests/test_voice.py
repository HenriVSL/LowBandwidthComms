"""Voice pipeline tests with a fake, deterministic codec (no libcodec2 needed)."""

import math
import random
import struct

import pytest

from lbc.codec2 import MODE_INFO, MODES
from lbc.client.voice import (CHUNK_BYTES, FLAG_END, FLAG_REDUNDANT, VoiceRx, VoiceTx,
                              build_voice, parse_voice)


class FakeCodec:
    """Frame <-> first sample value. encode(constant frame v) -> bits; decode -> constant v."""
    instances = []

    def __init__(self, mode):
        frame_ms, bpf = MODE_INFO[mode]
        self.mode = mode
        self.samples_per_frame = frame_ms * 8
        self.bytes_per_frame = bpf
        self.closed = False
        FakeCodec.instances.append(self)

    def encode(self, pcm):
        assert len(pcm) == self.samples_per_frame * 2
        return pcm[:2] + bytes(self.bytes_per_frame - 2)

    def decode(self, bits):
        assert len(bits) == self.bytes_per_frame
        return bits[:2] * self.samples_per_frame

    def close(self):
        self.closed = True


def const(v, samples):
    return struct.pack("<h", v) * samples


def enc_frames(values, mode):
    bpf = MODE_INFO[mode][1]
    return b"".join(struct.pack("<h", v) + bytes(bpf - 2) for v in values)


def payload_values(payload, mode):
    bpf = MODE_INFO[mode][1]
    return [struct.unpack_from("<h", payload, i)[0] for i in range(0, len(payload), bpf)]


def chunk_value(chunk):
    assert len(chunk) == CHUNK_BYTES
    return struct.unpack_from("<h", chunk)[0]


def make_tx(mode="3200", bundle=40, **kw):
    return VoiceTx(7, mode, bundle, codec_factory=FakeCodec, **kw)


def make_rx(**kw):
    return VoiceRx(decoder_factory=FakeCodec, **kw)


def simulate(rx, arrivals, duration, dt=0.02):
    """arrivals: [(t, body)]; returns list of chunk first-sample values per 20 ms tick."""
    arrivals = sorted(arrivals, key=lambda a: a[0])
    out, i = [], 0
    for k in range(int(round(duration / dt))):
        t = k * dt
        while i < len(arrivals) and arrivals[i][0] <= t + 1e-9:
            rx.push(arrivals[i][1], arrivals[i][0])
            i += 1
        chunk = rx.pull(t)
        assert len(chunk) == CHUNK_BYTES
        out.append(chunk_value(chunk))
    return out


def talkspurt(mode, bundle_frames, n_packets, base=1000, vseq0=0, sid=1, end=True,
              redundancy=False):
    """Packets whose frame values are base + 10*k + j (packet k, frame j)."""
    m = MODES[mode]
    bodies, prev = [], None
    for k in range(n_packets):
        vals = [base + 10 * k + j for j in range(bundle_frames)]
        cur = enc_frames(vals, m)
        flags = FLAG_END if (end and k == n_packets - 1) else 0
        payload = cur
        if redundancy and prev is not None:
            payload = cur + prev
            flags |= FLAG_REDUNDANT
        bodies.append(build_voice(sid, vseq0 + k, m, flags, payload))
        prev = cur
    return bodies


def strip_silence(vals):
    return [v for v in vals if v != 0]


def dedupe(vals):
    out = []
    for v in vals:
        if not out or out[-1] != v:
            out.append(v)
    return out


# --------------------------------------------------------------------------- wire format

def test_wire_roundtrip():
    for sid in (0, 1, 127, 128, 300, 65535, 70000):
        for vseq in (0, 1, 255, 256, 65535):
            body = build_voice(sid, vseq, 8, 3, b"\x01\x02\x03")
            assert parse_voice(body) == (sid, vseq, 8, 3, b"\x01\x02\x03")


def test_wire_layout():
    body = build_voice(300, 0x1234, 2, FLAG_END, b"xy")
    assert body == bytes([0xAC, 0x02, 0x12, 0x34, 2, 2]) + b"xy"
    assert parse_voice(build_voice(1, 0x10001, 0, 0, b""))[1] == 1   # vseq wraps


def test_wire_truncated():
    for bad in (b"", b"\x80", b"\x01\x00\x00", b"\x01\x00\x00\x00"):
        with pytest.raises(ValueError):
            parse_voice(bad)
    assert parse_voice(b"\x01\x00\x00\x00\x00") == (1, 0, 0, 0, b"")


# --------------------------------------------------------------------------- TX

@pytest.mark.parametrize("mode,bundle,frames,payload_len", [
    ("3200", 40, 2, 16), ("3200", 160, 8, 64), ("1600", 160, 4, 32), ("1200", 320, 8, 48),
    ("700C", 320, 8, 32), ("1600", 50, 1, 8), ("3200", 5, 1, 8), ("1600", 60, 2, 16),
    ("2400", 30, 2, 12), ("1400", 100, 3, 21),
])
def test_bundling_math(mode, bundle, frames, payload_len):
    tx = make_tx(mode, bundle)
    assert tx.frames_per_bundle == frames
    frame_ms = MODE_INFO[MODES[mode]][0]
    assert tx.bundle_ms == frames * frame_ms
    assert tx.max_age == pytest.approx(2 * frames * frame_ms / 1000)
    bodies = tx.push_pcm(bytes(frames * frame_ms * 16))
    assert len(bodies) == 1
    sid, vseq, m, flags, payload = parse_voice(bodies[0])
    assert (sid, vseq, m, flags, len(payload)) == (7, 0, MODES[mode], 0, payload_len)


def test_tx_arbitrary_chunking_and_values():
    tx = make_tx("1600", 160)          # 4 x 40 ms frames
    pcm = b"".join(const(v, 320) for v in range(1, 13))
    bodies = []
    for i in range(0, len(pcm), 333):  # odd-sized pieces, odd byte counts
        bodies += tx.push_pcm(pcm[i:i + 333])
    assert len(bodies) == 3
    vals = [payload_values(parse_voice(b)[4], 2) for b in bodies]
    assert vals == [[1, 2, 3, 4], [5, 6, 7, 8], [9, 10, 11, 12]]
    assert [parse_voice(b)[1] for b in bodies] == [0, 1, 2]


def test_tx_vseq_wraps():
    tx = make_tx("3200", 20, vseq_start=65534)
    bodies = tx.push_pcm(bytes(320 * 4))
    assert [parse_voice(b)[1] for b in bodies] == [65534, 65535, 0, 1]


def test_tx_flush_partial_frame_padded():
    tx = make_tx("1600", 160)
    assert tx.push_pcm(const(5, 320) + const(6, 100)) == []
    bodies = tx.flush()
    assert len(bodies) == 1
    _, _, _, flags, payload = parse_voice(bodies[0])
    assert flags == FLAG_END
    assert payload_values(payload, 2) == [5, 6]       # 2nd frame: 100 samples + zero pad
    assert tx.flush() == []                           # nothing more to end


def test_tx_flush_on_bundle_boundary_sends_end():
    tx = make_tx("3200", 40)
    assert len(tx.push_pcm(bytes(640))) == 1
    bodies = tx.flush()
    assert len(bodies) == 1 and parse_voice(bodies[0])[3] == FLAG_END
    assert parse_voice(bodies[0])[1] == 1
    assert len(parse_voice(bodies[0])[4]) == 8         # one silent frame
    assert make_tx().flush() == []                     # never sent anything -> nothing


def test_tx_redundancy():
    tx = make_tx("3200", 40, redundancy=True)
    pcm = b"".join(const(v, 160) for v in range(1, 6))
    bodies = tx.push_pcm(pcm) + tx.flush()
    parsed = [parse_voice(b) for b in bodies]
    assert parsed[0][3] == 0 and payload_values(parsed[0][4], 0) == [1, 2]
    assert parsed[1][3] == FLAG_REDUNDANT and payload_values(parsed[1][4], 0) == [3, 4, 1, 2]
    # final partial bundle padded with silence so both halves have equal length
    assert parsed[2][3] == FLAG_REDUNDANT | FLAG_END
    assert payload_values(parsed[2][4], 0) == [5, 0, 3, 4]
    # next talkspurt starts without a redundant copy
    nxt = tx.push_pcm(bytes(640))
    assert parse_voice(nxt[0])[3] == 0


def tone(amp, ms, freq=300.0, phase0=0):
    n = ms * 8
    return b"".join(struct.pack("<h", int(amp * math.sin(2 * math.pi * freq * (phase0 + i) / 8000)))
                    for i in range(n))


def noise(amp, ms, rng):
    return b"".join(struct.pack("<h", rng.randint(-amp, amp)) for _ in range(ms * 8))


def test_vox_silence_and_noise_not_sent():
    rng = random.Random(1)
    tx = make_tx("3200", 40, vox=True)
    assert tx.push_pcm(bytes(16000)) == []            # 1 s digital silence
    assert tx.push_pcm(noise(200, 2000, rng)) == []    # 2 s low background noise (rms ~115)
    assert not tx.talking
    assert tx.flush() == []


def test_vox_talkspurt():
    rng = random.Random(2)
    tx = make_tx("3200", 40, vox=True)
    bodies = tx.push_pcm(noise(100, 1000, rng))
    assert bodies == []
    bodies = tx.push_pcm(tone(6000, 500))
    assert tx.talking and bodies
    bodies += tx.push_pcm(noise(100, 1000, rng))
    assert not tx.talking
    parsed = [parse_voice(b) for b in bodies]
    assert [p[1] for p in parsed] == list(range(len(parsed)))
    assert all(p[3] == 0 for p in parsed[:-1]) and parsed[-1][3] == FLAG_END
    frames = sum(len(p[4]) // 8 for p in parsed)
    # 2 pre-roll + 25 speech + 15 hangover (300 ms) frames
    assert frames == 2 + 25 + 15
    # second talkspurt continues vseq, starts fresh
    more = tx.push_pcm(tone(6000, 200)) + tx.flush()
    assert parse_voice(more[0])[1] == len(parsed)
    assert parse_voice(more[-1])[3] == FLAG_END


def test_vox_adapts_to_loud_noise_floor():
    rng = random.Random(3)
    tx = make_tx("3200", 40, vox=True)
    tx.push_pcm(noise(1000, 3000, rng))               # rms ~577: opens the gate at first...
    floor = tx.noise_floor
    assert floor > 300
    assert not tx.talking                              # ...but steady noise gets learned
    tx.flush()
    out = tx.push_pcm(noise(150, 500, rng))
    assert tx.noise_floor < floor                      # quickly follows a quieter floor
    out = tx.push_pcm(tone(8000, 200))
    assert out and tx.talking


def test_vox_flush_mid_talkspurt():
    tx = make_tx("1600", 160, vox=True)
    out = tx.push_pcm(tone(6000, 200))
    out += tx.flush()
    assert parse_voice(out[-1])[3] == FLAG_END
    assert not tx.talking
    assert tx.push_pcm(bytes(3200)) == []


# --------------------------------------------------------------------------- RX

def arrivals(bodies, interval, start=0.0, delays=None, drop=()):
    res = []
    for k, b in enumerate(bodies):
        if k in drop:
            continue
        res.append((start + k * interval + (delays or {}).get(k, 0.0), b))
    return res


def expected_values(bundle_frames, n_packets, chunks_per_frame, base=1000, skip=()):
    out = []
    for k in range(n_packets):
        if k in skip:
            continue
        for j in range(bundle_frames):
            out += [base + 10 * k + j] * chunks_per_frame
    return out


def test_rx_idle_silence():
    rx = make_rx()
    assert rx.pull(0.0) == bytes(320)
    assert rx.active_streams() == set()


def test_rx_garbage_and_factory_failure():
    rx = make_rx()
    rx.push(b"", 0.0)
    rx.push(b"\x80", 0.0)
    assert rx.active_streams() == set()

    def bad_factory(mode):
        raise RuntimeError("no codec")
    rx = VoiceRx(decoder_factory=bad_factory)
    rx.push(build_voice(1, 0, 0, 0, bytes(8)), 0.0)
    assert rx.pull(0.0) == bytes(320)


def test_rx_in_order_and_prebuffer():
    rx = make_rx()
    bodies = talkspurt("3200", 2, 10)
    out = simulate(rx, arrivals(bodies, 0.04), 1.0)
    # target 1.5 x 40 ms = 60 ms: first packet (40 ms) at t=0 -> playout at t=20 ms
    assert out[0] == 0 and out[1] == 1000
    assert strip_silence(out) == expected_values(2, 10, 1)
    first = out.index(1000)
    assert 0 not in out[first:first + 20]              # no gaps
    assert not rx.stats()[1]["playing"]               # END processed


def test_rx_40ms_mode_split_into_two_chunks():
    rx = make_rx()
    rx.push(build_voice(1, 0, 2, FLAG_END, enc_frames([111, 222], 2)), 0.0)
    vals = [chunk_value(rx.pull(t * 0.02)) for t in range(6)]
    assert vals == [111, 111, 222, 222, 0, 0]


def test_rx_reorder_and_duplicates():
    rx = make_rx()
    bodies = talkspurt("1600", 4, 6)
    arr = arrivals(bodies, 0.16, delays={1: 0.17})    # 1 arrives after 2
    arr += [(t + 0.05, b) for t, b in arr]             # every packet duplicated
    out = simulate(rx, arr, 2.0)
    assert [v for v in out if v >= 1000] == expected_values(4, 6, 2)
    assert rx.stats()[1]["duplicate"] == 6


def test_rx_loss_plc_then_continue():
    rx = make_rx()
    bodies = talkspurt("1600", 4, 5)
    out = simulate(rx, arrivals(bodies, 0.16, drop={2}), 1.5)
    last = 1000 + 10 + 3
    i = out.index(1020) if 1020 in out else None
    assert i is None                                   # packet 2 never played
    j = len(out) - 1 - out[::-1].index(last)          # last chunk of packet 1
    # 60 ms attenuated repeat, then silence, for the lost packet's 160 ms slot
    assert out[j + 1:j + 4] == [int(last * 0.7), int(last * 0.45), int(last * 0.25)]
    assert out[j + 4:j + 9] == [0] * 5
    assert out[j + 9] == 1030
    played = [v for v in out if v >= 1000]
    assert played == expected_values(4, 5, 2, skip={2})
    assert rx.stats()[1]["lost"] == 1


def test_rx_redundancy_recovers_lost_bundle():
    rx = make_rx()
    bodies = talkspurt("1600", 4, 5, redundancy=True)
    out = simulate(rx, arrivals(bodies, 0.16, drop={2}), 1.5)
    played = [v for v in out if v >= 1000]
    assert played == expected_values(4, 5, 2)
    st = rx.stats()[1]
    assert st["recovered"] == 1 and st["lost"] == 0 and st["concealed"] <= 8


def test_rx_redundancy_recovers_first_packet():
    rx = make_rx()
    bodies = talkspurt("3200", 2, 4, redundancy=True)
    out = simulate(rx, arrivals(bodies, 0.04, drop={0}), 0.6)
    assert strip_silence(out) == expected_values(2, 4, 1)


def test_rx_vseq_wrap():
    rx = make_rx()
    bodies = talkspurt("3200", 2, 8, vseq0=65532)
    assert [parse_voice(b)[1] for b in bodies] == [65532, 65533, 65534, 65535, 0, 1, 2, 3]
    arr = arrivals(bodies, 0.04, delays={4: 0.045})   # vseq 0 arrives after vseq 1
    out = simulate(rx, arr, 1.0)
    assert [v for v in out if v >= 1000] == expected_values(2, 8, 1)


def test_rx_too_late_packet_discarded_and_target_grows():
    rx = make_rx()
    bodies = talkspurt("1600", 4, 6)
    out = simulate(rx, arrivals(bodies, 0.16, delays={2: 0.6}), 2.0)
    played = [v for v in out if v >= 1000]
    assert played == expected_values(4, 6, 2, skip={2})
    st = rx.stats()[1]
    assert st["late"] == 1 and st["lost"] == 1
    assert st["target_ms"] > 240


def test_rx_late_during_stall_is_played_and_target_grows():
    rx = make_rx()
    bodies = talkspurt("1600", 4, 4)
    out = simulate(rx, arrivals(bodies, 0.16, delays={2: 0.15}), 2.0)
    played = [v for v in out if v >= 1000]
    assert played == expected_values(4, 4, 2)          # nothing lost, just stalled
    st = rx.stats()[1]
    assert st["late"] == 1 and st["lost"] == 0
    assert st["target_ms"] == 240 + 80                # grown by the 80 ms stall


def test_rx_target_shrinks_slowly():
    rx = make_rx()
    bodies = talkspurt("1600", 4, 6)
    simulate(rx, arrivals(bodies, 0.16, delays={2: 0.6}), 2.0)
    grown = rx.target_ms(1)
    t = 2.0
    for k in range(500):   # 10 s, stream kept alive with tiny talkspurts every second
        t += 0.02
        if k % 50 == 0:
            rx.push(build_voice(1, 100 + k // 50, 2, FLAG_END, enc_frames([5], 2)), t)
        rx.pull(t)
    assert rx.target_ms(1) < grown
    assert rx.target_ms(1) > grown - 60                 # slowly (4 ms/s)


def test_rx_end_resets_and_next_talkspurt_prebuffers():
    rx = make_rx()
    a = talkspurt("3200", 2, 3, base=1000)
    b = talkspurt("3200", 2, 3, base=2000, vseq0=3)
    arr = arrivals(a, 0.04) + arrivals(b, 0.04, start=1.0)
    arr.append((1.5, a[1]))                             # stale duplicate from old spurt
    out = simulate(rx, arr, 2.0)
    assert strip_silence(out) == expected_values(2, 3, 1, 1000) + expected_values(2, 3, 1, 2000)
    i = out.index(2000)
    assert i == 51                                      # 1.0 s + 20 ms prebuffer
    assert rx.stats()[1]["duplicate"] == 1


def test_rx_idle_stream_expires():
    rx = make_rx()
    bodies = talkspurt("3200", 2, 3, end=False)        # END never arrives
    simulate(rx, arrivals(bodies, 0.04), 0.5)
    assert rx.active_streams() == {1}
    assert rx.pull(0.08 + 1.9) == bytes(320)
    assert rx.active_streams() == {1}
    rx.pull(0.08 + 2.1)
    assert rx.active_streams() == set()


def test_rx_mix_and_clip():
    rx = make_rx()
    for sid, v in ((1, 1000), (2, 2000)):
        rx.push(build_voice(sid, 0, 0, FLAG_END, enc_frames([v], 0)), 0.0)
    assert chunk_value(rx.pull(0.0)) == 3000
    assert rx.active_streams() == {1, 2}
    for sid, v in ((1, 20000), (2, 20000), (3, -100)):
        rx.push(build_voice(sid, 5, 0, FLAG_END, enc_frames([v], 0)), 1.0)
    assert chunk_value(rx.pull(1.0)) == 32767
    for sid in (1, 2):
        rx.push(build_voice(sid, 9, 0, FLAG_END, enc_frames([-30000], 0)), 2.0)
    assert chunk_value(rx.pull(2.0)) == -32768


def test_rx_mode_change_recreates_decoder():
    FakeCodec.instances.clear()
    rx = make_rx()
    rx.push(build_voice(1, 0, 0, FLAG_END, enc_frames([10], 0)), 0.0)
    assert chunk_value(rx.pull(0.0)) == 10
    first = FakeCodec.instances[-1]
    rx.push(build_voice(1, 1, 2, FLAG_END, enc_frames([20], 2)), 0.1)
    assert first.closed and FakeCodec.instances[-1].mode == 2
    assert [chunk_value(rx.pull(0.1 + k * 0.02)) for k in range(3)] == [20, 20, 0]


def test_rx_mode_churn_on_busy_stream_ignored():
    FakeCodec.instances.clear()
    rx = make_rx()
    t = 0.0
    for k in range(20):                       # one 20 ms 3200 packet per tick, 1700/1400 every other
        if k % 2:
            rx.push(build_voice(1, k, 3, 0, enc_frames([77], 3)), t)
        else:
            rx.push(build_voice(1, k, 0, 0, enc_frames([1000 + k], 0)), t)
        rx.pull(t)
        t += 0.02
    assert len(FakeCodec.instances) == 1 and rx.stats()[1]["mode"] == 0
    assert rx.stats()[1]["mode_ignored"] == 10
    # a mode that persists for 3 consecutive packets is honoured
    for k in range(20, 23):
        rx.push(build_voice(1, k, 3, 0, enc_frames([5], 3)), t)
        t += 0.02
    assert len(FakeCodec.instances) == 2 and FakeCodec.instances[0].closed
    assert rx.stats()[1]["mode"] == 3
    # an idle stream switches at once
    rx.push(build_voice(1, 30, 0, 0, enc_frames([9], 0)), t + 1.0)
    assert len(FakeCodec.instances) == 3 and rx.stats()[1]["mode"] == 0


def test_rx_reset():
    rx = make_rx()
    rx.push(build_voice(1, 0, 0, 0, enc_frames([10], 0)), 0.0)
    rx.push(build_voice(2, 0, 0, 0, enc_frames([10], 0)), 0.0)
    rx.reset(1)
    assert rx.active_streams() == {2}
    rx.reset()
    assert rx.active_streams() == set()


def test_rx_sender_restart_resyncs():
    rx = make_rx()
    simulate(rx, arrivals(talkspurt("3200", 1, 3, vseq0=100), 0.02), 0.3)
    rx.push(build_voice(1, 30000, 0, FLAG_END, enc_frames([77], 0)), 0.3)
    assert chunk_value(rx.pull(0.3)) == 77


# --------------------------------------------------------------------------- TX -> RX

@pytest.mark.parametrize("mode,bundle,redundancy,loss", [
    ("3200", 40, False, 0.0), ("1600", 160, False, 0.0), ("1200", 320, True, 0.0),
    ("700C", 320, False, 0.1), ("1600", 160, True, 0.15), ("3200", 60, True, 0.1),
])
def test_tx_rx_end_to_end_with_jitter(mode, bundle, redundancy, loss):
    rng = random.Random(42)
    tx = make_tx(mode, bundle, redundancy=redundancy)
    rx = make_rx()
    pcm = b"".join(const(10000 + v, 160) for v in range(300))   # 6 s, distinct 20 ms values
    in_flight = []
    out = []
    delivered = set()
    for k in range(300 + 150):
        t = k * 0.02
        bodies = tx.push_pcm(pcm[k * 320:(k + 1) * 320]) if k < 300 else []
        if k == 300:
            bodies += tx.flush()
        for b in bodies:
            if rng.random() >= loss:
                in_flight.append((t + 0.3 + rng.random() * 0.05, b))
                delivered.update(payload_values(parse_voice(b)[4], MODES[mode]))
        in_flight.sort(key=lambda a: a[0])
        while in_flight and in_flight[0][0] <= t:
            rx.push(in_flight.pop(0)[1], t)
        chunk = rx.pull(t)
        assert len(chunk) == 320
        out.append(chunk_value(chunk))
    frame_chunks = MODE_INFO[MODES[mode]][0] // 20
    sent = [10000 + v for v in range(300)][::frame_chunks]   # fake codec: first sample per frame
    played = dedupe([v for v in out if v >= 10000])
    assert played == sorted(played)                       # strictly in order
    delivered &= set(sent)                                # minus END silence padding
    if loss == 0:
        assert played == sent
    else:
        # every frame that reached the receiver (incl. redundant copies) is played
        assert set(played) == delivered
        assert len(played) < len(sent)
