"""Transport tests over the simulated network (and one over real UDP)."""
import asyncio
import logging
import random
import struct
import time

import pytest

from lbc import crypto, identity, transport, wire
from lbc.netsim import SimNetwork
from lbc.transport import PROFILES, Endpoint, HandshakeRejected, LinkProfile

PSK = b"\x11" * 32
SRV = ("10.0.0.1", 47800)
CLI = ("10.0.0.2", 40000)

# Fast LAN-ish profile for tests (small RTO floor so lossy tests finish quickly).
FAST = PROFILES["lan"].replace(rto_min=0.05, rto_initial=0.2, ack_delay=0.01)


async def wait_until(cond, timeout=10.0, step=0.01):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if cond():
            return True
        await asyncio.sleep(step)
    return cond()


class Server:
    """Minimal responder harness: records handshakes and sessions, echoes nothing."""

    def __init__(self, ep: Endpoint):
        self.ep = ep
        self.handshakes = []
        self.sessions = []
        self.received = {}         # session -> [messages]
        self.closed = {}
        self.reject = False
        ep.on_handshake = self._on_handshake
        ep.on_session = self._on_session

    def _on_handshake(self, pub, hello, addr):
        self.handshakes.append((pub, hello, addr))
        if self.reject:
            raise HandshakeRejected("not allowed")
        return b"welcome:" + hello

    def _on_session(self, s, hello):
        self.sessions.append(s)
        self.received[s] = []
        s.on_message = self.received[s].append
        s.on_close = lambda reason, s=s: self.closed.__setitem__(s, reason)


async def setup(net, sprof=FAST, cprof=None, psk=PSK, cpsk=None, connect=True, timeout=10.0,
                cli_addr=CLI, srv_priv=None, cli_priv=None):
    srv_priv = srv_priv or identity.generate_private_key()
    cli_priv = cli_priv or identity.generate_private_key()
    sep = await Endpoint.create(srv_priv, profile=sprof, psk=psk, netsim_port=net.port(SRV))
    cep = await Endpoint.create(cli_priv, profile=cprof or sprof, netsim_port=net.port(cli_addr))
    cep.hs_retry_base = 0.25
    server = Server(sep)
    sess = resp = None
    if connect:
        sess, resp = await cep.connect(SRV, identity.public_key(srv_priv), cpsk or psk, b"hello",
                                       timeout=timeout)
    return server, sep, cep, sess, resp, srv_priv


async def teardown(*eps):
    for ep in eps:
        await ep.close()


# ---------------------------------------------------------------------------------------
def test_profiles():
    assert set(PROFILES) == {"lan", "broadband", "satcom", "narrow"}
    sat = PROFILES["satcom"]
    assert (sat.mtu, sat.rate_bps, sat.window, sat.voice_mode, sat.voice_bundle_ms) == (576, 16000, 32, "1600", 160)
    assert sat.rto_initial == 3.0 and sat.rto_min == 1.0 and sat.ack_delay == 0.2
    assert sat.session_timeout == 180.0
    nar = PROFILES["narrow"]
    assert (nar.mtu, nar.rate_bps, nar.rto_initial, nar.keepalive, nar.sync_limit) == (256, 2400, 4.0, 120.0, 30)
    assert PROFILES["lan"].session_timeout == 90.0
    p = sat.replace(mtu=300)
    assert isinstance(p, LinkProfile) and p.mtu == 300 and sat.mtu == 576


async def test_handshake_and_bidirectional():
    net = SimNetwork(latency=0.01, seed=1)
    server, sep, cep, cs, resp, srv_priv = await setup(net)
    assert resp == b"welcome:hello"
    assert cs.peer_pubkey == identity.public_key(srv_priv)
    got = []
    cs.on_message = got.append
    cs.send(b"ping from client")
    assert await wait_until(lambda: server.sessions and server.received[server.sessions[0]])
    ss = server.sessions[0]
    assert server.received[ss] == [b"ping from client"]
    assert ss.peer_pubkey == cep.static_pub
    assert server.handshakes[0][1] == b"hello"
    ss.send(b"pong from server")
    ss.send(b"")                                  # empty message is a message too
    assert await wait_until(lambda: len(got) == 2)
    assert got == [b"pong from server", b""]
    st = cs.stats()
    for k in ("rtt_ms", "rttvar_ms", "loss", "tx_bps", "rx_bps", "tx_bytes", "rx_bytes",
              "queue", "mtu", "rate_bps"):
        assert k in st
    assert st["rtt_valid"] and 15 < st["rtt_ms"] < 200
    await teardown(cep, sep)


async def test_messages_buffered_until_on_message_set():
    net = SimNetwork(latency=0.005, seed=2)
    server, sep, cep, cs, _, _ = await setup(net)
    cs.send(b"x")
    assert await wait_until(lambda: server.sessions)
    ss = server.sessions[0]
    ss.send(b"a")
    ss.send(b"b")
    await asyncio.sleep(0.1)
    got = []
    cs.on_message = got.append                    # buffered messages flushed now
    assert got == [b"a", b"b"]
    await teardown(cep, sep)


async def test_key_confirmation_ping_without_app_data():
    """Client sends nothing: its automatic PING must still confirm the server session."""
    net = SimNetwork(latency=0.01, seed=3)
    server, sep, cep, cs, _, _ = await setup(net)
    assert await wait_until(lambda: len(server.sessions) == 1, timeout=2)
    # server may only send DATA after confirmation; now it can
    got = []
    cs.on_message = got.append
    server.sessions[0].send(b"hi")
    assert await wait_until(lambda: got == [b"hi"])
    await teardown(cep, sep)


async def test_large_message_fragmentation():
    net = SimNetwork(latency=0.01, seed=4)
    prof = FAST.replace(mtu=576)
    server, sep, cep, cs, _, _ = await setup(net, sprof=prof)
    big = random.Random(1).randbytes(20_000)
    cs.send(b"small-before")
    cs.send(big)
    cs.send(b"small-after")
    assert await wait_until(lambda: server.sessions and len(server.received[server.sessions[0]]) == 3)
    assert server.received[server.sessions[0]] == [b"small-before", big, b"small-after"]
    assert cs.tx_packets >= 20_000 // 576
    # and the other way round
    got = []
    cs.on_message = got.append
    server.sessions[0].send(big[::-1])
    assert await wait_until(lambda: got == [big[::-1]])
    await teardown(cep, sep)


async def test_responder_rtt_seeded_from_handshake():
    """The server measures HS_RESP -> first DATA, so it never starts from rto_initial."""
    net = SimNetwork(latency=0.1, seed=6)
    prof = FAST.replace(rto_initial=3.0, rto_min=0.05)
    server, sep, cep, cs, _, _ = await setup(net, sprof=prof)
    assert await wait_until(lambda: len(server.sessions) == 1, timeout=3)
    ss = server.sessions[0]
    assert ss.srtt is not None and 0.15 < ss.srtt < 0.4
    assert ss.rto < 1.5
    await teardown(cep, sep)


async def test_responder_rtt_via_ping_when_first_data_lost():
    """First client DATA lost: the late confirmation must not become an RTT sample."""
    net = SimNetwork(latency=0.1, seed=7)
    prof = FAST.replace(rto_initial=1.0, rto_min=0.05)
    dropped = []

    def drop_first_data(data, src, dst):
        if dst == SRV and data[0] == wire.PT_DATA and not dropped:
            dropped.append(data)
            return True
        return False

    net.drop_filter = drop_first_data
    server, sep, cep, cs, _, _ = await setup(net, sprof=prof)
    cs.send(b"x")
    assert await wait_until(lambda: len(server.sessions) == 1 and server.sessions[0].srtt, timeout=5)
    assert dropped and server.sessions[0].srtt < 0.5
    await teardown(cep, sep)


async def test_ack_after_retransmit_resets_backoff():
    net = SimNetwork(latency=0.05, seed=8)
    prof = FAST.replace(rto_initial=0.5, rto_min=0.2)
    server, sep, cep, cs, _, _ = await setup(net, sprof=prof)
    assert await wait_until(lambda: len(server.sessions) == 1 and cs.srtt is not None)
    base = cs.rto
    drops = []

    def drop_twice(data, src, dst):
        if dst == SRV and data[0] == wire.PT_DATA and len(drops) < 2 and len(data) > 40:
            drops.append(1)
            return True
        return False

    net.drop_filter = drop_twice
    cs.send(b"y" * 30)
    assert await wait_until(lambda: server.received[server.sessions[0]] == [b"y" * 30], timeout=5)
    assert len(drops) == 2
    assert await wait_until(lambda: not cs._unacked, timeout=2)
    assert cs.rto <= base * 1.5          # backoff (x4) undone once the ACK arrived
    await teardown(cep, sep)


async def test_oversized_message_closes_session(monkeypatch):
    from lbc import transport
    monkeypatch.setattr(transport, "MAX_MESSAGE", 5000)
    net = SimNetwork(latency=0.01, seed=5)
    server, sep, cep, cs, _, _ = await setup(net)
    cs.send(b"ok")
    assert await wait_until(lambda: server.sessions and server.received[server.sessions[0]] == [b"ok"])
    ss = server.sessions[0]
    cs.send(bytes(6000))
    assert await wait_until(lambda: ss.closed)
    assert server.received[ss] == [b"ok"]
    await teardown(cep, sep)


@pytest.mark.parametrize("seed,loss", [(11, 0.10), (12, 0.20)])
async def test_ordering_exactly_once_under_loss(seed, loss):
    net = SimNetwork(latency=0.02, jitter=0.03, loss=loss, seed=seed)  # jitter > spacing: reorders
    rng = random.Random(seed)
    server, sep, cep, cs, _, _ = await setup(net, sprof=FAST.replace(mtu=600))
    msgs = [rng.randbytes(rng.choice([1, 20, 200, 900, 2500])) + b"#%d" % i for i in range(150)]
    got = []
    cs.on_message = got.append
    for m in msgs:
        cs.send(m)
    assert await wait_until(lambda: server.sessions, timeout=10)
    ss = server.sessions[0]
    for m in msgs:
        ss.send(m[::-1])
    assert await wait_until(lambda: len(server.received[ss]) >= len(msgs) and len(got) >= len(msgs),
                            timeout=25)
    await asyncio.sleep(0.2)                       # any duplicate would show up now
    assert server.received[ss] == msgs
    assert got == [m[::-1] for m in msgs]
    assert net.stats["dropped_loss"] > 0
    assert cs.retransmits > 0
    await teardown(cep, sep)


async def test_satcom_link_delivers_everything():
    net = SimNetwork(latency=0.3, loss=0.05, bps=16000, seed=21)
    prof = PROFILES["satcom"]
    t0 = time.monotonic()
    server, sep, cep, cs, _, _ = await setup(net, sprof=prof, timeout=30)
    got = []
    cs.on_message = got.append
    up = [b"up-%03d-" % i + b"x" * 80 for i in range(15)] + [bytes(1500)]
    for m in up:
        cs.send(m)
    assert await wait_until(lambda: server.sessions, timeout=15)
    ss = server.sessions[0]
    down = [b"down-%03d-" % i + b"y" * 120 for i in range(15)]
    for m in down:
        ss.send(m, bulk=True)
    assert await wait_until(lambda: len(server.received[ss]) == len(up) and len(got) == len(down),
                            timeout=30)
    assert server.received[ss] == up and got == down
    rtt = cs.stats()["rtt_ms"]
    assert 550 < rtt < 3000
    print(f"satcom: {time.monotonic() - t0:.1f}s, rtt {rtt} ms, retx {cs.retransmits}/{ss.retransmits}")
    await teardown(cep, sep)


async def test_narrow_link_pacing():
    """With an unlimited network, the 2400 bps token bucket alone must set the rate."""
    net = SimNetwork(latency=0.05, seed=31)
    prof = PROFILES["narrow"].replace(rto_initial=1.0)
    server, sep, cep, cs, _, _ = await setup(net, sprof=prof)
    await asyncio.sleep(0.1)
    start_bytes = net.link_bytes.get((CLI, SRV), 0)
    for i in range(40):
        cs.send(bytes([i]) * 250)                  # 10 KB, much more than 3 s worth
    t0 = time.monotonic()
    await asyncio.sleep(3.0)
    dt = time.monotonic() - t0
    sent_bits = (net.link_bytes[(CLI, SRV)] - start_bytes) * 8
    burst_bits = 2 * (prof.mtu + 28) * 8
    rate = 2400
    assert sent_bits <= rate * dt + burst_bits
    assert sent_bits >= 0.85 * rate * dt
    # receiver gets in-order data at the paced rate
    ss = server.sessions[0]
    n = len(server.received[ss])
    assert 0 < n < 40
    assert server.received[ss] == [bytes([i]) * 250 for i in range(n)]
    await teardown(cep, sep)


async def test_server_paces_per_session_rate():
    net = SimNetwork(latency=0.02, seed=32)
    server, sep, cep, cs, _, _ = await setup(net)
    cs.send(b"x")
    assert await wait_until(lambda: server.sessions)
    ss = server.sessions[0]
    ss.set_rate(4000)
    start = net.link_bytes.get((SRV, CLI), 0)
    for i in range(30):
        ss.send(bytes(500))
    await asyncio.sleep(2.0)
    bits = (net.link_bytes[(SRV, CLI)] - start) * 8
    assert 0.8 * 4000 * 2.0 <= bits <= 4000 * 2.0 + 2 * 1228 * 8
    assert ss.stats()["rate_bps"] == 4000
    await teardown(cep, sep)


async def test_datagrams_unreliable_delivery():
    net = SimNetwork(latency=0.01, seed=41)
    server, sep, cep, cs, _, _ = await setup(net)
    cs.send(b"confirm")
    assert await wait_until(lambda: server.sessions)
    ss = server.sessions[0]
    rx = []
    ss.on_datagram = rx.append
    for i in range(20):
        assert cs.send_datagram(b"voice%d" % i)
        await asyncio.sleep(0.005)
    assert await wait_until(lambda: len(rx) == 20)
    assert rx == [b"voice%d" % i for i in range(20)]
    assert not cs.send_datagram(bytes(5000))       # larger than the MTU
    await teardown(cep, sep)


async def test_stale_datagrams_dropped_and_voice_beats_bulk():
    net = SimNetwork(latency=0.02, seed=42)
    prof = FAST.replace(rate_bps=2400, mtu=256)
    server, sep, cep, cs, _, _ = await setup(net, sprof=prof)
    cs.send(b"c")
    assert await wait_until(lambda: server.sessions)
    ss = server.sessions[0]
    rx = []
    ss.on_datagram = lambda b: rx.append((time.monotonic(), b))
    await asyncio.sleep(0.5)                       # let the token bucket refill
    # a big bulk message is queued first, voice afterwards: voice must jump the queue
    cs.send(bytes(3000), bulk=True)
    t_send = time.monotonic()
    for i in range(40):
        cs.send_datagram(b"v%02d" % i + bytes(60), max_age=0.3)
    await asyncio.sleep(1.5)
    assert rx, "some voice must get through"
    assert rx[0][0] - t_send < 0.6
    # 40 x ~100 B can't fit into 0.3 s at 300 B/s: the stale rest is dropped, not sent late
    assert len(rx) < 10
    assert cs.voice_dropped >= 30
    assert all(t - t_send < 0.3 + 0.2 for t, _ in rx)
    await teardown(cep, sep)


async def test_normal_messages_overtake_queued_bulk():
    net = SimNetwork(latency=0.02, seed=43)
    prof = FAST.replace(rate_bps=8000, mtu=256)
    server, sep, cep, cs, _, _ = await setup(net, sprof=prof)
    cs.send(b"c")
    assert await wait_until(lambda: server.sessions)
    ss = server.sessions[0]
    for i in range(20):
        cs.send(b"bulk%02d" % i + bytes(150), bulk=True)
    cs.send(b"urgent")
    assert await wait_until(lambda: len(server.received[ss]) == 22, timeout=15)
    order = [m[:6] for m in server.received[ss]]
    assert order.index(b"urgent") < 6
    await teardown(cep, sep)


async def test_roaming_client_changes_address():
    net = SimNetwork(latency=0.01, seed=51)
    server, sep, cep, cs, _, _ = await setup(net)
    got = []
    cs.on_message = got.append
    cs.send(b"before")
    assert await wait_until(lambda: server.sessions and server.received[server.sessions[0]])
    ss = server.sessions[0]
    assert ss.peer_addr == CLI
    new_addr = ("10.9.9.9", 51234)
    cep._port.rebind(new_addr)                     # NAT rebinding / new network
    cs.send(b"after")
    assert await wait_until(lambda: len(server.received[ss]) == 2)
    assert server.received[ss] == [b"before", b"after"]
    assert ss.peer_addr == new_addr
    ss.send(b"reply")
    assert await wait_until(lambda: got == [b"reply"])
    assert not ss.closed and len(server.sessions) == 1
    await teardown(cep, sep)


async def test_handshake_retry_when_first_resp_lost():
    net = SimNetwork(latency=0.02, seed=61)
    dropped = []

    def drop_first_resp(data, src, dst):
        if data[0] == wire.PT_HS_RESP and not dropped:
            dropped.append(data)
            return True
        return False

    net.drop_filter = drop_first_resp
    t0 = time.monotonic()
    server, sep, cep, cs, resp, _ = await setup(net)
    assert dropped and resp == b"welcome:hello"
    assert len(server.handshakes) >= 2             # a fresh attempt was made
    assert time.monotonic() - t0 >= cep.hs_retry_base
    cs.send(b"x")
    assert await wait_until(lambda: server.sessions and server.received[server.sessions[0]])
    assert len(server.sessions) == 1
    # the orphaned pending session from the first attempt was discarded on confirmation
    assert len(sep._sessions) == 1
    await teardown(cep, sep)


async def test_slow_link_keeps_all_attempts_and_accepts_first_response():
    """RTT (1.2 s) > first retry (0.25 s): the first attempt's late response is accepted."""
    net = SimNetwork(latency=0.6, seed=62)
    server, sep, cep, cs, resp, _ = await setup(net)
    assert resp == b"welcome:hello"
    assert len(server.handshakes) >= 2
    cs.send(b"x")
    assert await wait_until(lambda: server.sessions and server.received[server.sessions[0]], timeout=5)
    assert len(server.sessions) == 1
    await teardown(cep, sep)


async def test_wrong_psk_rejected():
    net = SimNetwork(latency=0.01, seed=71)
    server, sep, cep, _, _, srv_priv = await setup(net, connect=False)
    with pytest.raises(TimeoutError):
        await cep.connect(SRV, identity.public_key(srv_priv), b"\x22" * 32, b"hello", timeout=1.0)
    await asyncio.sleep(0.1)
    # msg1 itself is not psk-protected (psk2), but mac1 is: nothing reaches the app, no
    # session (pending or confirmed) and no anti-replay state is created
    assert server.handshakes == [] and server.sessions == []
    assert sep._sessions == {} and not sep._last_ts and not sep._hs_buckets
    await teardown(cep, sep)


async def test_wrong_server_key_rejected():
    net = SimNetwork(latency=0.01, seed=72)
    server, sep, cep, _, _, _ = await setup(net, connect=False)
    other = identity.public_key(identity.generate_private_key())
    with pytest.raises(TimeoutError):
        await cep.connect(SRV, other, PSK, b"hello", timeout=0.6)
    assert server.handshakes == [] and server.sessions == []
    await teardown(cep, sep)


async def test_handshake_rejected_by_app():
    net = SimNetwork(latency=0.01, seed=73)
    server, sep, cep, _, _, srv_priv = await setup(net, connect=False)
    server.reject = True
    with pytest.raises(TimeoutError):
        await cep.connect(SRV, identity.public_key(srv_priv), PSK, b"hello", timeout=0.6)
    assert server.handshakes and not server.sessions
    await teardown(cep, sep)


async def test_replayed_hs_init_rejected():
    net = SimNetwork(latency=0.01, seed=81)
    captured = []
    net.tap = lambda data, src, dst: captured.append(data) if data[0] == wire.PT_HS_INIT else None
    server, sep, cep, cs, _, _ = await setup(net)
    cs.send(b"x")
    assert await wait_until(lambda: server.sessions)
    assert len(server.handshakes) == 1 and captured
    attacker = net.port(("10.6.6.6", 666))
    sessions_before = len(sep._sessions)
    for pkt in list(captured):
        attacker.sendto(pkt, SRV)
    await asyncio.sleep(0.1)
    assert len(server.handshakes) == 1              # replay never reached the app
    assert len(sep._sessions) == sessions_before    # and created no pending session
    assert not server.sessions[0].closed
    await teardown(cep, sep)


async def test_handshake_rate_limit_per_source():
    net = SimNetwork(latency=0.005, seed=82)
    server, sep, cep, _, _, srv_priv = await setup(net, connect=False)
    sep.hs_burst, sep.hs_rate = 1.0, 0.0
    s1, _ = await cep.connect(SRV, identity.public_key(srv_priv), PSK, b"b", timeout=2)
    other = await Endpoint.create(identity.generate_private_key(), profile=FAST,
                                  netsim_port=net.port(("10.0.0.2", 40001)))   # same IP
    other.hs_retry_base = 0.2
    with pytest.raises(TimeoutError):
        await other.connect(SRV, identity.public_key(srv_priv), PSK, b"b", timeout=0.7)
    assert len(server.handshakes) == 1
    await teardown(other, cep, sep)


async def test_session_timeout_fires_on_close():
    net = SimNetwork(latency=0.01, seed=91)
    prof = FAST.replace(keepalive=0.2, session_timeout=0.8)
    server, sep, cep, cs, _, _ = await setup(net, sprof=prof)
    closed = []
    cs.on_close = closed.append
    cs.send(b"x")
    assert await wait_until(lambda: server.sessions)
    await asyncio.sleep(1.2)                        # keepalives keep it alive while idle
    assert not cs.closed and not server.sessions[0].closed
    net.set_defaults(loss=1.0)                      # link goes dark
    assert await wait_until(lambda: closed and server.closed, timeout=3)
    assert closed == ["timeout"]
    assert server.closed[server.sessions[0]] == "timeout"
    await teardown(cep, sep)


async def test_close_notifies_peer():
    net = SimNetwork(latency=0.01, seed=92)
    server, sep, cep, cs, _, _ = await setup(net)
    closed = []
    cs.on_close = closed.append
    cs.send(b"x")
    assert await wait_until(lambda: server.sessions)
    cs.close()
    assert closed == ["closed"] and cs.closed
    assert await wait_until(lambda: server.closed)
    assert server.closed[server.sessions[0]] == "closed"
    assert not cs.send_datagram(b"x")
    cs.send(b"ignored")                             # no exception on a closed session
    await teardown(cep, sep)


async def test_reconnect_replaces_old_session():
    net = SimNetwork(latency=0.01, seed=93)
    cli_priv = identity.generate_private_key()
    server, sep, cep, cs, _, srv_priv = await setup(net, cli_priv=cli_priv)
    closed = []
    cs.on_close = closed.append
    cs.send(b"one")
    assert await wait_until(lambda: len(server.sessions) == 1)
    # same static key connects again from another socket (e.g. client restart)
    cep2 = await Endpoint.create(cli_priv, profile=FAST, netsim_port=net.port(("10.0.0.3", 1)))
    cs2, _ = await cep2.connect(SRV, identity.public_key(srv_priv), PSK, b"hello", timeout=5)
    cs2.send(b"two")
    assert await wait_until(lambda: len(server.sessions) == 2 and closed)
    assert server.closed.get(server.sessions[0]) == "replaced"
    assert closed == ["replaced"]                   # old client told why
    assert not server.sessions[1].closed
    await teardown(cep2, cep, sep)


async def test_endpoint_close_fails_pending_connect():
    net = SimNetwork(latency=0.01, seed=94)
    cep = await Endpoint.create(identity.generate_private_key(), profile=FAST,
                                netsim_port=net.port(CLI))
    task = asyncio.create_task(cep.connect(SRV, identity.public_key(identity.generate_private_key()),
                                           PSK, b"", timeout=5))
    await asyncio.sleep(0.1)
    await cep.close()
    with pytest.raises(ConnectionError):
        await task


async def test_real_udp_loopback():
    srv_priv, cli_priv = identity.generate_private_key(), identity.generate_private_key()
    sep = await Endpoint.create(srv_priv, bind=("127.0.0.1", 0), profile=FAST, psk=PSK)
    cep = await Endpoint.create(cli_priv, bind=("127.0.0.1", 0), profile=FAST)
    server = Server(sep)
    host, port = sep.local_addr
    cs, resp = await cep.connect(("localhost" if host == "127.0.0.1" else host, port),
                                 identity.public_key(srv_priv), PSK, b"hi udp", timeout=5)
    assert resp == b"welcome:hi udp"
    got = []
    cs.on_message = got.append
    big = bytes(range(256)) * 40
    cs.send(b"hello over udp")
    cs.send(big)
    assert await wait_until(lambda: server.sessions and len(server.received[server.sessions[0]]) == 2)
    assert server.received[server.sessions[0]] == [b"hello over udp", big]
    assert server.sessions[0].peer_addr == cep.local_addr
    server.sessions[0].send(b"reply")
    assert await wait_until(lambda: got == [b"reply"])
    await teardown(cep, sep)


# ---------------------------------------------------------------------------------------
# hardening: pre-auth handshake checks, pending-session caps, queue / buffer bounds
# ---------------------------------------------------------------------------------------
def raw_hs_init(srv_pub, hello=b"hello", *, psk=PSK, ts=None, cli_priv=None, sid=77,
                mac_key=None):
    cli_priv = cli_priv or identity.generate_private_key()
    hs = crypto.HandshakeIKpsk2(True, cli_priv, psk, rs=srv_pub)
    ts = int(time.time() * 1000) if ts is None else ts
    msg1 = hs.write_message1(struct.pack(">Q", ts) + hello)
    return wire.encode_hs_init(sid, msg1, mac_key or crypto.mac1_key(psk, srv_pub))


class _CountDH:
    def __init__(self, monkeypatch):
        self.n = 0
        real = crypto.dh

        def counting(priv, pub):
            self.n += 1
            return real(priv, pub)
        monkeypatch.setattr(crypto, "dh", counting)


async def test_mac1_good_bad_missing(monkeypatch):
    net = SimNetwork(seed=101)
    server, sep, cep, _, _, srv_priv = await setup(net, connect=False)
    pub = identity.public_key(srv_priv)
    good = raw_hs_init(pub)
    bad_mac = good[:-1] + bytes([good[-1] ^ 1])
    missing = good[:-wire.MAC1_LEN]
    wrong_psk = raw_hs_init(pub, psk=b"\x22" * 32)
    wrong_key = raw_hs_init(pub, mac_key=crypto.mac1_key(PSK, bytes(32)))
    dh = _CountDH(monkeypatch)
    for pkt in (bad_mac, missing, wrong_psk, wrong_key):
        sep._on_packet(pkt, ("10.9.9.9", 1))
    # dropped before any DH, allocation, rate-limit state or app callback
    assert dh.n == 0 and server.handshakes == [] and sep._sessions == {}
    assert not sep._hs_buckets and not sep._pending
    sep._on_packet(good, ("10.9.9.9", 1))
    assert len(server.handshakes) == 1 and len(sep._pending) == 1 and dh.n > 0
    await teardown(cep, sep)


async def test_oversize_or_compressed_hello_never_reaches_app():
    net = SimNetwork(seed=102)
    server, sep, cep, _, _, srv_priv = await setup(net, connect=False)
    pub = identity.public_key(srv_priv)
    sep.hs_burst = sep.hs_rate = 1e9
    sep._on_packet(raw_hs_init(pub, b"\x00" + b"x" * transport.MAX_HELLO), ("10.9.9.1", 1))
    sep._on_packet(raw_hs_init(pub, b"\x01" + b"compressed"), ("10.9.9.2", 1))
    assert server.handshakes == [] and sep._sessions == {}
    sep._on_packet(raw_hs_init(pub, b"\x00" + b"x" * (transport.MAX_HELLO - 1)), ("10.9.9.3", 1))
    assert len(server.handshakes) == 1                 # exactly MAX_HELLO is fine
    # the initiator refuses to send such hellos in the first place
    for hello in (b"\x01abc", b"\x00" * (transport.MAX_HELLO + 1)):
        with pytest.raises(ValueError):
            await cep.connect(SRV, pub, PSK, hello, timeout=0.5)
    await teardown(cep, sep)


async def test_oversized_handshake_response_dropped():
    net = SimNetwork(latency=0.005, seed=103)
    server, sep, cep, _, _, srv_priv = await setup(net, connect=False)
    sep.on_handshake = lambda pub, hello, addr: b"r" * (transport.MAX_RESPONSE + 1)
    with pytest.raises(TimeoutError):
        await cep.connect(SRV, identity.public_key(srv_priv), PSK, b"hello", timeout=0.5)
    assert sep._sessions == {}
    await teardown(cep, sep)


async def test_pending_caps_and_eviction():
    net = SimNetwork(seed=104)
    server, sep, cep, _, _, srv_priv = await setup(net, connect=False)
    pub = identity.public_key(srv_priv)
    sep.hs_burst = sep.hs_rate = 1e9
    sep.max_pending_per_ip, sep.max_pending = 3, 5
    sids = []
    for i in range(6):                                 # one source IP, distinct client keys
        sep._on_packet(raw_hs_init(pub), ("10.8.0.1", 1000 + i))
        sids.append(list(sep._pending)[-1])
    assert len(sep._pending) == 3 and list(sep._pending) == sids[-3:]   # oldest evicted
    assert all(sid not in sep._sessions for sid in sids[:3])
    for i in range(4):                                 # other IPs: global cap applies
        sep._on_packet(raw_hs_init(pub), ("10.8.1.%d" % i, 1))
    assert len(sep._pending) == 5 and len(sep._sessions) == 5
    assert sids[-3] not in sep._pending                # globally oldest went first
    # IPv6 sources in one /64 share a per-IP budget; another /64 does not
    sep.max_pending = 100
    for i in range(5):
        sep._on_packet(raw_hs_init(pub), ("2001:db8:1:2::%x" % (i + 1), 1))
    sep._on_packet(raw_hs_init(pub), ("2001:db8:1:3::1", 1))
    v6 = [s for s in sep._pending.values() if ":" in s.peer_addr[0]]
    assert sum(1 for s in v6 if s.peer_addr[0].startswith("2001:db8:1:2:")) == 3
    assert any(s.peer_addr[0] == "2001:db8:1:3::1" for s in v6)
    assert sum(map(len, sep._pending_by_ip.values())) == len(sep._pending)
    await teardown(cep, sep)


async def test_pending_session_times_out_quickly():
    net = SimNetwork(seed=105)
    server, sep, cep, _, _, srv_priv = await setup(net, connect=False)
    assert sep._pending_ttl() == 10.0
    sep.profile = PROFILES["satcom"]
    assert sep._pending_ttl() == 24.0                   # 8 x rto_initial for slow links
    sep.profile = FAST
    sep.pending_timeout = 0.2
    sep._on_packet(raw_hs_init(identity.public_key(srv_priv)), ("10.7.0.1", 1))
    assert len(sep._pending) == 1
    assert await wait_until(lambda: not sep._sessions, timeout=1.0)
    assert not sep._pending and not sep._pending_by_ip and not sep._pending_by_key
    assert not sep._last_ts                            # never confirmed: no replay state
    await teardown(cep, sep)


async def test_timestamp_committed_only_on_confirmation():
    """An unconfirmed HS_INIT with a far-future timestamp must not lock the key out."""
    net = SimNetwork(latency=0.005, seed=106)
    cli_priv = identity.generate_private_key()
    server, sep, cep, _, _, srv_priv = await setup(net, connect=False, cli_priv=cli_priv)
    pub = identity.public_key(srv_priv)
    future = int(time.time() * 1000) + 3_600_000
    pkt = raw_hs_init(pub, cli_priv=cli_priv, ts=future)
    sep._on_packet(pkt, ("10.6.0.1", 5))
    sep._on_packet(pkt, ("10.6.0.2", 5))               # duplicate/replay of a pending one
    assert len(sep._pending) == 1 and len(server.handshakes) == 1 and not sep._last_ts
    cs, _ = await cep.connect(SRV, pub, PSK, b"hello", timeout=5)
    cs.send(b"x")
    assert await wait_until(lambda: server.sessions)
    ts = sep._last_ts[cep.static_pub]
    assert ts < future and abs(ts - time.time() * 1000) < 60_000
    await teardown(cep, sep)


async def test_stale_timestamp_logged_with_fingerprint(caplog):
    net = SimNetwork(latency=0.005, seed=107)
    server, sep, cep, cs, _, srv_priv = await setup(net)
    cs.send(b"x")
    assert await wait_until(lambda: server.sessions)
    old = sep._last_ts[cep.static_pub] - 5000
    with caplog.at_level(logging.WARNING, logger="lbc.transport"):
        sep._on_packet(raw_hs_init(identity.public_key(srv_priv), cli_priv=cep.static_priv, ts=old),
                       ("10.5.0.1", 1))
    assert identity.fingerprint(cep.static_pub) in caplog.text and "5.000 s behind" in caplog.text
    assert len(server.handshakes) == 1
    await teardown(cep, sep)


def test_handshake_timestamps_monotonic_per_process():
    vals = [transport._next_hs_ts() for _ in range(1000)]
    assert all(b > a for a, b in zip(vals, vals[1:]))


async def test_last_ts_and_rate_buckets_bounded():
    net = SimNetwork(latency=0.002, seed=108)
    server, sep, cep, _, _, srv_priv = await setup(net, connect=False)
    sep.max_ts_entries = 2
    for i in range(4):
        ep = await Endpoint.create(identity.generate_private_key(), profile=FAST,
                                   netsim_port=net.port(("10.4.0.%d" % (i + 1), 1)))
        s, _ = await ep.connect(SRV, identity.public_key(srv_priv), PSK, b"hello", timeout=5)
        s.send(b"x")
        assert await wait_until(lambda: len(server.sessions) == i + 1)
        last_key = ep.static_pub
        await ep.close()
    assert len(sep._last_ts) == 2 and last_key in sep._last_ts
    # rate-limit buckets: refilled ones are swept, and the table never exceeds its cap
    sep.max_hs_buckets = 10
    for i in range(100):
        sep._hs_allowed("10.3.%d.%d" % (i // 250, i % 250))
    assert len(sep._hs_buckets) <= 10
    sep.hs_rate, sep.hs_burst = 1000.0, 1.0            # refill time 1 ms
    await asyncio.sleep(0.01)
    sep._hs_allowed("10.3.9.9")
    assert list(sep._hs_buckets) == ["10.3.9.9"]
    await teardown(cep, sep)


async def test_send_queue_overflow_closes_session():
    net = SimNetwork(latency=0.005, seed=109)
    server, sep, cep, cs, _, _ = await setup(net)
    peer_closed = []
    cs.on_close = peer_closed.append
    cs.send(b"x")
    assert await wait_until(lambda: server.sessions)
    ss = server.sessions[0]
    sep.max_queue_bytes = 64 * 1024
    ss.set_rate(800)                                   # the client is paced to a crawl
    for _ in range(200):
        ss.send(b"s" * 1000)
        if ss.closed or ss._overflow:
            break
    assert ss._overflow and not ss._normal and ss.stats()["queue"] == 0
    ss.send(b"more")                                   # ignored, no exception
    assert await wait_until(lambda: server.closed.get(ss) == "overflow")
    assert await wait_until(lambda: peer_closed == ["overflow"])     # told why (CLOSE 4)
    await teardown(cep, sep)


async def test_overflow_counts_tiny_messages():
    net = SimNetwork(latency=0.005, seed=110)
    server, sep, cep, cs, _, _ = await setup(net)
    cs.send(b"x")
    assert await wait_until(lambda: server.sessions)
    ss = server.sessions[0]
    sep.max_queue_bytes = 64 * 1024
    ss.set_rate(80)
    n = 0
    while not ss._overflow and n < 10_000:
        ss.send(b"")                                   # empty messages are not free
        n += 1
    assert ss._overflow and n <= 64 * 1024 // transport.QUEUE_ENTRY_COST + 1
    await teardown(cep, sep)


async def test_pongs_coalesced():
    net = SimNetwork(latency=0.005, seed=111)
    server, sep, cep, cs, _, _ = await setup(net)
    cs.send(b"x")
    assert await wait_until(lambda: server.sessions)
    ss = server.sessions[0]
    sent_frames = []
    real = ss._send_plain

    def spy(pt, now):
        sent_frames.extend(wire.decode_frames(pt))
        real(pt, now)
    ss._send_plain = spy
    loop = asyncio.get_running_loop()
    cs._send_plain(b"".join(wire.ping_frame(i) for i in range(1, 60)), loop.time())
    cs._send_plain(b"".join(wire.ping_frame(i) for i in range(100, 160)), loop.time())
    assert await wait_until(lambda: any(f == wire.F_PONG for f, _ in sent_frames))
    await asyncio.sleep(0.05)
    pongs = [wire.parse_varint_body(b) for f, b in sent_frames if f == wire.F_PONG]
    assert 1 <= len(pongs) <= 2 and pongs[-1] == 159
    assert len(ss._ctrl) == 0
    for _ in range(100):                               # own PINGs are capped too
        ss._queue_ping(loop.time())
    assert len(ss._ctrl) <= transport.CTRL_QUEUE_MAX
    await teardown(cep, sep)


async def test_oversized_datagram_dropped():
    net = SimNetwork(latency=0.005, mtu=70000, seed=112)
    server, sep, cep, cs, _, _ = await setup(net)
    cs.send(b"x")
    assert await wait_until(lambda: server.sessions)
    ss = server.sessions[0]
    loop = asyncio.get_running_loop()
    rx = ss.rx_packets
    cs._send_plain(wire.voice_frame(b"v" * 3000), loop.time())       # > MAX_DATAGRAM
    await asyncio.sleep(0.05)
    assert ss.rx_packets == rx
    cs._send_plain(wire.voice_frame(b"v" * 1400), loop.time())       # fits
    assert await wait_until(lambda: ss.rx_packets == rx + 1)
    # a profile with a larger MTU is clamped so its own datagrams are never dropped
    big = await Endpoint.create(identity.generate_private_key(), profile=FAST.replace(mtu=9000),
                                netsim_port=net.port(("10.0.0.9", 9)))
    s2, _ = await big.connect(SRV, sep.static_pub, PSK, b"hello", timeout=5)
    assert s2.profile.mtu == wire.MAX_DATAGRAM
    await teardown(big, cep, sep)


async def test_reorder_buffer_bounded(monkeypatch):
    net = SimNetwork(latency=0.005, seed=113)
    server, sep, cep, cs, _, _ = await setup(net)
    cs.send(b"x")
    assert await wait_until(lambda: server.sessions and server.received[server.sessions[0]])
    ss = server.sessions[0]
    loop = asyncio.get_running_loop()
    base = ss._rcv_cum
    # leave seq `base` out: everything else is out of order; far seqs are refused outright
    for i in range(1, 400, 4):
        cs._send_plain(b"".join(wire.rel_frame(base + i + k, 0, b"r" * 200) for k in range(4)),
                       loop.time())
        await asyncio.sleep(0)
    await asyncio.sleep(0.05)
    assert ss._rcv_buf and max(ss._rcv_buf) < base + transport.RCV_LIMIT
    assert len(ss._rcv_buf) < transport.RCV_LIMIT
    assert ss._rcv_buf_bytes == sum(len(d) for _, d in ss._rcv_buf.values())
    # filling the hole delivers everything buffered and empties the buffer
    cs._send_plain(wire.rel_frame(base, 0, b"r"), loop.time())
    assert await wait_until(lambda: ss._rcv_cum == base + transport.RCV_LIMIT)
    assert not ss._rcv_buf and ss._rcv_buf_bytes == 0
    # byte cap: out-of-order data beyond it is not buffered (nor SACKed)
    monkeypatch.setattr(transport, "RCV_BUF_MAX", 500)
    cum = ss._rcv_cum
    cs._send_plain(b"".join(wire.rel_frame(cum + 1 + k, 0, b"q" * 200) for k in range(5)),
                   loop.time())
    await asyncio.sleep(0.05)
    assert sorted(ss._rcv_buf) == [cum + 1, cum + 2] and ss._rcv_buf_bytes == 400
    await teardown(cep, sep)


def test_rcv_limit_matches_sender_window():
    assert transport.RCV_LIMIT == transport.SACK_BITS
    assert transport.RCV_BUF_MAX == transport.SACK_BITS * wire.MAX_DATAGRAM


async def test_sender_never_exceeds_receiver_limit():
    """Heavy loss + reordering + many fragments: every REL seq a correct sender emits lies
    within the receiver's window, so nothing it sends is refused as too far ahead."""
    net = SimNetwork(latency=0.02, jitter=0.03, loss=0.2, seed=114)
    server, sep, cep, cs, _, _ = await setup(net, sprof=FAST.replace(mtu=300, window=64))
    far = []
    real = transport.Session._on_rel

    def check(self, seq, flags, data, now):
        if seq >= self._rcv_cum + transport.RCV_LIMIT:
            far.append(seq)
        return real(self, seq, flags, data, now)
    transport.Session._on_rel = check
    try:
        msgs = [bytes([i]) * 700 for i in range(80)]
        for m in msgs:
            cs.send(m)
        assert await wait_until(lambda: server.sessions and server.received[server.sessions[0]] == msgs,
                                timeout=30)
    finally:
        transport.Session._on_rel = real
    assert far == []
    await teardown(cep, sep)
