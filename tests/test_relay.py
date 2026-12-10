"""Relay server tests: real Endpoints as clients over lbc.netsim (SPEC §5, §7)."""
import asyncio
import random
import time

import pytest

from lbc import identity, messages as M, wire
from lbc.netsim import SimNetwork
from lbc.server.relay import Relay, RelayConfig, effective_rate, sanitize_name
from lbc.transport import PROFILES, Endpoint

PSK = b"\x22" * 32
SRV = ("10.0.0.1", 47800)
FAST = PROFILES["lan"].replace(rto_min=0.05, rto_initial=0.2, ack_delay=0.01)


async def wait_until(cond, timeout=5.0, step=0.01):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if cond():
            return True
        await asyncio.sleep(step)
    return cond()


class Client:
    _next_port = 40000

    def __init__(self, net, name, priv=None, profile=FAST, down_bps=0):
        self.net = net
        self.name = name
        self.priv = priv or identity.generate_private_key()
        self.pub = identity.public_key(self.priv)
        self.profile = profile
        self.down_bps = down_bps
        self.ep = self.session = None
        self.msgs: list[list] = []
        self.voice: list[bytes] = []
        self.epoch = self.uid = None
        self.closed_reason = None

    async def connect(self, relay, epoch=0, since=0, sync=True, timeout=10.0, hello=None):
        Client._next_port += 1
        addr = ("10.0.1.%d" % (Client._next_port % 250 + 2), Client._next_port)
        self.ep = await Endpoint.create(self.priv, profile=self.profile,
                                        netsim_port=self.net.port(addr))
        self.ep.hs_retry_base = 0.25
        hello = hello if hello is not None else M.encode_hello(self.name, self.down_bps)
        self.session, resp = await self.ep.connect(SRV, relay.pubkey, relay.config.psk, hello,
                                                   timeout=timeout)
        self.epoch, self.uid, self.server_name = M.decode_welcome(resp)
        self.session.on_message = lambda d: self.msgs.append(M.decode(d))
        self.session.on_datagram = self.voice.append
        self.session.on_close = lambda r: setattr(self, "closed_reason", r)
        if sync:
            await self.sync(epoch, since)
        return self

    async def sync(self, epoch, since, timeout=10.0):
        self.send([M.C_SYNC, epoch, since])
        return await self.wait(lambda m: m[0] == M.S_SYNC_DONE, timeout)

    def send(self, msg):
        self.session.send(M.encode(msg))

    def find(self, pred):
        return [m for m in self.msgs if pred(m)]

    async def wait(self, pred, timeout=5.0):
        assert await wait_until(lambda: any(pred(m) for m in self.msgs), timeout), \
            f"{self.name}: expected message not received; got {self.msgs}"
        return next(m for m in self.msgs if pred(m))

    async def wait_code(self, code, timeout=5.0):
        return await self.wait(lambda m: m[0] == code, timeout)

    def events(self, kind=None):
        return [m for m in self.msgs if m[0] == M.S_EVENT and (kind is None or m[3] == kind)]

    def clear(self):
        self.msgs.clear()
        self.voice.clear()

    async def close(self):
        if self.ep is not None:
            await self.ep.close()
            self.ep = None


async def make_relay(net, **kw):
    kw.setdefault("profile", FAST)
    cfg = RelayConfig(static_priv=identity.generate_private_key(), psk=kw.pop("psk", PSK),
                      netsim_port=net.port(SRV), **kw)
    relay = Relay(cfg)
    await relay.start()
    return relay


@pytest.fixture
async def env():
    net = SimNetwork(latency=0.005, seed=1)
    clients = []
    holder = {}

    async def relay(**kw):
        holder["relay"] = await make_relay(net, **kw)
        return holder["relay"]

    def client(name, **kw):
        c = Client(net, name, **kw)
        clients.append(c)
        return c

    yield net, relay, client
    for c in clients:
        await c.close()
    if "relay" in holder:
        await holder["relay"].stop()


def general_cid(c):
    rows = c.find(lambda m: m[0] == M.S_CHANNELS)[-1][1]
    return next(r[0] for r in rows if r[1] == "general")


# ---------------------------------------------------------------------------------------
def test_helpers():
    assert sanitize_name("  al\x00ice‮ \n bob ") == "alice bob"
    assert sanitize_name("x" * 50) == "x" * 32
    assert sanitize_name(5) == ""
    assert effective_rate(0, 0) == 0
    assert effective_rate(16000, 0) == 16000
    assert effective_rate(0, 2400) == 2400
    assert effective_rate(16000, 2400) == 2400


async def test_auth_sync_autojoin(env):
    net, mk, client = env
    relay = await mk(name="hq", default_channels=("general", "ops"))
    a = await client("alice\x07").connect(relay)
    assert a.epoch == relay.epoch and a.uid >= 1 and a.server_name == "hq"
    users = a.find(lambda m: m[0] == M.S_USERS)[0][1]
    assert users == [[a.uid, "alice", identity.short_fp(a.pub), True]]
    chans = {r[1]: r for r in a.find(lambda m: m[0] == M.S_CHANNELS)[0][1]}
    assert set(chans) == {"general", "ops"} and all(r[3] and r[2] == 1 for r in chans.values())
    joined = a.events(M.EV_JOINED)
    assert {(e[4], e[5]) for e in joined} == {(a.uid, chans["general"][0]), (a.uid, chans["ops"][0])}
    done = a.find(lambda m: m[0] == M.S_SYNC_DONE)[0]
    assert done == [M.S_SYNC_DONE, relay.epoch, 2]
    # order: users, channels, events, done
    codes = [m[0] for m in a.msgs]
    assert codes.index(M.S_USERS) < codes.index(M.S_CHANNELS) < codes.index(M.S_EVENT) < codes.index(M.S_SYNC_DONE)

    # second user: alice gets presence + JOINED events; same key reconnect keeps the uid
    b = await client("bob").connect(relay)
    assert b.uid != a.uid
    await a.wait(lambda m: m[0] == M.S_USER and m[1] == b.uid and m[4] is True)
    await a.wait(lambda m: m[0] == M.S_EVENT and m[3] == M.EV_JOINED and m[4] == b.uid)


async def test_channel_fanout_members_only(env):
    net, mk, client = env
    relay = await mk()
    a = await client("alice").connect(relay)
    b = await client("bob").connect(relay)
    c = await client("carol").connect(relay)
    # alice joins first: channel events only reach current members, so if bob's join were
    # processed before alice's she would (correctly) never see his JOINED event
    a.send([M.C_JOIN, "  Ops "])
    await a.wait(lambda m: m[0] == M.S_CHANNELS and any(r[1] == "ops" and r[3] for r in m[1]))
    ops = next(r[0] for r in a.find(lambda m: m[0] == M.S_CHANNELS)[-1][1] if r[1] == "ops")
    b.send([M.C_JOIN, "  Ops "])
    await a.wait(lambda m: m[0] == M.S_EVENT and m[3] == M.EV_JOINED and m[4] == b.uid and m[5] == ops)
    c.clear()
    a.send([M.C_SEND, 77, M.TARGET_CHANNEL, ops, "hello ops"])
    ack = await a.wait_code(M.S_SEND_ACK)
    assert ack[1] == 77
    ev_a = await a.wait(lambda m: m[0] == M.S_EVENT and m[3] == M.EV_MSG)
    ev_b = await b.wait(lambda m: m[0] == M.S_EVENT and m[3] == M.EV_MSG)
    assert ev_a == ev_b and ev_a[1] == ack[2] and ev_a[4:] == [a.uid, M.TARGET_CHANNEL, ops, "hello ops"]
    # general goes to everyone
    a.send([M.C_SEND, 78, M.TARGET_CHANNEL, general_cid(a), "hi all"])
    await c.wait(lambda m: m[0] == M.S_EVENT and m[3] == M.EV_MSG and m[7] == "hi all")
    await asyncio.sleep(0.1)
    assert not c.find(lambda m: m[0] == M.S_EVENT and m[3] == M.EV_MSG and m[7] == "hello ops")
    # non-member may not send to ops; bad names rejected
    c.send([M.C_SEND, 1, M.TARGET_CHANNEL, ops, "intrude"])
    assert (await c.wait_code(M.S_ERROR))[1] == 403
    c.clear()
    c.send([M.C_JOIN, "bad name!"])
    assert (await c.wait_code(M.S_ERROR))[1] == 400
    # leave: LEFT event to members incl. leaver, then no more messages
    b.clear()
    b.send([M.C_LEAVE, ops])
    await b.wait(lambda m: m[0] == M.S_EVENT and m[3] == M.EV_LEFT and m[5] == ops)
    await a.wait(lambda m: m[0] == M.S_EVENT and m[3] == M.EV_LEFT and m[4] == b.uid)
    a.send([M.C_SEND, 79, M.TARGET_CHANNEL, ops, "after leave"])
    await a.wait(lambda m: m[0] == M.S_EVENT and m[3] == M.EV_MSG and m[7] == "after leave")
    await asyncio.sleep(0.1)
    assert not b.find(lambda m: m[0] == M.S_EVENT and m[3] == M.EV_MSG and m[7] == "after leave")


async def test_dm_visibility_and_sync(env):
    net, mk, client = env
    relay = await mk()
    a = await client("alice").connect(relay)
    b = await client("bob").connect(relay)
    c = await client("carol").connect(relay)
    a.send([M.C_SEND, 5, M.TARGET_DM, b.uid, "psst"])
    ev = await b.wait(lambda m: m[0] == M.S_EVENT and m[3] == M.EV_MSG)
    assert ev[4:] == [a.uid, M.TARGET_DM, b.uid, "psst"]
    await a.wait(lambda m: m[0] == M.S_EVENT and m[3] == M.EV_MSG)
    await asyncio.sleep(0.1)
    assert not c.events(M.EV_MSG)
    # DM to unknown user, too-long text
    a.clear()
    a.send([M.C_SEND, 6, M.TARGET_DM, 999, "x"])
    assert (await a.wait_code(M.S_ERROR))[1] == 404
    a.clear()
    a.send([M.C_SEND, 7, M.TARGET_DM, b.uid, "x" * 2001])
    assert (await a.wait_code(M.S_ERROR))[1] == 400
    # a fresh full sync by carol still doesn't include the DM (an identical repeat of the
    # session's first C_SYNC [0, 0] would be ignored, see test_sync_repeat_limits)
    c.clear()
    await c.sync(relay.epoch, 0)
    assert not c.events(M.EV_MSG)
    b.clear()
    await b.sync(relay.epoch, 0)
    assert [e[7] for e in b.events(M.EV_MSG)] == ["psst"]


async def test_reconnect_sync_since_and_limit(env):
    net, mk, client = env
    relay = await mk(sync_limit=5)
    a = await client("alice").connect(relay)
    b = await client("bob").connect(relay)
    gen = general_cid(b)
    last = b.find(lambda m: m[0] == M.S_SYNC_DONE)[-1][2]
    uid = b.uid
    await b.close()
    await a.wait(lambda m: m[0] == M.S_USER and m[1] == uid and m[4] is False)
    for i in range(8):
        a.send([M.C_SEND, i, M.TARGET_CHANNEL, gen, f"m{i}"])
    await a.wait(lambda m: m[0] == M.S_SEND_ACK and m[1] == 7)

    b2 = client("bob", priv=b.priv)
    await b2.connect(relay, epoch=relay.epoch, since=last)
    assert b2.uid == uid
    evs = b2.events()
    assert [e[7] for e in evs] == ["m3", "m4", "m5", "m6", "m7"]     # newest sync_limit only
    assert all(e[1] > last for e in evs)
    done = b2.find(lambda m: m[0] == M.S_SYNC_DONE)[0]
    assert done[2] == relay.state.last_eid
    # up to date: nothing new
    b2.clear()
    await b2.sync(relay.epoch, done[2])
    assert not b2.events()
    # epoch mismatch => full sync (capped to sync_limit), starting from the oldest kept
    b2.clear()
    await b2.sync(relay.epoch ^ 0x5A5A, done[2])
    assert len(b2.events()) == 5


async def test_epoch_mismatch_full_sync(env):
    net, mk, client = env
    relay = await mk()
    a = await client("alice").connect(relay)
    a.send([M.C_SEND, 1, M.TARGET_CHANNEL, general_cid(a), "one"])
    await a.wait_code(M.S_SEND_ACK)
    b = await client("bob").connect(relay, epoch=12345, since=10**6)
    assert [e[7] for e in b.events(M.EV_MSG)] == ["one"]
    assert b.events(M.EV_JOINED)


async def test_allowlist_and_bad_hello_rejected(env):
    net, mk, client = env
    good = Client(net, "ok")
    relay = await mk(allow_keys={good.pub})
    bad = client("mallory")
    with pytest.raises(TimeoutError):
        await bad.connect(relay, timeout=1.0)
    await good.connect(relay)
    assert good.uid
    await good.close()
    # unknown protocol version in hello
    v2 = client("future")
    relay.config.allow_keys = None
    with pytest.raises(TimeoutError):
        await v2.connect(relay, timeout=1.0, hello=M.encode([2, "future", 0]))
    assert not any(u.name in ("mallory", "future") for u in relay.state.users.values())


async def test_malformed_messages(env):
    net, mk, client = env
    relay = await mk()
    a = await client("alice").connect(relay)
    bad = [b"", b"\xff\x00\x01garbage", b"\x00\xc1", M.encode(["str"]), M.encode([999]),
           M.encode([M.C_SEND, "x"]), M.encode([M.C_SEND, 1, 0, "cid", "t"]),
           M.encode([M.C_JOIN, 5]), M.encode([M.C_SYNC, None, None]),
           M.encode([M.C_CALL, a.uid + 100, "1600"]), M.encode([M.C_PTT, 1, "yes"]),
           M.encode([M.C_ANSWER, 42, True]), M.encode([M.C_RATE, -5]),
           M.encode([M.C_SET_NAME, "\x00\x01"])]
    a.clear()
    for d in bad:
        a.session.send(d)
    assert await wait_until(lambda: len(a.find(lambda m: m[0] == M.S_ERROR)) == len(bad))
    codes = [m[1] for m in a.find(lambda m: m[0] == M.S_ERROR)]
    assert set(codes) <= {400, 404} and codes.count(404) == 2
    # still alive
    a.send([M.C_LIST])
    await a.wait_code(M.S_CHANNELS)
    b = await client("bob").connect(relay)
    assert b.uid


async def test_set_name_and_presence(env):
    net, mk, client = env
    relay = await mk()
    a = await client("alice").connect(relay)
    b = await client("bob").connect(relay)
    b.send([M.C_SET_NAME, "  Robert​  "])
    await a.wait(lambda m: m[0] == M.S_USER and m[1] == b.uid and m[2] == "Robert")
    await b.wait(lambda m: m[0] == M.S_USER and m[1] == b.uid and m[2] == "Robert")
    await b.close()
    await a.wait(lambda m: m[0] == M.S_USER and m[1] == b.uid and m[4] is False)
    a.clear()
    await a.sync(relay.epoch, 0)
    users = {u[0]: u for u in a.find(lambda m: m[0] == M.S_USERS)[0][1]}
    assert users[b.uid][1:] == ["Robert", identity.short_fp(b.pub), False]


async def test_rate_from_hello_and_c_rate(env):
    net, mk, client = env
    relay = await mk(profile=FAST.replace(rate_bps=16000))
    a = await client("alice", down_bps=2400).connect(relay)
    srv_sess = relay.state.users[a.uid].session
    assert srv_sess.stats()["rate_bps"] == 2400
    a.send([M.C_RATE, 0])
    assert await wait_until(lambda: srv_sess.stats()["rate_bps"] == 16000)
    a.send([M.C_RATE, 64000])
    assert await wait_until(lambda: srv_sess.stats()["rate_bps"] == 16000)
    a.send([M.C_RATE, 8000])
    assert await wait_until(lambda: srv_sess.stats()["rate_bps"] == 8000)


def call_msgs(c, state=None):
    return [m for m in c.msgs if m[0] == M.S_CALL and (state is None or m[2] == state)]


def voice_body(stream, payload=b"\x11" * 8):
    return wire.encode_varint(stream) + bytes([0, 1, 2, 0]) + payload


async def test_call_flow(env):
    net, mk, client = env
    relay = await mk(ring_timeout=0.4)
    a = await client("alice").connect(relay)
    b = await client("bob").connect(relay)
    c = await client("carol").connect(relay)
    a.send([M.C_CALL, b.uid, "1600"])
    out = await a.wait(lambda m: m[0] == M.S_CALL and m[2] == M.CALL_OUTGOING)
    inc = await b.wait(lambda m: m[0] == M.S_CALL and m[2] == M.CALL_INCOMING)
    call_id = out[1]
    assert inc[1] == call_id and out[3] == b.uid and inc[3] == a.uid and out[4] == "1600"
    # voice before answer is not forwarded
    a.session.send_datagram(voice_body(out[5]))
    # busy: carol calls bob
    c.send([M.C_CALL, b.uid, "1600"])
    assert (await c.wait_code(M.S_ERROR))[1] == 409
    # only the callee may answer
    a.send([M.C_ANSWER, call_id, True])
    assert (await a.wait_code(M.S_ERROR))[1] == 403
    b.send([M.C_ANSWER, call_id, True])
    act_a = await a.wait(lambda m: m[0] == M.S_CALL and m[2] == M.CALL_ACTIVE)
    act_b = await b.wait(lambda m: m[0] == M.S_CALL and m[2] == M.CALL_ACTIVE)
    assert act_a[5] == act_b[6] and act_a[6] == act_b[5] and act_a[5] != act_a[6]
    assert not b.voice
    await asyncio.sleep(0.5)          # past the ring timeout: active call must survive
    assert not call_msgs(a, M.CALL_ENDED)
    # voice: forwarded only from the stream owner
    a.session.send_datagram(voice_body(act_a[5], b"A" * 8))
    await wait_until(lambda: b.voice)
    assert b.voice == [voice_body(act_a[5], b"A" * 8)]
    b.session.send_datagram(voice_body(act_a[5], b"B" * 8))      # bob using alice's stream id
    c.session.send_datagram(voice_body(act_a[5], b"C" * 8))      # outsider
    b.session.send_datagram(voice_body(act_b[5], b"b" * 8))
    await wait_until(lambda: a.voice)
    await asyncio.sleep(0.05)
    assert a.voice == [voice_body(act_b[5], b"b" * 8)] and len(b.voice) == 1 and not c.voice
    # outsider can't hang up; party can
    c.send([M.C_HANGUP, call_id])
    assert (await c.wait(lambda m: m[0] == M.S_ERROR and m[1] == 403))
    b.send([M.C_HANGUP, call_id])
    end_a = await a.wait(lambda m: m[0] == M.S_CALL and m[2] == M.CALL_ENDED)
    await b.wait(lambda m: m[0] == M.S_CALL and m[2] == M.CALL_ENDED)
    assert end_a[7] == "hangup"
    a.session.send_datagram(voice_body(act_a[5]))
    await asyncio.sleep(0.05)
    assert len(b.voice) == 1


async def test_call_timeout_decline_disconnect(env):
    net, mk, client = env
    relay = await mk(ring_timeout=0.3)
    a = await client("alice").connect(relay)
    b = await client("bob").connect(relay)
    # timeout
    a.send([M.C_CALL, b.uid, "700C"])
    e = await a.wait(lambda m: m[0] == M.S_CALL and m[2] == M.CALL_ENDED, timeout=3)
    assert e[7] == "timeout"
    await b.wait(lambda m: m[0] == M.S_CALL and m[2] == M.CALL_ENDED)
    assert not relay.state.calls and not relay.state._streams
    # decline
    a.clear(); b.clear()
    a.send([M.C_CALL, b.uid, "1200"])
    inc = await b.wait(lambda m: m[0] == M.S_CALL and m[2] == M.CALL_INCOMING)
    b.send([M.C_ANSWER, inc[1], False])
    assert (await a.wait(lambda m: m[0] == M.S_CALL and m[2] == M.CALL_ENDED))[7] == "declined"
    # disconnect during an active call
    a.clear(); b.clear()
    a.send([M.C_CALL, b.uid, "3200"])
    inc = await b.wait(lambda m: m[0] == M.S_CALL and m[2] == M.CALL_INCOMING)
    b.send([M.C_ANSWER, inc[1], 1])
    await a.wait(lambda m: m[0] == M.S_CALL and m[2] == M.CALL_ACTIVE)
    await b.close()
    e = await a.wait(lambda m: m[0] == M.S_CALL and m[2] == M.CALL_ENDED)
    assert e[7] == "disconnected"
    await a.wait(lambda m: m[0] == M.S_USER and m[1] == b.uid and m[4] is False)
    assert not relay.state.calls and not relay.state._call_of
    # calling an offline user / yourself / bad mode
    a.clear()
    for msg, code in (([M.C_CALL, b.uid, "1600"], 404), ([M.C_CALL, a.uid, "1600"], 400),
                      ([M.C_CALL, b.uid, "9999"], 400)):
        a.send(msg)
    assert await wait_until(lambda: len(a.find(lambda m: m[0] == M.S_ERROR)) == 3)
    assert [m[1] for m in a.find(lambda m: m[0] == M.S_ERROR)] == [404, 400, 400]


async def test_ptt_floor(env):
    net, mk, client = env
    relay = await mk(ptt_max_talk=0.4)
    a = await client("alice").connect(relay)
    b = await client("bob").connect(relay)
    c = await client("carol").connect(relay)
    gen = general_cid(a)
    c.send([M.C_LEAVE, gen])
    await c.wait(lambda m: m[0] == M.S_EVENT and m[3] == M.EV_LEFT)
    a.send([M.C_PTT, gen, True])
    fa = await a.wait(lambda m: m[0] == M.S_FLOOR and m[2] == a.uid)
    fb = await b.wait(lambda m: m[0] == M.S_FLOOR and m[2] == a.uid)
    stream = fa[3]
    assert fa == fb == [M.S_FLOOR, gen, a.uid, stream]
    # busy
    b.send([M.C_PTT, gen, True])
    assert (await b.wait_code(M.S_ERROR))[1] == 409
    # non-member
    c.send([M.C_PTT, gen, True])
    assert (await c.wait_code(M.S_ERROR))[1] == 403
    # voice from the holder goes to other members only; others can't use the stream
    a.session.send_datagram(voice_body(stream, b"talk"))
    b.session.send_datagram(voice_body(stream, b"fake"))
    await wait_until(lambda: b.voice)
    await asyncio.sleep(0.05)
    assert b.voice == [voice_body(stream, b"talk")] and not a.voice and not c.voice
    # release
    a.send([M.C_PTT, gen, False])
    await b.wait(lambda m: m[0] == M.S_FLOOR and m[2] is None and m[3] is None)
    a.session.send_datagram(voice_body(stream, b"late"))
    await asyncio.sleep(0.05)
    assert len(b.voice) == 1
    # grant to bob, then max talk time
    a.clear(); b.clear()
    b.send([M.C_PTT, gen, True])
    await a.wait(lambda m: m[0] == M.S_FLOOR and m[2] == b.uid)
    t0 = time.monotonic()
    await a.wait(lambda m: m[0] == M.S_FLOOR and m[2] is None, timeout=3)
    assert time.monotonic() - t0 >= 0.3
    # release on leave
    a.clear()
    b.send([M.C_PTT, gen, True])
    await a.wait(lambda m: m[0] == M.S_FLOOR and m[2] == b.uid)
    b.send([M.C_LEAVE, gen])
    await a.wait(lambda m: m[0] == M.S_FLOOR and m[2] is None)
    # release on disconnect; floor is granted to the next requester afterwards
    a.clear()
    a.send([M.C_PTT, gen, True])
    await a.wait(lambda m: m[0] == M.S_FLOOR and m[2] == a.uid)
    b.clear()
    b.send([M.C_JOIN, "general"])
    await b.wait(lambda m: m[0] == M.S_FLOOR and m[2] == a.uid)     # joiner learns the holder
    await a.close()
    await b.wait(lambda m: m[0] == M.S_FLOOR and m[2] is None)
    assert not relay.state._streams


async def test_satcom_chat(env):
    net, mk, client = env
    net.set_defaults(latency=0.3, loss=0.05)
    sat = PROFILES["satcom"]
    relay = await mk(profile=sat)
    a = client("alice", profile=sat, down_bps=16000)
    b = client("bob", profile=sat, down_bps=16000)
    await asyncio.gather(a.connect(relay, timeout=20), b.connect(relay, timeout=20))
    gen = general_cid(a)
    a.send([M.C_SEND, 1, M.TARGET_CHANNEL, gen, "hello over the bird"])
    ev = await b.wait(lambda m: m[0] == M.S_EVENT and m[3] == M.EV_MSG, timeout=15)
    assert ev[7] == "hello over the bird"
    b.send([M.C_SEND, 2, M.TARGET_DM, a.uid, "loud and clear"])
    ev = await a.wait(lambda m: m[0] == M.S_EVENT and m[3] == M.EV_MSG and m[5] == M.TARGET_DM,
                      timeout=15)
    assert ev[7] == "loud and clear"
    await a.wait(lambda m: m[0] == M.S_SEND_ACK and m[1] == 1, timeout=15)


async def test_invite_and_open(env):
    net, mk, client = env
    relay = await mk(psk=identity.OPEN_PSK, public_host="relay.example", name="field")
    assert relay.open
    inv = identity.decode_invite(relay.invite())
    assert (inv.host, inv.port, inv.server_pubkey, inv.psk, inv.name) == \
        ("relay.example", SRV[1], relay.pubkey, identity.OPEN_PSK, "field")
    assert identity.decode_invite(relay.invite("10.1.2.3")).host == "10.1.2.3"
    a = await client("alice").connect(relay)
    assert a.uid


async def test_relay_real_udp():
    cfg = RelayConfig(static_priv=identity.generate_private_key(), psk=PSK, host="127.0.0.1",
                      port=0, profile=FAST)
    relay = Relay(cfg)
    await relay.start()
    try:
        inv = identity.decode_invite(relay.invite())
        assert inv.host == "127.0.0.1" and inv.port == relay.local_addr[1] != 0
        ep = await Endpoint.create(identity.generate_private_key(), bind=("127.0.0.1", 0),
                                   profile=FAST)
        try:
            s, resp = await ep.connect((inv.host, inv.port), inv.server_pubkey, inv.psk,
                                       M.encode_hello("udp", 0), timeout=5)
            got = []
            s.on_message = lambda d: got.append(M.decode(d))
            s.send(M.encode([M.C_SYNC, 0, 0]))
            assert await wait_until(lambda: any(m[0] == M.S_SYNC_DONE for m in got))
        finally:
            await ep.close()
    finally:
        await relay.stop()


async def test_discovery_loopback():
    from lbc.server.discovery import BeaconSender, discover
    pub = identity.public_key(identity.generate_private_key())
    port = 47000 + (int(time.time() * 1000) % 900)
    sender = BeaconSender(47800, pub, "lan-relay", True, interval=0.1,
                          targets=[("127.0.0.1", port)])
    await sender.start()
    try:
        found = await discover(timeout=0.5, port=port)
    finally:
        await sender.stop()
    assert found == [{"name": "lan-relay", "host": "127.0.0.1", "port": 47800, "open": True,
                      "pubkey": pub, "fp": identity.fingerprint(pub)}]


# ---------------------------------------------------------------------------------------
# abuse limits / uid reservations, driven on RelayState directly with a fake clock
class FakeSrvSession:
    def __init__(self, pub):
        self.peer_pubkey = pub
        self.peer_addr = ("10.9.9.9", 1)
        self.closed = False
        self.close_reason = None
        self.sent: list[list] = []
        self.rate = None

    def send(self, data, bulk=False):
        self.sent.append(M.decode(data))

    def send_datagram(self, data, max_age=0.5):
        return True

    def set_rate(self, bps):
        self.rate = bps

    def close(self, reason=""):
        self.closed = True
        self.close_reason = reason

    def codes(self, code):
        return [m for m in self.sent if m[0] == code]


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


def make_state(**kw):
    from lbc.server.relay import RelayState
    kw.setdefault("profile", FAST)
    st = RelayState(RelayConfig(static_priv=identity.generate_private_key(), psk=PSK, **kw))
    st.clock = Clock()
    return st


def hello(name="x", down=0):
    return M.encode_hello(name, down)


def join_user(st, name="u", priv=None, sync=True, down=0):
    pub = identity.public_key(priv or identity.generate_private_key())
    _, uid, _ = M.decode_welcome(st.handshake(pub, hello(name, down)))
    sess = FakeSrvSession(pub)
    user = st.connected(sess, hello(name, down))
    assert user is not None and user.uid == uid
    if sync:
        st.message(user, M.encode([M.C_SYNC, 0, 0]))
    sess.sent.clear()
    return user, sess


def test_uid_only_reserved_until_session_confirmed():
    st = make_state(pending_ttl=10.0, max_pending=3)
    pub = identity.public_key(identity.generate_private_key())
    _, uid, _ = M.decode_welcome(st.handshake(pub, hello()))
    assert pub not in st._uids and not st.users          # nothing allocated yet
    _, uid2, _ = M.decode_welcome(st.handshake(pub, hello()))
    assert uid2 == uid                                   # handshake retry: same reservation
    user = st.connected(FakeSrvSession(pub), hello("alice"))
    assert user.uid == uid and st._uids[pub] == uid and pub not in st._reserved
    # a known key always gets its existing uid
    assert M.decode_welcome(st.handshake(pub, hello()))[1] == uid
    assert pub not in st._reserved
    # unconfirmed handshakes: bounded, oldest evicted, expire
    pubs = [identity.public_key(identity.generate_private_key()) for _ in range(5)]
    uids = [M.decode_welcome(st.handshake(p, hello()))[1] for p in pubs]
    assert len(set(uids) | {uid}) == 6                   # uids never reused
    assert list(st._reserved) == pubs[2:] and len(st.users) == 1
    st.clock.t += 11
    other = identity.public_key(identity.generate_private_key())
    st.handshake(other, hello())
    assert list(st._reserved) == [other]
    # a session confirmed after its reservation expired is closed, not given a wrong uid
    late = FakeSrvSession(pubs[4])
    assert st.connected(late, hello()) is None
    assert late.closed and late.close_reason == "rejected" and pubs[4] not in st._uids


def test_user_cap_prunes_unreferenced_offline_users():
    st = make_state(max_users=3)
    a, sa = join_user(st, "alice")
    b, sb = join_user(st, "bob")
    d, sd = join_user(st, "dave", sync=False)            # confirmed, never synced
    st.disconnected(sb)
    st.disconnected(sd)
    # full: a new identity prunes dave (offline, never synced, no messages)
    e_pub = identity.public_key(identity.generate_private_key())
    st.handshake(e_pub, hello())
    assert d.uid not in st.users and d.pubkey not in st._uids
    assert all(d.uid not in ch.members for ch in st.channels.values())
    assert st.connected(FakeSrvSession(e_pub), hello("eve")) is not None
    # full again; bob is offline but a synced channel member -> kept, new key refused
    from lbc.transport import HandshakeRejected
    with pytest.raises(HandshakeRejected):
        st.handshake(identity.public_key(identity.generate_private_key()), hello())
    # a known key still gets in, with its old uid
    assert M.decode_welcome(st.handshake(b.pubkey, hello()))[1] == b.uid
    assert st.connected(FakeSrvSession(b.pubkey), hello("bob")).uid == b.uid


def test_message_rate_limit_429_once_per_second():
    st = make_state(msg_rate=2.0, msg_burst=5.0, error_burst=100)
    u, s = join_user(st)            # C_SYNC used one token
    for _ in range(10):
        st.message(u, M.encode([M.C_LIST]))
    assert len(s.codes(M.S_CHANNELS)) == 4
    errs = s.codes(M.S_ERROR)
    assert len(errs) == 1 and errs[0][1] == 429         # 6 refused, one 429
    # releases are never limited (404 = the hangup was processed)
    st.message(u, M.encode([M.C_HANGUP, 77]))
    st.message(u, M.encode([M.C_PTT, 1, False]))
    assert s.codes(M.S_ERROR)[-1][1] == 404
    s.sent.clear()
    st.clock.t += 1.0                                   # +2 tokens
    for _ in range(3):
        st.message(u, M.encode([M.C_LIST]))
    assert len(s.codes(M.S_CHANNELS)) == 2
    assert [m[1] for m in s.codes(M.S_ERROR)] == [429]


def test_slow_ops_and_channel_creation_cap():
    st = make_state(slow_rate=1.0, slow_burst=2.0, max_channels_per_user=2)
    u, s = join_user(st)
    for n in ("one", "two", "three"):
        st.message(u, M.encode([M.C_SET_NAME, n]))
    assert u.name == "two" and s.codes(M.S_ERROR)[-1][1] == 429
    st.clock.t += 10
    st.message(u, M.encode([M.C_JOIN, "a"]))
    st.message(u, M.encode([M.C_JOIN, "b"]))
    st.clock.t += 10
    s.sent.clear()
    st.message(u, M.encode([M.C_JOIN, "c"]))
    assert s.codes(M.S_ERROR)[-1][1] == 403 and "c" not in st._chan_by_name
    st.message(u, M.encode([M.C_JOIN, "general"]))       # joining existing channels is fine
    st.clock.t += 10
    v, sv = join_user(st, "v")
    st.message(v, M.encode([M.C_JOIN, "c"]))             # the cap is per user
    assert "c" in st._chan_by_name


def test_sync_repeat_limits():
    st = make_state(sync_min_interval=5.0, sync_rate=0.01, sync_burst=2.0)
    u, s = join_user(st, sync=False)
    done = lambda: len(s.codes(M.S_SYNC_DONE))       # noqa: E731
    st.message(u, M.encode([M.C_SYNC, 0, 0]))
    st.message(u, M.encode([M.C_SYNC, 0, 0]))            # identical repeat: ignored
    assert done() == 1 and not s.codes(M.S_ERROR)
    st.message(u, M.encode([M.C_SYNC, st.epoch, 0]))     # differs: served (bucket)
    st.message(u, M.encode([M.C_SYNC, st.epoch, 1]))
    assert done() == 3
    st.message(u, M.encode([M.C_SYNC, st.epoch, 2]))     # bucket empty
    assert done() == 3 and s.codes(M.S_ERROR)[-1][1] == 429
    # a new session's first sync is always served
    s2 = FakeSrvSession(u.pubkey)
    st.handshake(u.pubkey, hello())
    st.connected(s2, hello())
    st.message(u, M.encode([M.C_SYNC, st.epoch, 2]))
    assert len(s2.codes(M.S_SYNC_DONE)) == 1


def test_error_output_capped_per_session():
    st = make_state(error_rate=0.001, error_burst=3.0)
    u, s = join_user(st)
    for _ in range(10):
        st.message(u, M.encode([M.C_HANGUP, 999]))
    assert len(s.codes(M.S_ERROR)) == 3
    s2 = FakeSrvSession(u.pubkey)                        # new session: fresh error budget
    st.handshake(u.pubkey, hello())
    st.connected(s2, hello())
    st.message(u, M.encode([M.C_HANGUP, 999]))
    assert len(s2.codes(M.S_ERROR)) == 1


def test_down_bps_floor():
    st = make_state(profile=FAST.replace(rate_bps=0))
    u, s = join_user(st, down=50)
    assert u.down_bps == 300 and s.rate == 300
    st.message(u, M.encode([M.C_RATE, 0]))
    assert u.down_bps == 0 and s.rate == 0               # 0 = no client limit
    st.message(u, M.encode([M.C_RATE, 100]))
    assert s.rate == 300
    st.message(u, M.encode([M.C_RATE, 2400]))
    assert s.rate == 2400


def test_bidi_controls_stripped_emoji_kept():
    from lbc.server.relay import sanitize_text
    bidi = "\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069\u200e\u200f\u061c"
    tech = "\U0001F469\u200d\U0001F4BB"                   # woman technologist (ZWJ)
    family = "\U0001F468\u200d\U0001F469\u200d\U0001F467"
    heart = "\u2764\ufe0f"                                # variation selector
    flag = "\U0001F3F4\U000E0067\U000E0062\U000E0073\U000E0063\U000E0074\U000E007F"  # tag seq
    assert sanitize_text(f"a{bidi}b {tech}{family}{heart}{flag}\n") == f"ab {tech}{family}{heart}{flag}\n"
    assert sanitize_name(f"ev\u202eil{tech} {flag}") == f"evil{tech} {flag}"
    assert sanitize_name(bidi) == ""
    st = make_state()
    u, s = join_user(st, "x\u2067gnp.exe")
    assert u.name == "xgnp.exe"
    gen = st._chan_by_name["general"]
    st.message(u, M.encode([M.C_SEND, 1, M.TARGET_CHANNEL, gen, f"pay \u202e{tech}"]))
    ev = s.codes(M.S_EVENT)[-1]
    assert ev[7] == f"pay {tech}"
    st.message(u, M.encode([M.C_SEND, 2, M.TARGET_CHANNEL, gen, "\u202e\u2066"]))
    assert s.codes(M.S_ERROR)[-1][1] == 400              # nothing left: empty message


def test_discovery_collector_caps_and_cleans():
    from lbc.server.discovery import MAX_BEACON, _Collector
    col = _Collector(limit=64)
    pubs = [identity.public_key(identity.generate_private_key()) for _ in range(70)]
    for i, pub in enumerate(pubs):
        col.datagram_received(wire.encode_beacon(1, 47800, pub, f"r{i}", True), ("10.0.0.5", 47801))
        col.datagram_received(wire.encode_beacon(1, 47800, pub, f"r{i}", True), ("10.0.0.5", 47801))
    assert len(col.found) == 64
    col2 = _Collector()
    big = wire.encode_beacon(1, 47800, pubs[0], "n", True) + b"\x00" * MAX_BEACON
    col2.datagram_received(big, ("10.0.0.6", 47801))
    assert not col2.found
    col2.datagram_received(wire.encode_beacon(1, 47800, pubs[0], "lan\u202erelay\x07", False),
                           ("10.0.0.6", 47801))
    assert [e["name"] for e in col2.found.values()] == ["lanrelay"]


# ---------------------------------------------------------------------------------------
def _parse(argv):
    import argparse
    from lbc.server import cli
    parser = argparse.ArgumentParser(prog="lbc")
    cli.register(parser.add_subparsers(dest="command", required=True))
    return parser.parse_args(argv)


def test_cli_keygen_invite_config(tmp_path, monkeypatch, capsys):
    import base64
    from lbc.server import cli
    key, psk, allow = tmp_path / "s.key", tmp_path / "s.psk", tmp_path / "allow"
    assert cli.cmd_keygen(_parse(["keygen", "-o", str(key)])) == 0
    assert cli.cmd_keygen(_parse(["keygen", "--psk", "-o", str(psk)])) == 0
    assert cli.cmd_keygen(_parse(["keygen", "-o", str(key)])) == 2          # no overwrite
    priv = identity.load_key(key)
    out = capsys.readouterr().out
    assert identity.fingerprint(identity.public_key(priv)) in out
    assert cli.cmd_invite(_parse(["invite", "--key", str(key), "--psk", str(psk),
                                  "--host", "h.example", "--port", "4000", "--name", "x"])) == 0
    inv = identity.decode_invite(capsys.readouterr().out.strip())
    assert (inv.host, inv.port, inv.name, inv.server_pubkey, inv.psk) == \
        ("h.example", 4000, "x", identity.public_key(priv), identity.load_key(psk))

    client_pub = identity.public_key(identity.generate_private_key())
    allow.write_text("# comment\n\n" + base64.b64encode(client_pub).decode() + "  # alice\n")
    cfg, generated = cli.build_config(_parse(
        ["server", "--key", str(key), "--psk", str(psk), "--allow", str(allow),
         "--channels", "general, ops", "--profile", "satcom", "--history", "50"]))
    assert not generated and cfg.static_priv == priv and cfg.allow_keys == {client_pub}
    assert cfg.default_channels == ("general", "ops") and cfg.profile.name == "satcom"
    assert cfg.sync_limit == PROFILES["satcom"].sync_limit and cfg.history_limit == 50

    monkeypatch.setenv(cli.ENV_KEY, key.read_text().strip())
    monkeypatch.delenv(cli.ENV_PSK, raising=False)
    cfg, generated = cli.build_config(_parse(["server", "--open"]))
    assert not generated and cfg.static_priv == priv and cfg.psk == identity.OPEN_PSK
    monkeypatch.setenv(cli.ENV_PSK, "not base64!")
    with pytest.raises(ValueError):
        cli.build_config(_parse(["server"]))
    monkeypatch.delenv(cli.ENV_KEY)
    monkeypatch.delenv(cli.ENV_PSK)
    cfg, generated = cli.build_config(_parse(["server"]))
    assert generated and len(cfg.psk) == 32 and cfg.psk != identity.OPEN_PSK
    assert "WILL CHANGE" in capsys.readouterr().err


def test_worst_case_user_list_fits_client_decoder():
    """max_users users with maximal names must still produce a decodable S_USERS."""
    n = RelayConfig(static_priv=bytes(32), psk=PSK).max_users
    name = "\U0001F600" * 32                        # 32 four-byte characters
    rows = [[uid, name, "ab12cd34", True] for uid in range(1, n + 1)]
    data = M.encode([M.S_USERS, rows])
    assert M.decode(data)[1] == rows
