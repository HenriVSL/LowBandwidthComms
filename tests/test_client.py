"""ClientNode tests.

Layer 1: the state model driven by decoded server messages and a fake session.
Layer 2: end to end with the real relay over the netsim (two nodes + Relay).
"""
import asyncio
import json
import struct
import sys
import time

import pytest

from lbc import identity
from lbc import messages as M
from lbc.client import node as node_mod
from lbc.client.node import ClientConfig, ClientNode, group_fp, validate_settings
from lbc.client.voice import FLAG_END, parse_voice
from lbc.codec2 import MODE_INFO
from lbc.netsim import SimNetwork
from lbc.transport import PROFILES


class FakeCodec:
    """encode(frame) keeps the first sample; decode -> that sample repeated (as test_voice)."""

    def __init__(self, mode):
        frame_ms, bpf = MODE_INFO[mode]
        self.samples_per_frame = frame_ms * 8
        self.bytes_per_frame = bpf

    def encode(self, pcm):
        return pcm[:2] + bytes(self.bytes_per_frame - 2)

    def decode(self, bits):
        return bits[:2] * self.samples_per_frame

    def close(self):
        pass


def pcm20(v=1000):
    return struct.pack("<h", v) * 160


async def wait_until(cond, timeout=10.0, step=0.01):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if cond():
            return True
        await asyncio.sleep(step)
    return cond()


class FakeSession:
    def __init__(self):
        self.sent = []          # decoded messages
        self.bulk = []
        self.dgrams = []
        self.rate = None
        self.closed = False
        self.close_reason = None
        self.on_close = self.on_message = self.on_datagram = None
        self.profile = PROFILES["lan"]
        self.peer_addr = ("10.0.0.1", 47800)

    def send(self, data, bulk=False):
        self.sent.append(M.decode(data))
        self.bulk.append(bulk)

    def send_datagram(self, data, max_age=0.5):
        self.dgrams.append((data, max_age))
        return True

    def set_rate(self, bps):
        self.rate = bps

    def close(self, reason=""):
        if not self.closed:
            self.closed = True
            self.close_reason = reason or "closed"
            if self.on_close:
                self.on_close(self.close_reason)

    def stats(self):
        return {"rtt_ms": 12.0, "rttvar_ms": 3.0, "loss": 0.0, "tx_bps": 100, "rx_bps": 200,
                "queue": 0, "mtu": 1200, "rate_bps": 0}

    def codes(self):
        return [m[0] for m in self.sent]


def make_node(tmp_path=None, **kw):
    cfg = ClientConfig(tmp_path / "client.json" if tmp_path else None)
    cfg.name = "me"
    n = ClientNode(identity.generate_private_key(), cfg, **kw)
    n._loop = asyncio.get_running_loop()
    n.target = identity.Invite("10.0.0.1", 47800, bytes(32), bytes(32), "test")
    events = []
    n.subscribe(events.append)
    return n, events


def attach(n, epoch=7, uid=1):
    """Run the real welcome/sync path against a FakeSession."""
    s = FakeSession()
    fut = asyncio.get_running_loop().create_future()
    n._on_connected(s, M.encode_welcome(epoch, uid, "relay"), fut)
    return s


def evs(events, name):
    return [e for e in events if e["ev"] == name]


def sync(n, epoch=7, last_eid=0, users=((1, "me"), (2, "alice"), (3, "bob")),
         channels=((1, "general", 3, True),)):
    n.handle_server_msg([M.S_USERS, [[u, name, "ab12cd34", True] for u, name in users]])
    n.handle_server_msg([M.S_CHANNELS, [list(c) for c in channels]])
    n.handle_server_msg([M.S_SYNC_DONE, epoch, last_eid])


def msg_ev(eid, frm, kind, tid, text, ts=1700000000):
    return [M.S_EVENT, eid, ts, M.EV_MSG, frm, kind, tid, text]


# ------------------------------------------------------------------------------- layer 1

async def test_connect_sends_full_sync_then_incremental():
    n, events = make_node()
    s = attach(n, epoch=7, uid=1)
    assert s.sent[0] == [M.C_SYNC, 0, 0]          # first contact: full sync
    assert n.conn_state == "connected" and n.uid == 1
    conn = evs(events, "conn")[-1]
    assert conn["conn"]["state"] == "connected" and conn["conn"]["server_name"] == "relay"
    assert conn["me"] == {"uid": 1, "name": "me", "fp": n.fp}
    sync(n, last_eid=0)
    n.handle_server_msg(msg_ev(5, 2, M.TARGET_CHANNEL, 1, "hi"))
    assert n.last_eid == 5
    s.close("timeout")
    n._on_session_lost()
    s2 = attach(n, epoch=7, uid=1)
    assert s2.sent[0] == [M.C_SYNC, 7, 5]
    assert not evs(events, "history_reset")


async def test_state_model_users_channels_conversations():
    n, events = make_node()
    attach(n)
    sync(n)
    assert evs(events, "users")[-1]["users"][1] == {"uid": 2, "name": "alice", "fp": "ab12-cd34",
                                                     "online": True}
    assert evs(events, "channels")[-1]["channels"] == [
        {"cid": 1, "name": "general", "members": 3, "joined": True}]
    n.handle_server_msg(msg_ev(1, 2, M.TARGET_CHANNEL, 1, "chan"))
    n.handle_server_msg(msg_ev(2, 2, M.TARGET_DM, 1, "dm from alice"))
    n.handle_server_msg(msg_ev(3, 1, M.TARGET_DM, 3, "dm to bob"))
    n.handle_server_msg(msg_ev(2, 2, M.TARGET_DM, 1, "dm from alice"))   # duplicate
    msgs = [e["msg"] for e in evs(events, "message")]
    assert [m["conv"] for m in msgs] == ["c:1", "u:2", "u:3"]
    assert msgs[0] == {"eid": 1, "ts": 1700000000, "from": 2, "conv": "c:1", "text": "chan",
                       "pending": False, "cmid": None}
    snap = n.snapshot()
    assert set(snap["conversations"]) == {"c:1", "u:2", "u:3"}
    json.dumps(snap)                                  # JSON-serialisable
    for k in ("conn", "me", "users", "channels", "conversations", "call", "floors", "settings",
              "link", "voice_available", "discovered"):
        assert k in snap
    # S_USER update and membership events
    n.handle_server_msg([M.S_USER, 4, "carol", "deadbeef", False])
    assert n.users[4]["online"] is False
    n.handle_server_msg([M.S_EVENT, 4, 0, M.EV_JOINED, 4, 1])
    assert n.channels[1]["members"] == 4
    n.handle_server_msg([M.S_EVENT, 5, 0, M.EV_LEFT, 1, 1])
    assert n.channels[1]["joined"] is False and n.channels[1]["members"] == 3


async def test_conversation_cap_and_out_of_order_insert(monkeypatch):
    monkeypatch.setattr(node_mod, "CONV_CAP", 5)
    n, events = make_node()
    attach(n)
    sync(n)
    for eid in (10, 11, 12, 14, 15, 13, 16):
        n.handle_server_msg(msg_ev(eid, 2, M.TARGET_CHANNEL, 1, f"m{eid}"))
    assert [m["eid"] for m in n.convs["c:1"]] == [12, 13, 14, 15, 16]


async def test_send_pending_then_ack_and_own_event_dedup():
    n, events = make_node()
    s = attach(n)
    sync(n)
    n.send_text("c:1", "hello")
    pend = evs(events, "message")[-1]["msg"]
    assert pend["pending"] is True and pend["eid"] is None and pend["from"] == 1
    cmid = pend["cmid"]
    assert s.sent[-1] == [M.C_SEND, cmid, M.TARGET_CHANNEL, 1, "hello"]
    assert n.snapshot()["conversations"]["c:1"][0]["pending"] is True
    n.handle_server_msg([M.S_SEND_ACK, cmid, 9, 1700000001])
    assert evs(events, "message_ack")[-1] == {"ev": "message_ack", "cmid": cmid, "eid": 9,
                                              "ts": 1700000001}
    before = len(evs(events, "message"))
    n.handle_server_msg(msg_ev(9, 1, M.TARGET_CHANNEL, 1, "hello"))   # server echo of own msg
    assert len(evs(events, "message")) == before
    conv = n.snapshot()["conversations"]["c:1"]
    assert len(conv) == 1 and conv[0]["eid"] == 9 and conv[0]["pending"] is False
    assert n.last_eid == 9
    # DM goes out with target_kind 1
    n.send_text("u:2", "psst")
    assert s.sent[-1][2:] == [M.TARGET_DM, 2, "psst"]


async def test_send_validation():
    n, events = make_node()
    n.send_text("c:1", "x")                      # never connected: no uid
    assert evs(events, "error")[-1]["text"] == "not connected"
    attach(n)
    sync(n)
    for conv, text in (("c:1", ""), ("c:1", "x" * 2001), ("q:1", "x"), ("u:1", "self")):
        events.clear()
        n.send_text(conv, text)
        assert evs(events, "error") and not evs(events, "message")


async def test_last_eid_waits_for_sync_done_and_presync_membership():
    n, events = make_node()
    attach(n)
    n.handle_server_msg([M.S_CHANNELS, [[1, "general", 2, True]]])
    n.handle_server_msg(msg_ev(50, 2, M.TARGET_CHANNEL, 1, "live, overtook the bulk sync"))
    assert n.last_eid == 0
    n.handle_server_msg([M.S_EVENT, 10, 0, M.EV_JOINED, 3, 1])   # historical (bulk)
    n.handle_server_msg([M.S_EVENT, 51, 0, M.EV_JOINED, 4, 1])   # live, after S_CHANNELS
    n.handle_server_msg([M.S_SYNC_DONE, 7, 49])
    assert n.last_eid == 50
    assert n.channels[1]["members"] == 3


async def test_offline_queue_resent_after_sync_and_lost_ack_matched():
    n, events = make_node()
    s = attach(n)
    sync(n)
    n.send_text("c:1", "sent but ack lost")
    first = s.sent[-1]
    s.close("timeout")
    n._on_session_lost()
    n.send_text("c:1", "queued offline")
    assert len(n.pending) == 2
    s2 = attach(n)
    assert all(m[0] != M.C_SEND for m in s2.sent)         # nothing resent before sync done
    n.handle_server_msg([M.S_USERS, [[1, "me", "ab12cd34", True]]])
    n.handle_server_msg(msg_ev(3, 1, M.TARGET_CHANNEL, 1, "sent but ack lost"))  # bulk sync
    n.handle_server_msg([M.S_SYNC_DONE, 7, 3])
    resent = [m for m in s2.sent if m[0] == M.C_SEND]
    assert [m[4] for m in resent] == ["queued offline"]
    acks = evs(events, "message_ack")
    assert acks[-1]["cmid"] == first[1] and acks[-1]["eid"] == 3
    assert len(n.pending) == 1


async def test_new_epoch_resets_history():
    n, events = make_node()
    s = attach(n, epoch=7)
    sync(n)
    n.handle_server_msg(msg_ev(5, 2, M.TARGET_CHANNEL, 1, "old"))
    s.close("timeout")
    n._on_session_lost()
    n.send_text("c:1", "will be dropped")
    s2 = attach(n, epoch=8)
    assert evs(events, "history_reset")
    assert s2.sent[0] == [M.C_SYNC, 0, 0]
    assert n.convs == {} and n.pending == {} and n.users == {} and n.last_eid == 0
    assert "discarded" in evs(events, "error")[-1]["text"]


async def test_settings_profile_rate_name_and_persistence(tmp_path):
    n, events = make_node(tmp_path)
    s = attach(n)
    sync(n)
    restarted = []
    n.reconnect_now = lambda: restarted.append(1)
    await n.handle_op({"op": "settings", "settings": {"rate_bps": 8000}})
    assert s.sent[-1] == [M.C_RATE, 8000] and s.rate == 8000 and not restarted
    assert evs(events, "settings")[-1]["settings"]["rate_bps"] == 8000
    await n.handle_op({"op": "settings", "settings": {"name": "fieldop"}})
    assert s.sent[-1] == [M.C_SET_NAME, "fieldop"]
    assert evs(events, "conn")[-1]["me"]["name"] == "fieldop"
    assert n.users[1]["name"] == "fieldop"
    await n.handle_op({"op": "set_name", "name": "op2"})
    assert n.config.name == "op2"
    # profile switch: overrides reset, profile values apply, reconnect requested
    await n.handle_op({"op": "settings", "settings": {"profile": "satcom", "vox": True}})
    st = evs(events, "settings")[-1]["settings"]
    assert st["profile"] == "satcom" and st["rate_bps"] == 16000 and st["mtu"] == 576
    assert st["voice_mode"] == "1600" and st["voice_bundle_ms"] == 160 and st["vox"] is True
    assert restarted == [1]
    await n.handle_op({"op": "settings", "settings": {"mtu": 400, "voice_mode": "700c"}})
    assert restarted == [1, 1]
    assert n.config.link_profile().mtu == 400 and n.config.link_profile().rto_min == 1.0
    # invalid values are reported, valid ones kept
    events.clear()
    await n.handle_op({"op": "settings", "settings": {"mtu": "big", "redundancy": True}})
    assert evs(events, "error") and n.config.redundancy is True
    # persisted
    saved = json.loads((tmp_path / "client.json").read_text())
    assert saved["name"] == "op2" and saved["profile"] == "satcom"
    assert saved["overrides"] == {"mtu": 400, "voice_mode": "700C"}
    assert saved["voice"] == {"vox": True, "redundancy": True}
    cfg2 = ClientConfig.load(tmp_path / "client.json")
    assert cfg2.settings() == n.config.settings()
    if sys.platform != "win32":                 # no POSIX file modes on Windows
        assert (tmp_path / "client.json").stat().st_mode & 0o777 == 0o600


@pytest.mark.skipif(sys.platform == "win32",
                    reason="POSIX file modes / umask; on Windows the profile ACLs apply")
def test_config_saved_0600_despite_stale_tmp(tmp_path):
    import os
    path = tmp_path / "client.json"
    stale = tmp_path / "client.json.tmp"
    stale.write_text("old")
    os.chmod(stale, 0o644)
    path.write_text("{}")
    os.chmod(path, 0o644)
    cfg = ClientConfig(path)
    cfg.invite = "lbc1:secret"
    old = os.umask(0o000)                       # even with a permissive umask
    try:
        cfg.save()
    finally:
        os.umask(old)
    assert path.stat().st_mode & 0o777 == 0o600
    assert json.loads(path.read_text())["invite"] == "lbc1:secret"
    assert sorted(p.name for p in tmp_path.iterdir()) == ["client.json", "client.json.tmp"]
    assert stale.read_text() == "old"           # the stale temp file was not reused


async def test_pending_flush_is_paced():
    n, events = make_node()
    n.send_rate, n.send_burst = 50.0, 3.0
    n._send_tokens = 3.0
    s = attach(n)
    s.close("timeout")
    n._on_session_lost()
    s = attach(n)
    for i in range(8):
        n.send_text("c:1", f"m{i}")
    sync(n)
    sent = lambda: [m[4] for m in s.sent if m[0] == M.C_SEND]   # noqa: E731
    assert sent() == ["m0", "m1", "m2"]          # burst, the rest waits for tokens
    assert await wait_until(lambda: len(sent()) == 8, timeout=2.0)
    assert sent() == [f"m{i}" for i in range(8)]  # order kept
    n.send_text("c:1", "live")
    assert await wait_until(lambda: sent()[-1:] == ["live"], timeout=2.0)
    assert len(sent()) == 9


def test_validate_settings_and_group_fp():
    ok, errs = validate_settings({"profile": "x", "rate_bps": True, "mtu": 50, "vox": 1,
                                  "voice_mode": 1600, "foo": 1})
    assert ok == {"voice_mode": "1600"} and len(errs) == 5
    assert group_fp("ab12cd34ef567890") == "ab12-cd34-ef56-7890"
    assert group_fp("ab12cd34") == "ab12-cd34"


async def test_malformed_ops_and_server_messages_do_not_crash():
    n, events = make_node()
    for op in ({}, {"op": 5}, {"op": "nope"}, {"op": "leave", "cid": "x"}, {"op": "join", "channel": "BAD!"},
               {"op": "settings", "settings": "x"}, {"op": "ptt", "cid": None}, {"op": "connect", "invite": "x"}):
        await n.handle_op(op)
    assert len(evs(events, "error")) >= 6
    assert evs(events, "conn")[-1]["conn"]["error"].startswith("invalid invite")
    attach(n)
    for m in ([M.S_USERS, "x"], [M.S_EVENT, 1], [M.S_CALL], [M.S_FLOOR, "a"], [M.S_ERROR], [999]):
        n.handle_server_msg(m)
    n._on_message(b"\x00garbage", n._session_gen)


async def test_voice_unavailable_degrades():
    n, events = make_node(voice_available=False)
    attach(n)
    sync(n)
    await n.handle_op({"op": "call", "uid": 2, "mode": "1600"})
    await n.handle_op({"op": "ptt", "cid": 1, "down": True})
    errs = [e["text"] for e in evs(events, "error")]
    assert len(errs) == 2 and all("voice unavailable" in t for t in errs)
    assert n.snapshot()["voice_available"] is False
    n.handle_server_msg([M.S_CALL, 1, M.CALL_ACTIVE, 2, "1600", 10, 11, ""])
    n.push_pcm(pcm20())
    n._on_datagram(b"\x0b\x00\x00\x00\x00" + bytes(8))
    assert not n.transmitting


async def test_call_flow_voice_tx_and_end_flush():
    n, events = make_node(codec_factory=FakeCodec)
    s = attach(n)
    sync(n)
    await n.handle_op({"op": "call", "uid": 2, "mode": "1600"})
    assert s.sent[-1] == [M.C_CALL, 2, "1600"]
    n.handle_server_msg([M.S_CALL, 4, M.CALL_OUTGOING, 2, "1600", 20, 21, ""])
    assert evs(events, "call")[-1] == {"ev": "call", "reason": None, "call": {
        "call_id": 4, "peer": 2, "state": "outgoing", "mode": "1600"}}
    n.push_pcm(pcm20())
    assert not s.dgrams                       # not transmitting while ringing
    n.handle_server_msg([M.S_CALL, 4, M.CALL_ACTIVE, 2, "1600", 20, 21, ""])
    assert n.transmitting
    for _ in range(8):                         # 160 ms = one 1600/160 ms bundle (settings default 60 ms -> 2 frames)
        n.push_pcm(pcm20())
    assert s.dgrams
    sid, vseq, mode, flags, payload = parse_voice(s.dgrams[0][0])
    assert sid == 20 and mode == 2 and not flags & FLAG_END
    sent = len(s.dgrams)
    await n.handle_op({"op": "hangup"})
    assert s.sent[-1] == [M.C_HANGUP, 4]
    n.handle_server_msg([M.S_CALL, 4, M.CALL_ENDED, 2, "1600", 20, 21, "hangup"])
    assert evs(events, "call")[-1] == {"ev": "call", "call": None, "reason": "hangup"}
    assert not n.transmitting
    assert len(s.dgrams) > sent and parse_voice(s.dgrams[-1][0])[3] & FLAG_END


async def test_incoming_call_answer():
    n, events = make_node(codec_factory=FakeCodec)
    s = attach(n)
    sync(n)
    n.handle_server_msg([M.S_CALL, 9, M.CALL_INCOMING, 3, "700C", 5, 6, ""])
    assert evs(events, "call")[-1]["call"]["state"] == "incoming"
    await n.handle_op({"op": "answer", "call_id": 9, "accept": True})
    assert s.sent[-1] == [M.C_ANSWER, 9, True]
    await n.handle_op({"op": "answer", "call_id": 99, "accept": True})
    assert evs(events, "error")[-1]["text"] == "no such call"


async def test_ptt_floor_uses_voice_mode_setting_and_flushes_on_release():
    n, events = make_node(codec_factory=FakeCodec)
    s = attach(n)
    sync(n)
    n.config.set_override("voice_mode", "1200")
    await n.handle_op({"op": "ptt", "cid": 1, "down": True})
    assert s.sent[-1] == [M.C_PTT, 1, True]
    n.handle_server_msg([M.S_FLOOR, 1, 1, 33])
    assert evs(events, "floor")[-1] == {"ev": "floor", "cid": 1, "holder": 1}
    assert n.snapshot()["floors"] == {"1": 1}
    for _ in range(4):
        n.push_pcm(pcm20())
    await n.handle_op({"op": "ptt", "cid": 1, "down": False})
    assert s.sent[-1] == [M.C_PTT, 1, False]
    assert not n.transmitting
    last = parse_voice(s.dgrams[-1][0])
    assert last[0] == 33 and last[2] == 5 and last[3] & FLAG_END
    n.handle_server_msg([M.S_FLOOR, 1, None, None])
    assert evs(events, "floor")[-1] == {"ev": "floor", "cid": 1, "holder": None}
    # someone else's floor: no TX; busy error is a plain error event
    n.handle_server_msg([M.S_FLOOR, 1, 2, 34])
    n.push_pcm(pcm20())
    assert not n.transmitting
    n.handle_server_msg([M.S_ERROR, 409, "floor in #general is busy"])
    assert "busy" in evs(events, "error")[-1]["text"]


async def test_session_loss_clears_call_and_floors():
    n, events = make_node(codec_factory=FakeCodec)
    s = attach(n)
    sync(n)
    n.handle_server_msg([M.S_CALL, 4, M.CALL_ACTIVE, 2, "1600", 20, 21, ""])
    n.handle_server_msg([M.S_FLOOR, 1, 3, 40])
    s.close("timeout")
    n._on_session_lost()
    assert evs(events, "call")[-1]["call"] is None
    assert evs(events, "floor")[-1] == {"ev": "floor", "cid": 1, "holder": None}
    assert not n.transmitting


async def test_playout_broadcasts_only_while_streams_active():
    n, events = make_node(codec_factory=FakeCodec)
    attach(n)
    sync(n)
    from lbc.client.voice import VoiceTx
    tx = VoiceTx(50, "3200", 40, codec_factory=FakeCodec)
    bodies = []
    for _ in range(10):
        bodies += tx.push_pcm(pcm20(1234))
    bodies += tx.flush()
    chunks = []
    n.subscribe_audio(chunks.append)
    for b in bodies:
        n._on_datagram(b)
    assert await wait_until(lambda: any(struct.unpack_from("<h", c)[0] == 1234 for c in chunks), 3)
    assert all(len(c) == 320 for c in chunks)
    n._rx.idle_timeout = 0.1
    assert await wait_until(lambda: n._play_task.done(), 3)
    count = len(chunks)
    await asyncio.sleep(0.1)
    assert len(chunks) == count


async def test_link_stats_events():
    n, events = make_node()
    n.link_interval = 0.02
    attach(n)
    task = asyncio.ensure_future(n._link_loop())
    try:
        assert await wait_until(lambda: evs(events, "link"), 2)
    finally:
        task.cancel()
    st = evs(events, "link")[-1]["stats"]
    assert set(st) == {"rtt_ms", "rttvar_ms", "loss", "tx_bps", "rx_bps", "queue", "mtu",
                       "rate_bps", "profile"}


async def test_discovery_and_connect_discovered():
    pub = identity.public_key(identity.generate_private_key())

    async def fake_discover(timeout=2.0):
        return [{"name": "lan", "host": "10.0.0.9", "port": 47800, "open": True, "pubkey": pub,
                 "fp": "aaaa-bbbb"},
                {"name": "closed", "host": "10.0.0.8", "port": 47800, "open": False,
                 "pubkey": pub, "fp": "cccc-dddd"}]

    n, events = make_node(discover_fn=fake_discover)
    connected = []
    n.connect = lambda target, persist=True: connected.append(target)
    await n.discover()
    d = evs(events, "discovered")[-1]["servers"]
    assert d[0] == {"name": "lan", "host": "10.0.0.9", "port": 47800, "open": True, "fp": "aaaa-bbbb"}
    json.dumps(n.snapshot())
    await n.handle_op({"op": "connect_discovered", "host": "10.0.0.8", "port": 47800})
    assert not connected and evs(events, "error")
    await n.handle_op({"op": "connect_discovered", "host": "10.0.0.9", "port": 47800})
    assert connected[0].psk == identity.OPEN_PSK and connected[0].server_pubkey == pub


async def test_unreachable_server_reports_error_and_backs_off():
    net = SimNetwork()
    cfg = ClientConfig(None)
    n = ClientNode(identity.generate_private_key(), cfg, netsim_port=net.port(("10.0.0.2", 4000)),
                   connect_timeout=0.3)
    n.backoff_min = 0.05
    events = []
    n.subscribe(events.append)
    await n.start()
    try:
        n.connect(identity.Invite("10.0.0.1", 47800, identity.public_key(identity.generate_private_key()),
                                  bytes(32), "nowhere"), persist=False)
        assert await wait_until(lambda: sum(1 for e in evs(events, "conn")
                                            if e["conn"]["error"] == node_mod.ERR_NO_RESPONSE) >= 2, 5)
        assert n.conn_state == "connecting"
        n.disconnect()
        assert evs(events, "conn")[-1]["conn"] == {"state": "disconnected", "server": "10.0.0.1:47800",
                                                   "server_name": "nowhere", "error": None}
    finally:
        await n.stop()


# ------------------------------------------------------------------------------- layer 2

SRV = ("10.0.0.1", 47800)
FAST = PROFILES["lan"].replace(rto_min=0.05, rto_initial=0.2, ack_delay=0.01)


class Env:
    """A relay plus client nodes on one SimNetwork."""

    def __init__(self, tmp_path, latency=0.01):
        self.tmp_path = tmp_path
        self.net = SimNetwork(latency=latency, seed=1)
        self.srv_priv = identity.generate_private_key()
        self.relay = None
        self.nodes = []
        self.events = {}

    async def start_relay(self):
        relay_mod = pytest.importorskip("lbc.server.relay")
        self.relay = relay_mod.Relay(relay_mod.RelayConfig(
            static_priv=self.srv_priv, psk=b"\x42" * 32, name="simrelay", profile=FAST,
            netsim_port=self.net.port(SRV)))
        await self.relay.start()
        self.invite = identity.decode_invite(self.relay.invite(host=SRV[0]))
        return self.relay

    async def node(self, name, idx, profile=FAST, **kw):
        cfg = ClientConfig(self.tmp_path / f"{name}.json")
        cfg.name = name
        n = ClientNode(identity.generate_private_key(), cfg,
                       netsim_port=self.net.port((f"10.0.1.{idx}", 40000)),
                       codec_factory=FakeCodec, connect_timeout=2.0, **kw)
        n.config.link_profile = lambda: profile
        n.backoff_min = 0.05
        ev = []
        n.subscribe(ev.append)
        self.events[name] = ev
        await n.start()
        n.connect(self.invite, persist=False)
        self.nodes.append(n)
        return n, ev

    async def close(self):
        for n in self.nodes:
            await n.stop()
        if self.relay:
            await self.relay.stop()


@pytest.fixture
async def env(tmp_path):
    e = Env(tmp_path)
    yield e
    await e.close()


def synced(n):
    return n.connected and n.synced


async def two_nodes(env, **kw):
    await env.start_relay()
    a, ea = await env.node("alice", 2, **kw)
    b, eb = await env.node("bob", 3, **kw)
    assert await wait_until(lambda: synced(a) and synced(b) and len(a.users) == 2
                            and len(b.users) == 2 and all(u["online"] for u in a.users.values()))
    return a, ea, b, eb


async def test_e2e_connect_autojoin_channel_chat_and_dm(env):
    a, ea, b, eb = await two_nodes(env)
    gen = next(c for c in a.channels.values() if c["name"] == "general")
    assert gen["joined"] and a.server_name == "simrelay"
    assert await wait_until(lambda: b.channels.get(gen["cid"], {}).get("members") == 2)
    cid = gen["cid"]
    await a.handle_op({"op": "send", "conv": f"c:{cid}", "text": "hello channel"})
    assert await wait_until(lambda: evs(ea, "message_ack") and any(
        e["msg"]["text"] == "hello channel" for e in evs(eb, "message")))
    m = next(e["msg"] for e in evs(eb, "message") if e["msg"]["text"] == "hello channel")
    assert m["from"] == a.uid and m["conv"] == f"c:{cid}" and m["pending"] is False
    assert [x["text"] for x in a.snapshot()["conversations"][f"c:{cid}"]] == ["hello channel"]
    assert not a.pending
    # DM: conv is always the other party
    await b.handle_op({"op": "send", "conv": f"u:{a.uid}", "text": "psst"})
    assert await wait_until(lambda: f"u:{b.uid}" in a.convs and f"u:{a.uid}" in b.convs and not b.pending)
    assert a.convs[f"u:{b.uid}"][0]["text"] == "psst"
    # join / create a channel; both join events and the channel list update
    await b.handle_op({"op": "join", "channel": "ops"})
    assert await wait_until(lambda: any(c["name"] == "ops" and c["joined"] for c in b.channels.values()))
    await a.handle_op({"op": "list_channels"})
    assert await wait_until(lambda: any(c["name"] == "ops" and not c["joined"] for c in a.channels.values()))
    await a.handle_op({"op": "settings", "settings": {"name": "alice2"}})
    assert await wait_until(lambda: b.users[a.uid]["name"] == "alice2")


async def test_e2e_reconnect_incremental_sync_and_offline_queue(env):
    lossy = FAST.replace(keepalive=0.2, session_timeout=1.0)
    a, ea, b, eb = await two_nodes(env, profile=lossy)
    cid = next(c["cid"] for c in a.channels.values() if c["name"] == "general")
    await a.handle_op({"op": "send", "conv": f"c:{cid}", "text": "before"})
    assert await wait_until(lambda: any(m["text"] == "before" for m in b.convs.get(f"c:{cid}", [])))
    eid_before = b.last_eid
    syncs = []
    # cut bob off entirely
    b_addr = ("10.0.1.3", 40000)
    env.net.drop_filter = lambda data, src, dst: b_addr in (src, dst)
    assert await wait_until(lambda: b.conn_state == "connecting", 5)
    # (the relay still thinks bob is online: its session timeout is long; the live event
    # below goes to the dead session and must come back through bob's incremental sync)
    await a.handle_op({"op": "send", "conv": f"c:{cid}", "text": "while bob was away"})
    await b.handle_op({"op": "send", "conv": f"c:{cid}", "text": "queued by bob"})
    assert b.pending and evs(eb, "message")[-1]["msg"]["pending"] is True
    orig_send = b._on_connected

    def spy(session, resp, closed):
        orig_send(session, resp, closed)
        syncs.append(b.last_eid)
    b._on_connected = spy
    env.net.drop_filter = None
    assert await wait_until(lambda: synced(b) and not b.pending, 10)
    assert syncs and syncs[0] >= eid_before > 0           # incremental: C_SYNC since last_eid
    texts = [m["text"] for m in b.convs[f"c:{cid}"]]
    assert texts == ["before", "while bob was away", "queued by bob"]
    assert await wait_until(lambda: [m["text"] for m in a.convs[f"c:{cid}"]] == texts)
    assert not evs(eb, "history_reset")
    assert any(e["conn"]["error"] and "connection lost" in e["conn"]["error"] for e in evs(eb, "conn"))


async def test_e2e_epoch_change_resets_history(env):
    a, ea, b, eb = await two_nodes(env)
    cid = next(c["cid"] for c in a.channels.values() if c["name"] == "general")
    await a.handle_op({"op": "send", "conv": f"c:{cid}", "text": "old epoch"})
    assert await wait_until(lambda: not a.pending)
    old_epoch = a.epoch
    await env.relay.stop()
    assert await wait_until(lambda: a.conn_state == "connecting", 5)
    await env.start_relay()                     # same key and address, new epoch
    assert await wait_until(lambda: synced(a) and synced(b), 10)
    assert a.epoch != old_epoch
    assert evs(ea, "history_reset") and evs(eb, "history_reset")
    assert all(not lst for lst in a.convs.values())
    assert any(c["name"] == "general" and c["joined"] for c in a.channels.values())


async def test_e2e_call_signalling_and_voice(env):
    a, ea, b, eb = await two_nodes(env)
    audio = []
    b.subscribe_audio(audio.append)
    await a.handle_op({"op": "call", "uid": b.uid, "mode": "3200"})
    assert await wait_until(lambda: b.call and b.call["state"] == "incoming")
    assert a.call["state"] == "outgoing"
    await b.handle_op({"op": "answer", "call_id": b.call["call_id"], "accept": True})
    assert await wait_until(lambda: a.call and a.call["state"] == "active" and b.call["state"] == "active")
    assert a.transmitting and b.transmitting
    for _ in range(25):
        a.push_pcm(pcm20(2222))
        await asyncio.sleep(0.02)
    assert await wait_until(lambda: any(struct.unpack_from("<h", c)[0] == 2222 for c in audio), 3)
    await b.handle_op({"op": "hangup"})
    assert await wait_until(lambda: a.call is None and b.call is None)
    assert evs(ea, "call")[-1] == {"ev": "call", "call": None, "reason": "hangup"}
    assert not a.transmitting


async def test_e2e_ptt_floor_voice(env):
    a, ea, b, eb = await two_nodes(env)
    cid = next(c["cid"] for c in a.channels.values() if c["name"] == "general")
    audio = []
    b.subscribe_audio(audio.append)
    await a.handle_op({"op": "ptt", "cid": cid, "down": True})
    assert await wait_until(lambda: a.floors.get(cid) == a.uid and b.floors.get(cid) == a.uid)
    assert a.transmitting
    await b.handle_op({"op": "ptt", "cid": cid, "down": True})
    assert await wait_until(lambda: any("busy" in e["text"] for e in evs(eb, "error")))
    for _ in range(25):
        a.push_pcm(pcm20(3333))
        await asyncio.sleep(0.02)
    await a.handle_op({"op": "ptt", "cid": cid, "down": False})
    assert await wait_until(lambda: any(struct.unpack_from("<h", c)[0] == 3333 for c in audio), 3)
    assert await wait_until(lambda: cid not in a.floors and cid not in b.floors)
    assert evs(eb, "floor")[-1] == {"ev": "floor", "cid": cid, "holder": None}
