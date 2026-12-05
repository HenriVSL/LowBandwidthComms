#!/usr/bin/env python3
"""Mock LBC client daemon for UI development (speaks the spec §8 WebSocket API).

Serves lbc/web/ and /ws with fake users/channels, echoes sends back with an ack after a
satcom-like delay, sends fake link stats, simulates incoming calls / channel PTT traffic and
loops microphone PCM back as playback audio. Nothing here is real or secure.

    .venv/bin/python tools/mock_daemon.py --port 8765 [--delay 1.5] [--start-disconnected]
"""
import argparse
import asyncio
import json
import math
import random
import re
import struct
import time
from pathlib import Path

from aiohttp import WSMsgType, web

WEB = Path(__file__).resolve().parent.parent / "lbc" / "web"
FILES = {"": "index.html", "index.html": "index.html", "app.js": "app.js",
         "style.css": "style.css", "audio-worklet.js": "audio-worklet.js"}
PROFILES = {
    "lan": dict(mtu=1200, rate_bps=0, voice_mode="3200", voice_bundle_ms=40),
    "broadband": dict(mtu=1200, rate_bps=0, voice_mode="3200", voice_bundle_ms=60),
    "satcom": dict(mtu=576, rate_bps=16000, voice_mode="1600", voice_bundle_ms=160),
    "narrow": dict(mtu=256, rate_bps=2400, voice_mode="1200", voice_bundle_ms=320),
}
BASE_RTT = {"lan": 2, "broadband": 40, "satcom": 750, "narrow": 1200}
CHATTER = ["copy that", "roger, standing by", "wind 12 kts from NW", "ETA 40 min",
           "link looks stable here", "say again?", "ack, will relay"]


class Mock:
    def __init__(self, a):
        self.a = a
        self.clients: set[web.WebSocketResponse] = set()
        self.me = {"uid": 1, "name": a.name, "fp": "3f9a-01c2-77de-b415"}
        self.users = {
            1: dict(uid=1, name=a.name, fp=self.me["fp"], online=True),
            2: dict(uid=2, name="alice", fp="a11c-e000-1234-5678", online=True),
            3: dict(uid=3, name="bob", fp="b0b0-9f8e-7d6c-5b4a", online=True),
            4: dict(uid=4, name="carol", fp="ca70-11aa-22bb-33cc", online=False),
            5: dict(uid=5, name="relay-ops", fp="0p50-dead-beef-0042", online=True),
        }
        self.channels = {
            1: dict(cid=1, name="general", members=5, joined=True),
            2: dict(cid=2, name="ops", members=3, joined=True),
            3: dict(cid=3, name="weather", members=2, joined=False),
        }
        self.eid = 0
        self.cmid = 0
        self.convs: dict[str, list] = {}
        now = time.time()
        for dt, frm, conv, text in [
            (7200, 2, "c:1", "morning all, relay is up"), (7100, 3, "c:1", "copy, reading you fine"),
            (3600, 1, "c:1", "testing from the field kit"), (3500, 5, "c:1", "<b>escaping test</b> & stuff"),
            (900, 2, "u:2", "ping me when you're on the satcom link"), (600, 5, "c:2", "next sked at 1400Z"),
        ]:
            self.add_msg(frm, conv, text, now - dt)
        self.call = None
        self.call_seq = 0
        self.floors: dict[int, int] = {}
        self.ptt_want: dict[int, bool] = {}
        self.settings = dict(profile=a.profile, **PROFILES[a.profile], vox=False, redundancy=False, name=a.name)
        self.conn = dict(state="disconnected" if a.start_disconnected else "connected",
                         server="relay.example:47800", server_name="Mock Relay", error=None)
        self.discovered = []

    # ---- helpers ----
    def add_msg(self, frm, conv, text, ts=None):
        self.eid += 1
        m = dict(eid=self.eid, ts=int(ts or time.time()), **{"from": frm}, conv=conv, text=text,
                 pending=False, cmid=None)
        self.convs.setdefault(conv, []).append(m)
        return m

    async def emit(self, obj):
        data = json.dumps(obj)
        for ws in list(self.clients):
            try:
                await ws.send_str(data)
            except Exception:
                self.clients.discard(ws)

    def connected(self):
        return self.conn["state"] == "connected"

    def call_obj(self):
        return None if not self.call else {k: self.call[k] for k in ("call_id", "peer", "state", "mode")}

    def snapshot(self):
        on = self.connected()
        return dict(ev="snapshot", conn=self.conn, me=self.me,
                    users=list(self.users.values()) if on else [],
                    channels=list(self.channels.values()) if on else [],
                    conversations=self.convs if on else {},
                    call=self.call_obj(), floors={str(c): u for c, u in self.floors.items()},
                    settings=self.settings, link=self.link_stats(), voice_available=not self.a.no_voice,
                    discovered=self.discovered)

    def link_stats(self):
        p = self.settings["profile"]
        rtt = BASE_RTT.get(p, 100) * random.uniform(0.9, 1.25)
        return dict(rtt_ms=round(rtt), rttvar_ms=round(rtt * 0.08), loss=round(random.uniform(0, 0.04), 3),
                    tx_bps=random.randint(80, 600), rx_bps=random.randint(200, 1500), queue=random.randint(0, 4),
                    mtu=self.settings["mtu"], rate_bps=self.settings["rate_bps"], profile=p)

    def transmitting(self):
        return (self.call and self.call["state"] == "active") or 1 in self.floors.values()

    async def set_call(self, call, reason=None):
        self.call = call
        await self.emit(dict(ev="call", call=self.call_obj(), reason=reason))

    async def set_floor(self, cid, uid):
        if uid is None:
            self.floors.pop(cid, None)
        else:
            self.floors[cid] = uid
        await self.emit(dict(ev="floor", cid=cid, holder=uid))

    async def go_connected(self):
        self.conn.update(state="connecting", error=None)
        await self.emit(dict(ev="conn", conn=self.conn, me=self.me))
        await asyncio.sleep(2.0)  # satcom handshake
        if self.conn["state"] != "connecting":
            return
        self.conn["state"] = "connected"
        await self.emit(dict(ev="conn", conn=self.conn, me=self.me))
        await self.emit(dict(ev="users", users=list(self.users.values())))
        await self.emit(dict(ev="channels", channels=list(self.channels.values())))
        for conv, msgs in self.convs.items():
            for m in msgs:
                await self.emit(dict(ev="message", msg=m))

    # ---- ops ----
    async def op(self, ws, m):
        op = m.get("op")
        if op == "send":
            text, conv = str(m.get("text", "")), m.get("conv", "")
            if not text or len(text) > 2000:
                return await self.emit(dict(ev="error", text="message empty or longer than 2000 chars"))
            if not re.fullmatch(r"[cu]:\d+", conv):
                return await self.emit(dict(ev="error", text=f"bad conv {conv!r}"))
            self.cmid += 1
            pm = dict(eid=None, ts=int(time.time()), **{"from": 1}, conv=conv, text=text, pending=True, cmid=self.cmid)
            await self.emit(dict(ev="message", msg=pm))
            asyncio.create_task(self.deliver(pm))
        elif op == "connect":
            inv = str(m.get("invite", ""))
            if not inv.startswith("lbc1:") or len(inv) < 12:
                self.conn.update(state="disconnected", error="invalid invite string")
                return await self.emit(dict(ev="conn", conn=self.conn, me=self.me))
            self.conn.update(server="invite-host:47800", server_name="Mock Relay (invite)")
            asyncio.create_task(self.go_connected())
        elif op == "connect_discovered":
            srv = next((s for s in self.discovered if s["host"] == m.get("host") and s["port"] == m.get("port")), None)
            if not srv or not srv["open"]:
                return await self.emit(dict(ev="error", text="server not discovered or not open"))
            self.conn.update(server=f"{srv['host']}:{srv['port']}", server_name=srv["name"])
            asyncio.create_task(self.go_connected())
        elif op == "disconnect":
            self.conn.update(state="disconnected", error=None)
            self.floors.clear()
            if self.call:
                await self.set_call(None, "disconnected")
            await self.emit(dict(ev="conn", conn=self.conn, me=self.me))
        elif op == "set_name":
            await self.rename(str(m.get("name", "")))
        elif op == "settings":
            s = m.get("settings") or {}
            if "profile" in s and s["profile"] in PROFILES:
                self.settings.update(PROFILES[s["profile"]])
            for k in ("profile", "rate_bps", "mtu", "voice_mode", "voice_bundle_ms", "vox", "redundancy"):
                if k in s:
                    self.settings[k] = s[k]
            if s.get("name"):
                await self.rename(str(s["name"]))
            await self.emit(dict(ev="settings", settings=self.settings))
        elif op == "join":
            name = str(m.get("channel", ""))
            if not re.fullmatch(r"[a-z0-9_-]{1,32}", name):
                return await self.emit(dict(ev="error", text="invalid channel name"))
            ch = next((c for c in self.channels.values() if c["name"] == name), None)
            if not ch:
                cid = max(self.channels) + 1
                ch = self.channels[cid] = dict(cid=cid, name=name, members=0, joined=False)
            if not ch["joined"]:
                ch.update(joined=True, members=ch["members"] + 1)
            await self.emit(dict(ev="channels", channels=list(self.channels.values())))
        elif op == "leave":
            ch = self.channels.get(m.get("cid"))
            if ch and ch["joined"]:
                ch.update(joined=False, members=max(0, ch["members"] - 1))
            await self.emit(dict(ev="channels", channels=list(self.channels.values())))
        elif op == "list_channels":
            await self.emit(dict(ev="channels", channels=list(self.channels.values())))
        elif op == "call":
            uid = m.get("uid")
            if self.a.no_voice:
                return await self.emit(dict(ev="error", text="voice unavailable (no libcodec2)"))
            if self.call:
                return await self.emit(dict(ev="error", text="already in a call"))
            if uid not in self.users or uid == 1:
                return await self.emit(dict(ev="error", text="unknown user"))
            self.call_seq += 1
            cid = self.call_seq
            await self.set_call(dict(call_id=cid, peer=uid, state="outgoing", mode=str(m.get("mode", "1600"))))
            asyncio.create_task(self.peer_answers(cid, self.users[uid]["online"]))
        elif op == "answer":
            if self.call and self.call["call_id"] == m.get("call_id") and self.call["state"] == "incoming":
                if m.get("accept"):
                    await self.set_call({**self.call, "state": "active"})
                else:
                    await self.set_call(None, "declined")
        elif op == "hangup":
            if self.call:
                await self.set_call(None, "hangup")
        elif op == "ptt":
            cid, down = m.get("cid"), bool(m.get("down"))
            holder = self.floors.get(cid)
            self.ptt_want[cid] = down
            if down:
                if self.a.no_voice:
                    return await self.emit(dict(ev="error", text="voice unavailable (no libcodec2)"))
                if holder not in (None, 1):
                    return await self.emit(dict(ev="error", text="409 floor busy"))
                await asyncio.sleep(self.a.delay / 2)  # floor grant takes an RTT
                if self.floors.get(cid) is None and self.ptt_want.get(cid):
                    await self.set_floor(cid, 1)
                    asyncio.create_task(self.floor_timeout(cid))
            elif holder == 1:
                await self.set_floor(cid, None)
        elif op == "discover":
            await asyncio.sleep(1.0)
            self.discovered = [
                dict(name="Field LAN relay (open)", host="192.168.1.20", port=47800, open=True, fp="77aa-1234-abcd-ef01"),
                dict(name="HQ relay", host="192.168.1.5", port=47800, open=False, fp="c0de-5eed-0000-1111"),
            ]
            await self.emit(dict(ev="discovered", servers=self.discovered))
        else:
            await self.emit(dict(ev="error", text=f"unknown op {op!r}"))

    async def rename(self, name):
        name = name.strip()[:64]
        if not name:
            return
        self.me["name"] = self.settings["name"] = self.users[1]["name"] = name
        await self.emit(dict(ev="conn", conn=self.conn, me=self.me))
        await self.emit(dict(ev="users", users=list(self.users.values())))

    async def deliver(self, pm):
        await asyncio.sleep(self.a.delay)
        if not self.connected():
            await asyncio.sleep(5)  # pretend it was queued until the link came back
        self.eid += 1
        pm.update(eid=self.eid, ts=int(time.time()), pending=False)
        self.convs.setdefault(pm["conv"], []).append(pm)
        await self.emit(dict(ev="message_ack", cmid=pm["cmid"], eid=pm["eid"], ts=pm["ts"]))
        kind, tid = pm["conv"].split(":")
        if kind == "u" and self.users.get(int(tid), {}).get("online"):
            await asyncio.sleep(self.a.delay + random.uniform(1, 3))
            await self.emit(dict(ev="message", msg=self.add_msg(int(tid), pm["conv"], f"echo: {pm['text'][:200]}")))
        elif kind == "c" and random.random() < 0.5:
            await asyncio.sleep(self.a.delay + random.uniform(1, 4))
            await self.emit(dict(ev="message", msg=self.add_msg(random.choice([2, 3, 5]), pm["conv"], random.choice(CHATTER))))

    async def peer_answers(self, call_id, online):
        await asyncio.sleep(2 if not online else 3 + self.a.delay)
        if not self.call or self.call["call_id"] != call_id or self.call["state"] != "outgoing":
            return
        if online:
            await self.set_call({**self.call, "state": "active"})
        else:
            await self.set_call(None, "peer offline")

    async def floor_timeout(self, cid):
        await asyncio.sleep(30)
        if self.floors.get(cid) == 1:
            await self.set_floor(cid, None)
            await self.emit(dict(ev="error", text="PTT max talk time (30 s) reached"))

    # ---- background simulation ----
    async def link_loop(self):
        while True:
            await asyncio.sleep(2)
            if self.connected():
                await self.emit(dict(ev="link", stats=self.link_stats()))

    async def incoming_call_loop(self):
        await asyncio.sleep(self.a.call_after)
        while True:
            while not self.connected() or self.call:
                await asyncio.sleep(1)
            if not self.a.no_voice:
                self.call_seq += 1
                cid = self.call_seq
                print("mock: simulating incoming call from bob")
                await self.set_call(dict(call_id=cid, peer=3, state="incoming", mode=self.settings["voice_mode"]))
                await asyncio.sleep(30)
                if self.call and self.call["call_id"] == cid and self.call["state"] == "incoming":
                    await self.set_call(None, "no answer")
            await asyncio.sleep(self.a.call_every)

    async def ptt_loop(self):
        """alice keys up in #general every ~45 s for 3 s and sends a test tone."""
        while True:
            await asyncio.sleep(45)
            if not self.connected() or 1 in self.floors or self.a.no_voice or self.channels[1]["joined"] is False:
                continue
            await self.set_floor(1, 2)
            loop, t0, n = asyncio.get_running_loop(), asyncio.get_running_loop().time(), 0
            while n < 150:  # 3 s of 20 ms frames
                pcm = b"".join(struct.pack("<h", int(6000 * math.sin(2 * math.pi * (440 + 220 * ((n // 25) % 2)) * (n * 160 + i) / 8000)))
                               for i in range(160))
                for ws in list(self.clients):
                    try:
                        await ws.send_bytes(b"\x02" + pcm)
                    except Exception:
                        pass
                n += 1
                await asyncio.sleep(max(0, t0 + n * 0.02 - loop.time()))
            await self.set_floor(1, None)


async def ws_handler(request):
    mock: Mock = request.app["mock"]
    port = request.app["port"]
    origin = request.headers.get("Origin")
    if origin and origin not in (f"http://127.0.0.1:{port}", f"http://localhost:{port}"):
        return web.Response(status=403, text="bad origin")
    ws = web.WebSocketResponse(heartbeat=30, max_msg_size=1 << 20)
    await ws.prepare(request)
    mock.clients.add(ws)
    await ws.send_str(json.dumps(mock.snapshot()))
    loop = asyncio.get_running_loop()
    rx_frames = 0
    try:
        async for msg in ws:
            if msg.type == WSMsgType.TEXT:
                try:
                    m = json.loads(msg.data)
                except ValueError:
                    await ws.send_str(json.dumps(dict(ev="error", text="bad json")))
                    continue
                print("mock: <-", {k: (v[:60] if isinstance(v, str) else v) for k, v in m.items()})
                asyncio.create_task(mock.op(ws, m))
            elif msg.type == WSMsgType.BINARY:
                data = msg.data
                if data[:1] == b"\x01" and mock.transmitting():
                    rx_frames += 1
                    if rx_frames % 250 == 1:
                        print(f"mock: mic frames received: {rx_frames} ({len(data) - 1} B PCM each)")
                    out = b"\x02" + data[1:]
                    loop.call_later(mock.a.echo_delay, lambda o=out: asyncio.ensure_future(_safe_send(ws, o)))
    finally:
        mock.clients.discard(ws)
    return ws


async def _safe_send(ws, data):
    if not ws.closed:
        try:
            await ws.send_bytes(data)
        except Exception:
            pass


async def static_handler(request):
    name = FILES.get(request.match_info.get("name", ""))
    if not name:
        raise web.HTTPNotFound()
    return web.FileResponse(WEB / name, headers={"Cache-Control": "no-cache"})


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--delay", type=float, default=1.5, help="send->ack delay seconds (satcom-ish)")
    ap.add_argument("--echo-delay", type=float, default=0.3, help="mic loopback delay seconds")
    ap.add_argument("--profile", default="satcom", choices=list(PROFILES))
    ap.add_argument("--name", default="fieldop")
    ap.add_argument("--start-disconnected", action="store_true", help="start with the connect screen")
    ap.add_argument("--no-voice", action="store_true", help="pretend libcodec2 is missing")
    ap.add_argument("--call-after", type=float, default=25, help="seconds until the simulated incoming call")
    ap.add_argument("--call-every", type=float, default=120, help="repeat interval of the simulated call")
    a = ap.parse_args()

    app = web.Application()
    app["mock"], app["port"] = Mock(a), a.port
    app.router.add_get("/ws", ws_handler)
    app.router.add_get("/", static_handler)
    app.router.add_get("/{name}", static_handler)

    async def start_bg(app):
        m = app["mock"]
        app["bg"] = [asyncio.create_task(c) for c in (m.link_loop(), m.incoming_call_loop(), m.ptt_loop())]

    async def stop_bg(app):
        for t in app["bg"]:
            t.cancel()

    app.on_startup.append(start_bg)
    app.on_cleanup.append(stop_bg)
    print(f"mock daemon: http://{a.host}:{a.port}/  (ack delay {a.delay}s, profile {a.profile})")
    web.run_app(app, host=a.host, port=a.port, print=None)


if __name__ == "__main__":
    main()
