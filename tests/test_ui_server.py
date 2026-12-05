"""Local UI server tests (aiohttp test server, stub node)."""
import asyncio
import json

import aiohttp
import pytest
from aiohttp.test_utils import TestClient, TestServer

from lbc import identity
from lbc.client.node import ClientConfig, ClientNode
from lbc.client.ui_server import create_app, is_loopback


class StubNode:
    def __init__(self):
        self.ops = []
        self.pcm = []
        self.subs = []
        self.audio_subs = []

    def snapshot(self):
        return {"ev": "snapshot", "conn": {"state": "disconnected"}, "voice_available": False}

    async def handle_op(self, op):
        self.ops.append(op)
        if op.get("op") == "send":
            msg = {"eid": None, "ts": 1, "from": 1, "conv": op["conv"], "text": op["text"],
                   "pending": True, "cmid": 1}
            self.emit({"ev": "message", "msg": msg})

    def push_pcm(self, pcm):
        self.pcm.append(pcm)

    def subscribe(self, cb):
        self.subs.append(cb)
        return lambda: self.subs.remove(cb)

    def subscribe_audio(self, cb):
        self.audio_subs.append(cb)
        return lambda: self.audio_subs.remove(cb)

    def emit(self, ev):
        for cb in self.subs:
            cb(ev)

    def audio(self, pcm):
        for cb in self.audio_subs:
            cb(pcm)


@pytest.fixture
async def ui():
    node = StubNode()
    client = TestClient(TestServer(create_app(node), host="127.0.0.1"))
    await client.start_server()
    client.node = node
    client.origin = f"http://127.0.0.1:{client.server.port}"
    yield client
    await client.close()


async def recv_json(ws, timeout=2.0):
    msg = await ws.receive(timeout=timeout)
    assert msg.type == aiohttp.WSMsgType.TEXT, msg
    return json.loads(msg.data)


async def test_static_files(ui):
    r = await ui.get("/")
    assert r.status == 200 and "<title>LBC</title>" in await r.text()
    r = await ui.get("/app.js")
    assert r.status == 200
    for bad in ("/nope.js", "/..%2Fcli.py", "/%2e%2e/node.py"):
        assert (await ui.get(bad)).status == 404


@pytest.mark.parametrize("origin", [None, "http://evil.example", "http://127.0.0.1:1",
                                    "https://127.0.0.1:{port}", "null"])
async def test_origin_rejected(ui, origin):
    headers = {} if origin is None else {"Origin": origin.format(port=ui.server.port)}
    with pytest.raises(aiohttp.WSServerHandshakeError) as e:
        await ui.ws_connect("/ws", headers=headers)
    assert e.value.status == 403


@pytest.mark.parametrize("host", ["127.0.0.1", "localhost"])
async def test_snapshot_on_connect(ui, host):
    ws = await ui.ws_connect("/ws", headers={"Origin": f"http://{host}:{ui.server.port}"})
    snap = await recv_json(ws)
    assert snap["ev"] == "snapshot" and snap["voice_available"] is False
    await ws.close()


async def test_ops_roundtrip_and_fanout_to_all_tabs(ui):
    ws1 = await ui.ws_connect("/ws", headers={"Origin": ui.origin})
    ws2 = await ui.ws_connect("/ws", headers={"Origin": ui.origin})
    await recv_json(ws1)
    await recv_json(ws2)
    await ws1.send_str(json.dumps({"op": "send", "conv": "c:1", "text": "hi"}))
    for ws in (ws1, ws2):
        ev = await recv_json(ws)
        assert ev["ev"] == "message" and ev["msg"]["text"] == "hi" and ev["msg"]["pending"]
    assert ui.node.ops == [{"op": "send", "conv": "c:1", "text": "hi"}]
    # malformed input: error to the sender only, connection stays usable
    await ws1.send_str("{not json")
    assert (await recv_json(ws1))["ev"] == "error"
    await ws1.send_str("[1, 2]")
    assert (await recv_json(ws1))["ev"] == "error"
    await ws1.send_str(json.dumps({"op": "list_channels"}))
    await asyncio.sleep(0.05)
    assert ui.node.ops[-1] == {"op": "list_channels"}
    await ws1.close()
    await ws2.close()


async def test_binary_audio_routing(ui):
    ws = await ui.ws_connect("/ws", headers={"Origin": ui.origin})
    await recv_json(ws)
    pcm = bytes(range(160)) * 2
    await ws.send_bytes(b"\x01" + pcm)
    await ws.send_bytes(b"\x07" + pcm)          # unknown tag: ignored
    await ws.send_bytes(b"\x01")                # empty: ignored
    await asyncio.sleep(0.05)
    assert ui.node.pcm == [pcm]
    out = bytes(320)
    ui.node.audio(out)
    msg = await ws.receive(timeout=2)
    assert msg.type == aiohttp.WSMsgType.BINARY and msg.data == b"\x02" + out
    await ws.close()


async def test_with_real_node_settings_roundtrip(tmp_path):
    node = ClientNode(identity.generate_private_key(), ClientConfig(tmp_path / "c.json"),
                      voice_available=False)
    client = TestClient(TestServer(create_app(node), host="127.0.0.1"))
    await client.start_server()
    try:
        ws = await client.ws_connect("/ws", headers={"Origin": f"http://localhost:{client.server.port}"})
        snap = await recv_json(ws)
        assert snap["conn"]["state"] == "disconnected" and snap["me"]["fp"] == node.fp
        assert snap["voice_available"] is False and snap["serving"] is None
        await ws.send_str(json.dumps({"op": "settings", "settings": {"vox": True}}))
        ev = await recv_json(ws)
        assert ev["ev"] == "settings" and ev["settings"]["vox"] is True
        await ws.send_str(json.dumps({"op": "send", "conv": "c:1", "text": "x"}))
        assert (await recv_json(ws)) == {"ev": "error", "text": "not connected"}
        node.set_serving("lbc1:abc", True)
        assert (await recv_json(ws)) == {"ev": "serving", "invite": "lbc1:abc", "open": True}
        await ws.close()
    finally:
        await client.close()


def test_is_loopback():
    assert is_loopback("127.0.0.1") and is_loopback("::1") and is_loopback("localhost")
    assert not is_loopback("0.0.0.0") and not is_loopback("192.168.1.2")


async def test_start_ui_refuses_non_loopback_without_flag():
    from lbc.client.ui_server import InsecureBindError, start_ui
    with pytest.raises(InsecureBindError):
        await start_ui(StubNode(), "0.0.0.0", 0)
    runner = await start_ui(StubNode(), "127.0.0.1", 0)
    await runner.cleanup()
    runner = await start_ui(StubNode(), "0.0.0.0", 0, insecure_bind=True)
    await runner.cleanup()


def test_cli_refuses_non_loopback_ui_host(tmp_path, capsys):
    import argparse
    from lbc.client import cli
    parser = argparse.ArgumentParser(prog="lbc")
    cli.register(parser.add_subparsers(dest="command", required=True))
    base = ["client", "--identity", str(tmp_path / "id.key"), "--config", str(tmp_path / "c.json")]
    args = parser.parse_args(base + ["--ui-host", "0.0.0.0"])
    assert args.ui_insecure_bind is False
    assert asyncio.run(cli.main(args)) == 2
    assert "--ui-insecure-bind" in capsys.readouterr().err
    assert not (tmp_path / "id.key").exists()          # refused before doing anything
    assert parser.parse_args(base + ["--ui-host", "0.0.0.0", "--ui-insecure-bind"]).ui_insecure_bind
