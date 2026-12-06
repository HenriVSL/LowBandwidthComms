"""`lbc probe` against a real Relay on 127.0.0.1 UDP."""
import asyncio
import base64
import json
import socket

import pytest

from lbc import identity, messages as M
from lbc.probe import ProbeError, main, probe, udp_port_bound
from lbc.server.relay import Relay, RelayConfig
from lbc.transport import PROFILES, Endpoint

PSK = b"\x5a" * 32


@pytest.fixture
async def relay():
    r = Relay(RelayConfig(static_priv=identity.generate_private_key(), psk=PSK,
                          host="127.0.0.1", port=0, name="probe-test",
                          public_host="127.0.0.1"))
    await r.start()
    try:
        yield r
    finally:
        await r.stop()


def invite_of(r, psk=None, host="127.0.0.1", port=None):
    return identity.Invite(host, port or r.local_addr[1], r.pubkey,
                           PSK if psk is None else psk, r.config.name)


def free_udp_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


async def run_cli(argv, capsys=None):
    """main() uses asyncio.run, so run it in a thread while the relay keeps serving."""
    code = await asyncio.to_thread(main, argv)
    out = capsys.readouterr() if capsys is not None else None
    return code, out


async def test_full_probe_reports_server(relay):
    res = await probe(invite_of(relay), timeout=5)
    assert res["ok"] and res["mode"] == "sync"
    assert res["server_name"] == "probe-test"
    assert res["epoch"] == relay.epoch
    assert res["fingerprint"] == relay.fingerprint
    assert res["users_known"] == 0 and res["users_online"] == 0
    assert res["channels"] == 1 and res["channel_names"] == ["general"]
    assert res["rtt_ms"] >= 0 and res["sync_ms"] >= 0
    assert res["open"] is False


async def test_counts_other_users(relay):
    ep = await Endpoint.create(identity.generate_private_key(), bind=("127.0.0.1", 0),
                               profile=PROFILES["lan"])
    try:
        sess, _ = await ep.connect(relay.local_addr[:2], relay.pubkey, PSK,
                                   M.encode_hello("alice", 0), timeout=5)
        done = asyncio.Event()
        sess.on_message = lambda d: done.set() if M.decode(d)[0] == M.S_SYNC_DONE else None
        sess.send(M.encode([M.C_SYNC, 0, 0]))
        await asyncio.wait_for(done.wait(), 5)
        res = await probe(invite_of(relay), timeout=5)
        assert res["users_known"] == 1 and res["users_online"] == 1
    finally:
        await ep.close()


async def test_no_sync_registers_nothing(relay):
    res = await probe(invite_of(relay), timeout=5, sync=False)
    assert res["ok"] and res["mode"] == "handshake"
    assert res["epoch"] == relay.epoch and res["server_name"] == "probe-test"
    assert "users_known" not in res
    await asyncio.sleep(0.3)              # nothing late (PING / CLOSE) confirms the session
    assert relay.state.users == {}
    assert relay.state.last_eid == 0      # no "joined" event either


async def test_full_probe_footprint_is_one_offline_user(relay):
    await probe(invite_of(relay), timeout=5)
    await asyncio.sleep(0.2)
    users = list(relay.state.users.values())
    assert len(users) == 1 and users[0].name == "lbc-probe" and users[0].session is None


async def test_wrong_psk_times_out(relay):
    with pytest.raises(ProbeError) as ei:
        await probe(invite_of(relay, psk=b"\x01" * 32), timeout=1.5)
    assert ei.value.code == 1
    assert "no handshake response" in str(ei.value) and "PSK" in str(ei.value)


async def test_cli_invite_json(relay, capsys):
    inv = identity.encode_invite(invite_of(relay))
    code, out = await run_cli(["--invite", inv, "--json", "--timeout", "5"], capsys)
    assert code == 0
    res = json.loads(out.out)
    assert res["ok"] is True and res["server_name"] == "probe-test"


async def test_cli_human_output(relay, capsys):
    inv = identity.encode_invite(invite_of(relay))
    code, out = await run_cli(["--invite", inv, "--timeout", "5"], capsys)
    assert code == 0
    assert out.out.startswith("OK ") and f"fingerprint: {relay.fingerprint}" in out.out
    assert "channels:    1 (#general)" in out.out


async def test_cli_failure_json_and_exit_code(relay, capsys):
    inv = identity.encode_invite(invite_of(relay, port=free_udp_port()))
    code, out = await run_cli(["--invite", inv, "--json", "--timeout", "1"], capsys)
    assert code == 1
    res = json.loads(out.out)
    assert res["ok"] is False and res["exit"] == 1 and "no handshake response" in res["error"]
    assert "FAILED" in out.err


async def test_cli_bad_invite(capsys):
    code, out = await run_cli(["--invite", "lbc1:nonsense"], capsys)
    assert code == 2 and "invalid invite" in out.err


async def test_cli_local_from_env(relay, capsys, monkeypatch):
    monkeypatch.setenv("LBC_SERVER_KEY", base64.b64encode(relay.config.static_priv).decode())
    monkeypatch.setenv("LBC_PSK", base64.b64encode(PSK).decode())
    code, out = await run_cli(["--local", "--port", str(relay.local_addr[1]), "--no-sync",
                               "--json", "--timeout", "5"], capsys)
    assert code == 0, out.err
    res = json.loads(out.out)
    assert res["host"] == "127.0.0.1" and res["fingerprint"] == relay.fingerprint
    assert relay.state.users == {}


async def test_cli_local_from_files(relay, capsys, tmp_path, monkeypatch):
    monkeypatch.delenv("LBC_SERVER_KEY", raising=False)
    monkeypatch.delenv("LBC_PSK", raising=False)
    identity.save_key(tmp_path / "k", relay.config.static_priv)
    identity.save_key(tmp_path / "p", PSK)
    code, out = await run_cli(["--local", "--key", str(tmp_path / "k"), "--psk",
                               str(tmp_path / "p"), "--port", str(relay.local_addr[1]),
                               "--timeout", "5"], capsys)
    assert code == 0, out.err


async def test_cli_local_without_credentials(capsys, monkeypatch):
    monkeypatch.delenv("LBC_SERVER_KEY", raising=False)
    monkeypatch.delenv("LBC_PSK", raising=False)
    code, out = await run_cli(["--local"], capsys)
    assert code == 2 and "no server key and PSK" in out.err


async def test_open_mode():
    r = Relay(RelayConfig(static_priv=identity.generate_private_key(), psk=identity.OPEN_PSK,
                          host="127.0.0.1", port=0, name="open"))
    await r.start()
    try:
        res = await probe(identity.Invite("127.0.0.1", r.local_addr[1], r.pubkey,
                                          identity.OPEN_PSK, "open"), timeout=5)
        assert res["ok"] and res["open"] is True
    finally:
        await r.stop()


@pytest.mark.skipif(udp_port_bound(1) is None, reason="needs Linux /proc/net/udp")
async def test_healthcheck_without_credentials_checks_port(relay, capsys, monkeypatch):
    monkeypatch.delenv("LBC_SERVER_KEY", raising=False)
    monkeypatch.delenv("LBC_PSK", raising=False)
    monkeypatch.setattr("lbc.probe.SECRET_FILES", ("/nonexistent/k", "/nonexistent/p"))
    code, out = await run_cli(["--healthcheck", "--port", str(relay.local_addr[1])], capsys)
    assert code == 0 and "OK (unverified)" in out.out
    code, out = await run_cli(["--healthcheck", "--port", str(free_udp_port())], capsys)
    assert code == 1 and "nothing is bound" in out.err


async def test_healthcheck_with_env_does_handshake_only(relay, capsys, monkeypatch):
    monkeypatch.setenv("LBC_SERVER_KEY", base64.b64encode(relay.config.static_priv).decode())
    monkeypatch.setenv("LBC_PSK", base64.b64encode(PSK).decode())
    monkeypatch.setenv("LBC_PORT", str(relay.local_addr[1]))
    code, out = await run_cli(["--healthcheck", "--timeout", "5"], capsys)
    assert code == 0, out.err
    assert "sync:        skipped" in out.out
    await asyncio.sleep(0.2)
    assert relay.state.users == {}
