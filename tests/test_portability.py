"""Cross-platform helpers: config dir, file modes, signals, codec2 lookup, UDP robustness."""
import asyncio
import os
import signal
import socket
import sys
from pathlib import Path

import pytest

from lbc import codec2, oscompat, paths

posix_only = pytest.mark.skipif(sys.platform == "win32",
                                reason="POSIX file modes / signals are not meaningful on Windows")


# ------------------------------------------------------------------------------ paths

def test_config_dir_posix(tmp_path):
    assert paths.config_dir(platform="linux", environ={}, home=tmp_path) == \
        tmp_path / ".config" / "lbc"
    assert paths.config_dir(platform="darwin", environ={"APPDATA": "x"}, home=tmp_path) == \
        tmp_path / ".config" / "lbc"


def test_config_dir_windows(tmp_path):
    appdata = tmp_path / "Roaming"
    assert paths.config_dir(platform="win32", environ={"APPDATA": str(appdata)},
                            home=tmp_path) == appdata / "lbc"
    # no %APPDATA%: the usual location under the profile
    assert paths.config_dir(platform="win32", environ={}, home=tmp_path) == \
        tmp_path / "AppData" / "Roaming" / "lbc"


def test_config_dir_env_override(tmp_path):
    for plat in ("linux", "win32"):
        assert paths.config_dir(platform=plat, environ={"LBC_CONFIG_DIR": str(tmp_path / "c"),
                                                        "APPDATA": "nope"}) == tmp_path / "c"


def test_config_dir_real_platform(monkeypatch, tmp_path):
    monkeypatch.delenv("LBC_CONFIG_DIR", raising=False)
    d = paths.config_dir()
    if sys.platform == "win32":
        assert d == Path(os.environ.get("APPDATA") or Path.home() / "AppData" / "Roaming") / "lbc"
    else:
        assert d == Path.home() / ".config" / "lbc"
    monkeypatch.setenv("LBC_CONFIG_DIR", str(tmp_path))
    assert paths.config_file("client.json") == tmp_path / "client.json"


def test_client_cli_defaults_follow_config_dir(monkeypatch, tmp_path):
    import argparse
    from lbc.client import cli
    monkeypatch.setenv("LBC_CONFIG_DIR", str(tmp_path))
    parser = argparse.ArgumentParser()
    cli.register(parser.add_subparsers(dest="command"))
    args = parser.parse_args(["client"])
    assert Path(args.identity) == tmp_path / "identity.key"
    assert Path(args.config) == tmp_path / "client.json"


def test_serve_secrets_in_config_dir(monkeypatch, tmp_path):
    from lbc import identity
    from lbc.client import cli
    monkeypatch.setenv("LBC_CONFIG_DIR", str(tmp_path))
    key, psk = cli._serve_secrets(False)
    assert identity.load_key(tmp_path / "serve.key") == key
    assert identity.load_key(tmp_path / "serve.psk") == psk
    assert cli._serve_secrets(False) == (key, psk)          # persisted
    assert cli._serve_secrets(True) == (key, identity.OPEN_PSK)


# ------------------------------------------------------------------------------ file modes

@posix_only
def test_chmod_private_posix(tmp_path):
    p = tmp_path / "f"
    p.write_text("x")
    os.chmod(p, 0o644)
    oscompat.chmod_private(p)
    assert p.stat().st_mode & 0o777 == 0o600
    os.chmod(p, 0o644)
    fd = os.open(p, os.O_RDONLY)
    try:
        oscompat.fchmod_private(fd)
    finally:
        os.close(fd)
    assert p.stat().st_mode & 0o777 == 0o600


def test_chmod_private_windows_is_noop(monkeypatch, tmp_path):
    p = tmp_path / "f"
    p.write_text("x")
    monkeypatch.setattr(oscompat, "IS_WINDOWS", True)
    monkeypatch.setattr(os, "chmod", lambda *a: pytest.fail("chmod called"))
    if hasattr(os, "fchmod"):
        monkeypatch.setattr(os, "fchmod", lambda *a: pytest.fail("fchmod called"))
    oscompat.chmod_private(p)
    oscompat.fchmod_private(0)


def test_fchmod_missing_does_not_crash(monkeypatch):
    monkeypatch.delattr(os, "fchmod", raising=False)
    oscompat.fchmod_private(0)


def test_config_save_without_fchmod(monkeypatch, tmp_path):
    """Windows-like os module (no fchmod): saving the config still works."""
    import json
    from lbc.client.node import ClientConfig
    monkeypatch.delattr(os, "fchmod", raising=False)
    cfg = ClientConfig(tmp_path / "client.json")
    cfg.invite = "lbc1:x"
    cfg.save()
    assert json.loads((tmp_path / "client.json").read_text())["invite"] == "lbc1:x"


# ------------------------------------------------------------------------------ signals

class _NoSignalLoop:
    """A loop like Windows' ProactorEventLoop: no add_signal_handler."""

    def __init__(self):
        self.calls = []

    def add_signal_handler(self, sig, cb):
        raise NotImplementedError

    def remove_signal_handler(self, sig):
        raise AssertionError("not installed")

    def call_soon_threadsafe(self, cb):
        self.calls.append(cb)


def test_stop_handlers_fall_back_to_signal_signal():
    loop = _NoSignalLoop()
    stopped = []
    before = signal.getsignal(signal.SIGINT)
    restore = oscompat.install_stop_handlers(loop, lambda: stopped.append(1))
    try:
        handler = signal.getsignal(signal.SIGINT)
        assert handler is not before and callable(handler)
        handler(signal.SIGINT, None)
        assert len(loop.calls) == 1
        loop.calls[0]()
        assert stopped == [1]
        with pytest.raises(KeyboardInterrupt):     # second Ctrl+C: hard stop
            handler(signal.SIGINT, None)
    finally:
        restore()
    assert signal.getsignal(signal.SIGINT) is before


@posix_only
async def test_stop_handlers_use_loop_on_posix():
    loop = asyncio.get_running_loop()
    stop = asyncio.Event()
    before = signal.getsignal(signal.SIGTERM)
    restore = oscompat.install_stop_handlers(loop, stop.set)
    try:
        os.kill(os.getpid(), signal.SIGTERM)
        await asyncio.wait_for(stop.wait(), 2)
    finally:
        restore()
    assert signal.getsignal(signal.SIGTERM) == before


def test_stop_handlers_noop_off_main_thread():
    import threading
    out = []
    t = threading.Thread(target=lambda: out.append(
        oscompat.install_stop_handlers(_NoSignalLoop(), lambda: None)))
    before = signal.getsignal(signal.SIGINT)
    t.start()
    t.join()
    out[0]()
    assert signal.getsignal(signal.SIGINT) is before


# ------------------------------------------------------------------------------ codec2 lookup

def _cands(**kw):
    kw.setdefault("environ", {})
    kw.setdefault("bundle_dirs", [])
    kw.setdefault("find_library", lambda plat: [])
    return codec2.candidates(**kw)


def test_codec2_env_override_first():
    c = _cands(environ={"LBC_CODEC2_LIB": "/opt/x/libcodec2.so"}, platform="linux",
               find_library=lambda plat: ["libcodec2.so.1.2"])
    assert c[0] == "/opt/x/libcodec2.so"
    assert c.index("libcodec2.so.1.2") < c.index("libcodec2.so")
    assert c[-1] == "libcodec2.so"                       # plain name as the last resort
    assert len(c) == len(set(c))


def test_codec2_windows_names():
    c = _cands(platform="win32")
    assert c[:2] == ["libcodec2.dll", "codec2.dll"]
    assert "libcodec2.so.1" not in c


def test_codec2_bundle_dir_before_system(tmp_path):
    (tmp_path / "libcodec2.dll").write_bytes(b"")
    c = _cands(platform="win32", bundle_dirs=[str(tmp_path)],
               environ={"LBC_CODEC2_LIB": "custom.dll"},
               find_library=lambda plat: [r"C:\msys64\mingw64\bin\codec2.dll"])
    assert c[0] == "custom.dll"
    assert c[1] == str(tmp_path / "libcodec2.dll")
    assert c[2] == r"C:\msys64\mingw64\bin\codec2.dll"
    assert c.index(str(tmp_path / "libcodec2.dll")) < c.index("libcodec2.dll")


def test_codec2_env_var_is_used_for_loading(monkeypatch):
    tried = []

    def fake_cdll(name):
        tried.append(name)
        raise OSError("nope")
    monkeypatch.setenv("LBC_CODEC2_LIB", "/nonexistent/libcodec2-test.so")
    monkeypatch.setattr(codec2.ctypes, "CDLL", fake_cdll)
    codec2.reset()
    try:
        assert codec2.available() is False
        assert tried[0] == "/nonexistent/libcodec2-test.so"
        assert "libcodec2-test.so" in codec2.load_error()
        with pytest.raises(RuntimeError):
            codec2.Codec2("1600")
    finally:
        monkeypatch.undo()
        codec2.reset()
    assert isinstance(codec2.available(), bool)


def test_codec2_import_never_raises(tmp_path):
    import subprocess
    env = dict(os.environ, LBC_CODEC2_LIB=str(tmp_path / "missing" / "libcodec2.dll"))
    r = subprocess.run([sys.executable, "-c",
                        "import lbc.codec2 as c; print(c.available(), bool(c.load_error()))"],
                       env=env, capture_output=True, text=True,
                       cwd=Path(__file__).resolve().parent.parent)
    assert r.returncode == 0, r.stderr
    assert r.stdout.split()[1] in ("True", "False")


def test_codec2_bad_name_is_not_fatal(monkeypatch):
    monkeypatch.setattr(codec2, "candidates", lambda: ["\0bad", "/nonexistent/libcodec2.so"])
    codec2.reset()
    try:
        assert codec2.available() is False
        with pytest.raises(RuntimeError):
            codec2.Codec2("1600")
    finally:
        monkeypatch.undo()
        codec2.reset()


# ------------------------------------------------------------------------------ UDP

def test_disable_udp_connreset_off_windows():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        assert oscompat.disable_udp_connreset(s) is (sys.platform == "win32")
    finally:
        s.close()
    assert oscompat.disable_udp_connreset(None) is False


async def test_udp_errors_do_not_kill_endpoint():
    """error_received (WSAECONNRESET on Windows, ECONNREFUSED on Linux) is harmless and the
    endpoint keeps receiving; empty/addr-less datagrams are ignored."""
    from lbc import identity
    from lbc.transport import PROFILES, Endpoint, _UdpProtocol

    ep = await Endpoint.create(identity.generate_private_key(), bind=("127.0.0.1", 0),
                               profile=PROFILES["lan"])
    try:
        proto = ep._udp.get_protocol()
        assert isinstance(proto, _UdpProtocol)
        proto.error_received(ConnectionResetError(10054, "WSAECONNRESET"))
        proto.datagram_received(b"", None)
        proto.datagram_received(b"x", None)
        # send to a closed port (ICMP unreachable), then make sure we still receive
        dead = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        dead.bind(("127.0.0.1", 0))
        dead_addr = dead.getsockname()
        dead.close()
        for _ in range(3):
            ep.sendto_raw(b"\x00hello", dead_addr)
            await asyncio.sleep(0.02)
        assert not ep._udp.is_closing()
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            received = []
            orig = ep._on_packet
            ep._on_packet = lambda data, addr: received.append(data)
            probe.sendto(b"\x7fping", ep.local_addr)
            for _ in range(100):
                if received:
                    break
                await asyncio.sleep(0.01)
            ep._on_packet = orig
            assert received == [b"\x7fping"]
        finally:
            probe.close()
    finally:
        await ep.close()


def test_discovery_listen_socket_without_reuseport(monkeypatch):
    from lbc.server import discovery
    monkeypatch.delattr(socket, "SO_REUSEPORT", raising=False)
    s = discovery._listen_socket(0)
    try:
        assert s.getsockname()[1] > 0
    finally:
        s.close()


def test_discovery_listen_socket_multicast_failure(monkeypatch):
    """No multicast (or a refusing setsockopt) degrades to broadcast-only, not an error."""
    from lbc.server import discovery
    real = socket.socket

    class Sock(real):
        def setsockopt(self, level, opt, *a):
            if level == socket.IPPROTO_IP:
                raise OSError("no multicast here")
            return super().setsockopt(level, opt, *a)
    monkeypatch.setattr(discovery.socket, "socket", Sock)
    s = discovery._listen_socket(0)
    s.close()
    sender = discovery.BeaconSender(1, bytes(32), "x", True, targets=[("127.0.0.1", 9)])
    sender._open_socket().close()


async def test_discover_returns_empty_when_port_busy(monkeypatch):
    from lbc.server import discovery

    def boom(port):
        raise OSError("address in use")
    monkeypatch.setattr(discovery, "_listen_socket", boom)
    assert await discovery.discover(timeout=0.01) == []


# ------------------------------------------------------------------------------ UI static files

async def test_static_content_types_are_explicit():
    from aiohttp.test_utils import TestClient, TestServer
    from lbc.client.ui_server import create_app

    class Node:
        def subscribe(self, cb):
            return lambda: None
        subscribe_audio = subscribe

    client = TestClient(TestServer(create_app(Node())))
    await client.start_server()
    try:
        for name, ctype in (("", "text/html"), ("app.js", "text/javascript"),
                            ("audio-worklet.js", "text/javascript"), ("style.css", "text/css")):
            r = await client.get("/" + name)
            assert r.status == 200
            assert r.headers["Content-Type"].startswith(ctype), (name, r.headers["Content-Type"])
        assert (await client.get("/..%5Capp.js")).status == 404
        assert (await client.get("/APP.JS")).status == 404
    finally:
        await client.close()


# ------------------------------------------------------------------------------ lbc info / packaging

def test_cli_info(capsys, monkeypatch, tmp_path):
    import argparse
    from lbc import cli
    monkeypatch.setenv("LBC_CONFIG_DIR", str(tmp_path))
    assert cli.cmd_info(argparse.Namespace(require_codec2=False)) == 0
    out = capsys.readouterr().out
    assert "config dir: " + str(tmp_path) in out and "codec2:" in out
    monkeypatch.setattr(codec2, "available", lambda: False)
    monkeypatch.setattr(codec2, "load_error", lambda: "missing")
    assert cli.cmd_info(argparse.Namespace(require_codec2=True)) == 1
    assert "NOT available" in capsys.readouterr().out


def test_collect_dlls_walks_mingw_deps(tmp_path):
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "collect_dlls", Path(__file__).resolve().parent.parent / "packaging" / "windows" /
        "collect_dlls.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    graph = {"libcodec2.dll": ["libgcc_s_seh-1.dll", "KERNEL32.dll", "msvcrt.dll"],
             "libgcc_s_seh-1.dll": ["libwinpthread-1.dll", "KERNEL32.dll"],
             "libwinpthread-1.dll": ["KERNEL32.dll", "libgcc_s_seh-1.dll"],
             "unrelated.dll": []}
    for name in graph:
        (tmp_path / (name.upper() if "pthread" in name else name)).write_bytes(b"")
    files, system = mod.collect(["libcodec2.dll"], [str(tmp_path)],
                                imports=lambda p: graph[os.path.basename(p).lower()])
    assert [os.path.basename(f).lower() for f in files] == \
        ["libcodec2.dll", "libgcc_s_seh-1.dll", "libwinpthread-1.dll"]
    assert system == {"KERNEL32.dll", "msvcrt.dll"}
    with pytest.raises(FileNotFoundError):
        mod.collect(["nope.dll"], [str(tmp_path)], imports=lambda p: [])
