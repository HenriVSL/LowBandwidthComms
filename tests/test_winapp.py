"""lbc.winapp: controller logic (no GUI) and, opt-in (LBC_GUI_TEST=1), the Tk window."""
import os
import socket
import time

import pytest

from lbc import winapp


def wait_for(cond, timeout=10.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if cond():
            return True
        time.sleep(0.02)
    return cond()


@pytest.fixture
def cfg_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("LBC_CONFIG_DIR", str(tmp_path))
    return tmp_path


def _args(cfg_dir, *extra):
    return winapp.parse_args(["--no-browser", "--ui-port", "0", "--serve-port", "0",
                              "--name", "tester", *extra])


def test_parse_args(cfg_dir):
    a = winapp.parse_args([])
    assert a.no_browser is False and a.serve is False and a.ui_port == 8765
    assert os.path.dirname(a.identity) == str(cfg_dir)
    a = winapp.parse_args(["--serve", "--no-browser", "--ui-port", "9000", "-v"])
    assert a.serve and a.no_browser and a.ui_port == 9000 and a.verbose


def test_describe_conn():
    assert winapp.describe_conn({"running": False}) == "Stopped"
    assert "boom" in winapp.describe_conn({"running": False, "error": "boom"})
    st = {"running": True, "conn": "connected", "server": "h:1", "server_name": "relay"}
    assert winapp.describe_conn(st) == "Connected to relay"
    st = {"running": True, "conn": "connecting", "server": "h:1", "server_name": "",
          "conn_error": "timeout"}
    assert winapp.describe_conn(st) == "Connecting... to h:1 (timeout)"
    assert "invite" in winapp.describe_conn({"running": True, "conn": "disconnected",
                                             "server": ""})


def test_controller_lifecycle_and_serving(cfg_dir):
    ctl = winapp.DaemonController(_args(cfg_dir))
    assert ctl.start(), ctl.error
    try:
        st = ctl.state
        assert st["running"] and st["url"].startswith("http://127.0.0.1:")
        assert not st["url"].endswith(":0/")
        assert st["fp"] and st["conn"] == "disconnected" and not st["serving"]
        assert (cfg_dir / "identity.key").exists()
        port = int(st["url"].rsplit(":", 1)[1].rstrip("/"))
        with socket.create_connection(("127.0.0.1", port), timeout=2):
            pass

        ctl.set_serving(True).result(10)
        assert wait_for(lambda: ctl.state["serving"] and ctl.state["conn"] == "connected"), \
            ctl.state
        st = ctl.state
        assert st["invite"].startswith("lbc1:") and st["server_name"] == "tester's relay"
        assert (cfg_dir / "serve.key").exists() and (cfg_dir / "serve.psk").exists()
        assert ctl.daemon.serve_port > 0

        ctl.set_serving(False).result(10)
        assert wait_for(lambda: not ctl.state["serving"]
                        and ctl.state["conn"] == "disconnected"), ctl.state
        assert ctl.daemon.relay is None
        # updates were queued for the GUI
        assert not ctl.updates.empty()
    finally:
        assert ctl.stop()
    assert not ctl.state["running"]
    with pytest.raises(RuntimeError):
        ctl.set_serving(True).result(1)


def test_controller_start_failure_port_busy(cfg_dir):
    busy = socket.socket()
    busy.bind(("127.0.0.1", 0))
    busy.listen()
    try:
        args = winapp.parse_args(["--no-browser", "--ui-port", str(busy.getsockname()[1])])
        ctl = winapp.DaemonController(args)
        assert ctl.start() is False
        assert "cannot listen" in ctl.error
        assert ctl.stop()
    finally:
        busy.close()


def test_controller_serve_from_args(cfg_dir):
    ctl = winapp.DaemonController(_args(cfg_dir, "--serve", "--open"))
    assert ctl.start(), ctl.error
    try:
        assert ctl.state["serving"] and ctl.state["serve_open"]
        assert wait_for(lambda: ctl.state["conn"] == "connected"), ctl.state
    finally:
        assert ctl.stop()


@pytest.mark.skipif(os.environ.get("LBC_GUI_TEST") != "1",
                    reason="opens a Tk window; set LBC_GUI_TEST=1 to run")
def test_control_window(cfg_dir):
    tk = pytest.importorskip("tkinter")
    try:
        root = tk.Tk()
    except tk.TclError as e:
        pytest.skip(f"no display: {e}")
    ctl = winapp.DaemonController(_args(cfg_dir))
    assert ctl.start(), ctl.error
    try:
        win = winapp.ControlWindow(root, ctl)
        root.update()
        assert win.url_var.get() == ctl.state["url"]
        assert win.fp_var.get() == ctl.state["fp"]
        assert str(win.open_btn.cget("state")) == "normal"
        win.serve_var.set(True)
        win._toggle_serve()
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline and not (ctl.state["serving"] and not win._busy):
            root.update()
            time.sleep(0.02)
        root.update()
        assert ctl.state["serving"] and "Hosting a relay" in win.relay_var.get()
        assert str(win.copy_btn.cget("state")) == "normal"
        win.quit()
        destroyed = False
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            try:
                root.update()
                root.winfo_exists()
            except tk.TclError:          # destroyed by _poll once the daemon stopped
                destroyed = True
                break
            time.sleep(0.02)
        assert destroyed and not ctl.alive
    finally:
        ctl.stop()
        try:
            root.destroy()
        except tk.TclError:
            pass
