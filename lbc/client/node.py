"""Client daemon core (SPEC §5, §6.4, §8): connection management, reconnect, sync, state model.

``ClientNode`` owns the client-side ``Endpoint`` and everything the local UI shows. The UI
server is a thin layer on top: it calls ``snapshot()``, forwards ops to ``handle_op()`` and
PCM to ``push_pcm()``, and relays what ``subscribe()`` / ``subscribe_audio()`` deliver.

Events delivered to subscribers are dicts shaped exactly like the §8.1 daemon->UI JSON
messages. Audio subscribers receive raw 20 ms PCM chunks (the UI server adds the 0x02 tag).

Choices made here where the spec leaves room:
- ``last_eid`` only advances from live traffic once ``S_SYNC_DONE`` has been seen in the
  current session (sync events are *bulk* and are overtaken by live events, so advancing
  earlier could skip unsynced events after a session loss).
- Messages queued while disconnected (or sent but not acked when the session died) are
  resent after the next ``S_SYNC_DONE``. Before resending, an own MSG event from the sync
  with the same conversation and text as an older pending message is taken as its
  (lost) ack, so a message that did reach the server is not duplicated.
- A new epoch drops pending messages (their ids are meaningless now) with an error event.
"""
from __future__ import annotations

import asyncio
import bisect
import getpass
import json
import logging
import os
import re
import tempfile
import time
from pathlib import Path
from typing import Any, Awaitable, Callable

from lbc import codec2 as _c2
from lbc import identity
from lbc import messages as M
from lbc import paths
from lbc.client.voice import VoiceRx, VoiceTx
from lbc.oscompat import fchmod_private
from lbc.transport import PROFILES, Endpoint, LinkProfile

log = logging.getLogger(__name__)

DEFAULT_CONFIG_PATH = paths.config_dir() / "client.json"
CONV_CAP = 1000
MAX_TEXT = 2000
BACKOFF_MIN = 1.0
BACKOFF_MAX = 60.0
LINK_INTERVAL = 2.0
CHUNK_S = 0.02
CHANNEL_RE = re.compile(r"[a-z0-9_-]{1,32}")
CONV_RE = re.compile(r"([cu]):(\d+)")
# Outgoing C_SEND pacing, comfortably below the relay's default per-user limit (10/s, burst
# 40, SPEC §5.5), so a long offline queue flushed after a reconnect is never refused (429).
SEND_RATE = 4.0
SEND_BURST = 16.0
ERR_NO_RESPONSE = "no response from server (unreachable or invite invalid)"
ERR_NO_VOICE = "voice unavailable (libcodec2 is not installed on the daemon host)"
PROFILE_KEYS = ("mtu", "rate_bps", "voice_mode", "voice_bundle_ms")
SETTINGS_KEYS = ("profile", "rate_bps", "mtu", "voice_mode", "voice_bundle_ms", "vox",
                 "redundancy", "name")
CALL_STATES = {M.CALL_OUTGOING: "outgoing", M.CALL_INCOMING: "incoming", M.CALL_ACTIVE: "active"}


def _default_name() -> str:
    try:
        n = getpass.getuser()
    except Exception:
        n = ""
    return (n or "user")[:64]


def group_fp(fp: Any) -> str:
    """Server hex fingerprint ("ab12cd34" / "ab12cd34ef567890") -> UI format "ab12-cd34[-...]"."""
    if not isinstance(fp, str):
        return ""
    if "-" not in fp and len(fp) % 4 == 0:
        return "-".join(fp[i:i + 4] for i in range(0, len(fp), 4))
    return fp


def _is_int(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


# ------------------------------------------------------------------------------ config

class ClientConfig:
    """Persistent client settings (``client.json`` in ``lbc.paths.config_dir()``).

    ``overrides`` holds LinkProfile fields that differ from the chosen profile's preset
    (the UI exposes mtu, rate_bps, voice_mode, voice_bundle_ms; any other LinkProfile field
    may be set by hand in the file). ``voice`` holds vox / redundancy.
    """

    def __init__(self, path: str | Path | None = None):
        self.path = Path(path).expanduser() if path else None
        self.name = _default_name()
        self.invite: str | None = None
        self.auto_connect = True
        self.profile = "broadband"
        self.overrides: dict[str, Any] = {}
        self.vox = False
        self.redundancy = False

    @classmethod
    def load(cls, path: str | Path | None) -> "ClientConfig":
        cfg = cls(path)
        if cfg.path is None or not cfg.path.exists():
            return cfg
        try:
            d = json.loads(cfg.path.read_text())
        except (OSError, ValueError) as e:
            log.warning("ignoring unreadable config %s: %s", cfg.path, e)
            return cfg
        if not isinstance(d, dict):
            return cfg
        if isinstance(d.get("name"), str) and d["name"].strip():
            cfg.name = d["name"].strip()[:64]
        if isinstance(d.get("invite"), str):
            cfg.invite = d["invite"]
        cfg.auto_connect = bool(d.get("auto_connect", True))
        if d.get("profile") in PROFILES:
            cfg.profile = d["profile"]
        fields = set(PROFILES[cfg.profile].__dataclass_fields__) - {"name"}
        ov = d.get("overrides")
        if isinstance(ov, dict):
            cfg.overrides = {k: v for k, v in ov.items() if k in fields}
        voice = d.get("voice")
        if isinstance(voice, dict):
            cfg.vox = bool(voice.get("vox", False))
            cfg.redundancy = bool(voice.get("redundancy", False))
        return cfg

    def to_dict(self) -> dict:
        return {"name": self.name, "invite": self.invite, "auto_connect": self.auto_connect,
                "profile": self.profile, "overrides": dict(self.overrides),
                "voice": {"vox": self.vox, "redundancy": self.redundancy}}

    def save(self) -> None:
        if self.path is None:
            return
        tmp = None
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            # The invite holds the PSK: write a fresh, uniquely named 0600 file (O_EXCL, so a
            # stale or pre-planted temp file with looser permissions is never reused), then
            # atomically replace the config with it.
            fd, tmp = tempfile.mkstemp(prefix=f".{self.path.name}.", suffix=".tmp",
                                       dir=self.path.parent)
            with os.fdopen(fd, "w") as f:
                fchmod_private(f.fileno())   # 0600; no-op on Windows
                json.dump(self.to_dict(), f, indent=2)
            os.replace(tmp, self.path)
            tmp = None
        except OSError as e:
            log.warning("cannot save config %s: %s", self.path, e)
        finally:
            if tmp is not None:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass

    # -- effective values

    def link_profile(self) -> LinkProfile:
        base = PROFILES[self.profile]
        try:
            return base.replace(**self.overrides)
        except TypeError:
            return base

    def get(self, key: str):
        return self.overrides.get(key, getattr(PROFILES[self.profile], key))

    def set_override(self, key: str, value) -> None:
        if value == getattr(PROFILES[self.profile], key):
            self.overrides.pop(key, None)
        else:
            self.overrides[key] = value

    def settings(self) -> dict:
        return {"profile": self.profile, "rate_bps": self.get("rate_bps"), "mtu": self.get("mtu"),
                "voice_mode": self.get("voice_mode"), "voice_bundle_ms": self.get("voice_bundle_ms"),
                "vox": self.vox, "redundancy": self.redundancy, "name": self.name}


def validate_settings(s: dict) -> tuple[dict, list[str]]:
    """Return (valid subset, error strings) for a partial settings dict from the UI."""
    ok: dict[str, Any] = {}
    errs: list[str] = []
    for k, v in s.items():
        if k == "profile":
            if v in PROFILES:
                ok[k] = v
            else:
                errs.append(f"unknown profile {v!r}")
        elif k == "rate_bps":
            if _is_int(v) and 0 <= v <= 100_000_000:
                ok[k] = v
            else:
                errs.append("rate_bps must be an integer >= 0")
        elif k == "mtu":
            if _is_int(v) and 128 <= v <= 1472:
                ok[k] = v
            else:
                errs.append("mtu must be an integer in 128..1472")
        elif k == "voice_mode":
            try:
                ok[k] = _c2.mode_name(v)
            except (ValueError, KeyError):
                errs.append(f"unknown voice mode {v!r}")
        elif k == "voice_bundle_ms":
            if _is_int(v) and 20 <= v <= 2000:
                ok[k] = v
            else:
                errs.append("voice_bundle_ms must be an integer in 20..2000")
        elif k in ("vox", "redundancy"):
            if isinstance(v, bool):
                ok[k] = v
            else:
                errs.append(f"{k} must be true/false")
        elif k == "name":
            if isinstance(v, str) and v.strip():
                ok[k] = v.strip()[:64]
            else:
                errs.append("name must be a non-empty string")
        else:
            errs.append(f"unknown setting {k!r}")
    return ok, errs


# ------------------------------------------------------------------------------ node

class ClientNode:
    def __init__(self, identity_priv: bytes, config: ClientConfig | None = None, *,
                 netsim_port=None, bind=("0.0.0.0", 0), codec_factory=None,
                 voice_available: bool | None = None, connect_timeout: float = 30.0,
                 discover_fn: Callable[..., Awaitable[list]] | None = None):
        self.priv = identity_priv
        self.pub = identity.public_key(identity_priv)
        self.fp = identity.fingerprint(self.pub)
        self.config = config or ClientConfig(None)
        self.netsim_port = netsim_port
        self.bind = bind
        self.codec_factory = codec_factory
        if voice_available is None:
            voice_available = codec_factory is not None or _c2.available()
        self.voice_available = bool(voice_available)
        self.connect_timeout = connect_timeout
        self.backoff_min = BACKOFF_MIN
        self.backoff_max = BACKOFF_MAX
        self.link_interval = LINK_INTERVAL
        self.discover_timeout = 6.0       # > one beacon interval (5 s)
        self.discover_fn = discover_fn
        self.endpoint: Endpoint | None = None
        self._loop: asyncio.AbstractEventLoop | None = None

        # connection
        self.target: identity.Invite | None = None
        self._persist_target = False
        self.conn_state = "disconnected"
        self.conn_error: str | None = None
        self.server_name = ""
        self.session = None
        self._session_gen = 0
        self._conn_task: asyncio.Task | None = None
        self._tasks: set[asyncio.Task] = set()
        self._link_task: asyncio.Task | None = None
        self.link: dict | None = None
        self.serving: dict | None = None    # {"invite", "open"} when --serve
        self.discovered: list[dict] = []
        self._stopped = False

        # state model (per epoch)
        self.epoch: int | None = None
        self.uid: int | None = None
        self.last_eid = 0
        self.synced = False                 # S_SYNC_DONE seen in the current session
        self.users: dict[int, dict] = {}
        self.channels: dict[int, dict] = {}
        self.convs: dict[str, list[dict]] = {}
        self.pending: dict[int, dict] = {}  # cmid -> msg (with private "_gen")
        self._cmid = 0
        self.send_rate = SEND_RATE
        self.send_burst = SEND_BURST
        self._send_tokens = SEND_BURST
        self._send_t = time.monotonic()
        self._flush_timer: asyncio.TimerHandle | None = None
        self.call: dict | None = None       # {call_id, peer, state, mode, tx_stream, rx_stream}
        self.floors: dict[int, int] = {}    # cid -> holder uid (only held floors)
        self._floor_streams: dict[int, int] = {}
        self._ptt_want: dict[int, bool] = {}
        self._presync_membership: list[tuple[int, int, int, bool]] = []

        # voice
        self._tx: VoiceTx | None = None
        self._tx_owner: tuple | None = None   # ("call", call_id) | ("floor", cid)
        self._rx: VoiceRx | None = None
        self._play_task: asyncio.Task | None = None
        self._dgram_warned = False

        # subscribers
        self._subs: list[Callable[[dict], None]] = []
        self._audio_subs: list[Callable[[bytes], None]] = []

    # ------------------------------------------------------------------ lifecycle

    async def start(self) -> None:
        self._loop = asyncio.get_running_loop()
        self.endpoint = await Endpoint.create(self.priv, bind=self.bind,
                                              profile=self.config.link_profile(),
                                              netsim_port=self.netsim_port)
        self._link_task = self._spawn(self._link_loop())

    async def stop(self) -> None:
        self._stopped = True
        if self._flush_timer is not None:
            self._flush_timer.cancel()
            self._flush_timer = None
        self._stop_tx(flush=False)
        if self._conn_task:
            self._conn_task.cancel()
            await asyncio.gather(self._conn_task, return_exceptions=True)
        for t in list(self._tasks):
            t.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)
        if self._rx:
            self._rx.close()
            self._rx = None
        if self.endpoint:
            await self.endpoint.close()

    def _spawn(self, coro) -> asyncio.Task:
        t = asyncio.ensure_future(coro)
        self._tasks.add(t)
        t.add_done_callback(self._task_done)
        return t

    def _task_done(self, t: asyncio.Task) -> None:
        self._tasks.discard(t)
        if not t.cancelled() and t.exception() is not None:
            log.error("background task failed", exc_info=t.exception())

    # ------------------------------------------------------------------ events

    def subscribe(self, cb: Callable[[dict], None]) -> Callable[[], None]:
        self._subs.append(cb)
        return lambda: self._subs.remove(cb) if cb in self._subs else None

    def subscribe_audio(self, cb: Callable[[bytes], None]) -> Callable[[], None]:
        self._audio_subs.append(cb)
        return lambda: self._audio_subs.remove(cb) if cb in self._audio_subs else None

    def emit(self, ev: dict) -> None:
        for cb in list(self._subs):
            try:
                cb(ev)
            except Exception:
                log.exception("event subscriber failed")

    def error(self, text: str) -> None:
        self.emit({"ev": "error", "text": text})

    # -- UI views

    def me_view(self) -> dict:
        return {"uid": self.uid, "name": self.config.name, "fp": self.fp}

    def conn_view(self) -> dict:
        server = f"{self.target.host}:{self.target.port}" if self.target else ""
        return {"state": self.conn_state, "server": server,
                "server_name": self.server_name or (self.target.name if self.target else ""),
                "error": self.conn_error}

    def users_view(self) -> list[dict]:
        return [dict(u) for u in self.users.values()]

    def channels_view(self) -> list[dict]:
        return [dict(c) for c in self.channels.values()]

    def call_view(self) -> dict | None:
        c = self.call
        if not c:
            return None
        return {"call_id": c["call_id"], "peer": c["peer"], "state": c["state"], "mode": c["mode"]}

    def settings_view(self) -> dict:
        return self.config.settings()

    @staticmethod
    def _msg_view(m: dict) -> dict:
        return {k: m[k] for k in ("eid", "ts", "from", "conv", "text", "pending", "cmid")}

    def conversations_view(self) -> dict:
        out = {conv: [self._msg_view(m) for m in lst] for conv, lst in self.convs.items()}
        for m in self.pending.values():
            out.setdefault(m["conv"], []).append(self._msg_view(m))
        return out

    def snapshot(self) -> dict:
        return {"ev": "snapshot", "conn": self.conn_view(), "me": self.me_view(),
                "users": self.users_view(), "channels": self.channels_view(),
                "conversations": self.conversations_view(), "call": self.call_view(),
                "floors": {str(c): u for c, u in self.floors.items()},
                "settings": self.settings_view(), "link": self.link,
                "voice_available": self.voice_available,
                "discovered": [self._disc_view(s) for s in self.discovered],
                "serving": self.serving}

    def _emit_conn(self) -> None:
        self.emit({"ev": "conn", "conn": self.conn_view(), "me": self.me_view()})

    def _emit_settings(self) -> None:
        self.emit({"ev": "settings", "settings": self.settings_view(),
                   "voice_available": self.voice_available})

    def set_serving(self, invite: str, open_: bool) -> None:
        self.serving = {"invite": invite, "open": bool(open_)}
        self.emit({"ev": "serving", **self.serving})

    def clear_serving(self) -> None:
        """The embedded relay was stopped (the UI hides the invite box)."""
        if self.serving is not None:
            self.serving = None
            self.emit({"ev": "serving", "invite": None, "open": False})

    # ------------------------------------------------------------------ connection

    @property
    def connected(self) -> bool:
        return self.conn_state == "connected" and self.session is not None and not self.session.closed

    def connect(self, target: identity.Invite | str, *, persist: bool = True) -> None:
        """Start (or restart) connecting to ``target`` (Invite or invite string)."""
        if isinstance(target, str):
            target = identity.decode_invite(target)     # raises ValueError
        self.target = target
        self.server_name = target.name
        self._persist_target = persist
        if persist:
            self.config.invite = identity.encode_invite(target)
            self.config.auto_connect = True
            self.config.save()
        self._restart_conn()

    def disconnect(self) -> None:
        if self._conn_task:
            self._conn_task.cancel()
            self._conn_task = None
        self._drop_session("disconnected")
        if self._persist_target:
            self.config.auto_connect = False
            self.config.save()
        self.conn_state, self.conn_error = "disconnected", None
        self._emit_conn()

    def reconnect_now(self) -> None:
        if self.target is not None and self.conn_state != "disconnected":
            self._restart_conn()

    def _restart_conn(self) -> None:
        if self._conn_task:
            self._conn_task.cancel()
        self._drop_session("reconnecting")
        self._conn_task = asyncio.ensure_future(self._conn_loop(self.target))

    async def _conn_loop(self, target: identity.Invite) -> None:
        backoff = self.backoff_min
        session = None
        try:
            while not self._stopped:
                self.conn_state = "connecting"
                self._emit_conn()
                prof = self.config.link_profile()
                hello = M.encode_hello(self.config.name, prof.rate_bps)
                err = None
                try:
                    session, resp = await self.endpoint.connect(
                        (target.host, target.port), target.server_pubkey, target.psk, hello,
                        timeout=self.connect_timeout, profile=prof)
                except TimeoutError:
                    err = ERR_NO_RESPONSE
                except (OSError, ConnectionError) as e:
                    err = f"network error: {e}"
                if session is not None:
                    closed = self._loop.create_future()
                    try:
                        self._on_connected(session, resp, closed)
                    except ValueError as e:
                        session.close()
                        err = f"bad server response: {e}"
                    else:
                        backoff = self.backoff_min
                        reason = await closed
                        err = f"connection lost ({reason})"
                    session = None
                    self._on_session_lost()
                self.conn_state, self.conn_error = "connecting", err
                self._emit_conn()
                log.info("connection to %s:%s: %s; retrying in %.0f s", target.host, target.port,
                         err, backoff)
                await asyncio.sleep(backoff)
                backoff = min(backoff * 2, self.backoff_max)
        finally:
            if session is not None and not session.closed:
                session.close()

    def _on_connected(self, session, resp: bytes, closed: asyncio.Future) -> None:
        epoch, uid, server_name = M.decode_welcome(resp)
        self._session_gen += 1
        gen = self._session_gen

        def on_close(reason, gen=gen):
            if not closed.done():
                closed.set_result(reason)

        session.on_close = on_close
        if self.epoch is not None and epoch != self.epoch:
            self._reset_epoch()
        new_epoch = epoch != self.epoch
        self.epoch = epoch
        self.uid = uid
        self.server_name = server_name or self.target.name
        self.session = session
        self.synced = False
        self._presync_membership = []
        self.conn_state, self.conn_error = "connected", None
        session.send(M.encode([M.C_SYNC, 0 if new_epoch else epoch, 0 if new_epoch else self.last_eid]))
        session.on_datagram = self._on_datagram
        session.on_message = lambda data, gen=gen: self._on_message(data, gen)
        log.info("connected to %s (%s) as uid %d, epoch %d", self.server_name,
                 session.peer_addr, uid, epoch)
        self._emit_conn()
        if session.closed and not closed.done():     # closed before we hooked on_close
            closed.set_result(session.close_reason or "closed")

    def _drop_session(self, reason: str) -> None:
        s = self.session
        if s is not None:
            self.session = None
            if not s.closed:
                s.on_close = None
                s.close()
            self._on_session_lost()

    def _on_session_lost(self) -> None:
        self.session = None
        self.synced = False
        self.link = None
        self._stop_tx(flush=False)
        if self.call:
            self._set_call(None, "connection lost")
        for cid in list(self.floors):
            self._set_floor(cid, None, None)
        self._ptt_want.clear()
        if self._rx:
            self._rx.reset()

    def _send(self, msg: list, bulk: bool = False) -> bool:
        if not self.connected:
            return False
        self.session.send(M.encode(msg), bulk=bulk)
        return True

    # ------------------------------------------------------------------ server messages

    def _on_message(self, data: bytes, gen: int) -> None:
        if gen != self._session_gen:
            return
        try:
            msg = M.decode(data)
        except ValueError as e:
            log.warning("undecodable server message: %s", e)
            return
        try:
            self.handle_server_msg(msg)
        except Exception:
            log.exception("error handling server message %r", msg[:1])

    def handle_server_msg(self, msg: list) -> None:
        code = msg[0]
        h = self._handlers.get(code)
        if h is None:
            log.debug("ignoring unknown server message code %r", code)
            return
        try:
            h(self, msg)
        except (IndexError, TypeError, ValueError, KeyError) as e:
            log.warning("malformed server message %r: %s", msg, e)

    def _h_users(self, msg) -> None:
        users = {}
        for u in msg[1]:
            uid, name, fp, online = u[0], u[1], u[2], u[3]
            users[int(uid)] = {"uid": int(uid), "name": str(name), "fp": group_fp(fp),
                               "online": bool(online)}
        self.users = users
        self.emit({"ev": "users", "users": self.users_view()})

    def _h_user(self, msg) -> None:
        _, uid, name, fp, online = msg[:5]
        self.users[int(uid)] = {"uid": int(uid), "name": str(name), "fp": group_fp(fp),
                                "online": bool(online)}
        self.emit({"ev": "users", "users": self.users_view()})

    def _h_channels(self, msg) -> None:
        chans = {}
        for c in msg[1]:
            cid, name, members, joined = c[0], c[1], c[2], c[3]
            chans[int(cid)] = {"cid": int(cid), "name": str(name), "members": int(members),
                               "joined": bool(joined)}
        self.channels = chans
        self.emit({"ev": "channels", "channels": self.channels_view()})

    def _advance_eid(self, eid: int) -> None:
        if self.synced and eid > self.last_eid:
            self.last_eid = eid

    def _h_event(self, msg) -> None:
        _, eid, ts, kind = msg[:4]
        eid, ts = int(eid), int(ts)
        self._advance_eid(eid)
        if kind == M.EV_MSG:
            from_uid, tkind, tid, text = int(msg[4]), int(msg[5]), int(msg[6]), str(msg[7])
            if tkind == M.TARGET_CHANNEL:
                conv = f"c:{tid}"
            else:
                conv = f"u:{tid}" if from_uid == self.uid else f"u:{from_uid}"
            m = {"eid": eid, "ts": ts, "from": from_uid, "conv": conv, "text": text,
                 "pending": False, "cmid": None}
            if from_uid == self.uid and not self.synced:
                p = self._match_pending(conv, text)
                if p is not None:            # our message reached the server; the ack was lost
                    self._ack_pending(p, eid, ts)
                    return
            if self._store(m):
                self.emit({"ev": "message", "msg": self._msg_view(m)})
        elif kind in (M.EV_JOINED, M.EV_LEFT):
            uid, cid = int(msg[4]), int(msg[5])
            if self.synced:
                self._apply_membership(uid, cid, kind == M.EV_JOINED)
            else:   # S_CHANNELS at sync start already reflects events up to S_SYNC_DONE.last_eid
                self._presync_membership.append((eid, uid, cid, kind == M.EV_JOINED))

    def _apply_membership(self, uid: int, cid: int, joined: bool) -> None:
        ch = self.channels.get(cid)
        if ch is None:          # new channel: the relay follows our own JOINED with S_CHANNELS
            return
        if uid == self.uid:
            if ch["joined"] == joined:
                return
            ch["joined"] = joined
        ch["members"] = max(0, ch["members"] + (1 if joined else -1))
        self.emit({"ev": "channels", "channels": self.channels_view()})

    def _store(self, m: dict) -> bool:
        """Insert a confirmed message into its conversation (sorted by eid, deduped)."""
        lst = self.convs.setdefault(m["conv"], [])
        eid = m["eid"]
        if not lst or lst[-1]["eid"] < eid:
            lst.append(m)
        else:
            keys = [x["eid"] for x in lst]
            i = bisect.bisect_left(keys, eid)
            if i < len(lst) and lst[i]["eid"] == eid:
                return False
            lst.insert(i, m)
        if len(lst) > CONV_CAP:
            del lst[:len(lst) - CONV_CAP]
        return True

    def _match_pending(self, conv: str, text: str) -> dict | None:
        for p in self.pending.values():      # insertion order = oldest first
            if p["_gen"] is not None and p["_gen"] < self._session_gen and p["conv"] == conv \
                    and p["text"] == text:
                return p
        return None

    def _ack_pending(self, p: dict, eid: int, ts: int) -> None:
        self.pending.pop(p["cmid"], None)
        m = {"eid": eid, "ts": ts, "from": self.uid, "conv": p["conv"], "text": p["text"],
             "pending": False, "cmid": p["cmid"]}
        self._store(m)
        self.emit({"ev": "message_ack", "cmid": p["cmid"], "eid": eid, "ts": ts})

    def _h_send_ack(self, msg) -> None:
        _, cmid, eid, ts = msg[:4]
        eid, ts = int(eid), int(ts)
        self._advance_eid(eid)
        p = self.pending.get(cmid)
        if p is not None:
            self._ack_pending(p, eid, ts)

    def _h_sync_done(self, msg) -> None:
        _, epoch, last_eid = msg[:3]
        if epoch != self.epoch:
            log.warning("S_SYNC_DONE for epoch %r, expected %r", epoch, self.epoch)
        top = max((lst[-1]["eid"] for lst in self.convs.values() if lst), default=0)
        self.last_eid = max(self.last_eid, int(last_eid), top)
        self.synced = True
        pre, self._presync_membership = self._presync_membership, []
        for eid, uid, cid, joined in pre:
            if eid > int(last_eid):
                self._apply_membership(uid, cid, joined)
        self._flush_pending()

    def _h_call(self, msg) -> None:
        _, call_id, state, peer, mode, tx_stream, rx_stream, reason = (list(msg) + [None] * 8)[:8]
        if state == M.CALL_ENDED:
            if self.call is None or self.call["call_id"] == call_id:
                self._set_call(None, str(reason) if reason else "ended")
            return
        if state not in CALL_STATES:
            return
        try:
            mode = _c2.mode_name(mode)
        except (ValueError, KeyError):
            mode = str(mode)
        call = {"call_id": call_id, "peer": peer, "state": CALL_STATES[state], "mode": mode,
                "tx_stream": tx_stream, "rx_stream": rx_stream}
        self._set_call(call, None)

    def _h_floor(self, msg) -> None:
        _, cid, holder, stream = (list(msg) + [None] * 4)[:4]
        self._set_floor(int(cid), holder, stream)

    def _h_error(self, msg) -> None:
        code = msg[1] if len(msg) > 1 else 0
        text = str(msg[2]) if len(msg) > 2 else "server error"
        if code == 409:
            self._ptt_want.clear()
        self.error(text if code in (0, None) else f"{text} ({code})")

    _handlers = {M.S_USERS: _h_users, M.S_USER: _h_user, M.S_CHANNELS: _h_channels,
                 M.S_EVENT: _h_event, M.S_SEND_ACK: _h_send_ack, M.S_SYNC_DONE: _h_sync_done,
                 M.S_CALL: _h_call, M.S_FLOOR: _h_floor, M.S_ERROR: _h_error}

    def _reset_epoch(self) -> None:
        """The server restarted: every id we hold is meaningless now."""
        dropped = len(self.pending)
        self._stop_tx(flush=False)
        if self.call:
            self._set_call(None, "server restarted")
        self.users.clear()
        self.channels.clear()
        self.convs.clear()
        self.pending.clear()
        self.floors.clear()
        self._floor_streams.clear()
        self._ptt_want.clear()
        self.last_eid = 0
        self.epoch = None
        self.emit({"ev": "history_reset"})
        if dropped:
            self.error(f"server restarted: {dropped} unsent message(s) discarded")

    # ------------------------------------------------------------------ call / floor state

    def _set_call(self, call: dict | None, reason: str | None) -> None:
        prev = self.call
        if prev and prev.get("state") == "active" and (
                call is None or call["call_id"] != prev["call_id"] or call["state"] != "active"):
            self._stop_tx(flush=True, owner=("call", prev["call_id"]))
            if self._rx and prev.get("rx_stream") is not None:
                self._rx.reset(prev["rx_stream"])
        self.call = call
        if call and call["state"] == "active" and self.voice_available and call["tx_stream"] is not None:
            if self._tx_owner != ("call", call["call_id"]):
                self._start_tx(("call", call["call_id"]), call["tx_stream"], call["mode"])
        self.emit({"ev": "call", "call": self.call_view(), "reason": reason})

    def _set_floor(self, cid: int, holder, stream) -> None:
        prev = self.floors.get(cid)
        if holder is None:
            self.floors.pop(cid, None)
            self._floor_streams.pop(cid, None)
        else:
            self.floors[cid] = holder
            if stream is not None:
                self._floor_streams[cid] = stream
        if prev == self.uid and holder != self.uid:
            self._stop_tx(flush=True, owner=("floor", cid))
        if (holder is not None and holder == self.uid and stream is not None
                and self.voice_available and self._ptt_want.get(cid)):
            if self._tx_owner != ("floor", cid):
                self._start_tx(("floor", cid), stream, self.config.get("voice_mode"))
        if prev != holder:
            self.emit({"ev": "floor", "cid": cid, "holder": holder})

    # ------------------------------------------------------------------ voice

    def _start_tx(self, owner: tuple, stream_id: int, mode: str) -> None:
        self._stop_tx(flush=True)
        try:
            self._tx = VoiceTx(stream_id, mode, int(self.config.get("voice_bundle_ms")),
                               vox=self.config.vox, redundancy=self.config.redundancy,
                               codec_factory=self.codec_factory)
        except Exception as e:
            log.warning("cannot start voice TX: %s", e)
            self.error(f"cannot start voice: {e}")
            self._tx = None
            return
        self._tx_owner = owner

    def _stop_tx(self, flush: bool, owner: tuple | None = None) -> None:
        if self._tx is None or (owner is not None and owner != self._tx_owner):
            return
        tx, self._tx, self._tx_owner = self._tx, None, None
        if flush:
            self._send_voice(tx, tx.flush())
        tx.close()

    def _send_voice(self, tx: VoiceTx, bodies: list[bytes]) -> None:
        s = self.session
        if s is None or s.closed:
            return
        for b in bodies:
            if not s.send_datagram(b, max_age=tx.max_age) and not self._dgram_warned:
                self._dgram_warned = True
                log.warning("voice datagram of %d bytes does not fit the MTU (%d)", len(b),
                            s.profile.mtu)

    def push_pcm(self, pcm: bytes) -> None:
        """PCM s16le 8 kHz from the UI. Used only while transmitting; discarded otherwise."""
        tx = self._tx
        if tx is None or not self.connected:
            return
        if len(pcm) % 2:
            pcm = pcm[:-1]
        self._send_voice(tx, tx.push_pcm(pcm))

    @property
    def transmitting(self) -> bool:
        return self._tx is not None

    def _on_datagram(self, body: bytes) -> None:
        if not self.voice_available:
            return
        if self._rx is None:
            self._rx = VoiceRx(decoder_factory=self.codec_factory)
        self._rx.push(body, self._loop.time())
        if self._play_task is None or self._play_task.done():
            self._play_task = self._spawn(self._playout())

    async def _playout(self) -> None:
        loop = self._loop
        t0 = loop.time()
        n = 0
        while self._rx is not None and self._rx.active_streams():
            now = loop.time()
            pcm = self._rx.pull(now)
            for cb in list(self._audio_subs):
                try:
                    cb(pcm)
                except Exception:
                    log.exception("audio subscriber failed")
            n += 1
            nxt = t0 + n * CHUNK_S
            if nxt < loop.time() - 0.2:      # fell far behind (stalled loop): resync the clock
                t0, n = loop.time(), 0
                nxt = t0
            await asyncio.sleep(max(0.0, nxt - loop.time()))

    # ------------------------------------------------------------------ link stats

    async def _link_loop(self) -> None:
        while True:
            await asyncio.sleep(self.link_interval)
            if self.connected:
                st = self.session.stats()
                self.link = {"rtt_ms": st["rtt_ms"], "rttvar_ms": st["rttvar_ms"],
                             "loss": st["loss"], "tx_bps": st["tx_bps"], "rx_bps": st["rx_bps"],
                             "queue": st["queue"], "mtu": st["mtu"], "rate_bps": st["rate_bps"],
                             "profile": self.config.profile}
                self.emit({"ev": "link", "stats": self.link})

    # ------------------------------------------------------------------ sending

    def send_text(self, conv: str, text: str) -> dict | None:
        m = CONV_RE.fullmatch(conv) if isinstance(conv, str) else None
        if not m:
            self.error(f"bad conversation {conv!r}")
            return None
        if not isinstance(text, str) or not text.strip() or len(text) > MAX_TEXT:
            self.error(f"message empty or longer than {MAX_TEXT} chars")
            return None
        if self.uid is None:
            self.error("not connected")
            return None
        kind, tid = m.group(1), int(m.group(2))
        if kind == "u" and tid == self.uid:
            self.error("cannot send a direct message to yourself")
            return None
        self._cmid += 1
        p = {"eid": None, "ts": int(time.time()), "from": self.uid, "conv": conv, "text": text,
             "pending": True, "cmid": self._cmid, "_gen": None}
        self.pending[self._cmid] = p
        self.emit({"ev": "message", "msg": self._msg_view(p)})
        if self.connected and self.synced:
            self._flush_pending()
        return p

    def _flush_pending(self) -> None:
        """Send pending messages not yet sent in this session, oldest first, paced by a
        token bucket (``send_rate`` / ``send_burst``); the rest is retried by a timer."""
        if self._flush_timer is not None:
            self._flush_timer.cancel()
            self._flush_timer = None
        if not (self.connected and self.synced):
            return
        for p in list(self.pending.values()):
            if p["_gen"] == self._session_gen:
                continue
            now = time.monotonic()
            if self.send_rate > 0:
                self._send_tokens = min(self.send_burst,
                                        self._send_tokens + (now - self._send_t) * self.send_rate)
                self._send_t = now
                if self._send_tokens < 1.0:
                    wait = (1.0 - self._send_tokens) / self.send_rate
                    try:
                        loop = self._loop or asyncio.get_running_loop()
                    except RuntimeError:
                        return
                    self._flush_timer = loop.call_later(wait, self._flush_pending)
                    return
                self._send_tokens -= 1.0
            self._send_pending(p)

    def _send_pending(self, p: dict) -> None:
        kind, tid = p["conv"].split(":")
        target_kind = M.TARGET_CHANNEL if kind == "c" else M.TARGET_DM
        if self._send([M.C_SEND, p["cmid"], target_kind, int(tid), p["text"]]):
            p["_gen"] = self._session_gen

    # ------------------------------------------------------------------ settings

    def apply_settings(self, s: dict) -> None:
        if not isinstance(s, dict):
            self.error("settings must be an object")
            return
        ok, errs = validate_settings(s)
        for e in errs:
            self.error(e)
        cfg = self.config
        old_prof = cfg.link_profile()
        if "profile" in ok and ok["profile"] != cfg.profile:
            cfg.profile = ok["profile"]
            cfg.overrides = {k: v for k, v in cfg.overrides.items() if k not in PROFILE_KEYS}
        for k in PROFILE_KEYS:
            if k in ok:
                cfg.set_override(k, ok[k])
        if "vox" in ok:
            cfg.vox = ok["vox"]
        if "redundancy" in ok:
            cfg.redundancy = ok["redundancy"]
        renamed = "name" in ok and ok["name"] != cfg.name
        if renamed:
            cfg.name = ok["name"]
        cfg.save()
        new_prof = cfg.link_profile()

        if renamed:
            self._send([M.C_SET_NAME, cfg.name])
            if self.uid in self.users:
                self.users[self.uid]["name"] = cfg.name
            self._emit_conn()
            self.emit({"ev": "users", "users": self.users_view()})
        needs_reconnect = any(getattr(old_prof, f) != getattr(new_prof, f)
                              for f in old_prof.__dataclass_fields__
                              if f not in ("rate_bps", "voice_mode", "voice_bundle_ms", "name"))
        if needs_reconnect:
            self.reconnect_now()
        elif new_prof.rate_bps != old_prof.rate_bps and self.connected:
            self._send([M.C_RATE, new_prof.rate_bps])
            self.session.set_rate(new_prof.rate_bps)
        self._emit_settings()

    # ------------------------------------------------------------------ discovery

    @staticmethod
    def _disc_view(s: dict) -> dict:
        return {k: s.get(k) for k in ("name", "host", "port", "open", "fp")}

    async def discover(self, timeout: float | None = None) -> list[dict]:
        fn = self.discover_fn
        if fn is None:
            try:
                from lbc.server.discovery import discover as fn
            except ImportError:
                self.error("LAN discovery is not available")
                return []
        try:
            found = await fn(timeout=self.discover_timeout if timeout is None else timeout)
        except OSError as e:
            self.error(f"LAN discovery failed: {e}")
            return []
        self.discovered = [s for s in found if isinstance(s, dict)]
        self.emit({"ev": "discovered", "servers": [self._disc_view(s) for s in self.discovered]})
        return self.discovered

    # ------------------------------------------------------------------ UI ops

    async def handle_op(self, op: dict) -> None:
        """Execute one §8.1 UI op. Never raises; problems become ``error`` events."""
        if not isinstance(op, dict) or not isinstance(op.get("op"), str):
            self.error("malformed op")
            return
        name = op["op"]
        fn = getattr(self, f"_op_{name}", None)
        if fn is None:
            self.error(f"unknown op {name!r}")
            return
        try:
            r = fn(op)
            if asyncio.iscoroutine(r):
                await r
        except Exception as e:
            log.exception("op %s failed", name)
            self.error(f"{name} failed: {e}")

    def _need_conn(self) -> bool:
        if not self.connected:
            self.error("not connected to a server")
            return False
        return True

    def _need_voice(self) -> bool:
        if not self.voice_available:
            self.error(ERR_NO_VOICE)
            return False
        return True

    def _op_connect(self, op) -> None:
        try:
            inv = identity.decode_invite(str(op.get("invite", "")))
        except ValueError as e:
            self.conn_state, self.conn_error = "disconnected", f"invalid invite: {e}"
            self._emit_conn()
            return
        self.connect(inv)

    def _op_connect_discovered(self, op) -> None:
        host, port = op.get("host"), op.get("port")
        srv = next((s for s in self.discovered if s.get("host") == host and s.get("port") == port), None)
        if srv is None or not srv.get("open"):
            self.error("server not discovered or not open (closed networks need an invite)")
            return
        self.connect(identity.Invite(srv["host"], int(srv["port"]), srv["pubkey"],
                                     identity.OPEN_PSK, srv.get("name") or ""))

    def _op_disconnect(self, op) -> None:
        self.disconnect()

    def _op_set_name(self, op) -> None:
        self.apply_settings({"name": op.get("name")})

    def _op_settings(self, op) -> None:
        self.apply_settings(op.get("settings"))

    def _op_join(self, op) -> None:
        ch = op.get("channel")
        if not isinstance(ch, str) or not CHANNEL_RE.fullmatch(ch):
            self.error("invalid channel name (a-z 0-9 _ -, max 32)")
            return
        if self._need_conn():
            self._send([M.C_JOIN, ch])

    def _op_leave(self, op) -> None:
        cid = op.get("cid")
        if not _is_int(cid):
            self.error("leave needs an integer cid")
            return
        if self._need_conn():
            self._send([M.C_LEAVE, cid])

    def _op_list_channels(self, op) -> None:
        if self._need_conn():
            self._send([M.C_LIST])

    def _op_send(self, op) -> None:
        self.send_text(op.get("conv"), op.get("text"))

    def _op_call(self, op) -> None:
        uid = op.get("uid")
        if not self._need_voice():
            return
        if not _is_int(uid) or uid == self.uid:
            self.error("call needs another user's uid")
            return
        try:
            mode = _c2.mode_name(op.get("mode") or self.config.get("voice_mode"))
        except (ValueError, KeyError):
            self.error(f"unknown voice mode {op.get('mode')!r}")
            return
        if self.call:
            self.error("already in a call")
            return
        if self._need_conn():
            self._send([M.C_CALL, uid, mode])

    def _op_answer(self, op) -> None:
        call_id, accept = op.get("call_id"), bool(op.get("accept"))
        if not self.call or self.call["call_id"] != call_id:
            self.error("no such call")
            return
        if accept and not self._need_voice():
            accept = False
        if self._need_conn():
            self._send([M.C_ANSWER, call_id, accept])

    def _op_hangup(self, op) -> None:
        if not self.call:
            return
        if not self._send([M.C_HANGUP, self.call["call_id"]]):
            self._set_call(None, "hangup")

    def _op_ptt(self, op) -> None:
        cid, down = op.get("cid"), bool(op.get("down"))
        if not _is_int(cid):
            self.error("ptt needs an integer cid")
            return
        if down:
            if not self._need_voice() or not self._need_conn():
                return
            if self.call:
                self.error("busy in a call")
                return
            self._ptt_want[cid] = True
            self._send([M.C_PTT, cid, True])
        else:
            self._ptt_want.pop(cid, None)
            self._stop_tx(flush=True, owner=("floor", cid))   # END goes out before the release
            self._send([M.C_PTT, cid, False])

    def _op_discover(self, op) -> None:
        self._spawn(self.discover())
