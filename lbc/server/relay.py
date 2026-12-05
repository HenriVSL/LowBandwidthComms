"""LBC relay server (SPEC §5, §7).

Two layers:

* ``RelayState`` is the protocol state machine: users, channels, the event ring
  buffer, calls, PTT floors and voice forwarding. It knows nothing about sockets; it
  is driven by ``handshake`` / ``connected`` / ``message`` / ``datagram`` /
  ``disconnected`` calls and talks back through duck-typed session objects (anything
  with ``send(bytes, bulk=False)``, ``send_datagram(bytes, max_age)``, ``set_rate(bps)``
  and ``closed``). Timers (ringing timeout, max talk time) use the running asyncio loop.
* ``Relay`` is the networking glue: it creates the ``Endpoint`` (UDP or netsim), wires
  the transport callbacks to the state, optionally runs the LAN beacon, and builds
  invite strings. ``lbc client --serve`` embeds it.
"""
from __future__ import annotations

import asyncio
import logging
import re
import secrets
import socket
import time
import unicodedata
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from typing import Any

from lbc import identity, messages as M, wire
from lbc.transport import PROFILES, Endpoint, HandshakeRejected, LinkProfile

log = logging.getLogger(__name__)

MAX_NAME = 32
MAX_TEXT = 2000
MAX_CHANNELS = 1000
CHANNEL_RE = re.compile(r"[a-z0-9_-]{1,32}")
CODEC2_MODES = ("3200", "2400", "1600", "1400", "1300", "1200", "700C")

# S_ERROR codes
E_BAD_REQUEST = 400
E_FORBIDDEN = 403
E_NOT_FOUND = 404
E_BUSY = 409
E_RATE = 429
E_INTERNAL = 500


@dataclass
class RelayConfig:
    static_priv: bytes
    psk: bytes
    host: str = "0.0.0.0"
    port: int = 47800
    name: str = "lbc"
    allow_keys: set[bytes] | None = None
    default_channels: tuple[str, ...] = ("general",)
    history_limit: int = 10000
    sync_limit: int = 100
    profile: LinkProfile = field(default_factory=lambda: PROFILES["broadband"])
    discovery: bool = False            # send LAN beacons
    public_host: str | None = None     # host put into invites
    public_port: int | None = None     # port put into invites (when NAT/docker maps another)
    netsim_port: object | None = None  # tests: run on lbc.netsim instead of UDP
    ring_timeout: float = 60.0         # unanswered call ends after this (s)
    ptt_max_talk: float = 30.0         # floor is taken back after this (s)
    voice_max_age: float = 0.6         # forwarded VOICE datagrams older than this are dropped
    # --- abuse limits (SPEC §5.5); a rate <= 0 disables that bucket ---
    max_users: int = 1500              # known identities per epoch; new keys beyond are refused
                                       # (keeps a worst-case S_USERS list under messages.MAX_MESSAGE_SIZE)
    max_pending: int = 1024            # uid reservations of handshakes not yet confirmed
    pending_ttl: float | None = None   # reservation lifetime (s); None = profile.session_timeout + 30
    msg_rate: float = 10.0             # C_* messages per second per user ...
    msg_burst: float = 40.0            # ... and the bucket size
    slow_rate: float = 1.0             # C_SET_NAME / C_JOIN / C_LEAVE per second per user ...
    slow_burst: float = 3.0
    sync_min_interval: float = 5.0     # identical repeated C_SYNC within this window is ignored
    sync_rate: float = 0.2             # further (non-identical) C_SYNC in the same session ...
    sync_burst: float = 2.0
    error_rate: float = 5.0            # S_ERROR per second per session ...
    error_burst: float = 20.0
    rate_error_interval: float = 1.0   # at most one S_ERROR 429 per this many seconds
    max_channels_per_user: int = 10    # channels a user may create per epoch
    min_down_bps: int = 300            # floor for a non-zero client down_bps


class ProtoError(Exception):
    def __init__(self, code: int, text: str):
        super().__init__(text)
        self.code = code
        self.text = text


# ---------------------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------------------
_STRIP_CATEGORIES = ("Cc", "Cf", "Cs", "Co", "Cn")
# Bidi embedding / override / isolate controls and marks: they let a sender visually reorder
# the surrounding text (spoofing). Stripped from names and message text.
BIDI_CONTROLS = frozenset(chr(c) for c in (*range(0x202A, 0x202F), *range(0x2066, 0x206A),
                                           0x200E, 0x200F, 0x061C))
# Format characters emoji need (ZWJ sequences, tag sequences for subdivision flags).
_KEEP_FORMAT = frozenset(("\u200c", "\u200d", *(chr(c) for c in range(0xE0020, 0xE0080))))


def _name_char_ok(c: str) -> bool:
    if c in " \t\n" or c in _KEEP_FORMAT:
        return True
    return unicodedata.category(c) not in _STRIP_CATEGORIES


def sanitize_name(name: Any) -> str:
    """Strip control/format chars (keeping ZWJ / emoji tags; bidi controls always go),
    collapse whitespace, cap at 32 chars. May return ''."""
    if not isinstance(name, str):
        return ""
    out = "".join(c for c in name if _name_char_ok(c))
    out = " ".join(out.split())
    return out[:MAX_NAME].strip()


def sanitize_text(text: str) -> str:
    """Drop control characters except newline and tab, and bidi control characters."""
    return "".join(c for c in text if c in "\n\t" or (
        c not in BIDI_CONTROLS and unicodedata.category(c) != "Cc"))


class TokenBucket:
    """Classic token bucket; ``rate <= 0`` means unlimited."""
    __slots__ = ("rate", "burst", "tokens", "t")

    def __init__(self, rate: float, burst: float, now: float):
        self.rate = float(rate)
        self.burst = max(1.0, float(burst))
        self.tokens = self.burst
        self.t = now

    def take(self, now: float, n: float = 1.0) -> bool:
        if self.rate <= 0:
            return True
        self.tokens = min(self.burst, self.tokens + max(0.0, now - self.t) * self.rate)
        self.t = now
        if self.tokens < n:
            return False
        self.tokens -= n
        return True


def effective_rate(server_bps: int, client_bps: int) -> int:
    """min() of two pacing rates where 0 means 'unpaced / unknown'."""
    rates = [r for r in (int(server_bps or 0), int(client_bps or 0)) if r > 0]
    return min(rates) if rates else 0


def _int(v: Any, what: str) -> int:
    if type(v) is not int:
        raise ProtoError(E_BAD_REQUEST, f"{what} must be an integer")
    return v


def _bool(v: Any, what: str) -> bool:
    if isinstance(v, bool):
        return v
    if type(v) is int and v in (0, 1):
        return bool(v)
    raise ProtoError(E_BAD_REQUEST, f"{what} must be a boolean")


def _args(msg: list, n: int, name: str) -> list:
    if len(msg) < n + 1:
        raise ProtoError(E_BAD_REQUEST, f"{name}: expected {n} field(s)")
    return msg[1:n + 1]


class User:
    __slots__ = ("uid", "pubkey", "fp", "name", "session", "channels", "down_bps", "synced",
                 "ever_synced", "last_ref", "last_msg_ref", "created", "bucket", "slow",
                 "sync_bucket", "err_bucket", "last_429", "last_sync")

    def __init__(self, uid: int, pubkey: bytes, name: str, cfg: RelayConfig, now: float):
        self.uid = uid
        self.pubkey = pubkey
        self.fp = identity.short_fp(pubkey)
        self.name = name
        self.session = None
        self.channels: set[int] = set()
        self.down_bps = 0
        self.synced = False      # live pushes start once the session has sent C_SYNC
        self.ever_synced = False
        self.last_ref = 0        # newest eid of an event naming this user
        self.last_msg_ref = 0    # newest eid of a MSG event from / to this user
        self.created = 0         # channels created this epoch
        self.bucket = TokenBucket(cfg.msg_rate, cfg.msg_burst, now)
        self.slow = TokenBucket(cfg.slow_rate, cfg.slow_burst, now)
        self.sync_bucket = TokenBucket(cfg.sync_rate, cfg.sync_burst, now)
        self.err_bucket = TokenBucket(cfg.error_rate, cfg.error_burst, now)
        self.last_429 = float("-inf")
        self.last_sync: tuple | None = None   # (time, epoch, since) of this session's last C_SYNC

    @property
    def online(self) -> bool:
        return self.session is not None and not getattr(self.session, "closed", False)

    @property
    def live(self) -> bool:
        return self.synced and self.online

    def row(self) -> list:
        return [self.uid, self.name, self.fp, self.online]


class Channel:
    __slots__ = ("cid", "name", "members", "floor")

    def __init__(self, cid: int, name: str):
        self.cid = cid
        self.name = name
        self.members: set[int] = set()
        self.floor: Floor | None = None


class Floor:
    __slots__ = ("cid", "uid", "stream", "timer")

    def __init__(self, cid: int, uid: int, stream: int):
        self.cid, self.uid, self.stream = cid, uid, stream
        self.timer: asyncio.TimerHandle | None = None


class Call:
    __slots__ = ("call_id", "caller", "callee", "mode", "active", "caller_tx", "callee_tx",
                 "timer")

    def __init__(self, call_id, caller, callee, mode, caller_tx, callee_tx):
        self.call_id = call_id
        self.caller, self.callee, self.mode = caller, callee, mode
        self.active = False
        self.caller_tx, self.callee_tx = caller_tx, callee_tx
        self.timer: asyncio.TimerHandle | None = None

    def peer(self, uid: int) -> int:
        return self.callee if uid == self.caller else self.caller

    def tx(self, uid: int) -> int:
        return self.caller_tx if uid == self.caller else self.callee_tx


# ---------------------------------------------------------------------------------------
# protocol state
# ---------------------------------------------------------------------------------------
class RelayState:
    def __init__(self, config: RelayConfig):
        self.config = config
        self.epoch = secrets.randbelow(0xFFFFFFFF) + 1     # non-zero u32
        self.clock = time.monotonic                        # replaceable in tests
        self._uids: dict[bytes, int] = {}                  # pubkey -> uid of confirmed users
        # uids handed out in welcomes of handshakes not confirmed yet: pubkey -> (uid, expiry)
        self._reserved: OrderedDict[bytes, tuple[int, float]] = OrderedDict()
        self.users: dict[int, User] = {}                   # confirmed users only
        self.channels: dict[int, Channel] = {}
        self._chan_by_name: dict[str, int] = {}
        self.events: deque[tuple[int, tuple, bytes]] = deque(maxlen=max(1, config.history_limit))
        self.last_eid = 0
        self._next_uid = 1
        self._next_cid = 1
        self._next_call = 1
        self.calls: dict[int, Call] = {}
        self._call_of: dict[int, int] = {}                 # uid -> call_id
        self._streams: dict[int, tuple] = {}               # stream id -> ("call", call_id, uid) | ("floor", cid, uid)
        self._next_stream = secrets.randbelow(0xFFFF) + 1
        self._default_cids: list[int] = []
        for name in config.default_channels:
            try:
                ch = self._get_or_create_channel(self._channel_name(name))
            except ProtoError:
                log.warning("ignoring invalid default channel name %r", name)
                continue
            if ch.cid not in self._default_cids:
                self._default_cids.append(ch.cid)

    # ---- handshake / connection ------------------------------------------------------
    def handshake(self, pubkey: bytes, hello: bytes, addr=None) -> bytes:
        """Validate a client hello; return the welcome. Raises HandshakeRejected."""
        allow = self.config.allow_keys
        if allow is not None and pubkey not in allow:
            raise HandshakeRejected(f"key {identity.fingerprint(pubkey)} not in allowlist")
        try:
            ver, _name, _down = M.decode_hello(hello)
        except ValueError as e:
            raise HandshakeRejected(f"bad hello: {e}") from None
        if ver != M.PROTO_VER:
            raise HandshakeRejected(f"unsupported proto_ver {ver!r}")
        uid = self._uids.get(pubkey)
        if uid is None:
            uid = self._reserve(pubkey)
        return M.encode_welcome(self.epoch, uid, self.config.name)

    # A uid is only *reserved* at handshake time (the welcome must carry it) and becomes a
    # user when the session is confirmed. Reservations are bounded (oldest evicted) and
    # expire, so handshakes that never confirm cannot grow the state. Uids are never reused
    # within an epoch, so an evicted reservation can never alias another user.
    def _pending_ttl(self) -> float:
        ttl = self.config.pending_ttl
        return float(ttl) if ttl is not None else self.config.profile.session_timeout + 30.0

    def _expire_reservations(self, now: float) -> None:
        res = self._reserved
        while res:
            key, (_uid, exp) = next(iter(res.items()))
            if exp > now:
                break
            del res[key]

    def _reserve(self, pubkey: bytes) -> int:
        now = self.clock()
        self._expire_reservations(now)
        r = self._reserved.pop(pubkey, None)
        if r is not None:
            uid = r[0]
        else:
            if len(self.users) >= self.config.max_users and not self._prune_users():
                log.warning("refusing new identity %s: user limit (%d) reached",
                            identity.fingerprint(pubkey), self.config.max_users)
                raise HandshakeRejected("user limit reached")
            uid = self._next_uid
            self._next_uid += 1
            while len(self._reserved) >= max(1, self.config.max_pending):
                self._reserved.popitem(last=False)
        self._reserved[pubkey] = (uid, now + self._pending_ttl())
        return uid

    def _prune_users(self) -> bool:
        """Forget one offline user nothing refers to; True if one was removed.

        First choice: never synced and no MSG event in the ring buffer (its auto-join
        events are harmless). Second: no memberships and no event in the ring at all."""
        first_eid = self.events[0][0] if self.events else self.last_eid + 1
        tiers = (lambda u: not u.ever_synced and u.last_msg_ref < first_eid,
                 lambda u: not u.channels and u.last_ref < first_eid)
        for ok in tiers:
            for u in self.users.values():
                if u.session is None and u.uid not in self._call_of and ok(u):
                    self._forget(u)
                    return True
        return False

    def _forget(self, user: User) -> None:
        log.info("pruning offline user %d %r (%s)", user.uid, user.name, user.fp)
        for cid in user.channels:
            ch = self.channels.get(cid)
            if ch is not None:
                ch.members.discard(user.uid)
        del self.users[user.uid]
        if self._uids.get(user.pubkey) == user.uid:
            del self._uids[user.pubkey]

    def connected(self, session, hello: bytes) -> User | None:
        """A session is confirmed. Registers / updates the user and announces presence.
        Returns None (and closes the session) if the identity cannot be admitted."""
        pubkey = session.peer_pubkey
        try:
            _ver, raw_name, down = M.decode_hello(hello)
        except ValueError:
            raw_name, down = "", 0
        uid = self._uids.get(pubkey)
        if uid is None:
            r = self._reserved.pop(pubkey, None)
            reason = None
            if r is None:     # reservation expired / evicted: the client's uid is unknown
                reason = "uid reservation expired"
            elif len(self.users) >= self.config.max_users and not self._prune_users():
                reason = f"user limit ({self.config.max_users}) reached"
            if reason is not None:
                log.warning("closing confirmed session of %s: %s",
                            identity.fingerprint(pubkey), reason)
                try:
                    session.close("rejected")
                except Exception:
                    log.exception("close failed")
                return None
            uid = self._uids[pubkey] = r[0]
        name = sanitize_name(raw_name) or f"user-{identity.short_fp(pubkey)}"
        user = self.users.get(uid)
        new = user is None
        if new:
            user = self.users[uid] = User(uid, pubkey, name, self.config, self.clock())
        else:
            user.name = name
            if user.session is not None and user.session is not session:
                self._end_activity(user, "disconnected")
        user.session = session
        user.synced = False
        user.last_sync = None
        user.err_bucket = TokenBucket(self.config.error_rate, self.config.error_burst, self.clock())
        user.down_bps = self._floor_bps(int(down))
        self._apply_rate(user)
        log.info("user %d %r (%s) connected from %s", uid, name, user.fp,
                 getattr(session, "peer_addr", "?"))
        self._broadcast([M.S_USER, *user.row()], exclude=uid)
        if new:
            for cid in self._default_cids:
                self._join(user, self.channels[cid])
        return user

    def disconnected(self, session, reason: str = "") -> None:
        user = self._user_of_session(session)
        if user is None:
            return
        user.session = None
        user.synced = False
        log.info("user %d %r disconnected (%s)", user.uid, user.name, reason)
        self._end_activity(user, "disconnected")
        if reason != "replaced":     # a replacement session announces itself right away
            self._broadcast([M.S_USER, *user.row()], exclude=user.uid)

    def _user_of_session(self, session) -> User | None:
        uid = self._uids.get(getattr(session, "peer_pubkey", b""))
        user = self.users.get(uid) if uid is not None else None
        if user is None or user.session is not session:
            return None
        return user

    def _floor_bps(self, bps: int) -> int:
        """0 = no client limit; anything else is raised to ``min_down_bps``."""
        if bps <= 0:
            return 0
        return max(bps, int(self.config.min_down_bps))

    def _apply_rate(self, user: User) -> None:
        if user.session is None:
            return
        try:
            user.session.set_rate(effective_rate(self.config.profile.rate_bps, user.down_bps))
        except Exception:
            log.exception("set_rate failed")

    # ---- messages --------------------------------------------------------------------
    _SLOW_CODES = frozenset((M.C_SET_NAME, M.C_JOIN, M.C_LEAVE))

    @staticmethod
    def _releases(msg: list) -> bool:
        """Messages that only free resources are never rate limited (a throttled client
        must still be able to hang up / release the floor)."""
        code = msg[0]
        return code == M.C_HANGUP or (code == M.C_PTT and len(msg) > 2 and msg[2] in (False, 0))

    def _charge(self, user: User, code: Any) -> None:
        now = self.clock()
        if not user.bucket.take(now):
            raise ProtoError(E_RATE, "rate limit exceeded, slow down")
        if type(code) is int and code in self._SLOW_CODES and not user.slow.take(now):
            raise ProtoError(E_RATE, "too many join/leave/name changes, slow down")

    def message(self, user: User, data: bytes) -> None:
        """Handle one reliable message from ``user``. Never raises."""
        code = None
        try:
            try:
                msg = M.decode(data, max_size=M.MAX_CLIENT_MESSAGE)
            except ValueError as e:
                self._charge(user, None)
                raise ProtoError(E_BAD_REQUEST, f"malformed message: {e}") from None
            code = msg[0]
            if not self._releases(msg):
                self._charge(user, code)
            handler = self._handlers.get(code)
            if handler is None:
                raise ProtoError(E_BAD_REQUEST, f"unknown message code {code}")
            handler(self, user, msg)
        except ProtoError as e:
            log.info("user %d: code %s -> error %d %s", user.uid, code, e.code, e.text)
            self._send_error(user, e.code, e.text)
        except Exception:
            log.exception("user %d: error handling message code %s", user.uid, code)
            self._send_error(user, E_INTERNAL, "internal server error")

    def _send_error(self, user: User, code: int, text: str) -> None:
        """S_ERROR, capped per session; 429 at most once per ``rate_error_interval``."""
        now = self.clock()
        if code == E_RATE:
            if now - user.last_429 < self.config.rate_error_interval:
                return
            user.last_429 = now
        if not user.err_bucket.take(now):
            return
        self._send(user, [M.S_ERROR, code, text])

    def _send(self, user: User, msg: list, bulk: bool = False) -> None:
        self._send_raw(user, M.encode(msg), bulk)

    @staticmethod
    def _send_raw(user: User, data: bytes, bulk: bool = False) -> None:
        s = user.session
        if s is None or getattr(s, "closed", False):
            return
        try:
            s.send(data, bulk=bulk)
        except Exception:
            log.exception("send to user %d failed", user.uid)

    def _broadcast(self, msg: list, exclude: int | None = None) -> None:
        data = M.encode(msg)
        for u in self.users.values():
            if u.uid != exclude and u.live:
                self._send_raw(u, data)

    def _channel_rows(self, user: User) -> list:
        return [[c.cid, c.name, len(c.members), c.cid in user.channels]
                for c in self.channels.values()]

    def _send_channels(self, user: User) -> None:
        self._send(user, [M.S_CHANNELS, self._channel_rows(user)])

    # C_SYNC [1, epoch, since_eid]
    def _on_sync(self, user: User, msg: list) -> None:
        epoch, since = _args(msg, 2, "C_SYNC")
        epoch, since = _int(epoch, "epoch"), _int(since, "since_eid")
        now = self.clock()
        prev = user.last_sync
        if prev is not None:      # not the first sync of this session
            if (prev[1], prev[2]) == (epoch, since) and now - prev[0] < self.config.sync_min_interval:
                log.debug("user %d: ignoring repeated C_SYNC", user.uid)
                return
            if not user.sync_bucket.take(now):
                raise ProtoError(E_RATE, "too many C_SYNC requests")
        user.last_sync = (now, epoch, since)
        if epoch != self.epoch:
            since = 0
        user.synced = True
        user.ever_synced = True
        self._send(user, [M.S_USERS, [u.row() for u in self.users.values()]])
        self._send_channels(user)
        picked = []
        limit = max(0, self.config.sync_limit)
        if limit:
            for eid, vis, data in reversed(self.events):
                if eid <= since:
                    break
                if self._visible(user, vis):
                    picked.append(data)
                    if len(picked) >= limit:
                        break
        for data in reversed(picked):
            self._send_raw(user, data, bulk=True)
        for cid in user.channels:
            fl = self.channels[cid].floor
            if fl is not None:
                self._send(user, [M.S_FLOOR, cid, fl.uid, fl.stream], bulk=True)
        self._send(user, [M.S_SYNC_DONE, self.epoch, self.last_eid], bulk=True)

    @staticmethod
    def _visible(user: User, vis: tuple) -> bool:
        if vis[0] == M.TARGET_CHANNEL:
            return vis[1] in user.channels
        return user.uid in vis[1:]

    # C_JOIN [2, name]
    def _on_join(self, user: User, msg: list) -> None:
        (name,) = _args(msg, 1, "C_JOIN")
        ch = self._get_or_create_channel(self._channel_name(name), creator=user)
        if ch.cid not in user.channels:
            self._join(user, ch)
        self._send_channels(user)
        if ch.floor is not None:
            self._send(user, [M.S_FLOOR, ch.cid, ch.floor.uid, ch.floor.stream])

    @staticmethod
    def _channel_name(name: Any) -> str:
        if not isinstance(name, str):
            raise ProtoError(E_BAD_REQUEST, "channel name must be a string")
        name = name.strip().lstrip("#").lower()
        if not CHANNEL_RE.fullmatch(name):
            raise ProtoError(E_BAD_REQUEST, "invalid channel name (allowed: [a-z0-9_-]{1,32})")
        return name

    def _get_or_create_channel(self, name: str, creator: User | None = None) -> Channel:
        cid = self._chan_by_name.get(name)
        if cid is not None:
            return self.channels[cid]
        if len(self.channels) >= MAX_CHANNELS:
            raise ProtoError(E_FORBIDDEN, "too many channels")
        if creator is not None:
            if creator.created >= self.config.max_channels_per_user:
                raise ProtoError(E_FORBIDDEN, "channel creation limit reached "
                                 f"({self.config.max_channels_per_user} per user)")
            creator.created += 1
        ch = Channel(self._next_cid, name)
        self._next_cid += 1
        self.channels[ch.cid] = ch
        self._chan_by_name[name] = ch.cid
        log.info("channel %d #%s created", ch.cid, name)
        return ch

    def _join(self, user: User, ch: Channel) -> None:
        ch.members.add(user.uid)
        user.channels.add(ch.cid)
        self._emit(M.EV_JOINED, (M.TARGET_CHANNEL, ch.cid), [user.uid, ch.cid])

    # C_LEAVE [3, cid]
    def _on_leave(self, user: User, msg: list) -> None:
        (cid,) = _args(msg, 1, "C_LEAVE")
        ch = self._channel(_int(cid, "cid"))
        if ch.cid not in user.channels:
            raise ProtoError(E_BAD_REQUEST, f"not a member of #{ch.name}")
        if ch.floor is not None and ch.floor.uid == user.uid:
            self._release_floor(ch)
        self._emit(M.EV_LEFT, (M.TARGET_CHANNEL, ch.cid), [user.uid, ch.cid])
        ch.members.discard(user.uid)
        user.channels.discard(ch.cid)
        self._send_channels(user)

    def _channel(self, cid: int) -> Channel:
        ch = self.channels.get(cid)
        if ch is None:
            raise ProtoError(E_NOT_FOUND, f"no channel {cid}")
        return ch

    # C_SEND [4, cmid, target_kind, target_id, text]
    def _on_send(self, user: User, msg: list) -> None:
        cmid, kind, target, text = _args(msg, 4, "C_SEND")
        cmid, kind, target = _int(cmid, "cmid"), _int(kind, "target_kind"), _int(target, "target_id")
        if not isinstance(text, str):
            raise ProtoError(E_BAD_REQUEST, "text must be a string")
        if len(text) > MAX_TEXT:
            raise ProtoError(E_BAD_REQUEST, f"text longer than {MAX_TEXT} characters")
        text = sanitize_text(text)
        if not text.strip():
            raise ProtoError(E_BAD_REQUEST, "empty message")
        if kind == M.TARGET_CHANNEL:
            ch = self._channel(target)
            if ch.cid not in user.channels:
                raise ProtoError(E_FORBIDDEN, f"not a member of #{ch.name}")
            vis = (M.TARGET_CHANNEL, ch.cid)
        elif kind == M.TARGET_DM:
            if target not in self.users:
                raise ProtoError(E_NOT_FOUND, f"no user {target}")
            vis = (M.TARGET_DM, user.uid, target)
        else:
            raise ProtoError(E_BAD_REQUEST, f"bad target_kind {kind}")
        eid, ts = self._emit(M.EV_MSG, vis, [user.uid, kind, target, text], ack=(user, cmid))
        log.debug("msg eid=%d from %d to %d:%d (%d chars)", eid, user.uid, kind, target, len(text))

    # C_LIST [5]
    def _on_list(self, user: User, msg: list) -> None:
        self._send_channels(user)

    # C_SET_NAME [6, name]
    def _on_set_name(self, user: User, msg: list) -> None:
        (name,) = _args(msg, 1, "C_SET_NAME")
        if not isinstance(name, str):
            raise ProtoError(E_BAD_REQUEST, "name must be a string")
        name = sanitize_name(name)
        if not name:
            raise ProtoError(E_BAD_REQUEST, "empty name")
        user.name = name
        self._broadcast([M.S_USER, *user.row()])

    # C_RATE [7, down_bps]
    def _on_rate(self, user: User, msg: list) -> None:
        (bps,) = _args(msg, 1, "C_RATE")
        bps = _int(bps, "down_bps")
        if bps < 0:
            raise ProtoError(E_BAD_REQUEST, "down_bps must be >= 0")
        user.down_bps = self._floor_bps(bps)
        self._apply_rate(user)

    # ---- events ----------------------------------------------------------------------
    def _emit(self, kind: int, vis: tuple, fields: list, ack=None) -> tuple[int, int]:
        """Store an event in the ring buffer and deliver it to visible online users."""
        self.last_eid += 1
        eid, ts = self.last_eid, int(time.time())
        data = M.encode([M.S_EVENT, eid, ts, kind, *fields])
        self.events.append((eid, vis, data))
        refs = {fields[0], *(vis[1:] if vis[0] == M.TARGET_DM else ())}
        for uid in refs:
            u = self.users.get(uid)
            if u is not None:
                u.last_ref = eid
                if kind == M.EV_MSG:
                    u.last_msg_ref = eid
        if ack is not None:
            sender, cmid = ack
            self._send(sender, [M.S_SEND_ACK, cmid, eid, ts])
        if vis[0] == M.TARGET_CHANNEL:
            uids = self.channels[vis[1]].members
        else:
            uids = set(vis[1:])
        for uid in uids:
            u = self.users.get(uid)
            if u is not None and u.live:
                self._send_raw(u, data)
        return eid, ts

    # ---- calls -----------------------------------------------------------------------
    def _alloc_stream(self, kind: str, ref: int, uid: int) -> int:
        for _ in range(0x10000):
            sid = self._next_stream
            self._next_stream = self._next_stream % 0xFFFF + 1     # 1..65535
            if sid not in self._streams:
                self._streams[sid] = (kind, ref, uid)
                return sid
        raise ProtoError(E_BUSY, "no free voice stream ids")

    def _call_msg(self, call: Call, uid: int, state: int, reason: str = "") -> list:
        peer = call.peer(uid)
        return [M.S_CALL, call.call_id, state, peer, call.mode, call.tx(uid), call.tx(peer), reason]

    # C_CALL [10, uid, mode]
    def _on_call(self, user: User, msg: list) -> None:
        target, mode = _args(msg, 2, "C_CALL")
        target = _int(target, "uid")
        if type(mode) is int:
            mode = str(mode)
        if not isinstance(mode, str) or mode.upper() not in CODEC2_MODES:
            raise ProtoError(E_BAD_REQUEST, f"unknown codec2 mode {mode!r}")
        mode = mode.upper()
        if target == user.uid:
            raise ProtoError(E_BAD_REQUEST, "cannot call yourself")
        peer = self.users.get(target)
        if peer is None:
            raise ProtoError(E_NOT_FOUND, f"no user {target}")
        if not peer.online:
            raise ProtoError(E_NOT_FOUND, f"{peer.name} is offline")
        if user.uid in self._call_of:
            raise ProtoError(E_BUSY, "you are already in a call")
        if target in self._call_of:
            raise ProtoError(E_BUSY, f"{peer.name} is busy")
        call_id = self._next_call
        self._next_call += 1
        a_tx = self._alloc_stream("call", call_id, user.uid)
        b_tx = self._alloc_stream("call", call_id, target)
        call = Call(call_id, user.uid, target, mode, a_tx, b_tx)
        self.calls[call_id] = call
        self._call_of[user.uid] = call_id
        self._call_of[target] = call_id
        call.timer = asyncio.get_running_loop().call_later(
            self.config.ring_timeout, self._end_call, call, "timeout")
        log.info("call %d: %d -> %d mode %s ringing", call_id, user.uid, target, mode)
        self._send(user, self._call_msg(call, user.uid, M.CALL_OUTGOING))
        self._send(peer, self._call_msg(call, target, M.CALL_INCOMING))

    def _user_call(self, user: User, call_id: Any) -> Call:
        call = self.calls.get(_int(call_id, "call_id"))
        if call is None:
            raise ProtoError(E_NOT_FOUND, f"no call {call_id}")
        if user.uid not in (call.caller, call.callee):
            raise ProtoError(E_FORBIDDEN, "not your call")
        return call

    # C_ANSWER [11, call_id, accept]
    def _on_answer(self, user: User, msg: list) -> None:
        call_id, accept = _args(msg, 2, "C_ANSWER")
        call = self._user_call(user, call_id)
        accept = _bool(accept, "accept")
        if user.uid != call.callee:
            raise ProtoError(E_FORBIDDEN, "only the callee can answer")
        if call.active:
            raise ProtoError(E_BUSY, "call already active")
        if not accept:
            self._end_call(call, "declined")
            return
        call.active = True
        if call.timer is not None:
            call.timer.cancel()
            call.timer = None
        log.info("call %d active", call.call_id)
        for uid in (call.caller, call.callee):
            u = self.users.get(uid)
            if u is not None:
                self._send(u, self._call_msg(call, uid, M.CALL_ACTIVE))

    # C_HANGUP [12, call_id]
    def _on_hangup(self, user: User, msg: list) -> None:
        (call_id,) = _args(msg, 1, "C_HANGUP")
        call = self._user_call(user, call_id)
        self._end_call(call, "hangup")

    def _end_call(self, call: Call, reason: str) -> None:
        if self.calls.pop(call.call_id, None) is None:
            return
        if call.timer is not None:
            call.timer.cancel()
            call.timer = None
        for uid in (call.caller, call.callee):
            if self._call_of.get(uid) == call.call_id:
                del self._call_of[uid]
        for sid in (call.caller_tx, call.callee_tx):
            self._streams.pop(sid, None)
        log.info("call %d ended: %s", call.call_id, reason)
        for uid in (call.caller, call.callee):
            u = self.users.get(uid)
            if u is not None:
                self._send(u, self._call_msg(call, uid, M.CALL_ENDED, reason))

    # ---- PTT floor -------------------------------------------------------------------
    # C_PTT [13, cid, down]
    def _on_ptt(self, user: User, msg: list) -> None:
        cid, down = _args(msg, 2, "C_PTT")
        ch = self._channel(_int(cid, "cid"))
        down = _bool(down, "down")
        if ch.cid not in user.channels:
            raise ProtoError(E_FORBIDDEN, f"not a member of #{ch.name}")
        fl = ch.floor
        if not down:
            if fl is not None and fl.uid == user.uid:
                self._release_floor(ch)
            return
        if fl is not None:
            if fl.uid == user.uid:     # repeated request: re-confirm
                self._send(user, [M.S_FLOOR, ch.cid, fl.uid, fl.stream])
                return
            raise ProtoError(E_BUSY, f"floor in #{ch.name} is busy")
        fl = ch.floor = Floor(ch.cid, user.uid, self._alloc_stream("floor", ch.cid, user.uid))
        fl.timer = asyncio.get_running_loop().call_later(
            self.config.ptt_max_talk, self._floor_timeout, ch, fl)
        log.debug("floor #%s -> user %d stream %d", ch.name, user.uid, fl.stream)
        self._floor_update(ch)

    def _floor_timeout(self, ch: Channel, fl: Floor) -> None:
        if ch.floor is fl:
            log.info("floor #%s: max talk time reached for user %d", ch.name, fl.uid)
            self._release_floor(ch)

    def _release_floor(self, ch: Channel) -> None:
        fl = ch.floor
        if fl is None:
            return
        ch.floor = None
        if fl.timer is not None:
            fl.timer.cancel()
        self._streams.pop(fl.stream, None)
        self._floor_update(ch)

    def _floor_update(self, ch: Channel) -> None:
        fl = ch.floor
        msg = [M.S_FLOOR, ch.cid, fl.uid if fl else None, fl.stream if fl else None]
        data = M.encode(msg)
        for uid in ch.members:
            u = self.users.get(uid)
            if u is not None and u.live:
                self._send_raw(u, data)

    def _end_activity(self, user: User, reason: str) -> None:
        """End the user's call and release floors it holds (disconnect / replacement)."""
        call_id = self._call_of.get(user.uid)
        if call_id is not None and call_id in self.calls:
            self._end_call(self.calls[call_id], reason)
        for cid in list(user.channels):
            ch = self.channels.get(cid)
            if ch is not None and ch.floor is not None and ch.floor.uid == user.uid:
                self._release_floor(ch)

    # ---- voice -----------------------------------------------------------------------
    def datagram(self, user: User, body: bytes) -> None:
        """Forward a VOICE datagram body if ``user`` owns its stream id (§5.4)."""
        try:
            stream, _ = wire.decode_varint(body, 0)
        except ValueError:
            return
        owner = self._streams.get(stream)
        if owner is None or owner[2] != user.uid:
            return
        kind, ref, _uid = owner
        if kind == "call":
            call = self.calls.get(ref)
            if call is None or not call.active:
                return
            targets = [self.users.get(call.peer(user.uid))]
        else:
            ch = self.channels.get(ref)
            if ch is None or ch.floor is None or ch.floor.stream != stream:
                return
            targets = [self.users.get(uid) for uid in ch.members if uid != user.uid]
        max_age = self.config.voice_max_age
        for u in targets:
            if u is not None and u.online:
                try:
                    u.session.send_datagram(body, max_age)
                except Exception:
                    log.exception("voice forward to user %d failed", u.uid)

    # ---- teardown --------------------------------------------------------------------
    def shutdown(self) -> None:
        for call in list(self.calls.values()):
            if call.timer is not None:
                call.timer.cancel()
        for ch in self.channels.values():
            if ch.floor is not None and ch.floor.timer is not None:
                ch.floor.timer.cancel()

    _handlers = {
        M.C_SYNC: _on_sync,
        M.C_JOIN: _on_join,
        M.C_LEAVE: _on_leave,
        M.C_SEND: _on_send,
        M.C_LIST: _on_list,
        M.C_SET_NAME: _on_set_name,
        M.C_RATE: _on_rate,
        M.C_CALL: _on_call,
        M.C_ANSWER: _on_answer,
        M.C_HANGUP: _on_hangup,
        M.C_PTT: _on_ptt,
    }


# ---------------------------------------------------------------------------------------
# networking glue
# ---------------------------------------------------------------------------------------
def guess_lan_ip() -> str:
    """Best-effort primary IPv4 address of this host (no packets are sent)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("10.255.255.255", 1))
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


class Relay:
    def __init__(self, config: RelayConfig):
        self.config = config
        self.state = RelayState(config)
        self.epoch = self.state.epoch
        self.pubkey = identity.public_key(config.static_priv)
        self.fingerprint = identity.fingerprint(self.pubkey)
        self.endpoint: Endpoint | None = None
        self._beacon = None

    @property
    def open(self) -> bool:
        return self.config.psk == identity.OPEN_PSK

    @property
    def local_addr(self) -> tuple:
        return self.endpoint.local_addr if self.endpoint is not None else (self.config.host, self.config.port)

    async def start(self) -> None:
        cfg = self.config
        self.endpoint = await Endpoint.create(cfg.static_priv, bind=(cfg.host, cfg.port),
                                              profile=cfg.profile, psk=cfg.psk,
                                              netsim_port=cfg.netsim_port)
        self.endpoint.on_handshake = self.state.handshake
        self.endpoint.on_session = self._on_session
        log.info("relay %r listening on %s:%s (epoch %d, %s, fingerprint %s)", cfg.name,
                 *self.local_addr[:2], self.epoch, "OPEN" if self.open else "psk",
                 self.fingerprint)
        if cfg.discovery and cfg.netsim_port is None:
            from lbc.server.discovery import BeaconSender
            self._beacon = BeaconSender(self.local_addr[1], self.pubkey, cfg.name, self.open)
            await self._beacon.start()

    async def stop(self) -> None:
        if self._beacon is not None:
            await self._beacon.stop()
            self._beacon = None
        self.state.shutdown()
        if self.endpoint is not None:
            await self.endpoint.close()

    def _on_session(self, session, hello: bytes) -> None:
        user = self.state.connected(session, hello)
        if user is None:
            return
        session.on_close = lambda reason, s=session: self.state.disconnected(s, reason)
        session.on_datagram = lambda body, u=user, s=session: (
            self.state.datagram(u, body) if u.session is s else None)
        session.on_message = lambda data, u=user, s=session: (
            self.state.message(u, data) if u.session is s else None)

    def invite(self, host: str | None = None) -> str:
        host = host or self.config.public_host
        if not host:
            bound = self.local_addr[0]
            host = bound if bound not in ("0.0.0.0", "::", "") else guess_lan_ip()
        port = self.config.public_port or int(self.local_addr[1])
        return identity.encode_invite(identity.Invite(host, port, self.pubkey,
                                                      self.config.psk, self.config.name))
