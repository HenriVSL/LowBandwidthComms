"""LBC transport: Endpoint / Session over UDP or the netsim (SPEC §4, §10.2).

Design overview
---------------
* ``Endpoint`` owns one socket (asyncio UDP or a ``netsim.SimPort``), demultiplexes
  packets by type and receiver session id, runs Noise handshakes (initiator side in
  ``connect``, responder side when ``psk`` is set) and keeps the session table.
* ``Session`` is a single-threaded state machine driven by one timer: ``_run`` handles
  timeouts / RTO / keepalive, then builds and sends datagrams while the pacing token
  bucket allows, then re-arms the timer for the next interesting instant. Incoming
  packets and API calls only mutate state and ``_kick`` the scheduler (``call_soon``),
  so frames queued in the same loop iteration share one datagram.
* Reliable messages are fragmented when they are *committed* (seq numbers assigned at
  first transmission time, so priority ordering between normal and bulk is real).
"""
from __future__ import annotations

import asyncio
import copy
import logging
import secrets
import socket
import struct
import time
from bisect import insort
from collections import deque
from dataclasses import dataclass, replace as _dc_replace
from typing import Callable

from lbc import crypto, wire

log = logging.getLogger(__name__)

IP_UDP_OVERHEAD = 28
TAG_LEN = 16
MAX_COUNTER = 2**48
SACK_BITS = 128           # max bits in an ACK's sack field; also caps the in-flight seq range
RCV_LIMIT = 4096          # receiver accepts seq < cum + RCV_LIMIT
MAX_MESSAGE = 1 << 20     # largest reassembled reliable message accepted (bytes)
ACK_RESERVE = 12          # room kept next to a full REL fragment for a typical piggybacked ACK
VOICE_QUEUE_MAX = 256
MIN_FIRST_FRAGMENT = 48   # don't start a message in a datagram with less room than this

CLOSE_REASONS = {wire.CLOSE_NORMAL: "closed", wire.CLOSE_REPLACED: "replaced",
                 wire.CLOSE_TIMEOUT: "timeout", wire.CLOSE_REJECTED: "rejected"}
REASON_CODES = {"replaced": wire.CLOSE_REPLACED, "timeout": wire.CLOSE_TIMEOUT,
                "rejected": wire.CLOSE_REJECTED}


# --------------------------------------------------------------------------------------
# Link profiles
# --------------------------------------------------------------------------------------
@dataclass
class LinkProfile:
    name: str
    mtu: int                # max UDP payload bytes
    rate_bps: int           # pacing rate, 0 = unpaced
    rto_initial: float      # seconds
    rto_min: float
    rto_max: float
    ack_delay: float
    keepalive: float
    session_timeout: float
    window: int             # max unacked datagrams carrying REL frames
    voice_mode: str
    voice_bundle_ms: int
    sync_limit: int

    def replace(self, **kw) -> "LinkProfile":
        return _dc_replace(self, **kw)


def _mk(name, mtu, rate, rto_i, rto_min, rto_max, ack, keepalive, window, vmode, vbundle, sync):
    return LinkProfile(name, mtu, rate, rto_i / 1000, rto_min / 1000, rto_max / 1000, ack / 1000,
                       float(keepalive), max(3.0 * keepalive, 90.0), window, vmode, vbundle, sync)


PROFILES: dict[str, LinkProfile] = {
    "lan": _mk("lan", 1200, 0, 300, 100, 10000, 10, 15, 64, "3200", 40, 500),
    "broadband": _mk("broadband", 1200, 0, 500, 200, 30000, 25, 25, 64, "3200", 60, 500),
    "satcom": _mk("satcom", 576, 16000, 3000, 1000, 60000, 200, 60, 32, "1600", 160, 100),
    "narrow": _mk("narrow", 256, 2400, 4000, 1500, 60000, 400, 120, 8, "1200", 320, 30),
}


class HandshakeRejected(Exception):
    """Raised by ``Endpoint.on_handshake`` to refuse a client."""


# --------------------------------------------------------------------------------------
# Endpoint
# --------------------------------------------------------------------------------------
class _UdpProtocol(asyncio.DatagramProtocol):
    def __init__(self, ep: "Endpoint"):
        self.ep = ep

    def datagram_received(self, data, addr):
        self.ep._on_packet(data, (addr[0], addr[1]))

    def error_received(self, exc):
        log.debug("UDP error: %s", exc)


class _Attempt:
    __slots__ = ("sid", "hs", "addr", "server_pubkey", "profile", "fut", "sent")

    def __init__(self, sid, hs, addr, server_pubkey, profile, fut, sent):
        self.sid, self.hs, self.addr = sid, hs, addr
        self.server_pubkey, self.profile, self.fut, self.sent = server_pubkey, profile, fut, sent


class Endpoint:
    """One UDP socket (or a netsim port). Can be responder (server) and/or initiator (client)."""

    hs_retry_base = 1.0      # first handshake retry after this many seconds (doubles, cap rto_max)
    hs_rate = 5.0            # handshakes / s accepted per source IP (token bucket) ...
    hs_burst = 20.0          # ... with this burst

    def __init__(self, static_priv: bytes, profile: LinkProfile, psk: bytes | None):
        self.static_priv = static_priv
        self.static_pub = crypto.public_key(static_priv)
        self.profile = profile
        self.psk = psk
        self.on_handshake: Callable[[bytes, bytes, tuple], bytes] | None = None
        self.on_session: Callable[["Session", bytes], None] | None = None
        self.on_beacon: Callable[[bytes, tuple], None] | None = None
        self._loop = asyncio.get_running_loop()
        self._udp: asyncio.DatagramTransport | None = None
        self._port = None
        self._sessions: dict[int, Session] = {}       # local sid -> session (incl. pending)
        self._attempts: dict[int, _Attempt] = {}      # local sid -> outstanding HS_INIT
        self._by_key: dict[bytes, Session] = {}       # confirmed responder sessions
        self._last_ts: dict[bytes, int] = {}          # anti-replay: peer static -> last ts
        self._hs_buckets: dict[str, list[float]] = {}
        self._last_sent_ts = 0
        self.closed = False

    @classmethod
    async def create(cls, static_priv: bytes, *, bind=("0.0.0.0", 0), profile: LinkProfile,
                     psk: bytes | None = None, netsim_port=None) -> "Endpoint":
        ep = cls(static_priv, profile, psk)
        if netsim_port is not None:
            ep._port = netsim_port
            netsim_port.attach(ep._on_packet)
        else:
            transport, _ = await ep._loop.create_datagram_endpoint(
                lambda: _UdpProtocol(ep), local_addr=tuple(bind), allow_broadcast=True)
            ep._udp = transport
        return ep

    @property
    def local_addr(self) -> tuple:
        if self._port is not None:
            return self._port.addr
        return tuple(self._udp.get_extra_info("sockname")[:2])

    @property
    def sessions(self) -> list["Session"]:
        """Live, confirmed sessions."""
        return [s for s in self._sessions.values() if not s._pending and not s.closed]

    def sendto_raw(self, data: bytes, addr) -> None:
        self._sendto(data, tuple(addr))

    def _sendto(self, data: bytes, addr: tuple) -> None:
        try:
            if self._port is not None:
                self._port.sendto(data, addr)
            elif self._udp is not None and not self._udp.is_closing():
                self._udp.sendto(data, addr)
        except OSError as e:
            log.debug("sendto %s failed: %s", addr, e)

    def _alloc_sid(self) -> int:
        for _ in range(1000):
            sid = secrets.randbelow(0xFFFF) + 1
            if sid not in self._sessions and sid not in self._attempts:
                return sid
        raise RuntimeError("no free session id")

    async def _resolve(self, addr) -> tuple:
        host, port = addr[0], int(addr[1])
        if self._port is not None:
            return (host, port)
        sock = self._udp.get_extra_info("socket")
        family = sock.family if sock is not None else socket.AF_INET
        infos = await self._loop.getaddrinfo(host, port, family=family, type=socket.SOCK_DGRAM)
        if not infos:
            raise OSError(f"cannot resolve {host}")
        return tuple(infos[0][4][:2])

    # ---- initiator --------------------------------------------------------------------
    async def connect(self, addr, server_pubkey: bytes, psk: bytes, hello: bytes,
                      timeout: float = 60.0, profile: LinkProfile | None = None) -> tuple["Session", bytes]:
        """Handshake with a responder; returns ``(session, response_bytes)``.

        Sends a fresh HS_INIT after 1 s, 2 s, 4 s ... (capped at ``rto_max``) while keeping
        all attempts open; the first valid HS_RESP wins. Raises ``TimeoutError``.
        """
        if self.closed:
            raise ConnectionError("endpoint closed")
        profile = profile or self.profile
        addr = await self._resolve(addr)
        fut = self._loop.create_future()
        sids: list[int] = []
        deadline = self._loop.time() + timeout
        interval = self.hs_retry_base
        try:
            while True:
                self._start_attempt(addr, server_pubkey, psk, hello, profile, fut, sids)
                wait = min(interval, deadline - self._loop.time())
                if wait > 0:
                    await asyncio.wait([fut], timeout=wait)
                if fut.done():
                    return fut.result()
                if self._loop.time() >= deadline:
                    raise TimeoutError("handshake timed out")
                interval = min(interval * 2, profile.rto_max)
        except BaseException:
            if fut.done() and not fut.cancelled() and fut.exception() is None:
                fut.result()[0].close()     # cancelled right after success: don't leak it
            raise
        finally:
            for sid in sids:
                self._attempts.pop(sid, None)
            if not fut.done():
                fut.cancel()

    def _start_attempt(self, addr, server_pubkey, psk, hello, profile, fut, sids) -> None:
        sid = self._alloc_sid()
        hs = crypto.HandshakeIKpsk2(True, self.static_priv, psk, rs=server_pubkey)
        ts = max(int(time.time() * 1000), self._last_sent_ts + 1)
        self._last_sent_ts = ts
        msg1 = hs.write_message1(struct.pack(">Q", ts) + hello)
        self._attempts[sid] = _Attempt(sid, hs, addr, server_pubkey, profile, fut, self._loop.time())
        sids.append(sid)
        self._sendto(wire.encode_hs_init(sid, msg1), addr)

    # ---- packet dispatch --------------------------------------------------------------
    def _on_packet(self, data: bytes, addr: tuple) -> None:
        if self.closed or not data:
            return
        try:
            t = data[0]
            if t == wire.PT_DATA:
                sid, counter, hlen = wire.decode_data_header(data)
                s = self._sessions.get(sid)
                if s is not None and not s.closed:
                    s._on_packet(data, counter, hlen, addr)
            elif t == wire.PT_HS_INIT:
                self._on_hs_init(data, addr)
            elif t == wire.PT_HS_RESP:
                self._on_hs_resp(data, addr)
            elif t == wire.PT_BEACON:
                if self.on_beacon is not None:
                    self.on_beacon(data, addr)
        except (ValueError, crypto.CryptoError) as e:
            log.debug("dropped bad packet from %s: %s", addr, e)
        except Exception:
            log.exception("error handling packet from %s", addr)

    def _hs_allowed(self, ip: str) -> bool:
        now = self._loop.time()
        b = self._hs_buckets.get(ip)
        if b is None:
            if len(self._hs_buckets) > 4096:   # forget sources whose bucket is full again
                self._hs_buckets = {k: v for k, v in self._hs_buckets.items()
                                    if v[0] + (now - v[1]) * self.hs_rate < self.hs_burst}
            b = self._hs_buckets[ip] = [self.hs_burst, now]
        b[0] = min(self.hs_burst, b[0] + (now - b[1]) * self.hs_rate)
        b[1] = now
        if b[0] < 1.0:
            return False
        b[0] -= 1.0
        return True

    def _on_hs_init(self, data: bytes, addr: tuple) -> None:
        if self.psk is None:
            return
        if not self._hs_allowed(addr[0]):
            log.debug("handshake rate limit hit for %s", addr[0])
            return
        sender_sid, msg1 = wire.decode_hs_init(data)
        if sender_sid == 0:
            return
        hs = crypto.HandshakeIKpsk2(False, self.static_priv, self.psk)
        payload = hs.read_message1(msg1)
        if len(payload) < 8:
            return
        (ts,) = struct.unpack(">Q", payload[:8])
        hello = payload[8:]
        peer = hs.rs
        if ts <= self._last_ts.get(peer, -1):
            log.info("rejected replayed/stale HS_INIT from %s", addr)
            return
        self._last_ts[peer] = ts
        resp = b""
        if self.on_handshake is not None:
            try:
                resp = self.on_handshake(peer, hello, addr) or b""
            except HandshakeRejected as e:
                log.info("handshake from %s rejected: %s", addr, e)
                return
        sid = self._alloc_sid()
        msg2 = hs.write_message2(resp)
        send_k, recv_k = hs.transport_keys()
        s = Session(self, local_sid=sid, remote_sid=sender_sid, send_key=send_k, recv_key=recv_k,
                    peer_pubkey=peer, peer_addr=addr, profile=self.profile, initiator=False, hello=hello)
        self._sessions[sid] = s
        self._sendto(wire.encode_hs_resp(sid, sender_sid, msg2), addr)
        s._hs_resp_sent = self._loop.time()
        s._kick()

    def _on_hs_resp(self, data: bytes, addr: tuple) -> None:
        sender_sid, receiver_sid, msg2 = wire.decode_hs_resp(data)
        att = self._attempts.get(receiver_sid)
        if att is None or att.fut.done() or sender_sid == 0:
            return
        hs = copy.deepcopy(att.hs)       # a forged/garbled HS_RESP must not spoil the attempt
        payload = hs.read_message2(msg2)
        send_k, recv_k = hs.transport_keys()
        rtt = self._loop.time() - att.sent
        for sid in [k for k, a in self._attempts.items() if a.fut is att.fut]:
            del self._attempts[sid]
        s = Session(self, local_sid=receiver_sid, remote_sid=sender_sid, send_key=send_k,
                    recv_key=recv_k, peer_pubkey=att.server_pubkey, peer_addr=addr,
                    profile=att.profile, initiator=True)
        s._rtt_sample(rtt)
        self._sessions[receiver_sid] = s
        s._kick()
        att.fut.set_result((s, payload))

    # ---- session bookkeeping ----------------------------------------------------------
    def _confirm(self, session: "Session") -> None:
        """Responder session got its first valid DATA (key confirmation)."""
        peer = session.peer_pubkey
        for other in list(self._sessions.values()):
            if (other is not session and other._pending and other.peer_pubkey == peer
                    and other._created <= session._created):
                other._discard()
        old = self._by_key.get(peer)
        self._by_key[peer] = session
        if old is not None and old is not session and not old.closed:
            old.close("replaced")
        if self.on_session is not None:
            try:
                self.on_session(session, session._hello)
            except Exception:
                log.exception("on_session callback failed")

    def _remove(self, session: "Session") -> None:
        if self._sessions.get(session.local_sid) is session:
            del self._sessions[session.local_sid]
        if self._by_key.get(session.peer_pubkey) is session:
            del self._by_key[session.peer_pubkey]

    async def close(self) -> None:
        if self.closed:
            return
        for s in list(self._sessions.values()):
            if s._pending:
                s._discard()
            else:
                s.close()
        self.closed = True
        for att in self._attempts.values():
            if not att.fut.done():
                att.fut.set_exception(ConnectionError("endpoint closed"))
        self._attempts.clear()
        if self._udp is not None:
            self._udp.close()
        if self._port is not None:
            self._port.close()


# --------------------------------------------------------------------------------------
# Session
# --------------------------------------------------------------------------------------
class _Pkt:
    """One REL fragment (seq assigned)."""
    __slots__ = ("seq", "flags", "data", "sent", "tx_count", "queued", "fast_done", "dup", "dgram")

    def __init__(self, seq: int, flags: int, data: bytes):
        self.seq, self.flags, self.data = seq, flags, data
        self.sent = 0.0
        self.tx_count = 0
        self.queued = False       # waiting in the retransmit queue
        self.fast_done = False    # fast retransmit already used
        self.dup = 0              # higher seqs SACKed since sent
        self.dgram = -1           # counter of the datagram that last carried it

    def frame(self) -> bytes:
        return wire.rel_frame(self.seq, self.flags, self.data)


class Session:
    def __init__(self, ep: Endpoint, *, local_sid: int, remote_sid: int, send_key: bytes,
                 recv_key: bytes, peer_pubkey: bytes, peer_addr: tuple, profile: LinkProfile,
                 initiator: bool, hello: bytes = b""):
        self._ep = ep
        self._loop = ep._loop
        self.local_sid = local_sid
        self.remote_sid = remote_sid
        self.peer_pubkey = peer_pubkey
        self.peer_addr = tuple(peer_addr)
        self.profile = profile
        self.initiator = initiator
        self.closed = False
        self.close_reason: str | None = None
        self.on_datagram: Callable[[bytes], None] | None = None
        self.on_close: Callable[[str], None] | None = None
        self._on_message: Callable[[bytes], None] | None = None
        self._msg_buffer: list[bytes] = []
        self._hello = hello
        self._pending = not initiator          # responder: until first valid DATA
        self._tx = crypto.PacketCipher(send_key)
        self._rx = crypto.PacketCipher(recv_key)
        self._replay = crypto.ReplayWindow(2048)
        self._send_counter = 0
        self._rx_max_counter = -1

        now = self._loop.time()
        self._created = now
        self._last_recv = now
        self._last_send = now
        self._got_data = False                 # initiator: anything received from peer yet?
        self._confirm_at = now + 0.02          # give the app a moment to send its first message
        self._confirm_ival = profile.rto_initial

        # pacing
        self._rate_bps = int(profile.rate_bps)
        self._tokens = float(profile.mtu + IP_UDP_OVERHEAD)
        self._tokens_t = now
        # RTT / RTO (RFC 6298)
        self.srtt: float | None = None
        self.rttvar: float | None = None
        self.rto = profile.rto_initial
        self._last_backoff = float("-inf")
        # sender
        self._window = max(1, profile.window)
        self._cwnd = float(max(2, min(self._window, 10)))
        self._cwnd_acc = 0
        self._next_seq = 0                     # next seq to allocate
        self._snd_nxt = 0                      # next seq to transmit for the first time
        self._unacked: dict[int, _Pkt] = {}    # insertion order == seq order
        self._committed: deque[_Pkt] = deque() # fragments with seq, never sent yet
        self._normal: deque[bytes] = deque()
        self._bulk: deque[bytes] = deque()
        self._queued_bytes = 0
        self._retx: list[int] = []             # sorted seqs to retransmit
        self._voice: deque[tuple[float, bytes]] = deque()
        self._ctrl: deque[bytes] = deque()
        self._ping_id = 0
        self._pings: dict[int, float] = {}
        # receiver
        self._rcv_cum = 0
        self._rcv_buf: dict[int, tuple[int, bytes]] = {}
        self._partial: list[bytes] = []
        self._hs_resp_sent: float | None = None         # responder: when HS_RESP went out
        self._partial_len = 0
        self._ack_pending = False
        self._ack_immediate = False
        self._ack_deadline = 0.0
        self._last_rel_arrival = now
        # scheduler
        self._timer: asyncio.TimerHandle | None = None
        self._kick_pending = False
        # stats
        self.tx_packets = self.rx_packets = 0
        self.tx_bytes = self.rx_bytes = 0
        self._tx_wire = self._rx_wire = 0
        self.retransmits = self.fast_retransmits = self.timeouts = 0
        self.voice_dropped = 0
        self.ping_rtt: float | None = None
        self._st = None
        self._st_vals = (0.0, 0.0)
        self._loss = 0.0

    # ---- public API -------------------------------------------------------------------
    @property
    def on_message(self) -> Callable[[bytes], None] | None:
        return self._on_message

    @on_message.setter
    def on_message(self, cb) -> None:
        self._on_message = cb
        if cb is not None and self._msg_buffer:
            buf, self._msg_buffer = self._msg_buffer, []
            for m in buf:
                self._deliver(m)

    @property
    def endpoint(self) -> Endpoint:
        return self._ep

    def send(self, data: bytes, bulk: bool = False) -> None:
        """Queue a reliable, ordered message (any size; fragmented as needed)."""
        if self.closed:
            log.debug("send on closed session ignored")
            return
        data = bytes(data)
        (self._bulk if bulk else self._normal).append(data)
        self._queued_bytes += len(data)
        self._kick()

    def send_datagram(self, data: bytes, max_age: float = 0.5) -> bool:
        """Queue an unreliable VOICE datagram; dropped if not sent within ``max_age`` s."""
        if self.closed or self._pending:
            return False
        frame = wire.voice_frame(bytes(data))
        if len(frame) > self.profile.mtu - wire.data_header_len(self._send_counter + 1024) - TAG_LEN:
            return False
        if len(self._voice) >= VOICE_QUEUE_MAX:
            self._voice.popleft()
            self.voice_dropped += 1
        self._voice.append((self._loop.time() + max_age, frame))
        self._kick()
        return True

    def set_rate(self, bps: int) -> None:
        bps = max(0, int(bps))
        if bps and not self._rate_bps:
            self._tokens = float(self.profile.mtu + IP_UDP_OVERHEAD)
            self._tokens_t = self._loop.time()
        self._rate_bps = bps
        self._kick()

    def close(self, reason: str = "") -> None:
        """Send CLOSE (best effort, not paced) and fire ``on_close``."""
        if self.closed:
            return
        if not self._pending:
            self._send_plain(wire.close_frame(REASON_CODES.get(reason, wire.CLOSE_NORMAL)),
                             self._loop.time())
        self._shutdown(reason or "closed")

    def stats(self) -> dict:
        now = self._loop.time()
        if self._st is None:
            self._st = (now, self._tx_wire, self._rx_wire, self._rx_max_counter, self.rx_packets)
        t0, tx0, rx0, maxc0, rxp0 = self._st
        dt = now - t0
        if dt >= 0.5:
            self._st_vals = ((self._tx_wire - tx0) * 8 / dt, (self._rx_wire - rx0) * 8 / dt)
            expected = self._rx_max_counter - maxc0
            if expected > 0:
                sample = min(1.0, max(0.0, 1.0 - (self.rx_packets - rxp0) / expected))
                self._loss = 0.6 * self._loss + 0.4 * sample
            self._st = (now, self._tx_wire, self._rx_wire, self._rx_max_counter, self.rx_packets)
        unsent = self._queued_bytes + sum(len(p.data) for p in self._committed)
        return {
            "rtt_ms": round(self.srtt * 1000, 1) if self.srtt is not None else 0.0,
            "rttvar_ms": round(self.rttvar * 1000, 1) if self.rttvar is not None else 0.0,
            "rtt_valid": self.srtt is not None,
            "loss": round(self._loss, 3),
            "tx_bps": round(self._st_vals[0]),
            "rx_bps": round(self._st_vals[1]),
            "tx_bytes": self.tx_bytes,
            "rx_bytes": self.rx_bytes,
            "queue": unsent,
            "inflight": len(self._unacked),
            "mtu": self.profile.mtu,
            "rate_bps": self._rate_bps,
            "rto_ms": round(self.rto * 1000),
            "cwnd": int(self._cwnd),
            "retransmits": self.retransmits,
            "voice_dropped": self.voice_dropped,
            "tx_packets": self.tx_packets,
            "rx_packets": self.rx_packets,
        }

    # ---- scheduler --------------------------------------------------------------------
    def _kick(self) -> None:
        if not self._kick_pending and not self.closed:
            self._kick_pending = True
            self._loop.call_soon(self._run)

    def _on_timer(self) -> None:
        self._timer = None
        self._run()

    def _run(self) -> None:
        self._kick_pending = False
        if self.closed:
            return
        now = self._loop.time()
        if now - self._last_recv >= self.profile.session_timeout:
            if self._pending:
                self._discard()
            else:
                self.close("timeout")
            return
        stalled = False
        if not self._pending:
            self._check_rto(now)
            if self.initiator and not self._got_data and now >= self._confirm_at:
                # key confirmation: the responder needs a DATA packet; resend PINGs until
                # we hear anything back (only if nothing else went out recently)
                if self.tx_packets == 0 or now - self._last_send >= self._confirm_ival / 2:
                    self._queue_ping(now)
                self._confirm_at = now + self._confirm_ival
                self._confirm_ival = min(self._confirm_ival * 2, self.profile.rto_max)
            if now - self._last_send >= self.profile.keepalive and not self._ctrl:
                self._queue_ping(now)
            while self._has_sendable(now):
                if self._pacing_wait(now) > 0:
                    break
                pt = self._build(now)
                if pt is None:
                    stalled = True
                    break
                self._send_plain(pt, now)
                if self.closed:
                    return
        self._arm(self._next_wake(now, stalled))

    def _arm(self, when: float) -> None:
        if self._timer is not None:
            self._timer.cancel()
        self._timer = self._loop.call_at(when, self._on_timer)

    def _next_wake(self, now: float, stalled: bool) -> float:
        t = self._last_recv + self.profile.session_timeout
        if self._pending:
            return t
        t = min(t, self._last_send + self.profile.keepalive)
        pace = now + self._pacing_wait(now)
        if not stalled and self._has_sendable(now):
            t = min(t, pace)
        if self._ack_pending and not self._ack_immediate:
            t = min(t, max(self._ack_deadline, pace))
        for p in self._unacked.values():
            if not p.queued:
                t = min(t, p.sent + self.rto)
        if self.initiator and not self._got_data:
            t = min(t, self._confirm_at)
        return max(t, now + 0.0005)

    def _has_sendable(self, now: float) -> bool:
        if self._pending:
            return False
        if self._ctrl or self._retx or self._voice:
            return True
        if (self._committed or self._normal or self._bulk) and self._can_send_new(False):
            return True
        return self._ack_pending and (self._ack_immediate or now >= self._ack_deadline)

    # ---- pacing -----------------------------------------------------------------------
    def _pacing_wait(self, now: float) -> float:
        if self._rate_bps <= 0:
            return 0.0
        rate = self._rate_bps / 8.0
        cap = self.profile.mtu + IP_UDP_OVERHEAD
        self._tokens = min(cap, self._tokens + (now - self._tokens_t) * rate)
        self._tokens_t = now
        return 0.0 if self._tokens >= 0 else -self._tokens / rate

    # ---- sending ----------------------------------------------------------------------
    def _send_plain(self, plaintext: bytes, now: float) -> None:
        counter = self._send_counter
        if counter >= MAX_COUNTER:
            self._shutdown("rekey")
            return
        self._send_counter += 1
        hdr = wire.encode_data_header(self.remote_sid, counter)
        pkt = hdr + self._tx.encrypt(counter, hdr, plaintext)
        self._ep._sendto(pkt, self.peer_addr)
        self._last_send = now
        if self._rate_bps > 0:
            self._pacing_wait(now)                       # refill up to now
            self._tokens -= len(pkt) + IP_UDP_OVERHEAD
        self.tx_packets += 1
        self.tx_bytes += len(pkt)
        self._tx_wire += len(pkt) + IP_UDP_OVERHEAD

    def _snd_una(self) -> int:
        return next(iter(self._unacked)) if self._unacked else self._snd_nxt

    def _flights(self) -> int:
        """Datagrams with REL content in flight (not acked, not declared lost)."""
        return len({p.dgram for p in self._unacked.values() if not p.queued})

    def _can_send_new(self, rel_in_dgram: bool) -> bool:
        """May a never-sent REL frame go out now? ``rel_in_dgram``: the datagram being
        built already carries REL frames (adding more does not add a flight)."""
        if self._snd_nxt - self._snd_una() >= SACK_BITS:
            return False
        return rel_in_dgram or self._flights() < min(int(self._cwnd), self._window)

    def _max_frag(self, seq: int) -> int:
        hdr = wire.data_header_len(self._send_counter) + 1     # +1: headroom for counter growth
        rel_overhead = 1 + 2 + wire.varint_len(seq) + 1
        return max(16, self.profile.mtu - hdr - TAG_LEN - ACK_RESERVE - rel_overhead)

    def _commit(self, data: bytes, first_max: int) -> None:
        """Assign seqs to all fragments of ``data`` (fragments must be consecutive)."""
        frag = self._max_frag(self._next_seq + 1 + len(data) // 16)
        first = max(1, min(first_max, frag))
        chunks = [data[:first]]
        chunks += [data[i:i + frag] for i in range(first, len(data), frag)]
        last = len(chunks) - 1
        for i, c in enumerate(chunks):
            self._committed.append(_Pkt(self._next_seq, wire.REL_MORE if i < last else 0, c))
            self._next_seq += 1

    def _build(self, now: float) -> bytes | None:
        """Pack one datagram: CONTROL > VOICE > REL retransmit > REL > REL bulk."""
        budget = self.profile.mtu - wire.data_header_len(self._send_counter) - TAG_LEN
        parts: list[bytes] = []
        dgram = self._send_counter
        has_rel = False
        while self._ctrl and len(self._ctrl[0]) <= budget:
            f = self._ctrl.popleft()
            parts.append(f)
            budget -= len(f)
        # A due ACK goes first; otherwise an ACK (pending, or a hole exists) only rides
        # along at the end if there is room -- it must never crowd out a full fragment.
        ack = None
        if self._ack_pending or self._rcv_buf:
            ack = self._ack_frame(now)
            if self._ack_pending and (self._ack_immediate or now >= self._ack_deadline) \
                    and len(ack) <= budget:
                parts.append(ack)
                budget -= len(ack)
                self._ack_pending = self._ack_immediate = False
                ack = None
        while self._voice:
            deadline, f = self._voice[0]
            if deadline < now:
                self._voice.popleft()
                self.voice_dropped += 1
                continue
            if len(f) > budget:
                break
            self._voice.popleft()
            parts.append(f)
            budget -= len(f)
        while self._retx:
            p = self._unacked.get(self._retx[0])
            if p is None or not p.queued:
                self._retx.pop(0)
                continue
            f = p.frame()
            if len(f) > budget:
                break
            self._retx.pop(0)
            p.queued = False
            p.sent = now
            p.dgram = dgram
            p.tx_count += 1
            self.retransmits += 1
            has_rel = True
            parts.append(f)
            budget -= len(f)
        while self._can_send_new(has_rel):
            if not self._committed:
                q = self._normal or self._bulk
                if not q:
                    break
                avail = budget - (1 + 2 + wire.varint_len(self._next_seq + 1) + 1)
                if avail < min(len(q[0]), MIN_FIRST_FRAGMENT):
                    break
                data = q.popleft()
                self._queued_bytes -= len(data)
                self._commit(data, avail)
            p = self._committed[0]
            f = p.frame()
            if len(f) > budget:
                break
            self._committed.popleft()
            p.sent = now
            p.dgram = dgram
            p.tx_count = 1
            has_rel = True
            self._unacked[p.seq] = p
            self._snd_nxt = p.seq + 1
            parts.append(f)
            budget -= len(f)
        if not parts:
            return None
        if ack is not None and len(ack) <= budget:
            parts.append(ack)
            self._ack_pending = self._ack_immediate = False
        return b"".join(parts)

    def _ack_frame(self, now: float) -> bytes:
        cum = self._rcv_cum
        sack = 0
        for s in self._rcv_buf:
            i = s - cum - 1
            if 0 <= i < SACK_BITS:
                sack |= 1 << i
        delay_ms = int(min(60000, max(0.0, now - self._last_rel_arrival) * 1000))
        return wire.ack_frame(cum, sack, delay_ms)

    def _queue_ping(self, now: float) -> None:
        self._ping_id += 1
        self._pings[self._ping_id] = now
        if len(self._pings) > 16:
            self._pings.pop(next(iter(self._pings)))
        self._ctrl.append(wire.ping_frame(self._ping_id))

    # ---- reliability ------------------------------------------------------------------
    def _rtt_sample(self, r: float) -> None:
        r = max(r, 0.001)
        if self.srtt is None:
            self.srtt, self.rttvar = r, r / 2
        else:
            self.rttvar = 0.75 * self.rttvar + 0.25 * abs(self.srtt - r)
            self.srtt = 0.875 * self.srtt + 0.125 * r
        self.rto = self._base_rto()

    def _base_rto(self) -> float:
        return min(self.profile.rto_max,
                   max(self.profile.rto_min, self.srtt + max(0.01, 4 * self.rttvar)))

    def _check_rto(self, now: float) -> None:
        expired = [p for p in self._unacked.values() if not p.queued and now - p.sent >= self.rto]
        if not expired:
            return
        for p in expired:
            p.queued = True
            insort(self._retx, p.seq)
        # back off once per timeout "round": only if a packet sent after the last backoff
        # expired (packets sent earlier that expire a bit later are just retransmitted)
        if any(p.sent >= self._last_backoff for p in expired):
            self._last_backoff = now
            self.rto = min(self.rto * 2, self.profile.rto_max)
            self._cwnd = max(2.0, self._cwnd / 2)
            self._cwnd_acc = 0
            self.timeouts += 1

    def _on_ack(self, cum: int, sack: int, delay_ms: int, now: float) -> None:
        cum = min(cum, self._snd_nxt)
        newly: list[_Pkt] = []
        while self._unacked:
            seq = next(iter(self._unacked))
            if seq >= cum:
                break
            newly.append(self._unacked.pop(seq))
        sacked: list[int] = []
        i = 0
        while sack and i < 1024:
            if sack & 1:
                p = self._unacked.pop(cum + 1 + i, None)
                if p is not None:
                    newly.append(p)
                    sacked.append(p.seq)
            sack >>= 1
            i += 1
        if not newly:
            return
        latest = max(newly, key=lambda p: p.sent)
        if latest.tx_count == 1:                      # Karn: no samples from retransmits
            self._rtt_sample(now - latest.sent - delay_ms / 1000.0)
        else:
            # An ACK proves the path works again: drop the timeout backoff (as QUIC resets
            # its PTO count). Otherwise sparse chat traffic on a lossy satcom link keeps a
            # doubled RTO for a long time, since Karn's rule yields no fresh samples.
            if self.srtt is not None:
                self.rto = self._base_rto()
            else:
                self.rto = self.profile.rto_initial
                self._queue_ping(now)                # still no RTT estimate: measure one
        if sacked:
            for p in self._unacked.values():
                p.dup += sum(1 for s in sacked if s > p.seq)
                if p.dup >= 3 and not p.fast_done and not p.queued:
                    p.fast_done = p.queued = True
                    insort(self._retx, p.seq)
                    self.fast_retransmits += 1
        self._cwnd_acc += len({p.dgram for p in newly})
        while self._cwnd_acc >= int(self._cwnd):
            self._cwnd_acc -= int(self._cwnd)
            self._cwnd = min(float(self._window), self._cwnd + 1)
            if self._cwnd >= self._window:
                self._cwnd_acc = 0
                break

    # ---- receiving --------------------------------------------------------------------
    def _on_packet(self, data: bytes, counter: int, hlen: int, addr: tuple) -> None:
        if counter >= MAX_COUNTER or not self._replay.check(counter):
            return
        try:
            pt = self._rx.decrypt(counter, data[:hlen], data[hlen:])
        except crypto.CryptoError:
            return
        newest = counter > self._replay.top
        if not self._replay.accept(counter):
            return
        now = self._loop.time()
        self._last_recv = now
        self.rx_packets += 1
        self.rx_bytes += len(data)
        self._rx_wire += len(data) + IP_UDP_OVERHEAD
        if newest:
            self._rx_max_counter = counter
            if addr != self.peer_addr:               # roaming / NAT rebinding
                log.info("session %d: peer moved %s -> %s", self.local_sid, self.peer_addr, addr)
                self.peer_addr = addr
        if self._pending:
            self._pending = False
            # HS_RESP -> the client's first DATA (sent right away) is one round trip: seed
            # the RTT so the responder does not start from rto_initial with no samples.
            # If that DATA was lost the gap includes a retransmit timeout and would inflate
            # the RTO badly, so measure with a PING instead.
            if counter == 0 and self._hs_resp_sent is not None:
                self._rtt_sample(now - self._hs_resp_sent)
            else:
                self._queue_ping(now)
            self._ep._confirm(self)
            if self.closed:
                return
        self._got_data = True
        try:
            frames = wire.decode_frames(pt)
        except ValueError:
            frames = []
        for ftype, body in frames:
            if self.closed:
                return
            try:
                if ftype == wire.F_ACK:
                    self._on_ack(*wire.parse_ack(body), now)
                elif ftype == wire.F_REL:
                    self._on_rel(*wire.parse_rel(body), now)
                elif ftype == wire.F_VOICE:
                    if self.on_datagram is not None:
                        try:
                            self.on_datagram(body)
                        except Exception:
                            log.exception("on_datagram callback failed")
                elif ftype == wire.F_PING:
                    self._ctrl.append(wire.pong_frame(wire.parse_varint_body(body)))
                elif ftype == wire.F_PONG:
                    sent = self._pings.pop(wire.parse_varint_body(body), None)
                    if sent is not None:
                        self.ping_rtt = now - sent
                        if self.srtt is None:
                            self._rtt_sample(self.ping_rtt)
                elif ftype == wire.F_CLOSE:
                    code = wire.parse_varint_body(body)
                    self._shutdown(CLOSE_REASONS.get(code, "closed"))
                    return
            except ValueError as e:
                log.debug("bad frame %d: %s", ftype, e)
        self._kick()

    def _on_rel(self, seq: int, flags: int, data: bytes, now: float) -> None:
        self._last_rel_arrival = now
        if seq < self._rcv_cum or seq in self._rcv_buf:
            self._ack_pending = self._ack_immediate = True       # duplicate: re-ACK now
            return
        if seq >= self._rcv_cum + RCV_LIMIT:
            return
        self._rcv_buf[seq] = (flags, data)
        if seq != self._rcv_cum:
            self._ack_immediate = True                          # gap / out of order
        else:
            while self._rcv_cum in self._rcv_buf:
                fl, d = self._rcv_buf.pop(self._rcv_cum)
                self._rcv_cum += 1
                self._partial.append(d)
                self._partial_len += len(d)
                if self._partial_len > MAX_MESSAGE:
                    log.warning("reliable message exceeds %d bytes, closing session", MAX_MESSAGE)
                    self.close("protocol")
                    return
                if not fl & wire.REL_MORE:
                    msg = b"".join(self._partial)
                    self._partial = []
                    self._partial_len = 0
                    self._deliver(msg)
                    if self.closed:
                        return
            if self._rcv_buf:
                self._ack_immediate = True                      # gap remains
        if not self._ack_pending:
            self._ack_pending = True
            self._ack_deadline = now + self.profile.ack_delay

    def _deliver(self, msg: bytes) -> None:
        if self._on_message is None:
            self._msg_buffer.append(msg)
            return
        try:
            self._on_message(msg)
        except Exception:
            log.exception("on_message callback failed")

    # ---- teardown ---------------------------------------------------------------------
    def _stop(self) -> None:
        self.closed = True
        if self._timer is not None:
            self._timer.cancel()
            self._timer = None
        self._ep._remove(self)
        self._voice.clear()
        self._ctrl.clear()

    def _shutdown(self, reason: str) -> None:
        if self.closed:
            return
        self._stop()
        self.close_reason = reason
        if self.on_close is not None:
            try:
                self.on_close(reason)
            except Exception:
                log.exception("on_close callback failed")

    def _discard(self) -> None:
        """Drop an unconfirmed responder session silently."""
        if not self.closed:
            self._stop()
            self.close_reason = "discarded"

    def __repr__(self) -> str:
        state = "closed" if self.closed else ("pending" if self._pending else "open")
        return f"<Session sid={self.local_sid}->{self.remote_sid} {state} peer={self.peer_addr}>"
