"""LAN discovery: beacon sender (relay side) and listener (client side). SPEC §4.1, §7.

BEACON = ``0x05 | "LBCD" | msgpack [ver, port, server_pubkey, name, open]``, plaintext,
sent every 5 s to the IPv4 broadcast address and the multicast group, both on UDP 47801.
"""
from __future__ import annotations

import asyncio
import logging
import socket
import struct
import unicodedata

from lbc import identity, wire

log = logging.getLogger(__name__)

DISCOVERY_PORT = 47801
MCAST_GROUP = "239.255.77.77"
BROADCAST_ADDR = "255.255.255.255"
BEACON_VERSION = 1
MAX_BEACON = 512          # bytes; a real beacon is < 200 (name is at most a few dozen chars)
MAX_DISCOVERED = 64       # distinct (host, port, key) entries kept per scan
MAX_BEACON_NAME = 64


def _clean_name(name: str) -> str:
    """Display-safe server name: no control / format characters (bidi spoofing), capped."""
    out = "".join(c for c in name if c == " " or c == "\u200d"
                  or unicodedata.category(c) not in ("Cc", "Cf", "Cs", "Co", "Cn"))
    return " ".join(out.split())[:MAX_BEACON_NAME]


class BeaconSender:
    """Periodically sends BEACON packets from its own UDP socket. Failures are logged only."""

    def __init__(self, port: int, server_pubkey: bytes, name: str, open_: bool, *,
                 interval: float = 5.0, target_port: int = DISCOVERY_PORT,
                 targets: list[tuple[str, int]] | None = None):
        self.packet = wire.encode_beacon(BEACON_VERSION, int(port), bytes(server_pubkey),
                                         name, bool(open_))
        self.interval = interval
        self.targets = targets if targets is not None else [
            (BROADCAST_ADDR, target_port), (MCAST_GROUP, target_port)]
        self._sock: socket.socket | None = None
        self._task: asyncio.Task | None = None
        self._warned: set = set()

    def _open_socket(self) -> socket.socket:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setblocking(False)
        for opt, val in ((socket.SO_BROADCAST, 1),):
            try:
                s.setsockopt(socket.SOL_SOCKET, opt, val)
            except OSError as e:
                log.debug("beacon setsockopt failed: %s", e)
        try:
            s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
            s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 1)
        except (OSError, AttributeError) as e:
            log.debug("beacon multicast setsockopt failed: %s", e)
        return s

    async def start(self) -> None:
        if self._task is not None:
            return
        try:
            self._sock = self._open_socket()
        except OSError as e:
            log.warning("discovery beacon disabled: cannot open socket: %s", e)
            return
        self._task = asyncio.create_task(self._run())
        log.info("discovery beacon on UDP %s every %.0f s", self.targets[0][1], self.interval)

    def send_once(self) -> None:
        if self._sock is None:
            return
        for target in self.targets:
            try:
                self._sock.sendto(self.packet, target)
            except OSError as e:
                level = logging.DEBUG if target in self._warned else logging.WARNING
                self._warned.add(target)
                log.log(level, "beacon to %s:%s failed: %s", target[0], target[1], e)

    async def _run(self) -> None:
        try:
            while True:
                self.send_once()
                await asyncio.sleep(self.interval)
        except asyncio.CancelledError:
            pass

    async def stop(self) -> None:
        if self._task is not None:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
            self._task = None
        if self._sock is not None:
            self._sock.close()
            self._sock = None


def _listen_socket(port: int) -> socket.socket:
    """UDP socket bound to ``port`` on all interfaces, in the beacon multicast group if
    possible. Every option is best effort (Windows has no SO_REUSEPORT; multicast may be
    unavailable): only a failing bind() is an error."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        # SO_REUSEADDR lets several local listeners share the port (on Windows it is the
        # only way; there SO_REUSEPORT does not exist).
        opts = [(socket.SO_REUSEADDR, 1), (socket.SO_BROADCAST, 1)]
        if hasattr(socket, "SO_REUSEPORT"):
            opts.insert(1, (socket.SO_REUSEPORT, 1))
        for opt, val in opts:
            try:
                s.setsockopt(socket.SOL_SOCKET, opt, val)
            except OSError as e:
                log.debug("discovery setsockopt(%s) failed: %s", opt, e)
        s.bind(("", port))
        try:
            mreq = struct.pack("4s4s", socket.inet_aton(MCAST_GROUP), socket.inet_aton("0.0.0.0"))
            s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
        except (OSError, AttributeError) as e:
            log.debug("cannot join multicast group %s (broadcast only): %s", MCAST_GROUP, e)
        s.setblocking(False)
    except BaseException:
        s.close()
        raise
    return s


class _Collector(asyncio.DatagramProtocol):
    def __init__(self, limit: int = MAX_DISCOVERED):
        self.found: dict[tuple, dict] = {}
        self.limit = limit
        self._warned = False

    def datagram_received(self, data, addr):
        if len(data) > MAX_BEACON:
            return
        try:
            _ver, port, pub, name, open_ = wire.decode_beacon(data)
        except ValueError:
            return
        if (type(port) is not int or not 0 < port < 65536 or not isinstance(pub, bytes)
                or len(pub) != 32 or not isinstance(name, str)):
            return
        host = addr[0]
        key = (host, port, pub)
        if key in self.found:
            return
        if len(self.found) >= self.limit:
            if not self._warned:
                log.warning("discovery: more than %d servers seen, ignoring the rest", self.limit)
                self._warned = True
            return
        self.found[key] = {"name": _clean_name(name), "host": host, "port": port,
                           "open": bool(open_), "pubkey": pub, "fp": identity.fingerprint(pub)}

    def error_received(self, exc):
        log.debug("discovery listener error (ignored): %r", exc)


async def discover(timeout: float = 2.0, port: int = DISCOVERY_PORT,
                   limit: int = MAX_DISCOVERED) -> list[dict]:
    """Listen for beacons for ``timeout`` s; returns deduplicated
    ``[{name, host, port, open, pubkey, fp}]`` (at most ``limit`` entries; beacons larger
    than ``MAX_BEACON`` bytes are ignored). Returns [] if the port can't be bound."""
    loop = asyncio.get_running_loop()
    try:
        sock = _listen_socket(port)
    except OSError as e:
        log.warning("discovery: cannot listen on UDP %d: %s", port, e)
        return []
    try:
        transport, proto = await loop.create_datagram_endpoint(lambda: _Collector(limit),
                                                               sock=sock)
    except OSError as e:
        sock.close()
        log.warning("discovery: cannot listen on UDP %d: %s", port, e)
        return []
    try:
        await asyncio.sleep(timeout)
    finally:
        transport.close()
    return list(proto.found.values())
