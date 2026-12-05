"""LAN discovery: beacon sender (relay side) and listener (client side). SPEC §4.1, §7.

BEACON = ``0x05 | "LBCD" | msgpack [ver, port, server_pubkey, name, open]``, plaintext,
sent every 5 s to the IPv4 broadcast address and the multicast group, both on UDP 47801.
"""
from __future__ import annotations

import asyncio
import logging
import socket
import struct

from lbc import identity, wire

log = logging.getLogger(__name__)

DISCOVERY_PORT = 47801
MCAST_GROUP = "239.255.77.77"
BROADCAST_ADDR = "255.255.255.255"
BEACON_VERSION = 1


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
        except OSError as e:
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
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if hasattr(socket, "SO_REUSEPORT"):
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        except OSError:
            pass
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    except OSError:
        pass
    s.bind(("", port))
    try:
        mreq = struct.pack("4s4s", socket.inet_aton(MCAST_GROUP), socket.inet_aton("0.0.0.0"))
        s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
    except OSError as e:
        log.debug("cannot join multicast group %s: %s", MCAST_GROUP, e)
    s.setblocking(False)
    return s


class _Collector(asyncio.DatagramProtocol):
    def __init__(self):
        self.found: dict[tuple, dict] = {}

    def datagram_received(self, data, addr):
        try:
            _ver, port, pub, name, open_ = wire.decode_beacon(data)
        except ValueError:
            return
        if not 0 < port < 65536:
            return
        host = addr[0]
        key = (host, port, pub)
        if key not in self.found:
            self.found[key] = {"name": name, "host": host, "port": port, "open": open_,
                               "pubkey": pub, "fp": identity.fingerprint(pub)}

    def error_received(self, exc):
        log.debug("discovery listener error: %s", exc)


async def discover(timeout: float = 2.0, port: int = DISCOVERY_PORT) -> list[dict]:
    """Listen for beacons for ``timeout`` s; returns deduplicated
    ``[{name, host, port, open, pubkey, fp}]``. Returns [] if the port can't be bound."""
    loop = asyncio.get_running_loop()
    try:
        sock = _listen_socket(port)
    except OSError as e:
        log.warning("discovery: cannot listen on UDP %d: %s", port, e)
        return []
    transport, proto = await loop.create_datagram_endpoint(_Collector, sock=sock)
    try:
        await asyncio.sleep(timeout)
    finally:
        transport.close()
    return list(proto.found.values())
