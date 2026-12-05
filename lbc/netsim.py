"""In-process simulated network for tests (SPEC §10.3).

Model per directed link (a -> b): a packet first waits for the link to be free
(serialization at ``bps``, counting UDP payload + 28 bytes IPv4/UDP, so a busy link
queues), is then lost with probability ``loss``, and otherwise arrives after
``latency`` + uniform(0, ``jitter``) seconds (jitter reorders packets). Packets whose
IP size (payload + 28) exceeds ``mtu`` are dropped. Runs on the asyncio loop clock.
"""
from __future__ import annotations

import asyncio
import random
from typing import Callable

IP_UDP_OVERHEAD = 28


class _Link:
    __slots__ = ("latency", "jitter", "loss", "bps", "busy_until")

    def __init__(self, latency, jitter, loss, bps):
        self.latency = latency
        self.jitter = jitter
        self.loss = loss
        self.bps = bps
        self.busy_until = 0.0


class SimPort:
    """A simulated UDP socket. Endpoint uses ``attach``, ``sendto``, ``close``, ``addr``."""

    def __init__(self, net: "SimNetwork", addr: tuple):
        self.net = net
        self.addr = tuple(addr)
        self._recv: Callable[[bytes, tuple], None] | None = None
        self.closed = False

    def attach(self, callback: Callable[[bytes, tuple], None]) -> None:
        self._recv = callback

    def sendto(self, data: bytes, addr: tuple) -> None:
        if not self.closed:
            self.net._send(self.addr, tuple(addr), bytes(data))

    def rebind(self, new_addr: tuple) -> None:
        """Change this port's address (simulates NAT rebinding / roaming)."""
        self.net._ports.pop(self.addr, None)
        self.addr = tuple(new_addr)
        self.net._ports[self.addr] = self

    def close(self) -> None:
        self.closed = True
        if self.net._ports.get(self.addr) is self:
            del self.net._ports[self.addr]

    def _deliver(self, data: bytes, src: tuple) -> None:
        if not self.closed and self._recv is not None:
            self._recv(data, src)


class SimNetwork:
    def __init__(self, *, latency=0.0, jitter=0.0, loss=0.0, bps=0, mtu=1500, seed=None):
        self.latency = latency
        self.jitter = jitter
        self.loss = loss
        self.bps = bps
        self.mtu = mtu
        self.rng = random.Random(seed)
        self._ports: dict[tuple, SimPort] = {}
        self._links: dict[tuple, _Link] = {}
        self._overrides: dict[tuple, dict] = {}
        self.stats = {"sent": 0, "dropped": 0, "dropped_loss": 0, "dropped_mtu": 0,
                      "dropped_filter": 0, "dropped_noport": 0, "delivered": 0,
                      "bytes_sent": 0}
        # Optional hooks for tests: drop_filter(data, src, dst) -> True drops the packet;
        # tap(data, src, dst) sees every packet that is sent.
        self.drop_filter: Callable[[bytes, tuple, tuple], bool] | None = None
        self.tap: Callable[[bytes, tuple, tuple], None] | None = None
        self.link_bytes: dict[tuple, int] = {}   # (src, dst) -> wire bytes (incl. 28)

    def port(self, addr: tuple) -> SimPort:
        addr = tuple(addr)
        if addr in self._ports:
            raise ValueError(f"address {addr} already in use")
        p = SimPort(self, addr)
        self._ports[addr] = p
        return p

    def set_link(self, a: tuple, b: tuple, *, latency=None, jitter=None, loss=None, bps=None) -> None:
        """Per-direction (a -> b) override; None keeps the network default."""
        ov = self._overrides.setdefault((tuple(a), tuple(b)), {})
        for k, v in (("latency", latency), ("jitter", jitter), ("loss", loss), ("bps", bps)):
            if v is not None:
                ov[k] = v
        link = self._links.get((tuple(a), tuple(b)))
        if link is not None:
            for k, v in ov.items():
                setattr(link, k, v)

    def set_defaults(self, **kw) -> None:
        """Change network-wide defaults (latency/jitter/loss/bps) for all non-overridden links."""
        for k, v in kw.items():
            if k not in ("latency", "jitter", "loss", "bps"):
                raise TypeError(k)
            setattr(self, k, v)
        for key, link in self._links.items():
            ov = self._overrides.get(key, {})
            for k, v in kw.items():
                if k not in ov:
                    setattr(link, k, v)

    def _link(self, src: tuple, dst: tuple) -> _Link:
        key = (src, dst)
        link = self._links.get(key)
        if link is None:
            ov = self._overrides.get(key, {})
            link = _Link(ov.get("latency", self.latency), ov.get("jitter", self.jitter),
                         ov.get("loss", self.loss), ov.get("bps", self.bps))
            self._links[key] = link
        return link

    def _send(self, src: tuple, dst: tuple, data: bytes) -> None:
        st = self.stats
        st["sent"] += 1
        size = len(data) + IP_UDP_OVERHEAD
        st["bytes_sent"] += size
        self.link_bytes[(src, dst)] = self.link_bytes.get((src, dst), 0) + size
        if self.tap is not None:
            self.tap(data, src, dst)
        if size > self.mtu:
            st["dropped"] += 1
            st["dropped_mtu"] += 1
            return
        if self.drop_filter is not None and self.drop_filter(data, src, dst):
            st["dropped"] += 1
            st["dropped_filter"] += 1
            return
        loop = asyncio.get_running_loop()
        now = loop.time()
        link = self._link(src, dst)
        t = now
        if link.bps:
            start = max(now, link.busy_until)
            link.busy_until = start + size * 8 / link.bps
            t = link.busy_until
        if link.loss and self.rng.random() < link.loss:
            st["dropped"] += 1
            st["dropped_loss"] += 1
            return
        t += link.latency
        if link.jitter:
            t += self.rng.uniform(0.0, link.jitter)
        loop.call_at(t, self._arrive, data, src, dst)

    def _arrive(self, data: bytes, src: tuple, dst: tuple) -> None:
        port = self._ports.get(dst)
        if port is None or port.closed:
            self.stats["dropped"] += 1
            self.stats["dropped_noport"] += 1
            return
        self.stats["delivered"] += 1
        port._deliver(data, src)
