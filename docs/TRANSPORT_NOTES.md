# Transport implementation notes

Implementation choices in `lbc/wire.py`, `crypto.py`, `transport.py` and `netsim.py`, where
SPEC §4 leaves room to choose.

**Crypto**
- Noise IKpsk2 is written out for this one pattern only (`crypto.HandshakeIKpsk2`). It is
  checked against the official cacophony test vector for
  `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s` (handshake messages, handshake hash and transport
  messages); see `tests/test_crypto.py`. BLAKE2s and HMAC come from the stdlib
  (`hashlib`/`hmac`); X25519 and ChaCha20-Poly1305 come from `cryptography`.
- psk2 means msg1 does not depend on the PSK. A server with a different PSK still decrypts
  msg1 and answers. The client then fails to decrypt msg2, drops it, and in the end
  `connect` raises `TimeoutError`. The server session is never confirmed. If
  `on_handshake` raises `HandshakeRejected`, the HS_INIT is silently dropped, so the client
  also just times out. v1 has no rejection message.
- The anti-replay timestamp in msg1 is a big-endian u64 of milliseconds. It is strictly
  increasing per Endpoint, even when retries fall in the same millisecond. The server records
  it before calling `on_handshake`.

**Handshake / sessions**
- Retries start fresh attempts after `Endpoint.hs_retry_base` (1 s), then 2 s, 4 s and so on,
  capped at `rto_max`. All attempts stay open, and the first valid HS_RESP resolves the
  others. The HS_RESP of the winning attempt gives the first RTT sample, so on satcom the RTO
  starts close to the real value rather than at `rto_initial`.
- Key confirmation: the client queues a PING 20 ms after the session is created, unless the
  app has already sent something (normally C_SYNC goes out alone as the first DATA). Until it
  receives any DATA, it sends another PING with backoff if it has been idle.
- Pending responder sessions that never confirm are discarded silently after
  `session_timeout`. When one session confirms, any older pending sessions from the same key
  are discarded, and an older confirmed session gets `CLOSE(replaced)`.
- Roaming: the peer address is updated only by an authenticated packet that carries a new
  highest counter. A late, reordered packet from the old address cannot move it back.
- Handshake rate limit: a token bucket per source IP for HS_INIT (`hs_rate` = 5/s, `hs_burst`
  = 20). Both are Endpoint attributes.
- `on_close` reasons: `"closed"`, `"replaced"`, `"timeout"`, `"rejected"`, or whatever string
  was passed to `close()`. `send()` on a closed session is silently ignored.
  `send_datagram()` returns False.

**ARQ**
- Seq numbers are assigned when a message is *first transmitted*, not when it is queued, and
  all fragments of a message get consecutive seqs at that moment. This lets a later normal
  message overtake queued bulk messages. Priority would mean nothing if seqs were fixed at
  queue time.
- `window` and `cwnd` count **datagrams carrying REL frames** that are in flight, not REL
  frames. Many small messages pack into one datagram. Counting frames throttled a burst of
  chat to a few messages per RTT. In addition, the in-flight seq range is capped at 128 so
  that the SACK bitmap (≤128 bits) always covers it. AIMD increases by one per `cwnd` acked
  datagrams.
- Per-packet retransmit timers share one RTO. Backoff (RTO×2, cwnd/2) happens once per
  timeout round. A packet sent before the last backoff that expires a little later is
  retransmitted without backing off again, so a paced burst lost together does not drive the
  RTO to `rto_max`.
- RTT samples come from the most recently sent packet that an ACK newly acknowledges. If that
  packet was retransmitted, there is no sample (Karn). `delay_ms` is the time since the
  receiver last got a REL frame.
- ACKs: a due ACK (delayed timer expired, or immediate on a gap or duplicate) goes first in
  the datagram. Otherwise an ACK rides at the end of a datagram only if it fits, and while a
  hole exists it is attached to every datagram. Fragments are sized to leave 12 bytes for a
  typical piggybacked ACK.
- Initial cwnd is min(window, 10).

**Pacing**
- Token bucket in bytes. The capacity is one full datagram (`mtu` + 28). A send is allowed
  while tokens ≥ 0 and may drive the balance negative. Long-term rate equals `rate_bps`
  exactly; the worst-case burst is about two datagrams. CLOSE bypasses pacing, and so do
  handshake packets (no session exists yet).

**stats()**
- Returns the spec keys plus `rtt_valid`, `inflight`, `rto_ms`, `cwnd`, `retransmits`,
  `voice_dropped`, `tx_packets` and `rx_packets`. `rtt_ms` is 0.0 until there is a sample.
- `tx_bps`/`rx_bps` count wire bytes (UDP payload + 28), averaged between `stats()` calls at
  least 0.5 s apart. `loss` is an EWMA of the inbound loss estimated from gaps in the peer's
  packet counter.

**netsim**
- Model per directed link: serialization at `bps` (payload + 28, FIFO queueing), then loss,
  then `latency` + uniform(0, `jitter`). `mtu` is compared against the IP datagram size
  (payload + 28; default 1500).
- Test hooks: `drop_filter(data, src, dst)`, `tap(...)`, `link_bytes`, `set_defaults(...)`,
  and `SimPort.rebind(addr)` for roaming.

**Known limitations**
- No rekeying; the session closes at counter 2^48.
- No limit on the size of a reassembled message.
- One session per client key on the responder.
