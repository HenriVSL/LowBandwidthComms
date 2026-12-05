# Transport implementation notes

Implementation choices in `lbc/wire.py`, `crypto.py`, `transport.py` and `netsim.py`, where
SPEC §4 leaves room to choose.

**Crypto**
- Noise IKpsk2 is written out for this one pattern only (`crypto.HandshakeIKpsk2`). It is
  checked against the official cacophony test vector for
  `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s` (handshake messages, handshake hash and transport
  messages); see `tests/test_crypto.py`. BLAKE2s and HMAC come from the stdlib
  (`hashlib`/`hmac`); X25519 and ChaCha20-Poly1305 come from `cryptography`.
- psk2 means msg1 itself does not depend on the PSK, so HS_INIT carries a PSK-keyed `mac1`
  (`crypto.mac1_key` / `crypto.mac1`, `wire.encode_hs_init` / `wire.check_hs_init_mac1`).
  The responder checks the length bounds and then mac1 (one keyed BLAKE2s, constant-time
  compare) before the rate limiter, DH or any allocation. A client with the wrong PSK or
  server key is dropped there silently, and `connect` raises `TimeoutError`. If
  `on_handshake` raises `HandshakeRejected`, the HS_INIT is silently dropped too, so the
  client also just times out. v1 has no rejection message. In open mode the PSK is public,
  so mac1 stops nobody there.
- The anti-replay timestamp in msg1 is a big-endian u64 of milliseconds, strictly
  increasing within the process (module-level `max(now_ms, last + 1)`), even across
  Endpoints and when retries fall in the same millisecond. The server stores the candidate
  timestamp on the pending session and commits it to `_last_ts` only on key confirmation
  (LRU `OrderedDict`, `max_ts_entries` = 10 000). An HS_INIT equal to a pending one's
  timestamp (same key) is a duplicate. A stale timestamp is logged at WARNING with the key
  fingerprint and how far behind it is (at most one such warning per 5 s; the rest DEBUG).

**Handshake / sessions**
- Retries start fresh attempts after `Endpoint.hs_retry_base` (1 s), then 2 s, 4 s and so on,
  capped at `rto_max`. All attempts stay open, and the first valid HS_RESP resolves the
  others. The HS_RESP of the winning attempt gives the first RTT sample, so on satcom the RTO
  starts close to the real value rather than at `rto_initial`.
- Key confirmation: the client queues a PING 20 ms after the session is created, unless the
  app has already sent something (normally C_SYNC goes out alone as the first DATA). Until it
  receives any DATA, it sends another PING with backoff if it has been idle.
- Pending responder sessions that never confirm are discarded silently after
  `Endpoint.pending_timeout` (default `max(10 s, 8 × rto_initial)`: 10 s lan/broadband,
  24 s satcom, 32 s narrow; the client's confirming DATA is retransmitted with backoff
  starting at about the RTO, so that leaves room for ~4 tries). They are capped at
  `max_pending` (1024) in total and `max_pending_per_ip` (8, IPv6 per /64); a new one
  evicts the oldest pending session (of that IP first, else globally). Indexes
  `_pending` (OrderedDict, oldest first), `_pending_by_ip`, `_pending_by_key` keep this
  O(1)/O(small). When one session confirms, any older pending sessions from the same key
  are discarded, and an older confirmed session gets `CLOSE(replaced)`.
- Roaming: the peer address is updated only by an authenticated packet that carries a new
  highest counter. A late, reordered packet from the old address cannot move it back.
- Handshake rate limit: a token bucket per source IP (IPv6: per /64) for HS_INIT that pass
  mac1 (`hs_rate` = 5/s, `hs_burst` = 20). Buckets live in an OrderedDict in LRU order;
  each call pops buckets from the old end while they have refilled completely (same as no
  bucket) or the table exceeds `max_hs_buckets` (65536), so the cost is amortised O(1).
- `on_close` reasons: `"closed"`, `"replaced"`, `"timeout"`, `"rejected"`, `"overflow"`
  (CLOSE code 4), `"protocol"` (oversized message), or whatever string was passed to
  `close()`. `send()` on a closed session is silently ignored.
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
- The receiver accepts seqs `< cum + RCV_LIMIT` with `RCV_LIMIT = SACK_BITS` (128). This is
  safe because `_can_send_new` keeps `snd_nxt - snd_una < SACK_BITS`, and `snd_una ≤` the
  receiver's `cum` (seqs are only removed from `_unacked` when the receiver reports them).
  Out-of-order data is additionally capped at `RCV_BUF_MAX = 128 × 1500` bytes; a frame
  over the cap is not buffered, so it is not SACKed, and the sender retransmits it.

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

**Limits (DoS hardening)**
- `wire.MAX_DATAGRAM` = 1500: larger datagrams are dropped first thing in
  `Endpoint._on_packet`. A profile `mtu` above it is clamped per session.
- Handshake payloads: hello ≤ `MAX_HELLO` (256) and not deflate-flagged, response ≤
  `MAX_RESPONSE` (512). The responder checks the msg1 length before DH and the flag before
  `on_handshake`. An oversized `on_handshake` result is logged and the handshake dropped.
- Reassembled messages ≤ `MAX_MESSAGE` (260 KiB, ≥ `messages.MAX_MESSAGE_SIZE` + flags),
  else the session closes with `"protocol"`.
- Send queue: `_queued_bytes` counts `_normal` + `_bulk` + committed-but-unsent fragments;
  `send()` closes the session when that plus `QUEUE_ENTRY_COST` (64) per queued entry
  exceeds `Endpoint.max_queue_bytes` (8 MiB: above a worst-case full sync of 500
  incompressible 8 KB events plus 256 KiB of lists). Queues are freed at once and the close
  (CLOSE(overflow), `on_close("overflow")`) runs from the event loop, so callbacks never
  re-enter the code that called `send()`. Messages buffered before `on_message` is set
  count against the same limit.
- PONGs: a single `_pong_id` slot holds the latest PING id received, so any number of PINGs
  costs one PONG. Own PINGs in `_ctrl` are capped at `CTRL_QUEUE_MAX` (8).
- `messages.decode`: body ≤ 256 KiB by default (`max_size`; servers should pass
  `MAX_CLIENT_MESSAGE` = 16 KiB for client messages), msgpack unpacker limits (lists 4096,
  str 8192, bin 1024, map 64, no ext), nesting ≤ 3 container levels. A ~360-byte
  compressed message inflating to 256 KiB of empty arrays still costs ~25 ms to unpack;
  with the 16 KiB cap it is ~1 ms. Beacons: ≤ 1200 bytes, small unpacker limits.

**Known limitations**
- No rekeying; the session closes at counter 2^48.
- One session per client key on the responder.
- No cookie/mac2: a PSK holder (anyone, in open mode) spoofing source IPs can use up other
  addresses' handshake rate limit and evict their pending sessions.
- A client whose clock jumped backwards after a confirmed handshake is refused until its
  clock catches up or the server restarts (no persistence, no rejection message).
