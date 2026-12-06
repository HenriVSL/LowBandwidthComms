# LBC — Low Bandwidth Comms: Concept & Protocol Specification (v1)

Status: draft v1. This document is the contract between all components. If code and
spec disagree, fix one of them deliberately — do not let them drift.

## 1. Goals and non-goals

Goals
- Encrypted text chat: group channels and person-to-person (DM).
- Voice: 1:1 full-duplex calls and push-to-talk (PTT) in channels, Codec2 (3200…700C).
- Works over **slow** (≈2.4 kbps) and **high-latency** (600–1500 ms RTT, satcom) IP links,
  with packet loss and changing client IPs (NAT rebinding, roaming).
- Python backend, browser frontend (served from the local backend, no build step).
- A central relay server (public IP or private network, Docker-friendly, RAM-only state).
- In a pinch a client can host the relay itself for its LAN, discoverable by broadcast.

Non-goals (v1)
- The server is **trusted** (it sits in a secure location). Encryption is hop-by-hop:
  client⇄server links are authenticated and encrypted; the server sees plaintext.
  End-to-end encryption is a possible v2 feature.
- No persistence: server restart = clean slate (new *epoch*). Clients keep history in
  memory only; only identity key + config are written to disk.
- No federation, no file transfer (v1), no video.

## 2. Architecture

```
 Browser UI  ──WebSocket(JSON+binary PCM)──  lbc client daemon (Python)
 (127.0.0.1)                                  │  codec2 encode/decode, state, crypto
                                              │
                                 LBC/UDP (Noise IKpsk2 + ChaCha20-Poly1305)
                                              │
                                     lbc relay server (Python, Docker)
                                              │
                                   other client daemons …
```

- The browser only ever talks to `127.0.0.1`. Everything that crosses the network is
  produced by the Python daemon, so wire efficiency and crypto are fully under our control
  (browsers cannot do raw UDP).
- Audio: the browser captures/plays 8 kHz s16 PCM and exchanges it with the daemon over
  the local WebSocket; the daemon does Codec2, jitter buffering and packet loss concealment.
- `lbc client --serve` runs a relay in the same process (LAN fallback mode) and the
  local client connects to it over loopback like any other client.

### 2.1 Package layout

```
lbc/
  cli.py            entry point `lbc` (subcommands dispatched to lbc.server.cli / lbc.client.cli)
  wire.py           varints, packet & frame encode/decode (pure functions)
  crypto.py         keys, Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s handshake, packet AEAD, replay window
  identity.py       key files, fingerprints, invite strings
  transport.py      Endpoint / Session: UDP, handshake, ARQ, pacing, priorities, keepalive
  netsim.py         in-process simulated network (latency/jitter/loss/bandwidth) for tests
  messages.py       application message codes + encode/decode (msgpack + optional deflate)
  codec2.py         ctypes binding to libcodec2 ($LBC_CODEC2_LIB, PyInstaller bundle, system names)
  paths.py          per-user config dir (~/.config/lbc; Windows %APPDATA%\lbc; $LBC_CONFIG_DIR)
  oscompat.py       POSIX/Windows differences: file modes, stop signals, UDP connreset
  winapp.py         Tk control window around the client daemon (LBC.exe on Windows)
  server/relay.py   relay state machine: users, channels, events, calls, floor control
  server/discovery.py  LAN beacon sender + listener
  server/cli.py     `lbc server`, `lbc keygen`, `lbc invite`
  client/node.py    client daemon core: connection mgmt, reconnect, sync, state model
  client/voice.py   VoiceTx / VoiceRx: bundling, VOX, redundancy, jitter buffer, PLC
  client/ui_server.py  aiohttp: serves lbc/web/, /ws WebSocket API
  client/cli.py     `lbc client`
  web/              index.html, app.js, style.css, audio-worklet.js (vanilla, no build)
docker/             Dockerfile, docker-compose.yml
tests/
```

Runtime deps: `cryptography`, `msgpack`, `aiohttp`; system `libcodec2` (voice only —
chat must work without it). Python ≥ 3.11, asyncio throughout.

Default ports: relay **UDP 47800**, discovery **UDP 47801**, UI **TCP 127.0.0.1:8765**.

## 3. Identity, keys, invites

- Every node (client or server) has a static **X25519** key pair. Stored as base64 of the
  raw 32-byte private key in a text file (client default `~/.config/lbc/identity.key`,
  mode 0600, created on first run).
- **Fingerprint**: `BLAKE2s-256(pubkey)`, displayed as the first 8 bytes in hex grouped
  `ab12-cd34-ef56-7890`. Short fingerprint (first 4 bytes, 8 hex chars) is used in user lists.
- **Network PSK**: 32 random bytes held by the server; anyone joining needs it (Noise psk).
  *Open mode*: PSK = 32 zero bytes, for ad-hoc LAN use (advertised in the beacon).
- Optional server **allowlist**: file with one base64 client pubkey per line; if set,
  handshakes from other keys are rejected.
- **Invite string** (how a client learns everything it needs):
  `lbc1:` + base64url-without-padding( msgpack `[host:str, port:int, server_pubkey:bytes32, psk:bytes32, server_name:str]` ).
  The client pins `server_pubkey` — no TOFU, no CA.

## 4. Wire protocol (UDP)

All multi-byte fixed integers are big-endian unless stated. `varint` = unsigned LEB128.

### 4.1 Packet types (first byte of every UDP datagram)

| Type | Name       | Layout |
|------|------------|--------|
| 0x01 | HS_INIT    | `type | sender_sid:u16 | noise_msg1 | mac1:16` |
| 0x02 | HS_RESP    | `type | sender_sid:u16 | receiver_sid:u16 | noise_msg2` |
| 0x03 | DATA       | `type | receiver_sid:u16 | counter:varint | ciphertext+tag16` |
| 0x05 | BEACON     | `type | "LBCD" | msgpack [ver, port, server_pubkey, name, open:bool]` (plaintext, LAN only) |

- `sid` = session id, a random non-zero u16 chosen by each side for *its own* receive
  direction (unique among that endpoint's live sessions). DATA carries the **receiver's** sid,
  so sessions survive source IP/port changes (roaming): after a DATA packet authenticates,
  the session's peer address is updated to the packet's source.
- DATA header overhead: 1 + 2 + 1..3 = 4–6 bytes, plus the 16-byte tag. With IPv4+UDP
  (28 bytes) total per-packet overhead ≈ 49 bytes.
- `mac1` (WireGuard style) = `BLAKE2s(key = BLAKE2s-256("mac1----" ‖ psk ‖ server_pubkey),
  digest_size = 16, data = all preceding HS_INIT bytes)`. The responder verifies it in
  constant time **before** any DH, allocation or rate-limit state and silently drops the
  packet on mismatch, so a party that knows only the server public key (it is in LAN
  beacons) cannot make the server do handshake work. In open mode the PSK is the public
  all-zero value, so mac1 protects nothing there.
- Any datagram larger than **1500 bytes** (`wire.MAX_DATAGRAM`) is dropped on receipt,
  whatever the local profile's `mtu` (peers may use different profiles). A profile `mtu`
  above 1500 is clamped to 1500.

### 4.2 Handshake: `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`

- Prologue: `b"LBC1"`. Initiator = client (knows server static key from invite),
  responder = server. One round trip (1 RTT) before data can flow — important on satcom.
- msg1 (`-> e, es, s, ss`) payload = `timestamp_ms:u64` (transport level, anti-replay) ‖ app hello bytes.
  msg2 (`<- e, ee, se, psk`) payload = app response bytes.
- Size limits: hello ≤ **256 bytes**, response ≤ **512 bytes**. The hello's first byte is
  the §5 flags byte and must not have the deflate bit set (hellos are never compressed).
  The responder checks the msg1 length before DH and drops an oversized or compressed hello
  before calling the application; the initiator refuses to send one (`ValueError`), and
  drops an oversized HS_RESP before DH.
- Responder anti-replay: per client static key remember the timestamp of the last
  **confirmed** handshake (committed on key confirmation, not on HS_INIT, so an
  unconfirmed handshake never locks a key out); reject msg1 whose timestamp ≤ that value
  (logged at WARNING with the key fingerprint and how far behind it is: a client whose
  clock went backwards is refused until it passes that point or the server restarts).
  An HS_INIT whose timestamp equals that of a still-pending handshake from the same key is
  a duplicate and is dropped. At most 10 000 keys are remembered (least recently confirmed
  forgotten first). Initiators make timestamps strictly increasing within a process
  (`max(now_ms, last + 1)`).
- Pending (unconfirmed) responder sessions are capped at 1024 in total and 8 per source
  IP (per /64 for IPv6); when full, the oldest pending one is evicted. They are discarded
  after `max(10 s, 8 × rto_initial)` (responder profile) without confirmation: enough for
  the client's first DATA and several retransmissions of it on satcom.
- HS_INIT that pass mac1 are rate-limited per source IP (per /64 for IPv6) by a token
  bucket; bucket state is kept in LRU order and swept incrementally (amortised O(1)).
- Retries: if no HS_RESP, the client starts a **fresh** handshake (new ephemeral, new sid)
  after 1 s, 2 s, 4 s, … capped at `rto_max`. It keeps all outstanding attempts and accepts
  whichever HS_RESP arrives first.
- Key confirmation: with psk2 the responder is only sure of the initiator after the first
  valid DATA packet. The client MUST send a DATA packet immediately after HS_RESP (its
  first app message, else a PING). The server treats the session as *pending* until then
  and does not send DATA on it; on confirmation, any older session from the same static
  key is closed (replaced).
- Implemented directly on `cryptography` primitives (X25519, ChaCha20Poly1305, BLAKE2s,
  HMAC/HKDF per Noise spec rev 34). Must pass Noise test vectors for this pattern if
  obtainable; at minimum an initiator/responder round-trip test and a tamper test.

### 4.3 Transport encryption

- After `Split()`: `k_i2r`, `k_r2i` (32 bytes each). ChaCha20-Poly1305 with
  nonce = `00 00 00 00 ‖ counter:u64 little-endian` (12 bytes). Counter starts at 0 per
  direction and is sent explicitly in the header (UDP reorders/loses packets).
- AAD = the DATA header bytes (`type | receiver_sid | counter`).
- Receive replay window: 2048-bit sliding bitmap (WireGuard style). Check *after* AEAD
  verification succeeds; failures are silently dropped.
- A session never reuses a counter; on counter ≥ 2^48 the session is closed and a new
  handshake is made (will not happen in practice).

### 4.4 Frames (DATA plaintext)

A DATA plaintext is a concatenation of frames: `ftype:u8 | len:varint | body[len]`.
Several frames are packed into one datagram up to the MTU (ACKs piggyback on data, voice
bundles share packets with chat when possible).

| ftype | Name  | Body |
|-------|-------|------|
| 0x01 | ACK   | `cum:varint | sack:varint | delay_ms:varint` — `cum` = next expected reliable seq (all < cum received); bit *i* of `sack` set ⇒ seq `cum+1+i` received; `delay_ms` = time the ACK was held (for RTT samples) |
| 0x02 | REL   | `seq:varint | flags:u8 | data` — reliable, ordered. flags bit0 = MORE (fragment, message continues in seq+1) |
| 0x03 | VOICE | opaque unreliable datagram (voice layer, §6.3) |
| 0x04 | PING  | `id:varint` |
| 0x05 | PONG  | `id:varint` (echo) |
| 0x06 | CLOSE | `reason:varint` (0 normal, 1 replaced, 2 timeout, 3 rejected, 4 overflow; unknown ⇒ normal) |

Unknown frame types are skipped using `len` (forward compatibility).

### 4.5 Reliability (ARQ)

- Reliable *messages* (bytes) are fragmented into REL frames sized to the MTU and
  delivered **in order, exactly once, reassembled**. Seq numbers are per session per
  direction, starting at 0.
- RTT: SRTT/RTTVAR per RFC 6298 from ACK samples (minus `delay_ms`; Karn's rule: no
  samples from retransmitted seqs). RTO = SRTT + 4·RTTVAR clamped to [`rto_min`, `rto_max`];
  initial `rto_initial`; exponential backoff on timeout.
- Receive window: the receiver accepts REL seqs `< cum + 128` (the SACK bitmap size; a
  correct sender never has a larger in-flight seq range) and buffers at most
  128 × 1500 bytes out of order; frames beyond that are neither buffered nor SACKed (the
  sender retransmits). A reassembled message larger than 260 KiB closes the session.
- Fast retransmit: a seq is retransmitted once early when 3 higher seqs are SACKed.
- ACK policy: delayed up to `ack_delay`, piggybacked on any outgoing DATA; immediate when
  a gap / out-of-order packet is seen. Duplicate REL ⇒ re-ACK.
- Flow/congestion: at most `window` unacked datagrams carrying REL frames in flight (and the
  in-flight seq range is kept within what the SACK bitmap can describe). AIMD: on RTO timeout
  `cwnd = max(2, cwnd/2)`, +1 per window of ACKed packets, never above `window`.
- **Pacing**: token bucket at `rate_bps` counting full datagram size + 28 bytes IP/UDP;
  `rate_bps = 0` means unpaced. The client advertises its downlink rate in its hello so the
  server paces each client individually (`min(server profile rate, client down rate)`).
- **Priority** when building a datagram: CONTROL (ACK/PING/PONG/CLOSE) > VOICE >
  REL retransmissions > REL normal > REL bulk. VOICE datagrams older than their `max_age`
  are dropped rather than sent late. Bulk is used for history sync.
- Bounded queues: unsent reliable data per session (each queued message also charged 64
  bytes) is capped by `Endpoint.max_queue_bytes` (default 8 MiB); exceeding it closes the
  session with `CLOSE(overflow)`. A PING is answered with one PONG for the latest PING id
  received (PONGs are coalesced, never queued); at most 8 own PINGs are queued.
- Keepalive: PING if nothing was sent for `keepalive` seconds. A session is dead if
  nothing is received for `session_timeout` (default `max(3·keepalive, 90 s)`). The client
  then re-handshakes with backoff and re-syncs (§5.3).

### 4.6 Link profiles

Profiles are presets; every field can be overridden. Client and server each choose their own.

| param            | lan  | broadband | satcom | narrow |
|------------------|------|-----------|--------|--------|
| mtu (UDP payload bytes) | 1200 | 1200 | 576 | 256 |
| rate_bps (0 = unpaced)  | 0 | 0 | 16000 | 2400 |
| rto_initial ms   | 300  | 500   | 3000  | 4000  |
| rto_min ms       | 100  | 200   | 1000  | 1500  |
| rto_max ms       | 10000| 30000 | 60000 | 60000 |
| ack_delay ms     | 10   | 25    | 200   | 400   |
| keepalive s      | 15   | 25    | 60    | 120   |
| window (pkts)    | 64   | 64    | 32    | 8     |
| voice_mode       | 3200 | 3200  | 1600  | 1200  |
| voice_bundle ms  | 40   | 60    | 160   | 320   |
| sync_limit (msgs)| 500  | 500   | 100   | 30    |

## 5. Application protocol (reliable messages)

Every reliable message = `flags:u8 ‖ body`. flags bit0 = body is raw-deflate compressed
(zlib, wbits −15, level 9) — applied only when it makes the body shorter. The (decompressed)
body is a msgpack **array** whose first element is the message code. Arrays + small
integer ids (not maps / strings) keep messages tiny.

Decoder limits (a message violating any of them is rejected as malformed):
(decompressed) body ≤ 256 KiB by default — the largest legitimate messages are the
S_USERS / S_CHANNELS lists, ~45–60 bytes per row for typical names (≤ ~145 with 32
four-byte characters), so this holds 4096 typical rows; any list ≤ 4096 items; str ≤ 8192
bytes (2000-char text in 4-byte UTF-8); bin ≤ 1024; map ≤ 64 entries; no ext types;
containers nested ≤ 3 levels (message → list → row). Client→server messages are much
smaller (C_SEND text ≤ 2000 chars), so a server decodes them with a 16 KiB body cap
(`messages.MAX_CLIENT_MESSAGE`): every msgpack object is ≥ 1 byte, so the body cap is
what bounds the CPU a single (well-compressed) message can cost. A server must not send
lists longer than 4096 entries or messages larger than 256 KiB (no pagination in v1).

IDs are compact integers assigned by the server and valid for one **epoch** (one server
boot; epoch = random u32): `uid` (user, one per client static key), `cid` (channel),
`eid` (event, strictly increasing), `call_id`, `stream_id` (voice stream, u16-range).

### 5.1 Handshake payloads

- Client hello (msg1, after the 8-byte timestamp): `[proto_ver=1, name:str, down_bps:int]`
- Server response (msg2): `[epoch:int, uid:int, server_name:str]`
- Both are encoded like reliable messages (`flags:u8 ‖ msgpack array`, see above) but are
  **never compressed** (flags = 0) and are at most 256 bytes each; the encoder truncates
  the name to fit, the decoder rejects the deflate flag or anything larger (§4.2).

### 5.2 Messages

Client → server

| code | name        | fields |
|------|-------------|--------|
| 1  | C_SYNC      | `[1, epoch, since_eid]` (epoch 0 / mismatch ⇒ full sync) |
| 2  | C_JOIN      | `[2, channel_name]` (creates if absent; names `[a-z0-9_-]{1,32}`) |
| 3  | C_LEAVE     | `[3, cid]` |
| 4  | C_SEND      | `[4, cmid, target_kind, target_id, text]` target_kind 0 = channel(cid), 1 = DM(uid); cmid = client-chosen int |
| 5  | C_LIST      | `[5]` → S_CHANNELS |
| 6  | C_SET_NAME  | `[6, name]` |
| 7  | C_RATE      | `[7, down_bps]` |
| 10 | C_CALL      | `[10, uid, mode]` mode = codec2 mode string e.g. "1600" |
| 11 | C_ANSWER    | `[11, call_id, accept:bool]` |
| 12 | C_HANGUP    | `[12, call_id]` |
| 13 | C_PTT       | `[13, cid, down:bool]` |

Server → client

| code | name        | fields |
|------|-------------|--------|
| 101 | S_USERS     | `[101, [[uid, name, fp8hex, online:bool], …]]` full list |
| 102 | S_USER      | `[102, uid, name, fp8hex, online]` single update |
| 103 | S_CHANNELS  | `[103, [[cid, name, member_count, joined:bool], …]]` |
| 104 | S_EVENT     | `[104, eid, ts:int unix s, kind, …]` see below |
| 105 | S_SEND_ACK  | `[105, cmid, eid, ts]` |
| 106 | S_SYNC_DONE | `[106, epoch, last_eid]` |
| 110 | S_CALL      | `[110, call_id, state, peer_uid, mode, tx_stream, rx_stream, reason]` state 1 = ringing-outgoing, 2 = ringing-incoming, 3 = active, 4 = ended (reason str) |
| 111 | S_FLOOR     | `[111, cid, holder_uid|nil, stream_id|nil]` |
| 199 | S_ERROR     | `[199, code:int, text]` |

Event kinds (`S_EVENT`):
- 1 MSG: `[104, eid, ts, 1, from_uid, target_kind, target_id, text]`
- 2 JOINED: `[104, eid, ts, 2, uid, cid]`
- 3 LEFT: `[104, eid, ts, 3, uid, cid]`

Visibility: channel events go to current channel members; DM events go to both parties.
The sender also receives its own MSG event (that is how other sessions of the same user
— not supported in v1 — and sync stay consistent); S_SEND_ACK lets the sender match its
pending message by cmid without waiting for the event.

### 5.3 Session flow

1. Handshake (hello / response). Client learns `epoch` and its `uid`.
2. Client immediately sends `C_SYNC [1, last_epoch, last_eid]` (this is also the key-
   confirmation DATA packet).
3. Server sends `S_USERS`, `S_CHANNELS`, then the visible events with `eid > since_eid`
   (all if epoch differs) — at most the newest `sync_limit` events (server config) — as
   **bulk** messages, then `S_SYNC_DONE`.
4. Live operation. New users are auto-joined to the server's default channels
   (default `["general"]`). Membership persists per static key for the epoch.
5. If the client sees a new epoch it discards its cached history and ids.

### 5.4 Voice signalling

- 1:1 call: A sends `C_CALL`. Server assigns `call_id` and two stream ids, sends
  `S_CALL state=1` to A and `state=2` to B. B answers `C_ANSWER`; server sends `state=3`
  to both, each with its own `tx_stream` (stream id it must use when sending) and
  `rx_stream` (the peer's). Either side `C_HANGUP` ⇒ `state=4` to both. Ringing times out
  after 60 s. A user is in at most one call.
- PTT in channel (half-duplex, radio-like — the bandwidth-friendly group voice):
  `C_PTT down=true` requests the floor; if free, server assigns a stream id and broadcasts
  `S_FLOOR [cid, uid, stream]` to channel members; release (`down=false`), disconnect or
  30 s max talk time ⇒ `S_FLOOR [cid, nil, nil]`. If busy ⇒ `S_ERROR` (code 409).
- The server forwards a VOICE datagram only if the sender owns that stream id (active call
  or floor), to the peer (call) or all other online channel members (PTT), body unchanged.

### 5.5 Server behaviour clarifications (as implemented by `lbc/server/relay.py`)

- Hello: unknown `proto_ver`, an undecodable hello or a key outside the allowlist ⇒ the
  HS_INIT is dropped (no rejection message in v1; the client times out). Names are
  sanitized (control/format characters removed — except ZWJ/ZWNJ and emoji tag characters,
  so emoji sequences survive; bidi controls U+202A–202E, U+2066–2069, U+200E/200F, U+061C
  always go — whitespace collapsed, max 32 chars); an empty name becomes `user-<fp8hex>`.
  The hello name replaces the stored name on every connect.
- Uid allocation: the welcome must carry the uid, but a user only exists once its session
  is confirmed (first valid DATA). A handshake from an unknown key therefore only
  *reserves* a uid (bounded `max_pending`, default 1024, oldest evicted; expires after
  `pending_ttl`, default profile `session_timeout` + 30 s); a repeated handshake of the same
  key reuses its reservation, and a known (confirmed) key always gets its existing uid.
  Uids are never reused within an epoch. A session confirmed after its reservation was
  evicted/expired is closed (`rejected`) and the client simply reconnects.
- User cap: at most `max_users` (default 1500, so a worst-case S_USERS list stays under the client decode limit) identities per epoch. When full, the relay
  first forgets one offline user nothing refers to (never synced and no MSG event in the
  ring buffer; else no memberships and no event in the ring at all) — such a key gets a new
  uid if it comes back; if none qualifies, handshakes from new keys are dropped (logged).
- Live pushes (`S_EVENT`, `S_USER`, `S_FLOOR` broadcasts) start once the session has sent
  `C_SYNC`; anything earlier is covered by the sync itself (so the auto-join `JOINED`
  events of a new user arrive exactly once, inside its first sync).
- Sync: `S_USERS` and `S_CHANNELS` are sent with normal priority, the events, any
  `S_FLOOR` of held floors in the user's channels and `S_SYNC_DONE` as bulk.
  `S_SYNC_DONE.last_eid` = the server's newest eid (visible to the user or not).
  Channel events are visible to *current* members (joining a channel shows its recent
  history; leaving hides it).
- `C_JOIN` / `C_LEAVE` answer the requester with `S_CHANNELS` (that is how it learns the
  `cid` of a joined channel). Joining an already-joined channel emits no event. Joining a
  channel whose floor is held also sends that `S_FLOOR` to the joiner. Channels are never
  deleted within an epoch. Channel names are lowercased and a leading `#` is ignored.
- `C_SEND`: text 1…2000 chars (control characters other than `\n`, `\t` and the bidi
  controls listed above removed; ZWJ / variation selectors kept); channel
  target requires membership (403); DM target must be a known uid of this epoch (404),
  online or not. The sender gets `S_SEND_ACK` before its own `S_EVENT`.
- Pacing: `rate = min(server profile rate_bps, client down_bps)`, where 0 means
  "unpaced/unknown" and is ignored in the min; updated by `C_RATE`. A non-zero `down_bps`
  (hello or `C_RATE`) below `min_down_bps` (300) is raised to 300.
- Abuse limits (per user, all configurable in `RelayConfig`): every `C_*` message costs a
  token from a bucket of 10/s, burst 40; `C_SET_NAME`, `C_JOIN`, `C_LEAVE` additionally
  from a bucket of 1/s, burst 3. Over the limit the message is dropped and answered with
  `S_ERROR 429` — at most one 429 per second, the rest silently. `C_HANGUP` and
  `C_PTT down=false` are never limited. A user may create at most 10 channels per epoch
  (`C_JOIN` of a new name beyond that ⇒ 403). The first `C_SYNC` of a session is always
  served; a later one with the same `[epoch, since_eid]` within 5 s is ignored, other later
  ones are limited to 0.2/s, burst 2 (⇒ 429). `S_ERROR` emission is capped per session
  (5/s, burst 20; excess errors are dropped). Clients pace their own `C_SEND`s well below
  these limits (the reference client: 4/s, burst 16) so a flushed offline queue is not
  refused.
- Calls: `S_CALL` carries `tx_stream`/`rx_stream` already in the ringing states, and
  `reason = ""` except for state 4, where it is one of `hangup`, `declined`, `timeout`,
  `disconnected`. Callee offline ⇒ `S_ERROR 404`; caller or callee already in a call ⇒
  `S_ERROR 409`. VOICE for a call is forwarded only once it is active. A replaced or
  closed session ends its user's call and releases its floors.
- `C_PTT down=true` by the current holder re-sends `S_FLOOR` (idempotent); `down=false` by a
  non-holder is ignored. Stream ids are unique among all live calls and floors.
- `S_ERROR` codes: 400 malformed / invalid request, 403 not allowed (not a member, not
  your call, channel creation limit), 404 unknown channel / user / call, 409 busy, 429 rate
  limited (request dropped; retry later), 500 internal error. A bad message never closes
  the session.

## 6. Voice

### 6.1 Codec2 modes

| mode | frame ms | bits/frame | bytes/frame |
|------|----------|-----------|-------------|
| 3200 | 20 | 64 | 8 |
| 2400 | 20 | 48 | 6 |
| 1600 | 40 | 64 | 8 |
| 1400 | 40 | 56 | 7 |
| 1300 | 40 | 52 | 7 |
| 1200 | 40 | 48 | 6 |
| 700C | 40 | 28 | 4 |

Mode numbers on the wire are libcodec2's: 3200=0, 2400=1, 1600=2, 1400=3, 1300=4, 1200=5, 700C=8.
Use the library's `codec2_bytes_per_frame` / `codec2_samples_per_frame` (8 kHz mono s16).

### 6.2 Bandwidth (IPv4, incl. all overhead ≈ 49 B/pkt + 5 B voice header)

| mode | bundle | payload B | packet B | kbps on wire |
|------|--------|-----------|----------|--------------|
| 3200 | 40 ms  | 16 | 70  | 14.0 |
| 3200 | 160 ms | 64 | 118 | 5.9  |
| 1600 | 160 ms | 32 | 86  | 4.3  |
| 1200 | 320 ms | 48 | 102 | 2.55 |
| 700C | 320 ms | 32 | 86  | 2.15 |

Larger bundles trade latency for bandwidth; on satcom the link latency already dominates.
VOX (don't send silence) roughly halves average voice bandwidth in conversation.

### 6.3 VOICE datagram body

`stream_id:varint | vseq:u16 | mode:u8 | flags:u8 | codec2 frames…`

- `vseq` increments per datagram (wraps), used for loss detection / ordering.
- flags bit0 = REDUNDANT: payload = current bundle ‖ previous bundle (simple FEC for lossy
  links, doubles voice bandwidth); bit1 = END (last packet of a talkspurt).
- Number of frames = payload length / bytes_per_frame(mode).

### 6.4 Client voice pipeline

- TX: PCM from UI → frames of `samples_per_frame` → codec2 encode → bundle `bundle_ms`
  worth → VOICE datagram (`max_age` = 2 × bundle duration). VOX (optional): energy gate with
  ~300 ms hangover; END flag on the last packet.
- RX: per stream decoder; adaptive jitter buffer (target starts at 1.5 × bundle, grows on
  late packets, shrinks slowly); PLC: repeat last frame attenuated, then silence; mix all
  streams; emit 20 ms (160 samples) PCM chunks to the UI in real time.

## 7. Relay server

- State in RAM only: users (by static key, at most `max_users`), uid reservations of
  unconfirmed handshakes (bounded, expiring), channels + membership, event ring buffer
  (`history_limit`, default 10000), calls, floors, per-user rate-limit buckets, last
  handshake timestamps. Every per-client structure is bounded (§5.5).
- Config: bind host/port, static key file (generated if missing, and printed — mount it
  in Docker so invites stay valid across restarts), PSK file or `--open`, name,
  allowlist file, default channels, history_limit, sync_limit, profile (server pacing
  default), discovery beacon on/off, `--public-host` / `--public-port` used in printed invite
  (set the port when NAT or Docker maps a different external port).
- Key and PSK resolution: `--key FILE` / `--psk FILE` (created with a random value if the
  file does not exist), else env `LBC_SERVER_KEY` / `LBC_PSK`, else a temporary in-memory
  value with a loud warning (the invite is then always printed). The PSK file has the same
  format as a key file: one line of base64 of 32 bytes (`lbc keygen --psk -o FILE`).
  `--sync-limit` defaults to the profile's `sync_limit`.
- `lbc server --print-invite` prints the invite string (and fingerprint) at startup.
- Discovery beacon (LAN mode / optional): every 5 s to `255.255.255.255:47801` and multicast
  `239.255.77.77:47801`. The listener (`discover()`) ignores beacons larger than 512 bytes,
  keeps at most 64 distinct (host, port, key) entries per scan and strips control/format
  characters from the advertised name (max 64 chars).
- Docker: slim Python image, non-root, read-only rootfs, no volumes except the key/psk
  mounted read-only (or passed via env `LBC_SERVER_KEY`, `LBC_PSK` base64), UDP 47800.

## 8. Client daemon & local UI API

`lbc client [--invite …] [--profile satcom] [--ui-port 8765] [--serve [--open]] [--name …]`
- Serves `lbc/web/` and `/ws` on 127.0.0.1 only. Rejects WebSocket upgrades whose
  `Origin` is not `http://127.0.0.1:<port>` or `http://localhost:<port>` (prevents other
  web sites from driving the daemon). `--ui-host` with a non-loopback address is refused
  unless `--ui-insecure-bind` is also given (the Origin check means nothing to non-browser
  clients, which could then drive the daemon and read the invite).
- Holds all state in memory; persists only identity key and `~/.config/lbc/client.json`
  (name, last invite, profile + overrides, voice settings). The config holds the invite
  (PSK), so it is written mode 0600 via a fresh uniquely named temp file (`O_EXCL`,
  `fchmod 0600`) and an atomic rename. On Windows the directory is `%APPDATA%\lbc` and POSIX
  modes are not applied (the user profile's ACLs keep it private).
- Reconnects automatically; re-syncs with `(epoch, last_eid)`.

### 8.1 WebSocket — text frames (JSON)

Daemon → UI (`ev`):
- `snapshot` on connect: `{ev, conn, me, users, channels, conversations, call, floors, settings, link, voice_available, discovered}`
- `conn`: `{ev, conn:{state:"disconnected"|"connecting"|"connected", server, server_name, error}, me}`
- `me`: `{uid, name, fp}` (fp = full grouped fingerprint)
- `users`: `{ev, users:[{uid, name, fp, online}]}`
- `channels`: `{ev, channels:[{cid, name, members, joined}]}`
- `message`: `{ev, msg:{eid, ts, from, conv, text, pending, cmid}}` — `conv` = `"c:<cid>"` or
  `"u:<peer uid>"` (for DMs always the *other* party); own unsent messages have
  `pending:true, eid:null`.
- `message_ack`: `{ev, cmid, eid, ts}`
- `history_reset`: `{ev}` (new epoch)
- `call`: `{ev, call: null | {call_id, peer, state:"outgoing"|"incoming"|"active", mode}, reason}`
- `floor`: `{ev, cid, holder: uid|null}`
- `link`: `{ev, stats:{rtt_ms, rttvar_ms, loss, tx_bps, rx_bps, queue, mtu, rate_bps, profile}}` every 2 s
- `settings`: `{ev, settings:{profile, rate_bps, mtu, voice_mode, voice_bundle_ms, vox, redundancy, name}}`
- `discovered`: `{ev, servers:[{name, host, port, open, fp}]}`
- `error`: `{ev, text}`

`conversations` in the snapshot: `{ "<conv>": [msg, …] }` (oldest first).
`floors` in the snapshot: `{ "<cid>": holder_uid | null }`.

Clarifications (as implemented by the UI):
- The daemon chooses `cmid`. On `{op:"send"}` it immediately emits `message` with
  `pending:true, eid:null, from:<my uid>, cmid`, then `message_ack` when S_SEND_ACK arrives.
  The UI dedupes by `eid`, so also forwarding the server's own MSG event is fine.
- Name changes arrive as `{op:"settings", settings:{name}}` (`set_name` also accepted);
  the daemon echoes the new name via `conn.me` and `users`.
- Call ended ⇒ `{ev:"call", call:null, reason}`. `hangup` carries no call_id.
- `voice_available` is in the snapshot (and may be repeated on `settings`).
- PTT busy ⇒ plain `error` event.
- Names and message text are rendered bidi-isolated (`<bdi>` / `unicode-bidi: isolate`,
  `dir="auto"`). When two online users share a display name, the short fingerprint is shown
  next to the name in message headers and highlighted in the user list.

UI → daemon (`op`):
- `{op:"connect", invite}` · `{op:"connect_discovered", host, port}` (open servers only) · `{op:"disconnect"}`
- `{op:"set_name", name}` · `{op:"join", channel}` · `{op:"leave", cid}` · `{op:"list_channels"}`
- `{op:"send", conv, text}` (max 2000 chars)
- `{op:"call", uid, mode}` · `{op:"answer", call_id, accept}` · `{op:"hangup"}`
- `{op:"ptt", cid, down}`
- `{op:"settings", settings:{…partial…}}`
- `{op:"discover"}` (trigger LAN scan; result via `discovered`)

### 8.2 WebSocket — binary frames (audio)

- UI → daemon: `0x01 ‖ PCM s16le mono 8000 Hz` (recommended 20 ms = 320 bytes per frame).
  The daemon uses it only while transmitting (active call, or holding the floor) and
  discards it otherwise.
- Daemon → UI: `0x02 ‖ PCM s16le mono 8000 Hz`, 20 ms chunks, already jitter-buffered and
  mixed. The UI plays them through an AudioWorklet with a small (~60–100 ms) buffer.
- The UI resamples between the AudioContext's native rate and 8 kHz itself (with a
  low-pass before decimation); do not rely on `AudioContext({sampleRate: 8000})`.

## 9. Security notes

- Confidentiality/integrity of everything on the wire: Noise IK (mutual auth: client pins
  server key; server checks PSK and optional allowlist) + per-packet AEAD with replay window.
  Forward secrecy for transport data via ephemeral keys.
- Metadata visible on the wire: packet sizes/timing, session ids. (Padding is a possible
  option, but costs bandwidth.)
- The hello payload in msg1 is encrypted but lacks forward secrecy against later
  server-key compromise (inherent to IK) — it contains only name and rate.
- Local UI bound to loopback + Origin check (non-loopback only with `--ui-insecure-bind`).
  No secrets in the browser — with one deliberate exception: in `--serve` mode the daemon
  sends the relay's invite (which contains the PSK) to the local UI (`serving` event /
  snapshot) so the host can copy and share it. Anyone who can use the local UI can read it.
- Text spoofing: the relay strips bidi control characters from names and message text, the
  UI isolates user-controlled text, and duplicate online display names are disambiguated by
  fingerprint. The fingerprint, not the name, identifies a user.
- Abuse by PSK holders (buggy or hostile clients) is bounded on the relay: uid reservations,
  user cap, per-user message / name / join / sync token buckets, channel-creation cap,
  `down_bps` floor and capped `S_ERROR` output (§5.5). A hostile talker switching the
  codec2 mode every packet cannot force decoder churn: a receiver switches a busy stream's
  decoder only after 3 consecutive packets in the new mode (or once the stream is idle).
- Pre-authentication DoS: HS_INIT carries a PSK-keyed `mac1` (§4.1) checked before any
  DH, so without the PSK nobody can make the server decrypt, parse or allocate anything.
  In **open mode the PSK is public**, so there mac1 is no protection and anyone can
  complete handshakes; the remaining bounds apply to everyone: hello ≤ 256 bytes and never
  compressed, per-IP handshake rate limit, pending sessions capped (1024 total, 8 per IP or
  IPv6 /64, oldest evicted, short timeout), anti-replay state only for confirmed keys and
  bounded (LRU 10 000).
- Authenticated peers are bounded too: datagrams > 1500 bytes dropped, reorder buffer ≤ 128
  frames / 192 kB, reassembled messages ≤ 260 KiB, unsent queue ≤ `max_queue_bytes` (then
  CLOSE(overflow)), one coalesced PONG, message decoder limits (§5).
- No DoS cookie (WireGuard mac2) in v1: a PSK holder spoofing source addresses can still
  use up the handshake rate limit and pending slots of other addresses.

## 10. Internal Python APIs (module contracts)

These signatures are what other modules code against. Add helpers freely; don't change
these without updating this section.

### 10.1 `lbc/identity.py`
```python
def generate_private_key() -> bytes                     # raw 32 bytes X25519
def public_key(priv: bytes) -> bytes                    # raw 32 bytes
def load_or_create_key(path: str | Path) -> bytes       # base64 text file, chmod 600
def load_key(path) -> bytes; def save_key(path, priv) -> None
def fingerprint(pub: bytes) -> str                      # "ab12-cd34-ef56-7890"
def short_fp(pub: bytes) -> str                         # "ab12cd34"
OPEN_PSK: bytes = bytes(32)
@dataclass class Invite: host: str; port: int; server_pubkey: bytes; psk: bytes; name: str
def encode_invite(inv: Invite) -> str                   # "lbc1:..."
def decode_invite(s: str) -> Invite                     # raises ValueError
```

### 10.2 `lbc/transport.py`
```python
@dataclass
class LinkProfile:
    name: str; mtu: int; rate_bps: int; rto_initial: float; rto_min: float; rto_max: float
    ack_delay: float; keepalive: float; session_timeout: float; window: int
    voice_mode: str; voice_bundle_ms: int; sync_limit: int        # seconds for times
    def replace(self, **kw) -> "LinkProfile"
PROFILES: dict[str, LinkProfile]          # "lan", "broadband", "satcom", "narrow"

class HandshakeRejected(Exception): ...

class Endpoint:
    """One UDP socket (or a netsim port). Can be responder (server) and/or initiator (client)."""
    @classmethod
    async def create(cls, static_priv: bytes, *, bind=("0.0.0.0", 0), profile: LinkProfile,
                     psk: bytes | None = None,            # required to accept handshakes
                     netsim_port=None) -> "Endpoint"      # netsim_port: use simulated network instead of UDP
    local_addr: tuple
    # responder hooks (set by the server):
    on_handshake: Callable[[bytes, bytes, tuple], bytes] | None
        # (peer_pubkey, hello_bytes, addr) -> response bytes; raise HandshakeRejected to refuse
    on_session: Callable[["Session", bytes], None] | None
        # called once the responder session is confirmed (first valid DATA); args (session, hello_bytes)
    on_beacon: Callable[[bytes, tuple], None] | None     # raw BEACON packets (optional)
    # tunables (class attributes, may be overridden per instance):
    hs_rate = 5.0; hs_burst = 20.0; max_hs_buckets = 65536      # HS_INIT rate limit per IP
    max_queue_bytes = 8 * 2**20      # per-session unsent reliable data; beyond: CLOSE(overflow)
    max_pending = 1024; max_pending_per_ip = 8                    # unconfirmed sessions
    pending_timeout: float | None = None   # None: max(10 s, 8 * profile.rto_initial)
    max_ts_entries = 10000                 # anti-replay timestamps kept (LRU)
    async def connect(self, addr, server_pubkey: bytes, psk: bytes, hello: bytes,
                      timeout: float = 60.0, profile: LinkProfile | None = None) -> tuple["Session", bytes]
        # returns (session, response_bytes); raises TimeoutError;
        # ValueError if hello > 256 bytes or has the deflate flag (SPEC §4.2)
    def sendto_raw(self, data: bytes, addr) -> None      # used for beacons
    async def close(self) -> None

class Session:
    peer_pubkey: bytes; peer_addr: tuple; profile: LinkProfile; closed: bool
    on_message: Callable[[bytes], None] | None     # reliable, ordered, reassembled
    on_datagram: Callable[[bytes], None] | None    # VOICE frame bodies
    on_close: Callable[[str], None] | None         # reason
    def send(self, data: bytes, bulk: bool = False) -> None
    def send_datagram(self, data: bytes, max_age: float = 0.5) -> bool
    def set_rate(self, bps: int) -> None           # pacing rate for this session (0 = unpaced)
    def stats(self) -> dict  # rtt_ms, rttvar_ms, loss, tx_bps, rx_bps, tx_bytes, rx_bytes, queue, mtu, rate_bps
    def close(self, reason: str = "") -> None      # sends CLOSE, fires on_close
```
Callbacks are plain functions (not coroutines); spawn tasks inside if needed. Messages
received before `on_message` is set are buffered and delivered when it is set.

### 10.3 `lbc/netsim.py`
```python
class SimNetwork:
    def __init__(self, *, latency=0.0, jitter=0.0, loss=0.0, bps=0, mtu=1500, seed=None)  # defaults for all links
    def port(self, addr: tuple) -> "SimPort"             # pass as Endpoint.create(netsim_port=...)
    def set_link(self, a: tuple, b: tuple, *, latency=None, jitter=None, loss=None, bps=None)  # per-direction a->b override
    stats: dict  # sent/dropped/delivered counters
```
Latency is one-way. `bps` serializes packets (queueing delay). Packets above `mtu` dropped.

### 10.4 `lbc/messages.py`
Code constants exactly as in §5.2 (`C_SYNC = 1`, … `S_ERROR = 199`), event kinds
`EV_MSG = 1, EV_JOINED = 2, EV_LEFT = 3`, call states `CALL_OUTGOING = 1, CALL_INCOMING = 2,
CALL_ACTIVE = 3, CALL_ENDED = 4`.
```python
def encode(msg: list) -> bytes      # flags byte + msgpack (deflate if smaller)
def decode(data: bytes, max_size: int = MAX_MESSAGE_SIZE) -> list
    # raises ValueError on garbage or limit violations (§5); servers pass
    # max_size=MAX_CLIENT_MESSAGE (16 KiB) for client messages
def encode_hello(name, down_bps) -> bytes; def decode_hello(b) -> tuple[int, str, int]
def encode_welcome(epoch, uid, server_name) -> bytes; def decode_welcome(b) -> tuple[int, int, str]
    # never compressed, <= MAX_HELLO / MAX_WELCOME (256) bytes; decoders reject otherwise
```

### 10.5 `lbc/codec2.py`
```python
def available() -> bool                          # libcodec2 loadable
MODES: dict[str, int]                            # {"3200": 0, ..., "700C": 8}
class Codec2:
    def __init__(self, mode: str | int)
    mode: int; mode_name: str; samples_per_frame: int; bytes_per_frame: int; frame_ms: int
    def encode(self, pcm: bytes) -> bytes        # exactly samples_per_frame*2 bytes s16le in
    def decode(self, bits: bytes) -> bytes       # bytes_per_frame in -> PCM out
    def close(self)
```

### 10.6 `lbc/client/voice.py`
```python
def parse_voice(body: bytes) -> tuple[int, int, int, int, bytes]  # stream_id, vseq, mode, flags, payload
def build_voice(stream_id, vseq, mode, flags, payload) -> bytes
class VoiceTx:
    def __init__(self, stream_id: int, mode: str, bundle_ms: int, vox: bool = False, redundancy: bool = False)
    def push_pcm(self, pcm: bytes) -> list[bytes]   # returns VOICE bodies ready for send_datagram
    def flush(self) -> list[bytes]                  # end of talkspurt (sets END flag)
    max_age: float                                   # seconds, 2 x bundle
class VoiceRx:
    def __init__(self)
    def push(self, body: bytes, now: float) -> None
    def pull(self, now: float) -> bytes              # always 320 bytes (20 ms @ 8 kHz), silence if idle
    def active_streams(self) -> set[int]
    def reset(self, stream_id: int | None = None)
```
