# LBC — Low Bandwidth Comms

Encrypted group and person-to-person chat with Codec2 voice, built for slow
(down to ~2.4 kbps) and high-latency (satcom, 600–1500 ms RTT) IP links.

- Python daemon on each client; the UI is a browser page served by that daemon on `127.0.0.1`.
- Relay server for the clients, usually in Docker. All state is in RAM, so a restart wipes it.
- Any client can host a relay for its LAN in a pinch (`lbc client --serve`).
- Every link is encrypted: Noise IKpsk2 handshake (one round trip), then ChaCha20-Poly1305
  per packet with a replay window. Clients pin the server's key; joining needs the network PSK.
- Its own reliable-UDP transport: selective ACKs, retransmit timers that adapt to the
  measured round trip, rate limiting, priorities (voice > chat > history sync), and
  sessions that survive client IP changes.
- Voice: 1:1 full-duplex calls and radio-style push-to-talk in channels. Codec2 modes
  3200…700C, with several frames per packet, optional VOX and optional redundancy against loss.

See [docs/SPEC.md](docs/SPEC.md) for the full protocol, and
[docs/TRANSPORT_NOTES.md](docs/TRANSPORT_NOTES.md) for transport implementation notes.

## Install

```sh
sudo pacman -S codec2            # voice only; chat works without it (Debian: libcodec2-1.2)
python -m venv .venv && .venv/bin/pip install -e '.[dev]'
.venv/bin/pytest -q              # test suite
```

## Run a relay (Docker)

```sh
cd docker
docker run --rm --entrypoint lbc lbc-server:dev keygen        # or: lbc keygen
docker run --rm --entrypoint lbc lbc-server:dev keygen --psk
# put LBC_SERVER_KEY=..., LBC_PSK=..., LBC_PUBLIC_HOST=<address clients use> in docker/.env
docker compose up -d --build
docker compose logs lbc-server | grep invite     # hand this lbc1:... string to users
```

Set `LBC_PUBLIC_PORT` if clients reach the relay on a different external port. See the
comments in `docker/docker-compose.yml` for the file-based secrets option.

Without Docker:
`lbc server --key server.key --psk server.psk --public-host HOST --print-invite`.
A missing key or PSK file is created.

## Run a client

```sh
lbc client --invite 'lbc1:...' --name alice --profile satcom
# open http://127.0.0.1:8765/
```

The invite, name and settings are saved in `~/.config/lbc/client.json` (mode 0600), and
the identity key in `~/.config/lbc/identity.key`. Message history is never written to disk.

**LAN fallback.** With no server reachable, one client runs
`lbc client --serve --name alice`. It shows an invite in the sidebar for the others to use.
With `--serve --open` (no PSK), other clients can find it with the "Discover" button.

## Link profiles

| profile   | MTU  | rate        | voice default           | for |
|-----------|------|-------------|-------------------------|-----|
| lan       | 1200 | unpaced     | 3200, 40 ms/packet      | local networks |
| broadband | 1200 | unpaced     | 3200, 60 ms             | internet |
| satcom    | 576  | 16 kbps     | 1600, 160 ms (~4.3 kbps)| BGAN / Certus class links |
| narrow    | 256  | 2.4 kbps    | 1200, 320 ms (~2.6 kbps)| very thin links |

Profiles are starting points: rate, MTU, voice mode and packet length can all be changed
in the UI settings. The UI shows the resulting voice bitrate on the wire.

## Layout

```
lbc/crypto.py transport.py wire.py   protocol core (Noise, AEAD, ARQ, pacing)
lbc/server/                          relay, LAN discovery, server CLI
lbc/client/                          daemon, local UI server, voice pipeline
lbc/web/                             browser UI (vanilla JS, no build step, works offline)
lbc/netsim.py                        simulated lossy/slow network used by the tests
tools/mock_daemon.py                 UI development without a network
tools/codec2_wav.py                  listen to Codec2 modes / loss / redundancy on a WAV file
```

## Security model

The relay is trusted: it decrypts and re-encrypts, and it sees plaintext. What is
protected is data in transit. There is no end-to-end encryption between clients in v1.
See SPEC §9.
