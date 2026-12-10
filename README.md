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

## Deploy a server

On a Linux host with Docker and the compose plugin installed, open UDP 47800 inbound, then:

```sh
curl -fsSLO https://github.com/HenriVSL/LowBandwidthComms/releases/latest/download/install.sh
sudo LBC_PUBLIC_HOST=<public IP or DNS name> bash install.sh   # prints the invite
lbc probe --invite 'lbc1:...'                                  # from another machine: exit 0 = OK
```

The image is `ghcr.io/henrivsl/lowbandwidthcomms`. [DEPLOY.md](DEPLOY.md) covers the
decision checklist, manual docker compose, systemd without Docker, NAT, firewalls,
verification, rotation, upgrades and troubleshooting. It is written so an AI agent can
follow it step by step.

## Install

```sh
sudo pacman -S codec2            # voice only; chat works without it (Debian: libcodec2-1.2)
python -m venv .venv && .venv/bin/pip install -e '.[dev]'
.venv/bin/pytest -q              # test suite
```

## Run a relay (Docker)

```sh
cd docker
docker run --rm --entrypoint lbc ghcr.io/henrivsl/lowbandwidthcomms keygen        # or: lbc keygen
docker run --rm --entrypoint lbc ghcr.io/henrivsl/lowbandwidthcomms keygen --psk
# put LBC_SERVER_KEY=..., LBC_PSK=..., LBC_PUBLIC_HOST=<address clients use> in docker/.env
docker compose up -d                             # pulls the image
# build from this checkout instead: docker compose -f docker-compose.yml -f docker-compose.build.yml up -d --build
docker compose logs lbc-server | grep invite     # hand this lbc1:... string to users
docker compose exec lbc-server python -m lbc.probe --local    # health / connectivity check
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
the identity key in `~/.config/lbc/identity.key` (on Windows: `%APPDATA%\lbc\`). Message
history is never written to disk.

**LAN fallback.** With no server reachable, one client runs
`lbc client --serve --name alice`. It shows an invite in the sidebar for the others to use.
With `--serve --open` (no PSK), other clients can find it with the "Discover" button.

## Linux (standalone)

Download `LBC-linux-x64.tar.gz` from the
[Releases](https://github.com/HenriVSL/LowBandwidthComms/releases) page. No Python or
codec2 install needed; it runs on distributions with glibc 2.35 or newer (Ubuntu 22.04+,
Debian 12+, current Arch/Fedora).

```sh
tar xzf LBC-linux-x64.tar.gz
LBC/LBC                                  # control window + web UI in your browser
LBC/lbc-cli client --invite 'lbc1:...'   # or the full command line (also: server, probe, info)
```

Build it yourself with `packaging/linux/build.sh`.

## Windows

Download `LBC-windows-x64.zip` from the
[Releases](https://github.com/HenriVSL/LowBandwidthComms/releases) page (or a build artifact
of the `windows` workflow under Actions), unzip it anywhere and run `LBC.exe`. It opens a
small control window and the web UI in your browser. In the window you can reopen the UI,
see your fingerprint and connection state, host a LAN relay (same as `--serve`), and quit.
Voice is included: libcodec2 ships in the zip. `lbc-cli.exe` in the same folder is the full
command line (`lbc-cli.exe client --invite ...`, `lbc-cli.exe server ...`, `lbc-cli.exe info`).

- The exes are not code-signed, so SmartScreen may say "Windows protected your PC".
  Click "More info", then "Run anyway".
- Windows Firewall may ask whether to allow LBC on the network, at the latest when you host
  a relay. A client alone works even if you cancel. To host a relay, allow private
  networks, or other clients can't reach UDP 47800 (or see LAN discovery on 47801).
- Settings and keys are kept in `%APPDATA%\lbc` (`LBC_CONFIG_DIR` overrides this). The
  window's log is `%APPDATA%\lbc\lbc.log`.
- Build it yourself with `packaging\windows\build.ps1` (needs Python 3.13 and MSYS2 for
  codec2). From a source checkout, `python -m lbc.winapp` runs the same window on any OS.

## Android

`android/` is an app that runs this same Python daemon on the phone (embedded with
[Chaquopy](https://chaquo.com/chaquopy/), Python 3.13) and shows the same web UI in a
WebView. Voice uses a libcodec2.so built from the codec2 1.2.0 release source with the NDK.

```sh
cd android
# needs JDK 17-21, the Android SDK (platform 37, NDK 28.2.13676358), python3.13 on PATH
# (or -Plbc.buildPython=/path/to/python3.13), a host C compiler and network access
./gradlew assembleDebug
adb install -r app/build/outputs/apk/debug/app-debug.apk
```

The build runs `android/codec2/build.sh`, which downloads codec2, checks its sha256 and
cross-compiles it for arm64-v8a and x86_64. Python sources come straight from `lbc/`.
CI builds a debug APK on every push. Releases (`v*` tags) include `LBC-android.apk`, signed
with the LBC release key (certificate `CN=HenriVSL LBC Release`, SHA-256
`4c6fb446fdb0a705bfb9f315707c6e8c7e268ae20d0e7c06668501d0fbde478b`), so newer releases install
over older ones. (v0.1.1 and earlier were debug-signed: uninstall those once.)

Signing key handling:

- Master copy: `~/.android-signing/lbc-release.p12` + `lbc-release.password` on the maintainer's
  machine, backed up offline. Never commit it; losing it means no more updates.
- CI copy: secrets `LBC_SIGNING_KEYSTORE_B64` and `LBC_SIGNING_PASSWORD` in the GitHub
  environment `android-release`, which only `v*` tags may deploy to. The job checks the
  certificate fingerprint before uploading.
- Local signed build:
  ```sh
  LBC_SIGNING_STORE_FILE=~/.android-signing/lbc-release.p12 \
  LBC_SIGNING_PASSWORD="$(cat ~/.android-signing/lbc-release.password)" \
  ./gradlew assembleRelease      # in android/
  ```

- To join a network, share an `lbc1:...` invite to "LBC" (Android share sheet), tap an
  `lbc1:` link, or paste it in the UI. The overflow menu has "Host a LAN relay" (same as
  `lbc client --serve`, plus an "Open relay (no PSK)" option) and "Stop LBC and exit".
- Permissions: microphone (voice; asked at first start and again when you first talk),
  notifications (Android 13+, for the status notification). A foreground service keeps the
  link up when the app is in the background. Stop it from the notification.
- Identity, settings and invite are stored in the app's private storage. Message history
  stays in RAM, as on the desktop.
- The UI server needs a per-start secret cookie as well as the Origin check, because on a
  phone any other app can reach 127.0.0.1.
- Battery: the service keeps a UDP session alive with keepalives. It holds a partial
  wake lock and a low-latency Wi-Fi lock only while voice is active (a call, your PTT, or
  someone talking in a channel), plus a multicast lock for LAN discovery. If the phone
  drops the link in deep sleep, exempt LBC from battery optimisation.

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
lbc/probe.py                         `lbc probe`: relay health / connectivity check
lbc/winapp.py                        Tk control window (LBC.exe on Windows)
lbc/paths.py oscompat.py             config dir per OS, POSIX/Windows differences
packaging/windows/                   PyInstaller spec + build.ps1 for the Windows zip
deploy/                              install.sh (Docker installer), lbc-relay.service (systemd)
tools/mock_daemon.py                 UI development without a network
tools/codec2_wav.py                  listen to Codec2 modes / loss / redundancy on a WAV file
```

## Security model

The relay is trusted: it decrypts and re-encrypts, and it sees plaintext. What is
protected is data in transit. There is no end-to-end encryption between clients in v1.
See SPEC §9.
