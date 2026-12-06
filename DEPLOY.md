# Deploying an LBC relay

This guide is written for whoever deploys the relay. That is often an AI agent working
through a shell, but humans can follow it too. Every command here has been run against the
current code. Placeholders look like `<this>`. Replace them, and do not invent other values.

## 1. What you are deploying

- **One UDP port** (default `47800/udp`). No TCP, no HTTP, no TLS certificates, no domain needed.
- **State is in RAM only.** Users, channels and messages live in memory. A restart or
  upgrade wipes them (a new *epoch*). Clients reconnect and resync on their own.
- **Identity is two secrets: the server key and the PSK.** The invite (`lbc1:...`) contains
  the host, port, server public key, PSK and name. **While the key and PSK stay the same,
  invites stay valid across restarts, upgrades and reinstalls.** If either one changes,
  every invite already handed out stops working.
- **The relay is trusted.** It decrypts and re-encrypts traffic and sees the plaintext.
  What is protected is data in transit. There is no end-to-end encryption between clients
  (SPEC §9). Run it on a host you control.
- It is **not** a federation node, a web service, or a store-and-forward mail server. Messages
  for offline users only reach them if the relay keeps running until they sync.

## 2. Decision checklist

Settle these before installing. Ask the human if you cannot tell from context.

| question | options | default |
|---|---|---|
| How do clients reach the server? | public IP / DNS name (cloud VM, VPS) · private network or VPN address · behind NAT with a port forward | public IP |
| Who may join? | **PSK** (only invite holders) · **open mode** (anyone who can reach the port; for LAN or ad hoc use only) | PSK |
| Restrict to known devices? | optional allowlist of client public keys (`--allow FILE`; manual Docker / systemd setups only) | none |
| Link profile of the *server* | `broadband` (internet, mixed clients) · `satcom` (most clients on BGAN/Certus-class links) · `narrow` (~2.4 kbps links) · `lan` | `broadband` |
| Port | any UDP port. Behind NAT, the public port can differ from the host port | 47800 |

About profiles: the server profile sets the default pacing rate *and the datagram size*
the server sends. `broadband` (MTU 1200, unpaced) suits mixed fleets, because each client
also tells the server its own downlink rate. Choose `satcom` (MTU 576, 16 kbps) when most
clients are on satellite links, or when large packets get lost (see Troubleshooting). It
caps every client at 16 kbps.

## 3. Install

### (a) One-shot installer (Docker): recommended

Requirements: Linux, Docker Engine and the compose plugin (`docker compose version` must
work), root or `docker` group membership. The script does **not** install Docker. If Docker
is missing, it prints the install command and exits.

```sh
curl -fsSLO https://github.com/HenriVSL/LowBandwidthComms/releases/latest/download/install.sh
# or from a checkout: deploy/install.sh
sudo LBC_PUBLIC_HOST=<public IP or DNS name> LBC_NAME=<server name> bash install.sh
```

What it does, in order:

1. Checks docker, compose and daemon access.
2. Creates `/opt/lbc` (set `LBC_DIR` to change it).
3. Pulls `ghcr.io/henrivsl/lowbandwidthcomms:latest`.
4. Generates the server key and PSK **once** into `/opt/lbc/.env` (mode 600). They are never
   regenerated.
5. Writes `/opt/lbc/compose.yaml` and runs `docker compose up -d`.
6. Waits for the container health check to report `healthy`.
7. Prints the fingerprint, the invite and a firewall reminder.

Settings (environment variables):

| variable | meaning | default |
|---|---|---|
| `LBC_PUBLIC_HOST` | host name / IP clients connect to. **Required when not run in a terminal.** In a terminal, a detected address (api.ipify.org, then the default-route source address) is offered for confirmation. | (none) |
| `LBC_PUBLIC_PORT` | UDP port clients connect to (put in the invite) | 47800 |
| `LBC_HOST_PORT` | UDP port published on this host. Set it only when a NAT maps public port → a different host port | `LBC_PUBLIC_PORT` |
| `LBC_NAME` | server name shown to clients (1–32 chars `A-Za-z0-9._-` and space) | lbc |
| `LBC_PROFILE` | `lan` / `broadband` / `satcom` / `narrow` | broadband |
| `LBC_OPEN=1` | open mode (no PSK). Only takes effect at first install | off |
| `LBC_IMAGE` | image to run (e.g. a pinned version `ghcr.io/henrivsl/lowbandwidthcomms:0.1.0`) | `...:latest` |
| `LBC_PULL=0` | do not pull; use an image already present locally | pull |
| `LBC_DIR` | install directory | /opt/lbc |
| `LBC_PROJECT` | compose project name | lbc |
| `LBC_WAIT` | seconds to wait for `healthy` | 90 |

Re-running is safe. Values saved in `/opt/lbc/.env` are reused unless you pass them again,
the key and PSK are always kept, and the invite printed is the same. Changing
`LBC_PUBLIC_HOST`, `LBC_PUBLIC_PORT` or `LBC_NAME` changes the invite *string* (those
fields are inside it), but old invites still authenticate. The script refuses to switch
between PSK and open mode on an existing install.

Expected tail of the output:

```
LBC relay 'test relay' is running and healthy.
  directory:   /opt/lbc  (settings + secrets in .env, mode 600)
  image:       ghcr.io/henrivsl/lowbandwidthcomms:latest
  mode:        PSK
  profile:     broadband
  listening:   UDP 47800 on this host -> clients connect to 203.0.113.7:47800
  fingerprint: 7959-0b6c-ab1f-c2f8

Invite (contains the PSK: share it like a password, over a private channel):
lbc1:lakxMjcuMC4wLjHNuzvEIEvGA7vQ...

FIREWALL: allow inbound UDP 47800 on this host and UDP 47800 in any cloud
security group / NAT port forward in front of it. No TCP port is needed.
```

Uninstall:

```sh
sudo bash install.sh --uninstall           # removes the container + compose.yaml, KEEPS .env
sudo bash install.sh --uninstall --purge   # also deletes .env: the key + PSK are gone for good
```

Running `install.sh` again after a plain `--uninstall` brings back the same invite.

### (b) Manual docker compose

```sh
git clone https://github.com/HenriVSL/LowBandwidthComms && cd LowBandwidthComms/docker
umask 077
{
  echo "LBC_SERVER_KEY=$(docker run --rm --entrypoint lbc ghcr.io/henrivsl/lowbandwidthcomms keygen | sed -n 's/^private: *//p')"
  echo "LBC_PSK=$(docker run --rm --entrypoint lbc ghcr.io/henrivsl/lowbandwidthcomms keygen --psk | sed -n 's/^psk: *//p')"
  echo "LBC_PUBLIC_HOST=<public IP or DNS name>"
} > .env
docker compose up -d
docker compose ps                                  # STATUS shows "(healthy)" after a few seconds
docker compose logs lbc-server | grep invite:
```

- Do this **once**. Back up `docker/.env`: it is the server's identity.
- Optional lines in `.env`: `LBC_NAME`, `LBC_PROFILE`, `LBC_PUBLIC_PORT`, `LBC_HOST_PORT`,
  `LBC_IMAGE`. For open mode, set `LBC_PSK=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=`
  (32 zero bytes, which is the open-mode PSK).
- To build the image from the checkout instead of pulling it:
  `docker compose -f docker-compose.yml -f docker-compose.build.yml up -d --build`
  (tags it `lbc-server:dev`).
- For secrets as read-only files instead of environment variables, see "Option B" in
  `docker/docker-compose.yml`. The image's health check also reads `/run/secrets/server.key`
  and `/run/secrets/server.psk`.
- For an allowlist, mount a file and add `--allow /run/secrets/allow.txt` to `command:`
  (one base64 client public key per line).

### (c) systemd, without Docker

The unit `deploy/lbc-relay.service` runs the relay as an unprivileged dynamic user with a
strict sandbox. `systemd-analyze security` rates it 1.3 ("OK"). As root:

```sh
python3 -m venv /opt/lbc-relay                     # Python >= 3.11
/opt/lbc-relay/bin/pip install 'lbc @ git+https://github.com/HenriVSL/LowBandwidthComms'
#   or a wheel from the GitHub release: /opt/lbc-relay/bin/pip install ./lbc-<version>-py3-none-any.whl
install -d -m 700 /etc/lbc
/opt/lbc-relay/bin/lbc keygen -o /etc/lbc/server.key          # ONCE (mode 600)
/opt/lbc-relay/bin/lbc keygen --psk -o /etc/lbc/server.psk    # ONCE (mode 600)
printf 'LBC_PUBLIC_HOST=%s\nLBC_NAME=%s\n' '<public host>' '<server name>' > /etc/lbc/lbc.env
cp deploy/lbc-relay.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now lbc-relay
journalctl -u lbc-relay | grep invite:
```

- `/etc/lbc/lbc.env` can also set `LBC_PORT` (bind port), `LBC_PUBLIC_PORT` and `LBC_PROFILE`.
- systemd reads the key and PSK files as root and passes them to the service through
  `LoadCredential=`. The service cannot read `/etc/lbc` itself. If a file is missing, the
  unit fails to start instead of creating a new key.
- For open mode, remove the `LoadCredential=server.psk:...` line and replace
  `--psk %d/server.psk` with `--open` in `ExecStart=`.
- libcodec2 is not needed on the server: it forwards voice without decoding it.

Local probe for this setup (as root, because it reads the key files):

```sh
/opt/lbc-relay/bin/lbc probe --local --key /etc/lbc/server.key --psk /etc/lbc/server.psk --no-sync
```

### (d) Behind NAT / port mapping

The relay must know the address *clients* use, because that is what goes into the invite:

- **Docker / install.sh:** set `LBC_PUBLIC_HOST=<router's public IP or DNS>`,
  `LBC_PUBLIC_PORT=<port forwarded on the router>`, and `LBC_HOST_PORT=<port on this host
  the router forwards to>` if that port differs.
- **Plain `lbc server`:** `--port <local port> --public-host <public host> --public-port <public port>`.
- On the router: forward **UDP** `<public port>` → `<this host>:<host port>`. TCP is not needed.
- The server needs no special handling for clients behind NAT. Sessions survive client IP
  and port changes, and keepalives hold NAT mappings open.

### Firewall / cloud security group

Allow **inbound UDP on the relay port only** (default 47800), from `0.0.0.0/0` and `::/0`, or
from your users' address ranges if they are known. Replies use the same flow, so no other
inbound rule is needed. No TCP port is used.

- AWS security group: inbound rule, Custom UDP, port 47800, source as above.
- GCP: `gcloud compute firewall-rules create lbc-relay --allow=udp:47800 --direction=INGRESS`
- Azure NSG: inbound, protocol UDP, destination port 47800.
- Host firewall, when the relay runs under systemd: `ufw allow 47800/udp`, or
  `firewall-cmd --permanent --add-port=47800/udp && firewall-cmd --reload`.
  With Docker, published ports normally go through Docker's own iptables rules and bypass
  ufw's INPUT rules. Cloud firewalls still apply.

## 4. Verify

`lbc probe` connects with a throwaway identity (made in memory, never saved) and does a
real handshake, then a `C_SYNC` unless you pass `--no-sync`. It exits `0` on success, `1`
when there is no answer or the server refused or misbehaved, and `2` on bad input. Add
`--json` for one JSON object on stdout. `python -m lbc.probe` takes the same options.

**Inside the container** (key and PSK come from the container's environment):

```sh
docker exec <container> python -m lbc.probe --local
# install.sh:  docker compose --project-directory /opt/lbc exec lbc-server python -m lbc.probe --local
# compose:     docker compose exec lbc-server python -m lbc.probe --local
```

**From outside**, ideally from a different network than the server, with the invite you
will hand out:

```sh
pip install 'lbc @ git+https://github.com/HenriVSL/LowBandwidthComms'   # or use the image:
#   docker run --rm --entrypoint python ghcr.io/henrivsl/lowbandwidthcomms -m lbc.probe --invite '<invite>'
lbc probe --invite '<invite>'
```

Expected output:

```
OK  203.0.113.7:47800  server 'test relay'
fingerprint: 7959-0b6c-ab1f-c2f8
mode:        PSK
epoch:       2442311557
rtt:         41 ms (handshake)
users:       0 known, 0 online (not counting this probe)
channels:    1 (#general)
sync:        45 ms
```

`--json` gives:
`{"channel_names": ["general"], "channels": 1, "elapsed_ms": 9.8, "epoch": ..., "errors": [], "fingerprint": "...", "host": "...", "invite_name": "...", "last_eid": 1, "mode": "sync", "ok": true, "open": false, "port": 47800, "rtt_ms": 1.1, "server_name": "...", "sync_ms": 1.0, "uid": 2, "users_known": 0, "users_online": 0}`.
On failure, it prints `{"ok": false, "error": "...", "exit": 1}`.

**The probe's footprint.** A full probe (the default) registers its throwaway key as an offline
user named `lbc-probe` and auto-joins it to `#general`, so other users see one "joined"
event. The record stays until the relay restarts, and each such user counts toward the
relay's user cap (1500 per epoch). That is fine for a few manual checks. **For anything
repeated** (monitoring, cron), use `--no-sync`: it verifies reachability, the server key and
the PSK, but never confirms the session, so the relay creates no user. The Docker
`HEALTHCHECK` uses `--healthcheck`, which means `--local --no-sync`. If the container has
no key or PSK in its environment or in `/run/secrets`, the health check can only confirm
that UDP 47800 is bound, and its output starts with `OK (unverified)`.

Health status: `docker inspect -f '{{.State.Health.Status}}' <container>` (should be
`healthy`). Output of the recent checks (up to 5, oldest first):
`docker inspect -f '{{range .State.Health.Log}}{{.Output}}{{end}}' <container>`.

## 5. Hand out the invite securely

The invite **contains the PSK**. Anyone who has it can join the network and read every
channel they join. Treat it like a password:

- Send it over an end-to-end encrypted or otherwise private channel: in person, Signal, an
  encrypted mail, a password manager share. Do not paste it into public chats, tickets,
  commits or logs you share.
- Tell users the **fingerprint** over a second channel if you can. The client pins the
  server key from the invite, so a correct invite is all they need, but the fingerprint
  lets them check it.
- An AI agent should print the invite once to the human who asked for the deployment, and
  should not store it anywhere else.
- In open mode the invite holds no secret. Anyone who can reach the port can join.

## 6. Operations

**Logs**

```sh
docker compose --project-directory /opt/lbc logs -f lbc-server   # install.sh
docker compose logs -f lbc-server                                 # manual compose (in docker/)
journalctl -u lbc-relay -f                                        # systemd
```

Startup prints `fingerprint:`, `mode:` and `invite:`. Users connecting and disconnecting are
logged at INFO. Handshakes that fail authentication are dropped *silently*, so they are
not logged.

**Upgrade** (new epoch: in-memory history is wiped, invites stay valid, clients reconnect
by themselves)

```sh
cd /opt/lbc && docker compose pull && docker compose up -d     # install.sh (or just re-run install.sh)
cd docker && docker compose pull && docker compose up -d       # manual compose
/opt/lbc-relay/bin/pip install --upgrade 'lbc @ git+https://github.com/HenriVSL/LowBandwidthComms' \
  && systemctl restart lbc-relay                               # systemd
```

To pin a version instead of `latest`, set `LBC_IMAGE=ghcr.io/henrivsl/lowbandwidthcomms:<x.y.z>`
in `.env`. CI also publishes `:edge` (latest commit on main) and `:sha-<commit>`.

**Rotate key / PSK** (do this when the invite has leaked or a member must be removed;
**every existing invite stops working**, so hand out the new one):

```sh
sudo bash install.sh --uninstall --purge && sudo LBC_PUBLIC_HOST=<host> bash install.sh   # install.sh
# manual compose: regenerate LBC_SERVER_KEY / LBC_PSK in docker/.env, then docker compose up -d
# systemd: /opt/lbc-relay/bin/lbc keygen --force -o /etc/lbc/server.key
#          /opt/lbc-relay/bin/lbc keygen --psk --force -o /etc/lbc/server.psk && systemctl restart lbc-relay
```

To rotate only the PSK and keep the fingerprint, replace only `LBC_PSK` (or `server.psk`).
The invites still change.

**Back up** `/opt/lbc/.env` (or `docker/.env`, or `/etc/lbc/`). That is the only state worth keeping.

## 7. Troubleshooting

| symptom | likely cause | what to do |
|---|---|---|
| `lbc probe` says *no handshake response* | **These causes look identical from the client:** server not running · UDP port blocked (cloud security group, host firewall, router) · wrong host or port in the invite (e.g. `LBC_PUBLIC_HOST` is a private IP, or a NAT port forward is missing) · invite's PSK or key does not match the running server (e.g. the key was regenerated) · key refused by an allowlist · relay user cap reached | Narrow it down in this order. (1) `docker exec <c> python -m lbc.probe --local` on the server: if this fails, the server or its config is broken. (2) Probe the invite *from the server host itself*: if (1) works but this fails, the invite's host or port is wrong (or hairpin NAT is unsupported, so also try from outside). (3) Probe from outside: if only this fails, it is the firewall, security group or port forward. (4) Compare the probe's `fingerprint` with the server log's: if they differ, the invite is from another key. |
| Health check `unhealthy` | relay not answering on 127.0.0.1:47800 inside the container, or key/PSK in env differ from what the server uses | `docker inspect -f '{{range .State.Health.Log}}{{.Output}}{{end}}' <c>` · `docker logs <c>` |
| Health output `OK (unverified)` | no key/PSK in the container's env or `/run/secrets` (the relay generated a **temporary** key whose invite dies on restart) | provide `LBC_SERVER_KEY` / `LBC_PSK` (install.sh does this) |
| Log: `WARNING: no server key given ... generated a temporary one` | key/PSK not passed in | same as above; the invite will change on every restart |
| Handshake OK but sync times out (`handshake OK but no complete sync`) | large datagrams lost on the path (small MTU: satcom, VPN, PPPoE) or a very slow link | use the `satcom` (MTU 576) or `narrow` (MTU 256) server profile; probe with `--profile satcom --timeout 60` |
| Server log: `rejected HS_INIT ... timestamp is N s behind its last accepted handshake` | that client's clock jumped backwards after it last connected (a replay looks the same). Handshakes carry a timestamp that must keep increasing per client key; absolute clock skew does not matter | fix the client's clock (NTP); it is accepted again once its clock passes the old value, or after a relay restart |
| Clients see their history vanish | the relay restarted (new epoch). This is expected: state is RAM-only | none; invites keep working |
| Log: `refusing new identity ...: user limit (1500) reached` | 1500 identities this epoch (for example, full probes in a loop) | restart the relay (clears users); use `--no-sync` for repeated probes |
| `install.sh`: `LBC_PUBLIC_HOST is not set and there is no terminal` | non-interactive run | pass `LBC_PUBLIC_HOST=<host>` (the error shows the detected address) |
| `install.sh`: `cannot pull ghcr.io/...` | no network, or the package is still private (see below) | check `docker pull ghcr.io/henrivsl/lowbandwidthcomms:latest`; or build locally and use `LBC_IMAGE=lbc-server:dev LBC_PULL=0` |

## 8. Success criteria (for an agent to check)

1. `docker inspect -f '{{.State.Health.Status}}' <container>` prints `healthy` (Docker), or
   `systemctl is-active lbc-relay` prints `active` (systemd).
2. On the server, `python -m lbc.probe --local --no-sync` (in the container) exits 0. Its
   output does **not** start with `OK (unverified)`.
3. From a machine outside the server's network, `lbc probe --invite '<invite>' --json` exits
   0 and prints `"ok": true`, with the same `fingerprint` as the server log.
4. The key and PSK are persisted (`/opt/lbc/.env` mode 600, or `docker/.env`, or `/etc/lbc/*`).
   After `docker compose restart` (or `systemctl restart lbc-relay`), step 3 passes again
   with the **same** invite and a **different** `epoch`.
5. Only UDP `<port>` is open inbound for the relay.
6. The invite went to the requesting human over a private channel. It is not in logs,
   commits or public places.

## 9. Notes for maintainers (image publishing)

- `.github/workflows/docker.yml` builds `linux/amd64` + `linux/arm64` and pushes to
  `ghcr.io/henrivsl/lowbandwidthcomms`. Pushes to `main` publish `:edge` and `:sha-<short>`.
  Tags `vX.Y.Z` publish `:X.Y.Z`, `:X.Y`, `:X` (not for 0.x) and `:latest`. Pull requests
  only build.
- **GHCR visibility:** GitHub's documentation says a newly published package is
  **private** by default, and a package linked to a repository (this image carries the
  `org.opencontainers.image.source` label) inherits the repository's *access permissions,
  but not its visibility*. After the first publish, open the package page (github.com →
  your profile → Packages → lowbandwidthcomms → Package settings) and set the visibility to
  **Public** once. Until then, anonymous `docker pull` and `install.sh` fail.
- `.github/workflows/release.yml` attaches the sdist, the wheel, `install.sh` and
  `lbc-relay.service` to the GitHub release of each `v*` tag. Keep `pyproject.toml`'s
  version in step with the tag.
