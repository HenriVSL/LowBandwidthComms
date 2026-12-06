#!/usr/bin/env bash
# LBC relay installer (Docker). Idempotent: safe to run again; it never regenerates the
# server key or PSK once they exist (that would invalidate every invite).
#
#   sudo LBC_PUBLIC_HOST=relay.example.org ./install.sh
#   sudo ./install.sh --uninstall           # stop + remove the container, keep .env
#   sudo ./install.sh --uninstall --purge   # ... and delete .env (key + PSK) too
#
# Settings (environment; on a re-run, values saved in $LBC_DIR/.env are reused unless
# given again):
#   LBC_DIR          install directory (default /opt/lbc)
#   LBC_PUBLIC_HOST  host name / IP clients use. Required non-interactively; when run in a
#                    terminal a detected address is offered for confirmation.
#   LBC_PUBLIC_PORT  UDP port clients use (default 47800)
#   LBC_HOST_PORT    UDP port published on this host (default LBC_PUBLIC_PORT; differs
#                    only when a NAT router maps public -> host port)
#   LBC_NAME         server name shown to clients (default lbc)
#   LBC_PROFILE      lan | broadband | satcom | narrow (default broadband)
#   LBC_OPEN=1       open mode: no PSK (only at first install)
#   LBC_IMAGE        image (default ghcr.io/henrivsl/lowbandwidthcomms:latest)
#   LBC_PULL=0       do not pull the image (use a locally present tag)
#   LBC_PROJECT      docker compose project name (default lbc)
#   LBC_WAIT         seconds to wait for the container to turn healthy (default 90)
set -euo pipefail

DEFAULT_IMAGE="ghcr.io/henrivsl/lowbandwidthcomms:latest"
OPEN_PSK="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="   # base64 of 32 zero bytes
LBC_DIR="${LBC_DIR:-/opt/lbc}"
ENV_FILE="$LBC_DIR/.env"
COMPOSE_FILE="$LBC_DIR/compose.yaml"

say()  { printf '%s\n' "$*"; }
info() { printf '==> %s\n' "$*"; }
warn() { printf 'WARNING: %s\n' "$*" >&2; }
die()  { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

usage() {
    sed -n '2,/^set -euo/{/^set -euo/d;s/^# \{0,1\}//;p}' "$0"
    exit "${1:-0}"
}

UNINSTALL=0
PURGE=0
for arg in "$@"; do
    case "$arg" in
        --uninstall) UNINSTALL=1 ;;
        --purge) PURGE=1 ;;
        -h|--help) usage 0 ;;
        *) printf 'unknown option: %s\n\n' "$arg" >&2; usage 2 ;;
    esac
done
[ "$PURGE" = 1 ] && [ "$UNINSTALL" = 0 ] && die "--purge only makes sense with --uninstall"

# ---------------------------------------------------------------------------------------
check_docker() {
    if ! command -v docker >/dev/null 2>&1; then
        die "docker is not installed. Install Docker Engine + the compose plugin first, e.g.
  curl -fsSL https://get.docker.com | sudo sh
or see https://docs.docker.com/engine/install/ . Then re-run this script."
    fi
    if ! docker compose version >/dev/null 2>&1; then
        die "the docker compose plugin is missing. Install it, e.g.
  Debian/Ubuntu (Docker's apt repo): sudo apt-get install docker-compose-plugin
  Fedora/RHEL (Docker's repo):      sudo dnf install docker-compose-plugin
  see https://docs.docker.com/compose/install/linux/ . Then re-run this script."
    fi
    if ! docker info >/dev/null 2>&1; then
        die "cannot talk to the Docker daemon. Is it running (sudo systemctl enable --now docker)?
Run this script as root (sudo) or as a user in the 'docker' group."
    fi
}

# Read KEY from the saved .env (our own simple KEY=VALUE format; never sourced).
env_get() {
    [ -f "$ENV_FILE" ] || return 0
    sed -n "s/^$1=//p" "$ENV_FILE" | tail -n 1 | sed "s/^'\(.*\)'\$/\1/"
}

dc() { docker compose --project-directory "$LBC_DIR" -f "$COMPOSE_FILE" "$@"; }

valid_b64_32() { [[ "$1" =~ ^[A-Za-z0-9+/]{43}=$ ]]; }

detect_host() {
    local ip=""
    if command -v curl >/dev/null 2>&1; then
        ip=$(curl -4 -fsS --max-time 5 https://api.ipify.org 2>/dev/null || true)
        [[ "$ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || ip=""
    fi
    if [ -z "$ip" ] && command -v ip >/dev/null 2>&1; then
        ip=$(ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -n 1)
    fi
    printf '%s' "$ip"
}

# ---------------------------------------------------------------------------------------
uninstall() {
    check_docker
    if [ -f "$COMPOSE_FILE" ]; then
        info "stopping and removing the LBC container ($LBC_DIR)"
        dc down --remove-orphans
        rm -f "$COMPOSE_FILE"
    else
        say "no $COMPOSE_FILE: nothing to stop"
    fi
    if [ "$PURGE" = 1 ]; then
        rm -f "$ENV_FILE"
        rmdir "$LBC_DIR" 2>/dev/null || true
        info "purged $ENV_FILE (server key + PSK): old invites can never work again"
    elif [ -f "$ENV_FILE" ]; then
        info "kept $ENV_FILE (server key + PSK): re-running install.sh restores the same invite"
    fi
    say "The image is left in place; remove it with: docker image rm <image>"
}

if [ "$UNINSTALL" = 1 ]; then
    uninstall
    exit 0
fi

# ---------------------------------------------------------------------------------------
check_docker

if ! mkdir -p "$LBC_DIR" 2>/dev/null || [ ! -w "$LBC_DIR" ]; then
    die "cannot write to $LBC_DIR (run with sudo, or set LBC_DIR)"
fi
chmod 700 "$LBC_DIR"

# Settings: environment > saved .env > default.
NAME="${LBC_NAME:-$(env_get LBC_NAME)}";               NAME="${NAME:-lbc}"
PROFILE="${LBC_PROFILE:-$(env_get LBC_PROFILE)}";      PROFILE="${PROFILE:-broadband}"
PUBLIC_PORT="${LBC_PUBLIC_PORT:-$(env_get LBC_PUBLIC_PORT)}"; PUBLIC_PORT="${PUBLIC_PORT:-47800}"
HOST_PORT="${LBC_HOST_PORT:-$(env_get LBC_HOST_PORT)}"; HOST_PORT="${HOST_PORT:-$PUBLIC_PORT}"
IMAGE="${LBC_IMAGE:-$(env_get LBC_IMAGE)}";            IMAGE="${IMAGE:-$DEFAULT_IMAGE}"
PROJECT="${LBC_PROJECT:-$(env_get COMPOSE_PROJECT_NAME)}"; PROJECT="${PROJECT:-lbc}"
PUBLIC_HOST="${LBC_PUBLIC_HOST:-$(env_get LBC_PUBLIC_HOST)}"
WAIT="${LBC_WAIT:-90}"

[[ "$NAME" =~ ^[A-Za-z0-9._\ -]{1,32}$ ]] || die "LBC_NAME must be 1-32 chars of A-Z a-z 0-9 . _ - space"
case "$PROFILE" in lan|broadband|satcom|narrow) ;; *) die "LBC_PROFILE must be lan, broadband, satcom or narrow" ;; esac
for p in "$PUBLIC_PORT" "$HOST_PORT"; do
    if ! [[ "$p" =~ ^[0-9]+$ ]] || [ "$p" -lt 1 ] || [ "$p" -gt 65535 ]; then die "invalid port: $p"; fi
done
[[ "$IMAGE" =~ ^[A-Za-z0-9./:@_-]+$ ]] || die "invalid LBC_IMAGE: $IMAGE"
[[ "$PROJECT" =~ ^[a-z0-9][a-z0-9_-]*$ ]] || die "invalid LBC_PROJECT: $PROJECT"
[[ "$WAIT" =~ ^[0-9]+$ ]] || die "LBC_WAIT must be a number of seconds"

if [ -z "$PUBLIC_HOST" ]; then
    SUGGEST=$(detect_host)
    if [ -t 0 ]; then
        say "Clients need the public host name or IP address of this server."
        [ -n "$SUGGEST" ] && say "Detected: $SUGGEST (via api.ipify.org / default route; behind NAT this may be wrong)"
        read -r -p "Public host [${SUGGEST:-none}]: " PUBLIC_HOST
        PUBLIC_HOST="${PUBLIC_HOST:-$SUGGEST}"
        [ -n "$PUBLIC_HOST" ] || die "a public host is required"
    else
        die "LBC_PUBLIC_HOST is not set and there is no terminal to confirm one.
Re-run with LBC_PUBLIC_HOST=<host name or IP clients use>${SUGGEST:+ (detected: $SUGGEST)}"
    fi
fi
[[ "$PUBLIC_HOST" =~ ^[A-Za-z0-9.:-]{1,253}$ ]] || die "invalid LBC_PUBLIC_HOST: $PUBLIC_HOST"

# Image first: secrets are generated with it, so the host needs no Python.
if [ "${LBC_PULL:-1}" != 0 ]; then
    info "pulling $IMAGE"
    if ! docker pull "$IMAGE"; then
        docker image inspect "$IMAGE" >/dev/null 2>&1 || die "cannot pull $IMAGE"
        warn "pull failed; using the local copy of $IMAGE"
    fi
else
    docker image inspect "$IMAGE" >/dev/null 2>&1 || die "image $IMAGE is not present locally (LBC_PULL=0)"
fi

# Secrets: generated exactly once.
KEY="$(env_get LBC_SERVER_KEY)"
PSK="$(env_get LBC_PSK)"
if [ -n "$KEY" ] || [ -n "$PSK" ]; then
    valid_b64_32 "$KEY" || die "$ENV_FILE has an invalid LBC_SERVER_KEY; fix it or purge (--uninstall --purge)"
    valid_b64_32 "$PSK" || die "$ENV_FILE has an invalid LBC_PSK; fix it or purge (--uninstall --purge)"
    if [ "${LBC_OPEN:-}" = 1 ] && [ "$PSK" != "$OPEN_PSK" ]; then
        die "already installed in PSK mode; switching to open mode changes the invite.
Run --uninstall --purge first if you really want that."
    fi
    if [ "${LBC_OPEN:-}" = 0 ] && [ "$PSK" = "$OPEN_PSK" ]; then
        die "already installed in open mode; switching to a PSK changes the invite.
Run --uninstall --purge first if you really want that."
    fi
    info "reusing the server key and PSK from $ENV_FILE"
else
    info "generating the server key and PSK (once)"
    KEY=$(docker run --rm --network none --entrypoint lbc "$IMAGE" keygen | sed -n 's/^private: *//p')
    if [ "${LBC_OPEN:-}" = 1 ]; then
        PSK="$OPEN_PSK"
    else
        PSK=$(docker run --rm --network none --entrypoint lbc "$IMAGE" keygen --psk | sed -n 's/^psk: *//p')
    fi
    if ! valid_b64_32 "$KEY" || ! valid_b64_32 "$PSK"; then die "key generation failed"; fi
fi
MODE="PSK"
[ "$PSK" = "$OPEN_PSK" ] && MODE="OPEN (no PSK: anyone who can reach the port can join)"

umask 077
TMP_ENV="$(mktemp "$LBC_DIR/.env.XXXXXX")"
cat >"$TMP_ENV" <<EOF
# LBC relay settings, written by install.sh. KEEP SECRET: LBC_SERVER_KEY and LBC_PSK
# define the invite. Changing or losing them invalidates every invite already handed out.
COMPOSE_PROJECT_NAME=$PROJECT
LBC_SERVER_KEY=$KEY
LBC_PSK=$PSK
LBC_NAME='$NAME'
LBC_PUBLIC_HOST=$PUBLIC_HOST
LBC_PUBLIC_PORT=$PUBLIC_PORT
LBC_HOST_PORT=$HOST_PORT
LBC_PROFILE=$PROFILE
LBC_IMAGE=$IMAGE
EOF
chmod 600 "$TMP_ENV"
mv -f "$TMP_ENV" "$ENV_FILE"

cat >"$COMPOSE_FILE" <<'EOF'
# Written by install.sh; settings live in .env next to this file.
services:
  lbc-server:
    image: ${LBC_IMAGE}
    restart: unless-stopped
    ports:
      - "${LBC_HOST_PORT}:47800/udp"
    environment:
      LBC_SERVER_KEY: ${LBC_SERVER_KEY}
      LBC_PSK: ${LBC_PSK}
    command: ["--name", "${LBC_NAME}", "--profile", "${LBC_PROFILE}",
              "--public-host", "${LBC_PUBLIC_HOST}", "--public-port", "${LBC_PUBLIC_PORT}",
              "--print-invite"]
    read_only: true
    tmpfs:
      - /tmp
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    logging:
      driver: json-file
      options:
        max-size: "10m"
        max-file: "3"
EOF
chmod 600 "$COMPOSE_FILE"

info "starting the relay (docker compose up -d)"
dc up -d --remove-orphans

CID="$(dc ps -q lbc-server)"
[ -n "$CID" ] || die "the container did not start; see: docker compose --project-directory $LBC_DIR logs"
info "waiting up to ${WAIT}s for the health check"
STATUS=""
for _ in $(seq 1 "$WAIT"); do
    STATUS="$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "$CID" 2>/dev/null || true)"
    case "$STATUS" in healthy|unhealthy|none) break ;; esac
    if [ "$(docker inspect -f '{{.State.Running}}' "$CID" 2>/dev/null)" != true ]; then
        STATUS="exited"; break
    fi
    sleep 1
done
if [ "$STATUS" != healthy ]; then
    dc logs --tail 30 lbc-server >&2 || true
    die "relay is not healthy (status: ${STATUS:-unknown}). Logs above; probe: docker exec $CID python -m lbc.probe --local"
fi

LOGS="$(dc logs --no-log-prefix lbc-server 2>/dev/null)"
INVITE="$(printf '%s\n' "$LOGS" | sed -n 's/^invite: *//p' | tail -n 1)"
FPR="$(printf '%s\n' "$LOGS" | sed -n 's/^fingerprint: *//p' | tail -n 1)"
INVITE_NOTE="Invite (contains the PSK: share it like a password, over a private channel):"
[ "$PSK" = "$OPEN_PSK" ] && INVITE_NOTE="Invite (open mode: holds no secret, but pins the server key; share it with your users):"
[ -n "$INVITE" ] || die "relay is healthy but no invite in its log (docker compose --project-directory $LBC_DIR logs)"

cat <<EOF

LBC relay '$NAME' is running and healthy.
  directory:   $LBC_DIR  (settings + secrets in .env, mode 600)
  image:       $IMAGE
  mode:        $MODE
  profile:     $PROFILE
  listening:   UDP $HOST_PORT on this host -> clients connect to $PUBLIC_HOST:$PUBLIC_PORT
  fingerprint: $FPR

$INVITE_NOTE
$INVITE

FIREWALL: allow inbound UDP $HOST_PORT on this host and UDP $PUBLIC_PORT in any cloud
security group / NAT port forward in front of it. No TCP port is needed.
Verify from another machine:  lbc probe --invite '<invite above>'
EOF
