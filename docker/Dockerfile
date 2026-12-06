# LBC relay server image (published as ghcr.io/henrivsl/lowbandwidthcomms).
# Build from the repo root:   docker build -f docker/Dockerfile -t lbc-server:dev .
# Run (temporary key/psk, prints the invite):
#   docker run --rm -p 47800:47800/udp --read-only --cap-drop ALL \
#     --security-opt no-new-privileges lbc-server:dev --print-invite --public-host relay.example.org
# Persistent key/psk: pass LBC_SERVER_KEY / LBC_PSK (base64) as env, see docker-compose.yml
# and DEPLOY.md.
FROM python:3.13-slim

ARG VERSION=dev
ARG REVISION=unknown
LABEL org.opencontainers.image.title="lbc-relay" \
      org.opencontainers.image.description="LBC (Low Bandwidth Comms) relay: encrypted chat + Codec2 voice over slow / satcom links. UDP 47800." \
      org.opencontainers.image.source="https://github.com/HenriVSL/LowBandwidthComms" \
      org.opencontainers.image.url="https://github.com/HenriVSL/LowBandwidthComms" \
      org.opencontainers.image.documentation="https://github.com/HenriVSL/LowBandwidthComms/blob/main/DEPLOY.md" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.licenses="MIT"

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# Install the package (libcodec2 is not needed: the relay forwards voice opaquely).
COPY pyproject.toml /src/
COPY lbc /src/lbc
RUN pip install /src && rm -rf /src \
    && groupadd --system --gid 10001 lbc \
    && useradd --system --uid 10001 --gid 10001 --no-create-home --home-dir /nonexistent \
       --shell /usr/sbin/nologin lbc

USER 10001:10001
WORKDIR /tmp
EXPOSE 47800/udp

# Handshake-only probe of the relay on 127.0.0.1:47800 with the key/PSK from
# $LBC_SERVER_KEY/$LBC_PSK (or /run/secrets/server.key + server.psk). It registers no user
# on the relay, so it can run forever. Without any credentials (temporary key, or secrets
# passed as files elsewhere) it can only check that UDP 47800 is bound, and says so.
HEALTHCHECK --interval=30s --timeout=15s --start-period=20s --start-interval=2s --retries=3 \
    CMD ["python", "-m", "lbc.probe", "--healthcheck", "--timeout", "10"]

ENTRYPOINT ["lbc", "server"]
