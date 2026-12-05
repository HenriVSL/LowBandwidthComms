# LBC relay server image.
# Build from the repo root:   docker build -f docker/Dockerfile -t lbc-server:dev .
# Run (temporary key/psk, prints the invite):
#   docker run --rm -p 47800:47800/udp --read-only --cap-drop ALL \
#     --security-opt no-new-privileges lbc-server:dev --print-invite --public-host relay.example.org
FROM python:3.13-slim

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
ENTRYPOINT ["lbc", "server"]
