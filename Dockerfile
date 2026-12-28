# syntax=docker/dockerfile:1
# netblock for an always-on Linux box / Raspberry Pi / NAS (see docker-compose.yml).
# Build:  docker build -t netblock .
FROM python:3.15-slim

LABEL org.opencontainers.image.title="netblock" \
      org.opencontainers.image.description="Network-wide ad blocker: DNS filter + filtering proxy"

# libcap2-bin: lets the non-root python binary bind port 53 (cap_net_bind_service, see setcap below).
RUN apt-get update && apt-get install -y --no-install-recommends libcap2-bin \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --create-home --home-dir /home/netblock netblock

WORKDIR /app
# Dependencies first so this layer is cached until the lock file changes.
COPY requirements.lock requirements.txt pyproject.toml ./
RUN pip install --no-cache-dir -r requirements.lock

COPY netblock ./netblock
COPY config.defaults.json ./config.defaults.json

# Non-root runtime user; only the file capability to bind low ports (needs cap_add: NET_BIND_SERVICE in compose).
# Everything the service writes - including allowlist.txt / custom_blocklist.txt (data/user/) - lives under
# /app/data and /app/logs, both volumes, so /app itself and the code stay read-only for the runtime user.
RUN setcap cap_net_bind_service=+ep "$(readlink -f "$(command -v python3)")" \
    && mkdir -p /app/data /app/logs \
    && chown -R netblock:netblock /app/data /app/logs
USER netblock

# DNS udp+tcp, dashboard (loopback by default - only reachable with host networking), proxy, PAC.
EXPOSE 53/udp 53/tcp 3000 8080 8081
VOLUME ["/app/data", "/app/logs"]

# The first start downloads ~1.5 M domains, so allow time before the check can pass.
HEALTHCHECK --interval=60s --timeout=15s --start-period=180s --retries=3 \
    CMD ["python", "-m", "netblock.healthcheck", "--host", "127.0.0.1"]

# Default: the DNS filter. The proxy runs as a second container from the same image (see compose).
CMD ["python", "-m", "netblock.dns_server"]
