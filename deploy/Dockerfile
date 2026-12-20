FROM rust:1-alpine@sha256:2f8c15e04967a212aa08ed42123f793030e0db65b3d5da840b54cc48ef4bd51b AS builder

RUN apk add --no-cache musl-dev

WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY web ./web

RUN cargo build --release --locked

FROM alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc

LABEL org.opencontainers.image.title="dell-multi-fan-controller" \
      org.opencontainers.image.description="Multi-server Dell PowerEdge iDRAC IPMI fan controller with embedded Web UI, Prometheus, and Home Assistant MQTT Auto-Discovery" \
      org.opencontainers.image.url="https://github.com/BlueBlock/dell-multi-fan-controller" \
      org.opencontainers.image.source="https://github.com/BlueBlock/dell-multi-fan-controller" \
      org.opencontainers.image.licenses="MIT"

RUN apk upgrade --no-cache \
  && apk add --no-cache ipmitool tzdata ca-certificates curl \
  && adduser -D -u 1000 -s /sbin/nologin appuser \
  && mkdir -p /app/config /logs \
  && chown -R appuser:appuser /app /logs \
  && chmod 0755 /app /app/config /logs

COPY --from=builder --chmod=0755 /build/target/release/dell-multi-fan-controller /usr/local/bin/dell-multi-fan-controller

WORKDIR /app
ENV CONFIG_PATH=/app/config/servers.json

EXPOSE 8080

USER appuser

HEALTHCHECK --interval=60s --timeout=5s --start-period=15s --retries=3 \
  CMD /usr/local/bin/dell-multi-fan-controller --healthcheck

ENTRYPOINT ["/usr/local/bin/dell-multi-fan-controller"]
