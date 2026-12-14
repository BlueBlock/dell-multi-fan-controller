FROM rust:1-alpine AS builder

RUN apk add --no-cache musl-dev

WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY web ./web

RUN cargo build --release --locked

FROM alpine:3.25

LABEL org.opencontainers.image.title="dell-multi-fan-controller" \
      org.opencontainers.image.description="Multi-server Dell PowerEdge iDRAC IPMI fan controller with embedded Web UI, Prometheus, and Home Assistant MQTT Auto-Discovery" \
      org.opencontainers.image.url="https://github.com/BlueBlock/dell-multi-fan-controller" \
      org.opencontainers.image.source="https://github.com/BlueBlock/dell-multi-fan-controller" \
      org.opencontainers.image.licenses="MIT"

RUN apk add --no-cache ipmitool tzdata ca-certificates curl \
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
