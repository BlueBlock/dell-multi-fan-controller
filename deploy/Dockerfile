FROM rust:1-alpine AS builder

RUN apk add --no-cache musl-dev

WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY web ./web

RUN cargo build --release --locked

FROM alpine:3.25

RUN apk add --no-cache ipmitool tzdata \
  && adduser -D -u 1000 -s /sbin/nologin appuser \
  && mkdir -p /app/config /logs \
  && chown -R appuser:appuser /app /logs

COPY --from=builder /build/target/release/dell-multi-fan-controller /usr/local/bin/dell-multi-fan-controller

WORKDIR /app
ENV CONFIG_PATH=/app/config/servers.json

EXPOSE 8080

USER appuser

HEALTHCHECK --interval=60s --timeout=5s --start-period=10s --retries=3 \
  CMD pidof dell-multi-fan-controller >/dev/null && command -v ipmitool >/dev/null

ENTRYPOINT ["/usr/local/bin/dell-multi-fan-controller"]
