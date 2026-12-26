ARG BUILD_FROM=ghcr.io/blueblock/dell-multi-fan-controller:1.16.0@sha256:ca645f3a6208a01ed1d4d0276436d57f9cb37912d5ecdc9073aeee8cce45558a
FROM ${BUILD_FROM}

USER root
RUN apk add --no-cache jq

COPY run.sh /usr/local/bin/ha-addon-run.sh
RUN chmod 0755 /usr/local/bin/ha-addon-run.sh

ENTRYPOINT ["/usr/local/bin/ha-addon-run.sh"]
