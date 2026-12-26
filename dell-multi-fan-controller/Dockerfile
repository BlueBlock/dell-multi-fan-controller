ARG BUILD_FROM=ghcr.io/blueblock/dell-multi-fan-controller:1.15.0@sha256:e305f29533ab637914eb7c8fec9809b3e339635ee8e04b0a220cb8cb0a8f70fe
FROM ${BUILD_FROM}

USER root
RUN apk add --no-cache jq

COPY run.sh /usr/local/bin/ha-addon-run.sh
RUN chmod 0755 /usr/local/bin/ha-addon-run.sh

ENTRYPOINT ["/usr/local/bin/ha-addon-run.sh"]
