ARG BUILD_FROM=ghcr.io/blueblock/dell-multi-fan-controller:1.14.0@sha256:73cef46e55e42c061178104c9b1392b56d133ca8a2b5529c7b89e0fa54a483b2
FROM ${BUILD_FROM}

USER root
RUN apk add --no-cache jq

COPY run.sh /usr/local/bin/ha-addon-run.sh
RUN chmod 0755 /usr/local/bin/ha-addon-run.sh

ENTRYPOINT ["/usr/local/bin/ha-addon-run.sh"]
