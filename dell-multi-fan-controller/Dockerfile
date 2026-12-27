ARG BUILD_FROM=ghcr.io/blueblock/dell-multi-fan-controller:1.17.0@sha256:343c64f9044859bfd2783116fd982196e4b3dd619ce9ff7362ca6c29d097e5c0
FROM ${BUILD_FROM}

USER root
RUN apk add --no-cache jq

COPY run.sh /usr/local/bin/ha-addon-run.sh
RUN chmod 0755 /usr/local/bin/ha-addon-run.sh

ENTRYPOINT ["/usr/local/bin/ha-addon-run.sh"]
