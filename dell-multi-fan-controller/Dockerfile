ARG BUILD_FROM=ghcr.io/blueblock/dell-multi-fan-controller:1.17.3@sha256:678375cc4a92364886d3ac6dc43db1f029eec2001f903ba549119485709a817c
FROM ${BUILD_FROM}

USER root
RUN apk add --no-cache jq

COPY run.sh /usr/local/bin/ha-addon-run.sh
RUN chmod 0755 /usr/local/bin/ha-addon-run.sh

ENTRYPOINT ["/usr/local/bin/ha-addon-run.sh"]
