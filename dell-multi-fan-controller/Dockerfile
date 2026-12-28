ARG BUILD_FROM=ghcr.io/blueblock/dell-multi-fan-controller:1.17.2@sha256:817ee83754f6169082a20bdeb34f9f7d1af09ce42e8d0daa8e2a4022561d6a8c
FROM ${BUILD_FROM}

USER root
RUN apk add --no-cache jq

COPY run.sh /usr/local/bin/ha-addon-run.sh
RUN chmod 0755 /usr/local/bin/ha-addon-run.sh

ENTRYPOINT ["/usr/local/bin/ha-addon-run.sh"]
