ARG BUILD_FROM=ghcr.io/blueblock/dell-multi-fan-controller:1.17.4@sha256:c060a2e1a93d9139e7c013f2e631880fb6daa1c796e631c7d9f9da510253258b
FROM ${BUILD_FROM}

USER root
RUN apk add --no-cache jq

COPY run.sh /usr/local/bin/ha-addon-run.sh
RUN chmod 0755 /usr/local/bin/ha-addon-run.sh

ENTRYPOINT ["/usr/local/bin/ha-addon-run.sh"]
