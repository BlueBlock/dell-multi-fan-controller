ARG BUILD_FROM=ghcr.io/blueblock/dell-multi-fan-controller:1.13.1@sha256:6129ba9491a7f35d99a5453e136af54b06126ff11400e49b735cd7a7ebeae5bc
FROM ${BUILD_FROM}

USER root
RUN apk add --no-cache jq

COPY run.sh /usr/local/bin/ha-addon-run.sh
RUN chmod 0755 /usr/local/bin/ha-addon-run.sh

ENTRYPOINT ["/usr/local/bin/ha-addon-run.sh"]
