ARG BUILD_FROM=ghcr.io/blueblock/dell-multi-fan-controller:1.17.1@sha256:35e394373f797adde11fc5bfb2b5ffd85b4f8a6d7f3814a9cd4ca07cf2c28926
FROM ${BUILD_FROM}

USER root
RUN apk add --no-cache jq

COPY run.sh /usr/local/bin/ha-addon-run.sh
RUN chmod 0755 /usr/local/bin/ha-addon-run.sh

ENTRYPOINT ["/usr/local/bin/ha-addon-run.sh"]
