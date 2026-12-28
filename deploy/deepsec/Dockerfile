# syntax=docker/dockerfile:1
# Reproducible install of the pinned DeepSec CLI for Orbitscale workspaces.
# Build from this directory:
#   docker build -t orbitscale-deepsec:2.3.16 deploy/deepsec
#
# The runtime layout matches deploy/deepsec/README.md:
#   /opt/orbitscale/deepsec/node_modules/.bin/deepsec
FROM node:26-bookworm-slim@sha256:91800df00693b328158b9ed5ed77eb28d63afdba500fed37789eed57dc17e214

ARG DEEPSEC_VERSION=2.3.16
ENV DEBIAN_FRONTEND=noninteractive \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PATH=/opt/orbitscale/deepsec/node_modules/.bin:$PATH

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates git python3 ripgrep \
    && rm -rf /var/lib/apt/lists/*

RUN mkdir -p /opt/orbitscale/deepsec \
    && npm install --prefix /opt/orbitscale/deepsec "deepsec@${DEEPSEC_VERSION}" \
    && test -x /opt/orbitscale/deepsec/node_modules/.bin/deepsec

COPY patch-cli.py /opt/orbitscale/deepsec/patch-cli.py
RUN python3 /opt/orbitscale/deepsec/patch-cli.py /opt/orbitscale/deepsec/node_modules/deepsec/dist/cli.mjs \
    && chmod -R a+rX /opt/orbitscale/deepsec \
    && deepsec --version

USER node
WORKDIR /opt/orbitscale/deepsec
CMD ["deepsec", "--version"]
