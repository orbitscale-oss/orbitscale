# syntax=docker/dockerfile:1
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS bridge-build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/strix-wrapper ./cmd/strix-wrapper
COPY internal/strix ./internal/strix
ARG TARGETOS
ARG TARGETARCH
RUN CGO_ENABLED=0 GOOS="${TARGETOS:-linux}" GOARCH="${TARGETARCH:-$(go env GOARCH)}" go build -trimpath -ldflags="-s -w" -o /out/strix-wrapper ./cmd/strix-wrapper

FROM docker:29-cli@sha256:cc8dfc3346c62e18fef4a763004e6a4a09edbe23c2796b5a531bc416fea27439 AS dockercli

# The upstream OSS project publishes the execution sandbox, not a control-plane
# image. This wrapper image contains only the published Strix CLI distribution;
# every scan runs in ghcr.io/usestrix/strix-sandbox:latest.
FROM python:3.15-slim@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a
ENV PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    STRIX_DATA_DIR=/data \
    STRIX_LISTEN=:8790 \
    STRIX_IMAGE=ghcr.io/usestrix/strix-sandbox:latest \
    STRIX_TELEMETRY=0
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates git \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --home-dir /home/orbitscale --create-home orbitscale
COPY deploy/strix/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir --require-hashes -r /tmp/requirements.txt \
    && rm -f /tmp/requirements.txt
COPY --from=bridge-build /out/strix-wrapper /usr/local/bin/strix-wrapper
COPY --from=dockercli /usr/local/bin/docker /usr/local/bin/docker
RUN mkdir -p /data/tasks /data/home \
    && chown -R orbitscale:orbitscale /data /home/orbitscale
VOLUME ["/data"]
EXPOSE 8790
USER orbitscale
ENTRYPOINT ["/usr/local/bin/strix-wrapper"]
