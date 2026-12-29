# syntax=docker/dockerfile:1
FROM --platform=$BUILDPLATFORM node:26-alpine@sha256:5f34ae846dc28d3666d2929d94301a3cf79ca946c36f467525ee869dfb171e33 AS ui
WORKDIR /src/web
COPY web/package*.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY web/ ./
RUN UI_OUT_DIR=/out/webui npm run build

FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
WORKDIR /src
RUN apk add --no-cache git ca-certificates
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=ui /out/webui ./internal/webui/dist
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=0.1.0
ARG COMMIT=dev
ARG DATE=unknown
RUN CGO_ENABLED=0 GOOS="${TARGETOS:-linux}" GOARCH="${TARGETARCH:-$(go env GOARCH)}" go build -trimpath \
    -ldflags="-s -w -X github.com/orbitscale-oss/orbitscale/internal/buildinfo.Version=${VERSION} -X github.com/orbitscale-oss/orbitscale/internal/buildinfo.Commit=${COMMIT} -X github.com/orbitscale-oss/orbitscale/internal/buildinfo.Date=${DATE}" \
    -o /out/orbitscale ./cmd/orbitscale

FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
# git is used by the optional dependency scanner; masscan/scan tooling is
# intentionally not added to the minimal core image.
RUN apk add --no-cache ca-certificates git tzdata wget && \
    addgroup -S orbitscale && adduser -S -G orbitscale -h /var/lib/orbitscale orbitscale
COPY --from=build /out/orbitscale /usr/local/bin/orbitscale
RUN mkdir -p /var/lib/orbitscale/framework-proxy /var/lib/orbitscale/framework-traffic && \
    chown -R orbitscale:orbitscale /var/lib/orbitscale
USER orbitscale
WORKDIR /var/lib/orbitscale
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD wget -qO- http://127.0.0.1:8080/healthz >/dev/null || exit 1
ENTRYPOINT ["/usr/local/bin/orbitscale"]
CMD ["server"]
