SHELL := /bin/bash
VERSION ?= 0.1.0
COMMIT ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo dev)
DATE ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS := -s -w \
	-X github.com/orbitscale-oss/orbitscale/internal/buildinfo.Version=$(VERSION) \
	-X github.com/orbitscale-oss/orbitscale/internal/buildinfo.Commit=$(COMMIT) \
	-X github.com/orbitscale-oss/orbitscale/internal/buildinfo.Date=$(DATE)

# Scratch database used by integration tests. It is truncated on every run;
# override with TEST_DB=postgres://... for another server/role.
TEST_DB ?= postgres://orbitscale:orbitscale@127.0.0.1:5432/orbitscale_test?sslmode=disable

.PHONY: build ui test test-integration fmt vet run migrate init docker-build docker-up tidy smoke \
	selfhost selfhost-up selfhost-smoke

ui:
	cd web && npm ci && npm run build

build: ui
	CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o bin/orbitscale ./cmd/orbitscale

test:
	go test ./...

test-integration:
	ORBITSCALE_TEST_DATABASE_URL="$(TEST_DB)" go test -p 1 ./...

fmt:
	gofmt -w ./cmd ./internal

vet:
	go vet ./...

run: build
	./bin/orbitscale server

migrate: build
	./bin/orbitscale migrate

init: build
	./bin/orbitscale init

tidy:
	go mod tidy

docker-build:
	docker build --build-arg VERSION=$(VERSION) --build-arg COMMIT=$(COMMIT) --build-arg DATE=$(DATE) -t orbitscale:$(VERSION) .

selfhost:
	./scripts/selfhost.sh

selfhost-up:
	./scripts/selfhost.sh --up

selfhost-smoke:
	./scripts/selfhost-smoke.sh

docker-up:
	./scripts/selfhost.sh --up

smoke:
	./scripts/smoke.sh
