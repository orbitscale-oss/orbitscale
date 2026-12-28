# Cairn private runtime

Cairn separates a fact-graph API server from a dispatcher that starts worker
containers. Orbitscale talks only to the API server. It never exposes the Cairn UI,
server address, dispatcher profile, worker container, or model credential.

Upstream: <https://github.com/oritera/Cairn> (tested baseline commit `8e7e0ea`).

## Prerequisites

- A Cairn checkout at `CAIRN_SOURCE` (for example `/opt/cairn`).
- Docker and a host that can run the Cairn worker container.
- A private OpenAI-compatible endpoint and credential for the model you
  configure (the example uses `gpt-4o-mini` at `https://api.openai.com/v1`; an
  optional Surplus example is commented in `dispatch.example.yaml`).

Cairn's worker container is published for `linux/amd64` and pinned by digest in
`dispatch.example.yaml`:

```bash
docker pull --platform=linux/amd64 ghcr.io/oritera/cairn-worker-container@sha256:d90d40b7c634b8d5dc9464e04b863a185b9efe964ffd2b246f6e5cbc2a2ef053
```

## Configure

```bash
cd deploy/cairn
cp dispatch.example.yaml dispatch.yaml
cp .env.example .env
```

Edit `dispatch.yaml` with the model endpoint and credential. Do not commit
either file. Then point Orbitscale at the private server from the same private
network:

```env
ORBITSCALE_CAIRN_URL=http://cairn-server:8000
ORBITSCALE_CAIRN_TOKEN=
ORBITSCALE_CAIRN_SYNC_INTERVAL=30s
ORBITSCALE_CAIRN_TIMEOUT=30s
ORBITSCALE_CAIRN_DISPATCH_PROFILE=default
```

Upstream Cairn does not authenticate API requests. The server is bound to
loopback in the Compose file and `cairn-net` is internal. In a multi-host
deployment, put an authenticated private gateway in front of it and set
`ORBITSCALE_CAIRN_TOKEN`; Orbitscale sends it as `Authorization: Bearer <token>`.

## Run

```bash
CAIRN_SOURCE=/opt/cairn docker compose --build up -d
```

The dispatcher needs `/var/run/docker.sock` because each project gets its own
worker container. Restrict that socket to the Cairn host; access is equivalent
to root on the Docker host. Local execution mode is also supported upstream,
but it requires the selected CLI to be installed and authenticated on the
dispatcher host.

## Orbitscale contract

- A Cairn **project** is the Orbitscale task.
- A Cairn **fact** is a confirmed, append-only result. Every non-structural
  fact becomes one Orbitscale finding; `origin` and `goal` remain project metadata.
- An **intent** is the native exploration/dispatch edge. Orbitscale exposes its
  unclaimed/working/concluded state without actor or profile names.
- Orbitscale extracts only literal HTTP(S) URLs, IPv4 addresses, and IPv4 CIDRs from
  facts. It does not ask a model to infer assets or findings.
- Cairn has no token/cost endpoint. Orbitscale stores zero token values and records
  graph and dispatch counts as the available usage evidence.

The Orbitscale UI is `/ui/ops/frameworks/cairn`; task detail is
`/ui/ops/frameworks/cairn/{projectId}`. There is no raw Cairn console or proxy
route.
