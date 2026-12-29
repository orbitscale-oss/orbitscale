# Self-hosting

Core deployment: Postgres + Orbitscale server/UI from the repo root.

## Requirements

- Docker Engine with Compose v2 (2.24+ required for optional `env_file` syntax). The deploy does not install Docker.
  On Ubuntu: `apt-get update && apt-get install -y docker.io docker-compose-v2` and start the Docker daemon.
- `curl` only for `scripts/selfhost-smoke.sh`; `openssl` optional for `scripts/selfhost.sh`.
- Keep the app and Postgres off the public internet; terminate TLS at a reverse proxy.

## Quick start

```bash
./scripts/selfhost.sh --up
```

The script copies `.env.example` to `.env` if needed, generates `POSTGRES_PASSWORD` and
`ORBITSCALE_BOOTSTRAP_KEY`, chmods `.env` to `600`, prints the API key, and runs
`docker compose up -d` (pulling prebuilt GHCR images; pass `--build` to build locally from source).
Without `--up`, run `docker compose up -d` yourself.

```bash
curl -fsS http://127.0.0.1:8080/readyz
./scripts/selfhost-smoke.sh
```

Open `http://127.0.0.1:8080/ui/login` and paste the API key printed by the script (also stored in
`.env` as `ORBITSCALE_BOOTSTRAP_KEY`). On first boot the server inserts that key only when no keys
exist. If no key was configured, the server generates one and prints it once in
`docker compose logs orbitscale`; a key from `.env` is not written to logs.

Data persists in the `orbitscale_orbitscale-pgdata` and `orbitscale_orbitscale-data` volumes.

## Kubernetes

Kubernetes deployment (Helm chart and manifests) is coming soon.

## Local build

Requires Go 1.27+, Node 22+, PostgreSQL 16 (`pgcrypto`, `pg_trgm`).

```bash
cp .env.example .env
psql -U postgres -c "CREATE USER orbitscale WITH PASSWORD 'orbitscale';"
psql -U postgres -c "CREATE DATABASE orbitscale OWNER orbitscale;"
make init
make build
./bin/orbitscale server
```

Useful targets: `make ui`, `make build`, `make test`, `make vet`, `make test-integration`,
`make smoke`, `make selfhost`, `make selfhost-up`, `make selfhost-smoke`. `internal/webui/dist`
is embedded in the Go binary; run `make ui` after React changes.

## Environment

| Variable | Default / example | Notes |
| --- | --- | --- |
| `POSTGRES_PASSWORD` | generated | Required by Compose; URL-safe value |
| `ORBITSCALE_BOOTSTRAP_KEY` | generated | First-boot operator key (`orbitscale_<prefix>_<secret>` or 64 alphanumerics) |
| `ORBITSCALE_DATABASE_URL` | local Postgres URL | Local dev; Compose builds URL from `POSTGRES_*` |
| `ORBITSCALE_ENV` | `development` | Use `production` behind TLS |
| `ORBITSCALE_PUBLIC_URL` | `http://127.0.0.1:8080` | Public HTTPS URL |
| `ORBITSCALE_PORT` | `8080` | Loopback port published by Compose |
| `ORBITSCALE_TRUST_PROXY` | `false` | Trust proxy headers only from `ORBITSCALE_TRUSTED_PROXIES` |
| `ORBITSCALE_TRUSTED_PROXIES` | empty | Proxy IP/CIDR allowlist |
| `ORBITSCALE_HSTS` | `false` | Enable after HTTPS works |
| `ORBITSCALE_ALLOW_PRIVATE_OUTBOUND` | `false` | Enable only for intentional internal integrations |
| `ORBITSCALE_ALLOW_PUBLIC_SCANNING` | `false` | Opt-in for public scan targets |
| `ORBITSCALE_INTEL_SYNC` | `true` | Background advisory/exploit feed sync |
| `NVD_API_KEY` | empty | Optional CVE sync key |
| Framework keys | empty | Optional; leave empty to disable |

### LLM providers

| Variable | Default | Notes |
| --- | --- | --- |
| `LLM_API_BASE` | `https://api.openai.com/v1` | OpenAI-compatible endpoint (used by Strix bridge) |
| `LLM_API_KEY` | empty | Server-side only |

Framework-specific variables (`STRIX_LLM`, `ORBITSCALE_DEEPSEC_*`, `ORBITSCALE_DEEPAUDIT_*`,
`ORBITSCALE_METIS_*`, `ORBITSCALE_SHANNON_*`, `ORBITSCALE_ORBVERIFY_*`, etc.)
configure model names and endpoints per connector; see each framework doc. Local Ollama works with an OpenAI-compatible
base URL such as `http://host.docker.internal:11434/v1` (add a host-gateway mapping on Linux).

## Optional profiles and integrations

```bash
docker compose --profile agent up -d agent
docker compose --profile strix up -d strix   # mounts docker.sock (root-equivalent)
```

Strix needs `ORBITSCALE_STRIX_*` and `LLM_*`/`STRIX_LLM`. Agent needs an agent-scoped key from
`docker compose exec orbitscale orbitscale keys create --name agent --scopes agent,scan`.
Other frameworks are BYO stacks in [deploy/README.md](../deploy/README.md).

## TLS and backups

Put a reverse proxy in front of `127.0.0.1:8080`, then set `ORBITSCALE_PUBLIC_URL` to the HTTPS
origin, `ORBITSCALE_ENV=production`, `ORBITSCALE_TRUST_PROXY=true`,
`ORBITSCALE_TRUSTED_PROXIES=<proxy CIDR>`, and `ORBITSCALE_HSTS=true` once verified.

```bash
set -a; . ./.env; set +a
docker compose exec -T postgres pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" --clean --if-exists > backup.sql
docker compose stop orbitscale
docker run --rm -v orbitscale_orbitscale-data:/data:ro -v "$PWD":/backup alpine tar czf /backup/data.tgz -C /data .
docker compose start orbitscale
```

Restore with `psql` and untar into the data volume while the app is stopped. Upgrade with
`./scripts/selfhost.sh && docker compose build --pull && docker compose up -d`. `docker compose down -v`
deletes volumes.

## Hardening checklist

- `.env` is mode `600`, untracked, and not copied into images.
- Strong unique `POSTGRES_PASSWORD`/`ORBITSCALE_BOOTSTRAP_KEY`; create scoped keys for daily use.
- HTTPS via reverse proxy and narrow trusted proxies.
- App bound to loopback; Postgres has no host port; firewall blocks direct access.
- `ORBITSCALE_ALLOW_PRIVATE_OUTBOUND` and `ORBITSCALE_ALLOW_PUBLIC_SCANNING` stay off unless needed.
- Core stack has no Docker socket. Optional stacks that mount it are root-equivalent; isolate them.
- Backups scheduled and restore-tested; framework licenses/terms reviewed.
- Only scan targets you are authorized to test.

## Troubleshooting

- Compose says `POSTGRES_PASSWORD` missing: run `./scripts/selfhost.sh`.
- `readyz` fails: check `docker compose logs postgres orbitscale`; migrations run on startup.
- Bootstrap key rejected: it is inserted only when `api_keys` is empty; create a new key with
  `docker compose exec orbitscale orbitscale keys create --name operator --scopes search,scan,agent,admin`.
- UI 404s: open `/ui/login`; rebuild with `docker compose build orbitscale`.
- LLM/framework failures: verify endpoint, key, model, and the framework-specific env variables.
- Integration tests: use a scratch DB and `ORBITSCALE_TEST_DATABASE_URL` (tests truncate it).
