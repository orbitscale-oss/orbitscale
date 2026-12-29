# DeepAudit deployment

The compose file starts the upstream DeepAudit backend, frontend, Postgres,
Redis, migration job, and pulls the sandbox image. Only the backend and frontend
bind loopback host ports (default `127.0.0.1:8795` and `127.0.0.1:8796`);
Postgres and Redis stay on the internal compose network.

## Start

```bash
cp deploy/deepaudit/.env.example deploy/deepaudit/.env
# edit deploy/deepaudit/.env: SECRET_KEY, POSTGRES_PASSWORD, REDIS_PASSWORD,
# BOOTSTRAP_ADMIN_EMAIL, BOOTSTRAP_ADMIN_PASSWORD, LLM_BASE_URL/LLM_MODEL,
# and LLM_API_KEY
openssl rand -hex 32   # use for SECRET_KEY
docker compose --env-file deploy/deepaudit/.env -f deploy/deepaudit/docker-compose.yml up -d
```

Check readiness:

```bash
curl -fsS http://127.0.0.1:8795/health
docker compose --env-file deploy/deepaudit/.env -f deploy/deepaudit/docker-compose.yml logs -f backend
```

Then configure Orbitscale with `ORBITSCALE_DEEPAUDIT_URL=http://127.0.0.1:8795`
and the same `BOOTSTRAP_ADMIN_EMAIL` / `BOOTSTRAP_ADMIN_PASSWORD` values as
`ORBITSCALE_DEEPAUDIT_EMAIL` / `ORBITSCALE_DEEPAUDIT_PASSWORD` (or a bearer
token). To import local directories, point `ORBITSCALE_DEEPAUDIT_REPO_ROOT` at a
host directory containing the repositories. The default LLM is
`openai_compatible` at `https://api.openai.com/v1` with model `gpt-4o-mini`;
set `LLM_BASE_URL`, `LLM_MODEL`, `MODEL_ALLOWED_ENDPOINTS`, and `LLM_API_KEY`
for your provider (for example OpenAI, OpenRouter, or a local OpenAI-compatible server).
Images are pinned to upstream `v4.0.5`; override `DEEPAUDIT_*_IMAGE` /
`SANDBOX_IMAGE` with another reviewed tag or digest.

> The backend mounts `/var/run/docker.sock` because DeepAudit runs code-audit
> verification tools in per-task Docker sandboxes. Keep port 8795 loopback-only.
> Volumes: `deepaudit_postgres_data`, `deepaudit_redis_data`, `deepaudit_uploads`.

## Build from a local DeepAudit checkout (optional)

If you prefer to build upstream locally rather than pulling GHCR images, create
an override compose file with build contexts pointing at your checkout,
e.g. replace `<path-to-DeepAudit>` with your checkout path:

```yaml
services:
  backend:
    image: local/deepaudit-backend:v4.0.5
    build: <path-to-DeepAudit>/backend
  frontend:
    image: local/deepaudit-frontend:v4.0.5
    build: <path-to-DeepAudit>/frontend
```

Pass both compose files with `-f`. The migration service uses the same backend
image and runs `alembic upgrade head` before the backend starts.
