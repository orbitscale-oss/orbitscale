# Metis deployment

Metis runs as a server-side Python CLI inside one isolated workspace per task.
The Orbitscale server copies the selected tenant repository into
`<workspace-root>/<org>/<task>/repo`, writes a per-task trusted `metis.yaml`
pointing at the configured OpenAI-compatible endpoint, and runs the full Metis
CLI command surface.

## Build / install

Build the CLI image (or install upstream Metis into a venv on the server host):

```bash
docker compose -f deploy/metis/docker-compose.yml --env-file deploy/metis/.env --profile metis build
```

The Dockerfile pins upstream Metis tag `metis-v2.2.0` (`METIS_REF` override)
and installs it into `/opt/metis/venv`, symlinking `/usr/local/bin/metis`.
The image has no custom entrypoint, so the server runs
`docker run ... IMAGE metis <args>` via `ORBITSCALE_METIS_CONTAINER_BINARY`.
For a host venv built from your own Metis checkout:

```bash
python3 -m venv /opt/metis/venv
/opt/metis/venv/bin/pip install '<path-to-metis>[postgres,qdrant]'
ln -s /opt/metis/venv/bin/metis /usr/local/bin/metis
```

## Required directories

```bash
mkdir -p /var/lib/orbitscale/metis/repos \
         /var/lib/orbitscale/metis/workspaces \
         /var/lib/orbitscale/metis/chroma
```

Tenant repositories live under:

```text
/var/lib/orbitscale/metis/repos/<org-id>/<repo>
```

## Environment

See `.env.example`. The model endpoint defaults to the provider-neutral
OpenAI-compatible `https://api.openai.com/v1` with model `gpt-4o-mini`; set
`ORBITSCALE_METIS_BASE_URL`, `ORBITSCALE_METIS_MODEL`, and embedding settings
for your provider (optional Surplus example in `.env.example`).
`ORBITSCALE_METIS_API_KEY` is server-side only and is passed to CLI processes
as `OPENAI_API_KEY`; it is never written into `metis.yaml` or returned by the
API.

Review commands (`init`, `review_code`, `review_dir`, `review_file`,
`review_patch`, `triage`) generate a graph without the `index` capability so an
embeddings endpoint is never contacted. `index`, `update`, and `ask` generate a
graph that selects `index` and use `ORBITSCALE_METIS_EMBEDDING_MODEL` /
`ORBITSCALE_METIS_EMBEDDING_BASE_URL` (default `text-embedding-3-large`).

## Compose persistence

`docker-compose.yml` mounts three volumes:

- `metis-repos` → tenant repository mounts
- `metis-workspaces` → preserved task workspaces, checkpoints, reports, traces
- `metis-chroma` → optional global Chroma persistence root

If the Orbitscale server invokes Metis through the container image
(`ORBITSCALE_METIS_CONTAINER=orbitscale-metis:2.2.0`), the server account needs
access to the Docker socket and must mount the same host directories at the
same absolute paths (the runner publishes each workspace at its identical path).
Native binary/venv mode avoids Docker socket access.
