# Vercel DeepSec code scanning

DeepSec runs as a server-side CLI inside one workspace per task. Source
repositories are mounted under a per-organization namespace and are scanned
read-only; findings and normalized transcript events are imported into the
Orbitscale task console and recorded as agent traces.

## Install the pinned CLI

DeepSec is pinned to upstream `2.3.16` (override only with a reviewed
version). `ripgrep` (`rg`), Node.js 22, and Python 3 are required.

Host install:

```bash
apt-get install -y ripgrep python3
mkdir -p /opt/orbitscale/deepsec
npm install --prefix /opt/orbitscale/deepsec deepsec@2.3.16
python3 deploy/deepsec/patch-cli.py
```

Reproducible container build (optional; useful for inspecting or extracting the
installed tree into your server image):

```bash
docker build -t orbitscale-deepsec:2.3.16 deploy/deepsec
```

The patch script adds live Pi reasoning and full tool arguments to progress
events, reuses each workspace's linked `node_modules`, lets custom/direct/local
model routes run setup and `--plan` without a Vercel account, and grounds
generated matcher examples in real repository files. Each task runs DeepSec's
full official `init` workflow: workspace scaffold, threat model + surface
inventory, baseline scan, coverage evaluation, generated-matcher repair, final
scan, and AI investigation.

## Directories

```bash
mkdir -p /var/lib/orbitscale/deepsec/repos
mkdir -p /var/lib/orbitscale/deepsec/workspaces
```

Place tenant repositories under:

```text
/var/lib/orbitscale/deepsec/repos/<org-id>/<repo-name>
```

The DeepSec landing page lists direct child directories under the caller's
organization namespace. Operators can also click **Add repository** to shallow
clone a public HTTPS repository from GitHub, GitLab, Bitbucket, or Codeberg into
the caller's namespace.

## Server configuration

```text
ORBITSCALE_DEEPSEC_BINARY=/opt/orbitscale/deepsec/node_modules/.bin/deepsec
ORBITSCALE_DEEPSEC_REPO_ROOT=/var/lib/orbitscale/deepsec/repos
ORBITSCALE_DEEPSEC_WORKSPACE_ROOT=/var/lib/orbitscale/deepsec/workspaces
ORBITSCALE_DEEPSEC_PI_AGENT_DIR=/opt/orbitscale/deepsec/pi-agent
ORBITSCALE_DEEPSEC_AI_BASE_URL=https://api.openai.com/v1
ORBITSCALE_DEEPSEC_MODEL=openai/gpt-4o-mini
ORBITSCALE_DEEPSEC_AI_API_KEY=
ORBITSCALE_DEEPSEC_THINKING_LEVEL=high
ORBITSCALE_DEEPSEC_CONCURRENCY=2
```

Tasks have no default timeout; pass `timeout_seconds` on creation (`0` =
unlimited).

Set `ORBITSCALE_DEEPSEC_AI_BASE_URL`, `ORBITSCALE_DEEPSEC_MODEL`, and
`ORBITSCALE_DEEPSEC_AI_API_KEY` for your OpenAI-compatible provider. Optional
Surplus example: base `https://api.surplusintelligence.ai/v1`, model
`surplus/deepseek-v4.1-flash-1017` (or unprefixed; the provider is derived
from the model prefix or base URL). If `ORBITSCALE_DEEPSEC_AI_API_KEY` is unset,
DeepSec falls back to `ORBITSCALE_SHANNON_AI_API_KEY` when configured. The
server generates the Pi model catalog under `ORBITSCALE_DEEPSEC_PI_AGENT_DIR`
from these values.
