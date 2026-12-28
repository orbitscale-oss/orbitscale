# Orbitscale Verify

Turns stored framework traces into checked findings with verdicts, falsification notes, remediation,
and PoC plans.

## Pipeline

1. Collect `agent_traces` for the scope/frameworks; dedupe by fingerprint while preserving provenance.
2. Write candidates/manifest/brief; mount available local repo snapshots read-only under `repos/`.
3. Triage once per candidate, then verifier workers inspect evidence/source and emit
   `confirmed`/`likely`/`false_positive`/`inconclusive` with confidence, attacker path, falsification
   checks, missing evidence, remediation, and PoC plan.
4. Evaluate/merge coverage gaps, persist `orbverify_findings`, and record an `orbverify` trace.

Workers only use `read`, `write`, `grep`, `find`, `ls`; no shell or network. Repo roots:
`ORBITSCALE_DEEPSEC_REPO_ROOT`, `ORBITSCALE_DEEPAUDIT_REPO_ROOT`,
`ORBITSCALE_METIS_REPO_ROOT`. Without source evidence, verdicts
stay `likely`/`inconclusive`.

## Configuration

| Variable | Default |
| --- | --- |
| `ORBITSCALE_ORBVERIFY_BINARY` | `pi` |
| `ORBITSCALE_ORBVERIFY_WORKSPACE_ROOT` | `/var/lib/orbitscale/orbverify/workspaces` |
| `ORBITSCALE_ORBVERIFY_AI_BASE_URL` | `https://api.openai.com/v1` |
| `ORBITSCALE_ORBVERIFY_MODEL` | `openai/gpt-4o-mini` |
| `ORBITSCALE_ORBVERIFY_AI_API_KEY` | empty; falls back to provider/chain keys |
| `ORBITSCALE_ORBVERIFY_THINKING_LEVEL` | `high` |
| `ORBITSCALE_ORBVERIFY_CONCURRENCY` | `4` (`0` = unlimited) |
| `ORBITSCALE_ORBVERIFY_TIMEOUT` | `0` (unlimited) |

Create tasks with `scope_id`, name, optional goal, frameworks, concurrency, timeout, and options.
Controls: stop/cancel, resume, retry, sync, delete. Routes: `/v1/frameworks/orbverify/*`. UI:
`/ui/ops/frameworks/orbverify`.
