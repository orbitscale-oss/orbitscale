# Cairn

Fact-graph exploration framework (https://github.com/oritera/Cairn, baseline `8e7e0ea`). Runs as a
separate server/dispatcher; see [deploy/cairn/README.md](../deploy/cairn/README.md).

| Variable | Default |
| --- | --- |
| `ORBITSCALE_CAIRN_URL` | empty (disabled) |
| `ORBITSCALE_CAIRN_TOKEN` | empty (optional gateway bearer) |
| `ORBITSCALE_CAIRN_SYNC_INTERVAL` | `30s` |
| `ORBITSCALE_CAIRN_TIMEOUT` | `30s` |
| `ORBITSCALE_CAIRN_DISPATCH_PROFILE` | `default` |

Cairn has no native auth; keep server/dispatcher private (dispatcher Docker socket is
root-equivalent). Tasks take scope, goal, bootstrap flag, and hints; controls cover stop/resume/
complete/reopen, reasoning/intent leases, rename, hints, export, sync, and delete. Routes:
`/v1/frameworks/cairn/*`; UI: `/ui/ops/frameworks/cairn`.
