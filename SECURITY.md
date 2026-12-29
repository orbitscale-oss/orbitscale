# Security Policy

## Supported Versions

Security fixes are applied to the latest `main` branch and latest published release images.

| Version | Supported |
| --- | --- |
| `main` / latest release | Yes |
| Older releases | No |

## Reporting a Vulnerability

Do **not** open a public GitHub issue for security vulnerabilities.

Please report vulnerabilities privately using [GitHub Security Advisories](https://github.com/orbitscale-oss/orbitscale/security/advisories/new) on this repository. Include:

- A clear description of the vulnerability and affected component/file
- Reproduction steps or a minimal proof of concept
- Expected impact and any suggested remediation

We aim to acknowledge reports within 72 hours and coordinate a fix before public disclosure.

## Scope Notes

- Orbitscale includes authorized reconnaissance and active validation components (such as TLS/SSH target probing in `internal/scan` and `internal/orchestrator/live.go`) that intentionally connect to arbitrary target endpoints without certificate or host-key trust stores.
- Optional offensive/code-audit framework bridges (`deploy/`) execute third-party tools and may require Docker socket access; see [deploy/README.md](deploy/README.md) for deployment isolation requirements.
