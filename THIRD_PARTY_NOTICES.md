# Third-party notices

Orbitscale is licensed under the Apache License, Version 2.0 (see
[LICENSE](LICENSE)). It depends on or integrates with the separate third-party projects listed below. Each component remains subject to
its own license; nothing in the Orbitscale license changes those terms.

## Go modules

The Go modules declared in `go.mod` are distributed under the following
licenses. Version numbers match the pinned module graph at the time of writing.

| Module | Version | License | Project |
| --- | --- | --- | --- |
| github.com/elazarl/goproxy | v1.9.5 | BSD-3-Clause | https://github.com/elazarl/goproxy |
| github.com/google/jsonschema-go | v0.4.3 | MIT | https://github.com/google/jsonschema-go |
| github.com/google/uuid | v1.6.0 | BSD-3-Clause | https://github.com/google/uuid |
| github.com/gopacket/gopacket | v1.8.1 | BSD-3-Clause | https://github.com/gopacket/gopacket |
| github.com/hdm/jarm-go | v0.0.8 | MIT | https://github.com/hdm/jarm-go |
| github.com/jackc/pgpassfile | v1.0.0 | MIT | https://github.com/jackc/pgpassfile |
| github.com/jackc/pgservicefile | v0.0.0-20240606120523-5a60cdf6a761 | MIT | https://github.com/jackc/pgservicefile |
| github.com/jackc/pgx/v5 | v5.13.0 | MIT | https://github.com/jackc/pgx |
| github.com/jackc/puddle/v2 | v2.2.3 | MIT | https://github.com/jackc/puddle |
| github.com/kr/text | v0.2.0 | MIT | https://github.com/kr/text |
| github.com/modelcontextprotocol/go-sdk | v1.8.0 | Apache-2.0 (with MIT for pre-relicense contributions) | https://github.com/modelcontextprotocol/go-sdk |
| github.com/rogpeppe/go-internal | v1.16.0 | BSD-3-Clause | https://github.com/rogpeppe/go-internal |
| github.com/segmentio/asm | v1.1.3 | MIT | https://github.com/segmentio/asm |
| github.com/segmentio/encoding | v0.5.4 | MIT | https://github.com/segmentio/encoding |
| github.com/yosida95/uritemplate/v3 | v3.0.2 | BSD-3-Clause | https://github.com/yosida95/uritemplate |
| golang.org/x/crypto | v0.59.0 | BSD-3-Clause | https://pkg.go.dev/golang.org/x/crypto |
| golang.org/x/net | v0.63.0 | BSD-3-Clause | https://pkg.go.dev/golang.org/x/net |
| golang.org/x/oauth2 | v0.35.0 | BSD-3-Clause | https://pkg.go.dev/golang.org/x/oauth2 |
| golang.org/x/sync | v0.25.0 | BSD-3-Clause | https://pkg.go.dev/golang.org/x/sync |
| golang.org/x/sys | v0.50.0 | BSD-3-Clause | https://pkg.go.dev/golang.org/x/sys |
| golang.org/x/text | v0.44.0 | BSD-3-Clause | https://pkg.go.dev/golang.org/x/text |
| golang.org/x/time | v0.16.0 | BSD-3-Clause | https://pkg.go.dev/golang.org/x/time |
| gopkg.in/yaml.v3 | v3.0.1 | MIT and Apache-2.0 | https://github.com/go-yaml/yaml |

## Web console packages

The embedded React/Vite console in `web/` uses the packages below. The full
dependency tree (including transitive packages) is pinned in
`web/package-lock.json`; transitive packages remain under their respective
licenses (MIT, ISC, Apache-2.0, BSD-3-Clause, MPL-2.0, BlueOak-1.0.0 and
0BSD appear in the current tree).

| Package | Version | License | Project |
| --- | --- | --- | --- |
| @radix-ui/react-dialog | 1.3.1 | MIT | https://www.radix-ui.com |
| @radix-ui/react-slot | 1.5.0 | MIT | https://www.radix-ui.com |
| @radix-ui/react-tabs | 1.2.1 | MIT | https://www.radix-ui.com |
| @tanstack/react-query | 5.108.4 | MIT | https://tanstack.com/query |
| class-variance-authority | 0.7.1 | Apache-2.0 | https://cva.style |
| clsx | 2.1.1 | MIT | https://github.com/lukeed/clsx |
| cmdk | 1.1.1 | MIT | https://cmdk.paco.me |
| lucide-react | 1.81.0 | ISC | https://lucide.dev |
| react / react-dom | 19.3.1 | MIT | https://react.dev |
| react-markdown | 10.1.0 | MIT | https://github.com/remarkjs/react-markdown |
| react-router-dom | 7.18.7 | MIT | https://reactrouter.com |
| remark-gfm | 4.0.1 | MIT | https://github.com/remarkjs/remark-gfm |
| sonner | 2.0.8 | MIT | https://sonner.emilkowal.ski |
| tailwind-merge | 3.7.1 | MIT | https://github.com/dcastil/tailwind-merge |
| @tailwindcss/vite | 4.3.5 | MIT | https://tailwindcss.com |
| tailwindcss | 4.3.5 | MIT | https://tailwindcss.com |
| vite | 8.3.8 | MIT | https://vite.dev |
| typescript | 7.0.2 | Apache-2.0 | https://www.typescriptlang.org |
| @vitejs/plugin-react | 6.3.0 | MIT | https://github.com/vitejs/vite-plugin-react |
| @types/node | 26.6.11 | MIT | https://github.com/DefinitelyTyped/DefinitelyTyped |
| @types/react | 19.3.3 | MIT | https://github.com/DefinitelyTyped/DefinitelyTyped |
| @types/react-dom | 19.3.0 | MIT | https://github.com/DefinitelyTyped/DefinitelyTyped |

### Bundled fonts

Three Latin variable font subsets are committed under `web/src/assets/fonts/`
and embedded in the console build. They are licensed under the SIL Open Font
License, Version 1.1:

| Font file | Font | License | Project |
| --- | --- | --- | --- |
| `inter-latin-wght-normal.woff2` | Inter | OFL-1.1 | https://github.com/rsms/inter |
| `geist-latin-wght-normal.woff2` | Geist | OFL-1.1 | https://github.com/vercel/geist-font |
| `jetbrains-mono-latin-wght-normal.woff2` | JetBrains Mono | OFL-1.1 | https://github.com/JetBrains/JetBrainsMono |

License text: https://openfontlicense.org/open-font-license-official-text/

## External tools and services

PostgreSQL is a separate dependency licensed under the PostgreSQL License
(https://www.postgresql.org/about/licence/).

Nmap (https://nmap.org/book/man-legal.html) and Masscan
(https://github.com/robertdavidgraham/masscan) are separate tools. Orbitscale
parses their output and invokes Masscan when the optional discovery stage is
enabled; it does not redistribute them.

Docker, Temporal, and the external framework images referenced by deployment
examples are pulled separately by the operator and are governed by their own
licenses.

## Framework integrations

Orbitscale integrates with separate upstream security frameworks. Their source
code, container images, models, and services are **not** bundled or
redistributed in this repository; operators install or connect to them
separately, and each remains subject to its own license and terms:

- **ARTEX**: offensive agent framework (connected via its REST API)
- **Cairn**: fact-graph exploration framework, https://github.com/oritera/Cairn
- **DeepAudit**: code-audit platform, https://github.com/lintsinghua/DeepAudit
- **DeepSec**: Vercel AI vulnerability scanner CLI
- **Metis**: Arm AI security code-review CLI
- **PentAGI**: automation pentesting framework, https://github.com/vxcontrol/pentagi
- **Shannon**: Keygraph autonomous web/API pentester, https://github.com/KeygraphHQ/shannon
- **Strix**: autonomous multi-agent pentesting framework, https://github.com/usestrix/strix

Orbitscale's connector and bridge code (for example `cmd/strix-wrapper` and
top-level framework integration packages) is covered by Orbitscale's own license.
