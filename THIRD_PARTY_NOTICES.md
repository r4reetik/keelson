# Third-party notices

Keelson's own code is MIT-licensed ([LICENSE](LICENSE)). The Docker image, the only way Keelson ships, also carries
software from other projects, each under its own license. This file lists it, and is in the image at
`/usr/share/licenses/keelson/`.

## Scanners

Keelson runs these as separate programs. Each is the project's own release binary, unchanged, pinned by version
and SHA-256 sum in the [Dockerfile](Dockerfile). The license each release ships is in the image at
`/usr/share/licenses/<scanner>/LICENSE`.

| Scanner | Project | License |
|---|---|---|
| Syft | https://github.com/anchore/syft | Apache-2.0 |
| Grype | https://github.com/anchore/grype | Apache-2.0 |
| Grant | https://github.com/anchore/grant | Apache-2.0 |
| Trivy | https://github.com/aquasecurity/trivy | Apache-2.0 |
| Amass | https://github.com/owasp-amass/amass | Apache-2.0 |
| zizmor | https://github.com/zizmorcore/zizmor | MIT |

Trivy's NOTICE:

```
Trivy
Copyright 2019-2020 Aqua Security Software Ltd.

This product includes software developed by Aqua Security (https://aquasec.com).
```

## Libraries

The server's packages are in the image with their license files, under `/app/node_modules`. The web app's are
compiled into it. Every package they bring with them, with its version and license, is in
[package-lock.json](package-lock.json).

| Package | Used by | License |
|---|---|---|
| `hono` | Server | MIT |
| `@hono/node-server` | Server | MIT |
| `react`, `react-dom` | Web app | MIT |
| `@cloudflare/kumo` | Web app; it brings Shiki (`shiki`, `@shikijs/langs`, `@shikijs/themes`, MIT) and Shiki's SQL grammar, which colour the SQL editor with Shiki's JavaScript engine (its Oniguruma engine, which Kumo can also load, is left out of the build) | MIT |
| `@phosphor-icons/react` | Web app | MIT |
| `echarts` | Web app | Apache-2.0 |
| `tailwindcss` | Web app (its generated styles) | MIT |

Apache ECharts' NOTICE:

```
Apache ECharts
Copyright 2017-2026 The Apache Software Foundation

This product includes software developed at
The Apache Software Foundation (https://www.apache.org/).
```

## Runtime and base image

- **Node.js**, the `node` binary from Node's official image: MIT, together with the licenses of what Node.js
  bundles. See https://github.com/nodejs/node/blob/main/LICENSE.
- **Alpine Linux**, the base image, with its `libstdc++` and `libatomic` packages: each package under its own
  license. See https://pkgs.alpinelinux.org/packages.

## Platform marks

The icons that say which platform something is on are the platforms' own marks, as published by
[Simple Icons](https://simpleicons.org/) (CC0-1.0). The names and marks belong to their owners. Keelson is an
independent project, not affiliated with or endorsed by any of them.
