# Keelson documentation

- [Deployment](deployment.md): run it on a laptop, a server, Docker or behind Cloudflare Access; backups; and the SQL data's memory, disk and how to stop it cleanly.
- [Networks](networks.md): scanning a platform through Netskope, Cloudflare WARP, a VPN or any proxy, and trusting a network that inspects TLS.
- [EKS](eks.md): letting Keelson read your EKS clusters from the inside, with an access entry and a read-only ClusterRole.
- [Single sign-on](sso.md): signing in through Okta, Microsoft Entra ID, Google or any other OpenID Connect provider.
- [Upgrading](upgrading.md): release lines, automatic updates, what happens on upgrade, and rolling back.
- [Token permissions](permissions.md): what each data source needs, and which checks it feeds. Generated from the code.
- [Checks](checks.md): every check, why it matters and how to fix it. Generated from the code.
- [SQL data](data.md): every table and column the SQL page and dashboards read, what a query sees, and the limits. Generated from the code.
- [PostgreSQL](postgres.md): keeping the SQL data in a PostgreSQL you run instead of Keelson's own SQLite file.
- [How it works](architecture.md): the scan pipeline, scoring, finding identity and history, and the code layout.

To contribute, start with [CONTRIBUTING.md](../CONTRIBUTING.md). Maintainers: [Releasing](releasing.md).
