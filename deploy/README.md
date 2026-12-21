# Deploying Keelson

Keelson ships as one Docker image ([docs/deployment.md](../docs/deployment.md) covers running it anywhere Docker runs).
This folder holds ready-made deployments for particular places: each sets up everything around the image (a machine,
its network, HTTPS, backups and updates) from a few questions, and gives you a tool on the machine to look after it.

| Where | What you get | |
|---|---|---|
| AWS | One EC2 instance with Docker, Keelson behind Caddy with a Let's Encrypt certificate, a data disk with daily snapshots, nightly updates, and `keelsonctl` to diagnose and update it | [aws/](aws/README.md) |

More places (other clouds, Kubernetes) will follow the same pattern: a script that asks everything first, then
creates it all, and a way to keep it current.
