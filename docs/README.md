# Keel Documentation

Welcome to the documentation for **Keel** (`v1.3.0`), an open-source, single-binary server control plane built around plain files on disk, reversible changes, and human-approved AI operations.

- Every site, Docker Compose stack, `systemd` unit, firewall rule, scheduled task, and setting lives as readable text under `--data` (`KEEL_DATA_DIR`).
- Every mutation validates input, snapshots the prior state, writes atomically, and records an audit entry so you can inspect diffs or roll back cleanly.
- Stopping or uninstalling Keel never stops your running Caddy, Nginx, Docker, or `systemd` workloads.

> 简体中文快速概览请参阅 [README_ZH.md](../README_ZH.md)。本目录文档为英文权威参考，命令、路径与参数均与 `v1.3.0` 源码一致。

## Start by Role

| Role | Recommended Reading Path |
| :--- | :--- |
| **New user** | [Getting Started](./GETTING_STARTED.md) → [Configuration Reference](./CONFIGURATION.md) → [Troubleshooting & FAQ](./TROUBLESHOOTING.md) |
| **Operator / Sysadmin** | [Configuration Reference](./CONFIGURATION.md) → [Day-2 Operations](./OPERATIONS.md) → [Security Model](./SECURITY.md) → [Troubleshooting & FAQ](./TROUBLESHOOTING.md) |
| **AI / MCP developer** | [MCP Server Guide](./MCP.md) → [HTTP / SSE / WebSocket API](./API.md) → [Security Model](./SECURITY.md) |
| **Security reviewer / Contributor** | [Security Model](./SECURITY.md) → [Architecture](./ARCHITECTURE.md) → [Contributing](../CONTRIBUTING.md) → [Changelog](../CHANGELOG.md) |

## All Guides & References (`docs/`)

### Start Here

| Document | Description |
| :--- | :--- |
| [Documentation Index (`README.md`)](./README.md) | Overview, role-based reading paths, and map of all Keel documentation. |
| [Getting Started (`GETTING_STARTED.md`)](./GETTING_STARTED.md) | Prerequisites, install methods, first-run walkthrough (`seed`, `doctor`, `serve`), and first site, app, and MCP agent setup. |
| [Configuration Reference (`CONFIGURATION.md`)](./CONFIGURATION.md) | Complete CLI subcommand and flag tables, environment variables, `--data` directory layout, driver detection, and reverse-proxy snippets. |

### Reference

| Document | Description |
| :--- | :--- |
| [Architecture (`ARCHITECTURE.md`)](./ARCHITECTURE.md) | Package layout, Config-as-Source storage model, atomic change pipeline, drift detection, secret isolation, and rollback mechanics. |
| [API Reference (`API.md`)](./API.md) | Complete REST, SSE, and WebSocket API specification with authentication rules, request/response schemas, and error codes. |
| [MCP Server Guide (`MCP.md`)](./MCP.md) | Dual-transport (`stdio` and `POST /mcp`) setup, 20 grouped tools, 13 static resources, 6 URI templates, 6 prompts, scopes, and Change Plans. |
| [Security Model (`SECURITY.md`)](./SECURITY.md) | Threat model, authentication, RBAC, `sessionOnly` boundaries, `secrets/` vault, SSRF/traversal guards, firewall safety, and `KEELENC2` encryption. |

### Operations

| Document | Description |
| :--- | :--- |
| [Day-2 Operations (`OPERATIONS.md`)](./OPERATIONS.md) | Production `systemd` and Docker Compose runbooks, upgrades and rollback, encrypted backups/restore, SSH drift, firewall Deadman recovery, alerts, Git sync, and uninstall. |
| [Troubleshooting & FAQ (`TROUBLESHOOTING.md`)](./TROUBLESHOOTING.md) | Diagnostic workflow starting from `keel doctor`, subsystem-by-subsystem fixes, and direct answers to common operational questions. |

## Repository Links

- [Project Overview (`README.md`)](../README.md) — Quick summary, architecture table, and CLI snapshot
- [中文说明 (`README_ZH.md`)](../README_ZH.md) — Chinese overview and quick-start commands
- [Changelog (`CHANGELOG.md`)](../CHANGELOG.md) — Version history and release notes (`v1.0.0` – `v1.3.0`)
- [Security Policy (`SECURITY.md`)](../SECURITY.md) — Supported versions and private vulnerability disclosure
- [Contributing Guide (`CONTRIBUTING.md`)](../CONTRIBUTING.md) — Engineering principles, local test workflow, and PR checklist
- [Apache-2.0 License (`LICENSE`)](../LICENSE) — Terms for using, modifying, and redistributing Keel
