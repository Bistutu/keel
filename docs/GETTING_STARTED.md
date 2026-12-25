# Getting Started

This guide takes you from a fresh Linux or macOS host to a running Keel control plane with your first reverse-proxied site, container app, and scoped AI agent connection.

> **中文提示**：Keel 默认只监听 `127.0.0.1:8090`，不附带弱默认密码。远程访问请优先使用 SSH 端口转发、Tailscale 或 WireGuard；完整参数见 [Configuration Reference](./CONFIGURATION.md)。

## Prerequisites

### Supported Platforms

Keel compiles as a static Go binary (`CGO_ENABLED=0`, zero third-party Go dependencies). Release binaries and `scripts/install.sh` support:

| OS | Architectures | Notes |
| :--- | :--- | :--- |
| Linux | `amd64`, `arm64`, `armv7` | Full support including native Linux PTY (`pty_linux.go`), `systemd`, and live `nft`/`ufw`/`iptables` drivers (when run with root privileges). |
| macOS | `amd64`, `arm64` | Suitable for local evaluation, `keel mcp` stdio, declarative config editing, and `dryrun` inspection. |

Building from source requires **Go 1.23+**. Running the optional web test suite requires **Node.js 22+** (no runtime npm packages are needed).

### Optional Host Drivers & Tools

Keel starts even if none of these tools are installed; absent tools are reported honestly by `keel doctor` and fall back to `dryrun` or CLI-unavailable notices rather than crashing.

| Subsystem | Optional Binaries | Fallback When Missing |
| :--- | :--- | :--- |
| Reverse proxy | `caddy` (checked first), `nginx` | `dryrun` (renders & stores configs without reloading) |
| Containers & Compose | `docker` (with `docker compose` plugin or standalone `docker-compose`) | Declarative `compose.yaml` editing only |
| Firewall | `nft`, `ufw`, `iptables` + `iptables-restore` (requires `euid == 0`) | `dryrun` (renders `firewall/rules.nft` without touching kernel tables) |
| Databases | `mysql` / `mariadb`, `mysqldump` / `mariadb-dump`, `psql`, `pg_dump`, `redis-cli`, `sqlite3` | Connection metadata saved; query/dump reports missing client binary |
| Config history | `git` | Content-addressed `revisions/` still work; local Git commits disabled |
| SSH & host security | `sshd` (`sshd -t`), `fail2ban-client` | Preview/diff still works; live validation/unban disabled |
| TLS & port inspection | `certbot` (optional; Keel has a built-in ACME v2 client), `lsof` | Built-in RFC 8555 ACME client and `/proc` parsing on Linux |

## Choose an Install Method

### Option 1: Installer Script (Recommended on Linux Servers)

`scripts/install.sh` downloads the matching release binary from GitHub Releases, verifies its SHA-256 checksum against `SHA256SUMS.txt` (refusing to continue if verification fails or checksum tools are missing), installs `/usr/local/bin/keel`, and configures `systemd` on Linux.

Preview actions first with `--dry-run`:

```bash
curl -fsSL https://raw.githubusercontent.com/Bistutu/keel/main/scripts/install.sh | sh -s -- --dry-run
```

Install with the default least-privilege **`safe`** profile (creates system user `keel`, runs with `ProtectSystem=strict`, `NoNewPrivileges=true`, and writes only to `/etc/keel`):

```bash
curl -fsSL https://raw.githubusercontent.com/Bistutu/keel/main/scripts/install.sh | sudo sh -s -- --service systemd --profile safe
```

If you need Keel to apply live firewall rules (`nft`/`ufw`/`iptables`), reload system Caddy/Nginx, or write `systemd` units directly, install with the **`operator`** profile instead (see [Day-2 Operations](./OPERATIONS.md#systemd-service-profiles) for the exact capability differences):

```bash
curl -fsSL https://raw.githubusercontent.com/Bistutu/keel/main/scripts/install.sh | sudo sh -s -- --service systemd --profile operator
```

To pin a version, customize listen address, install non-root (`--service none`), or install from a local binary:

```bash
sudo sh scripts/install.sh --version v1.3.0 --data-dir /etc/keel --addr 127.0.0.1:8090
sh scripts/install.sh --service none --install-dir "$HOME/.local/bin" --data-dir "$HOME/.keel"
sudo sh scripts/install.sh --from-file ./keel-linux-amd64 --service systemd --profile safe
```

### Option 2: Prebuilt Release Binary

Download the binary (or `.tar.gz` archive) and `SHA256SUMS.txt` from [GitHub Releases](https://github.com/Bistutu/keel/releases):

```bash
VER="v1.3.0"
ARCH="linux-amd64"   # or linux-arm64, linux-armv7, darwin-amd64, darwin-arm64
BASE="https://github.com/Bistutu/keel/releases/download/${VER}"

curl -fsSL "${BASE}/keel-${ARCH}" -o "keel-${ARCH}"
curl -fsSL "${BASE}/SHA256SUMS.txt" -o SHA256SUMS.txt
grep "keel-${ARCH}$" SHA256SUMS.txt | sha256sum -c -

sudo install -m 0755 "keel-${ARCH}" /usr/local/bin/keel
keel version --verbose
```

### Option 3: Docker Compose & GHCR Multi-Arch Images

Keel publishes multi-arch images (`linux/amd64`, `linux/arm64`, `linux/arm/v7`) to `ghcr.io/bistutu/keel` for both `runtime-alpine` (default, UID `10001`) and non-root scratch `runtime-minimal` (`:1.3.0-minimal`, `:minimal`, UID `10001`). Both targets use `ENTRYPOINT ["/usr/local/bin/keel"]` + `CMD ["serve"]` so `KEEL_DATA_DIR` / `KEEL_BIND_ADDR` env vars and CLI subcommands (`docker run ... doctor|version|reset-password`) work directly.

Using the reference hardened `docker-compose.yml` (`read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, host port bound to `127.0.0.1:8090`, log rotation):

```bash
git clone https://github.com/Bistutu/keel.git
cd keel

# Review ports, environment, and optional Docker socket proxy settings before starting
docker compose up -d
# Optional: enable the built-in filtered Docker socket proxy profile
docker compose --profile docker-proxy up -d
docker compose ps
```

Inside the container, Keel binds `0.0.0.0:8090` so Docker port publishing works, while the host side stays restricted to `127.0.0.1:8090`. To manage host Docker containers safely, prefer the built-in `docker-proxy` profile (`DOCKER_HOST=tcp://docker-proxy:2375` on an internal network) rather than mounting `/var/run/docker.sock` directly. See [Configuration Reference](./CONFIGURATION.md#environment-variables) and [Day-2 Operations](./OPERATIONS.md#running-under-docker-compose).

### Option 4: Build from Source

```bash
git clone https://github.com/Bistutu/keel.git
cd keel
make build
./dist/keel version --verbose
```

Or install directly via the Go toolchain:

```bash
go install github.com/Bistutu/keel/cmd/keel@latest
```

## First 10 Minutes Walkthrough

The examples below use `./dist/keel` and `./data`. If you installed via `install.sh`, replace them with `keel` and `/etc/keel` (and run as the appropriate user or with `sudo`).

### 1. (Optional) Populate Demo Data

Use `seed` on a disposable test directory to explore sites, a Compose stack, a `systemd` service spec, simulated SSH drift, and a pending AI Change Plan without touching live host services:

```bash
./dist/keel seed --data ./data
```

> Do **not** run `keel seed` on a production `--data` directory; it creates sample configs (`blog.example.com`, `docs.example.com`, `uptime-kuma`, `keel-worker`) and intentionally introduces a drift entry on `sites/docs.json`.

### 2. Inspect Drivers, Permissions, and Port Availability

```bash
./dist/keel doctor --data ./data --addr 127.0.0.1:8090
```

`keel doctor` verifies:
- Binary version, Go runtime, and detected init system (`systemd`, `openrc`, or `launchd`).
- `--data` writability, `auth/` permissions (recommends `0700`), and whether an admin account exists yet.
- Active `proxy_engine` (`caddy` / `nginx` and `dryrun` vs live driver), `firewall_driver`, `docker` reachability, and `git_sync` status.
- System CA certificate pool (`tls_roots`) and local certificate directories.
- Availability of `git`, `caddy`, `nginx`, `nft`, `ufw`, `iptables`, `systemctl`, `certbot`, and `lsof`.
- Whether the target listen address is loopback and currently free.

Use `--json` if you want machine-readable output for provisioning scripts. Any `[ERROR]` check exits with code `1`.

### 3. Start the Server

```bash
./dist/keel serve --data ./data --addr 127.0.0.1:8090
```

On startup Keel prints:
- The HTTP listen URL (`http://127.0.0.1:8090`).
- The resolved absolute `--data` directory.
- The MCP HTTP endpoint (`http://127.0.0.1:8090/mcp`, requiring a Bearer token).

If you access a remote server over SSH, forward the loopback port from your workstation:

```bash
ssh -L 8090:127.0.0.1:8090 user@your-server
```

Then open `http://127.0.0.1:8090` in your browser.

### 4. Bootstrap the Administrator Account

Keel ships with **no default password**. On first visit to the setup screen, create your admin username and a password between **8 and 128 characters** (hashed with PBKDF2-HMAC-SHA256, 210,000 iterations).

- **Loopback bind (`127.0.0.1:8090`)**: Setup works directly without a setup token.
- **Non-loopback bind (e.g., `0.0.0.0:8090` or Docker)**: Setup requires `KEEL_SETUP_TOKEN`. If you did not set `KEEL_SETUP_TOKEN` (or `--setup-token`), Keel generates a random one-time token at startup and prints it to `stderr`:

```text
[keel] non-loopback bind detected on uninitialized node; one-time setup token: <hex-token>
```

Check `docker compose logs keel` or `journalctl -u keel` to retrieve it, then enter it on the setup screen.

### 5. Orient Yourself in the Control Panel

Keel organizes all 17 views into four navigation groups (press `⌘K` / `Ctrl+K` to jump anywhere):

- **Monitor** (`g o` Overview, `g p` Processes, Topology, `g l` Logs): Live CPU/memory/disk/network metrics, active attention items (drift, pending plans, non-loopback bind), routing graph, and delta SSE log streams.
- **Deploy** (`g s` Websites, `g c` Containers, `g a` App Store, Databases, Services): Reverse-proxy sites, SSL/ACME certificates, Compose stacks, Docker Explorer, 24 offline app templates, database connections/dumps, and `systemd` units.
- **System** (`g f` Files, `g t` Terminal, `g w` Firewall, SSH & Security, `g b` Tasks & Backups): Jailed file manager with `.keel-trash`, allow-list console (plus optional `--allow-shell` PTY terminal), firewall rules with Deadman timer, `sshd_config`/Fail2ban/host toolbox, cron tasks, encrypted backups, and revisions.
- **Control** (`g i` Changes, Alerts, Settings): Pending AI Change Plans and SHA-256 drift review, alert rules and channels, audit log, users/RBAC, active sessions, TOTP 2FA, API tokens, and global settings.

## First Real Tasks

### Task 1: Create a Reverse-Proxy Site with HTTPS / ACME

1. Open **Websites** (`#/sites`).
2. Create a site specifying:
   - **Name**: lowercase identifier (e.g. `app`)
   - **Domains**: one or more domains (e.g. `app.example.com`)
   - **Upstream** (or multiple upstreams for load balancing) such as `http://127.0.0.1:3000`, or a **Static root** directory
   - Optional parity rules: redirects, IP allow/deny lists, HTTP Basic Auth, gzip compression, rate limits, WebSocket passthrough, and custom headers
3. Inspect the generated diff (`reverse-proxy/Caddyfile` or `reverse-proxy/nginx/<name>.conf`) before saving. Keel runs `caddy validate` or `nginx -t` and automatically rolls back if reload fails.
4. For HTTPS certificates:
   - With **Caddy**, `auto_https: true` handles TLS automatically through Caddy once DNS points to your host.
   - With Keel's built-in **ACME / Let's Encrypt v2** tab (`#/acme`), issue certificates via **HTTP-01** (`/.well-known/acme-challenge/{token}` served natively by Keel; ensure port 80 forwards that path to Keel when not handled by Caddy) or **DNS-01** (manual TXT record or Cloudflare API token stored in `secrets/acme_cloudflare_token.secret`). Keel defaults to **Let's Encrypt staging** (`DefaultStagingMode: true`) so initial tests do not burn production rate limits — set `staging: false` (or select production) once DNS and challenge routing pass.

### Task 2: Deploy an App from the 24-App Store or Compose

1. Open **App Store** (`#/apps`). Keel embeds **24 offline bilingual Compose templates** (`nginx`, `caddy`, `traefik`, `wordpress`, `postgresql`, `redis`, `mariadb`, `mysql`, `mongodb`, `phpmyadmin`, `adminer`, `rabbitmq`, `uptime-kuma`, `prometheus`, `grafana`, `gitea`, `minio`, `nextcloud`, `alist`, `syncthing`, `vaultwarden`, `n8n`, `memos`, `portainer`).
2. Filter by category or search, fill in the prompted values (stack name, port, passwords), and review the rendered `compose.yaml`. Secrets are isolated in `stacks/<name>/.env` (`0600`).
3. Alternatively, open **Containers** (`#/containers`) to create a custom Compose stack or convert an existing `docker run ...` command into Compose YAML using the built-in pure-Go converter (Keel never executes the pasted `docker run` string).
4. Once saved, manage `Up`, `Restart`, and `Down` from the stack row, and inspect containers, images, networks, and volumes from the same screen.

### Task 3: Connect Your First AI Agent via MCP (`propose_only`)

Start with **`propose_only`**: the agent can inspect host state, logs, sites, databases (read-only), security status (read-only), and submit validated Change Plans, but it **cannot** read plaintext `.env` secrets or mutate your host directly.

For local **stdio** clients (Claude Code, Cursor, Codex, Antigravity), add:

```json
{
  "mcpServers": {
    "keel": {
      "command": "/usr/local/bin/keel",
      "args": ["mcp", "--data", "/etc/keel", "--scope", "propose_only"]
    }
  }
}
```

For remote **HTTP** access (`POST /mcp`), first create a scoped token:

```bash
keel token create --data /etc/keel --name my-agent --scope propose_only --ttl 720h
```

Store the printed `keel_...` secret in `KEEL_MCP_TOKEN` and point your MCP client at `http://127.0.0.1:8090/mcp` (or your TLS reverse proxy) with `Authorization: Bearer ${KEEL_MCP_TOKEN}`. Whenever the agent calls `keel_propose_change`, review the diff in **Changes** (`#/plans`) or approve via CLI:

```bash
keel plan list --data /etc/keel
keel plan show --data /etc/keel <plan-id>
keel plan approve --data /etc/keel <plan-id>
```

See [MCP Server Guide](./MCP.md) for all 20 tools, 6 resources, 4 URI templates, and 6 prompts.

## Next Steps

- Review every CLI flag, environment variable, directory path, and reverse-proxy config in [Configuration Reference](./CONFIGURATION.md).
- Set up production `systemd`, backups, alerts, and upgrade procedures with [Day-2 Operations](./OPERATIONS.md).
- Understand Keel's security boundaries and `sessionOnly` routes in [Security Model](./SECURITY.md).
- Bookmark [Troubleshooting & FAQ](./TROUBLESHOOTING.md) for diagnostics and recovery steps.
