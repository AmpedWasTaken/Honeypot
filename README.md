<div align="center">

<img src="docs/assets/header.svg" alt="Honeypot — SSH and FTP deception sensor" width="100%" />

<br />

[![CI](https://github.com/AmpedWasTaken/Honeypot/actions/workflows/ci.yml/badge.svg)](https://github.com/AmpedWasTaken/Honeypot/actions/workflows/ci.yml)
![Go](https://img.shields.io/badge/Go-1.26%2B-00ADD8?style=flat&logo=go&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-supported-2496ED?style=flat&logo=docker&logoColor=white)
![Protocols](https://img.shields.io/badge/SSH_%2F_FTP-deception-e9b65b?style=flat)

A lightweight deception sensor for observing SSH and FTP activity in an isolated Linux-like environment.

[Quick start](#quick-start) · [Architecture](#architecture) · [Configuration](#configuration) · [Telemetry](#telemetry) · [Deployment](docs/DEPLOYMENT.md)

</div>

## Overview

Honeypot is a Go-based SSH and FTP honeypot for defensive security monitoring and research. It exposes simulated services, records interactions as structured events, and serves an in-memory filesystem containing synthetic Linux fixtures.

There is no real shell behind the service. Submitted commands are simulated, file uploads are rejected, and client-controlled paths are never mapped to the host filesystem.

> [!IMPORTANT]
> This is a hardened development release, not a verified production appliance. Start in an isolated lab. Public deployment requires passing CI, dependency review, network containment, and operational acceptance testing.

## Features

| | |
| :--- | :--- |
| **SSH** | Interactive shell simulation, individual commands, decoy authentication and persistent SSH host identity. |
| **FTP** | Read-only file browsing and retrieval, with peer-validated passive transfers. |
| **Virtual filesystem** | Immutable Linux fixtures held in memory, separate from the host filesystem. |
| **Telemetry** | JSONL authentication, command, file, session and security events. |
| **Resource limits** | Bounded connections, session lifetimes, command input and session history. |
| **Containment** | No host command execution, live outbound requests from simulated commands, active FTP or payload storage. |
| **Deployment** | Strict YAML configuration, graceful shutdown, Docker and Compose support. |

## Quick start

Requires Go 1.26 or newer, or Docker with Compose. The supplied configuration binds to loopback by default.

### Go

```bash
git clone https://github.com/AmpedWasTaken/Honeypot.git
cd Honeypot

go mod download
go run . -check-config
go run .
```

Connect from a second terminal using the sample decoy account:

```bash
ssh -p 2222 admin@127.0.0.1
# Password: admin
# Try: pwd, whoami, ls /etc, cat /etc/hostname, exit

curl --ftp-pasv --user admin:admin ftp://127.0.0.1:2121/
```

Build a standalone binary:

```bash
go build -trimpath -o honeypot .
./honeypot -config config.yaml
```

On Windows, build with `go build -trimpath -o honeypot.exe .` and run `.\honeypot.exe -config config.yaml`.

### Docker

```bash
docker compose up --build -d
docker compose logs -f
docker compose down
```

The Compose configuration runs as a non-root user with a read-only container root, dropped capabilities, no-new-privileges, CPU/memory/PID limits, and dedicated event and identity volumes.

Ports are published on loopback only. Prefer EPSV for FTP behind NAT, since PASV advertises the server-side local address.

| Service | Default endpoint |
| :--- | :--- |
| SSH | `127.0.0.1:2222` |
| FTP | `127.0.0.1:2121` |
| FTP passive data | `127.0.0.1:30000–30100` |

Read the [deployment guide](docs/DEPLOYMENT.md) before changing any public bindings. Containers provide defense in depth, not a complete isolation boundary.

## Architecture

```mermaid
flowchart LR
    Client["SSH / FTP client"] --> SSH["SSH listener"]
    Client --> FTP["FTP listener"]
    SSH --> Shell["Simulated shell"]
    FTP --> ReadOnly["Read-only FTP"]
    Shell --> FS["Immutable virtual filesystem"]
    ReadOnly --> FS
    SSH --> Session["Bounded session manager"]
    FTP --> Session
    SSH --> Logs["JSONL event logs"]
    FTP --> Logs
    Session --> Logs
    Logs --> Collector["External collector / SIEM"]
```

All served files are synthetic. Session management is an application-level control, not an operating-system sandbox. Use separate infrastructure and external resource and network controls.

## Configuration

Settings are defined in [`config.yaml`](config.yaml). Unknown YAML fields are rejected. Validate the configuration before restarting:

```bash
go run . -check-config -config config.yaml
```

| Setting | Default | Description |
| :--- | :--- | :--- |
| `server.ssh.host` / `port` | `127.0.0.1:2222` | SSH control endpoint |
| `server.ssh.host_key_file` | `data/ssh_host_ed25519_key` | Dedicated persistent SSH host key |
| `server.ssh.max_auth_tries` | `3` | SSH authentication attempt limit |
| `server.ssh.password_auth` | `true` | Enable decoy password authentication |
| `server.ssh.public_key_auth` | `false` in example | Optional decoy key acceptance, not real identity validation |
| `server.ftp.host` / `port` | `127.0.0.1:2121` | FTP control endpoint |
| `server.ftp.passive_ports` | `30000–30100` | Inclusive passive data range |
| `server.ftp.max_connections` | `100` | Accepted FTP connection limit |
| `sandbox.max_sessions` | `50` | Shared tracked session cap and SSH connection cap |
| `sandbox.session_timeout` | `30m` | Connection lifetime and inactive-session cleanup |
| `filesystem.create_common_dirs` | `true` | Load built-in synthetic fixtures |
| `auth.users` | Example decoy accounts | Accepted simulated logins |

A dedicated SSH host key is generated on first start and reused across restarts. Keep it private and unique to each installation. Never reuse a production key or real account credentials.

<details>
<summary>Legacy configuration fields</summary>

The enhanced logger emits JSONL event files. The following settings remain accepted for compatibility but do not enforce controls: `logging.file`, `logging.level`, `logging.json_format`, `logging.log_network_activity`, `filesystem.root_path`, `filesystem.fake_users`, `filesystem.fake_processes`, `server.ssh.banner`, `sandbox.memory_limit` and `sandbox.disk_quota`.

Use OS or container resource limits and log quotas instead.

</details>

## Telemetry

Events are written locally as JSON Lines, suitable for ingestion into an external log collector or SIEM.

| Event file | Content |
| :--- | :--- |
| `logs/auth.log` | Decoy authentication attempts and outcomes |
| `logs/commands.log` | SSH commands and FTP control operations |
| `logs/files.log` | File operation attempts and transfer results |
| `logs/sessions.log` | Session lifecycle and summaries |
| `logs/security.log` | Security events from the shell simulation |

Example synthetic event:

```json
{
  "timestamp": "2026-01-01T12:00:00Z",
  "level": "info",
  "message": "Authentication attempt",
  "session_id": "ftp_example",
  "client_ip": "192.0.2.10:54321",
  "username": "admin",
  "operation": "password",
  "success": false
}
```

Inspect events from the host when running the binary directly:

```bash
tail -f logs/auth.log
jq -c 'select(.success == false)' logs/auth.log
jq -r '.command // empty' logs/commands.log
```

A log collector is not bundled. Authentication passwords are not deliberately retained in event fields, but arbitrary command text may contain secrets or personal data. Treat logs as sensitive, untrusted input and never publish raw sessions.

## Development

```bash
go test ./...
go test -race ./...
go vet ./...
go build ./...
go run . -check-config
```

CI runs build, tests, race detection, vet and dependency vulnerability checks. A failed or missing check blocks a release; passing checks alone do not prove security.

<details>
<summary>Repository structure</summary>

```text
main.go               CLI and process lifecycle
internal/
  config/             Strict YAML loading and validation
  server/             Listener orchestration and connection limits
  ssh/                SSH protocol and simulated shell
  ftp/                Read-only FTP protocol and passive transfers
  filesystem/         In-memory synthetic filesystem
  sandbox/            Bounded session tracking and expiry
  logger/             Structured security events
docs/                 Deployment and operational guidance
```

</details>

## Limitations and roadmap

This is a low/medium-interaction honeypot, not an intrusion-prevention product or general-purpose sandbox. FTP is plaintext, active mode is disabled, uploads and mutations are rejected, and shell output is simulated. The sensor is not claimed to be indistinguishable from a real server.

Next release gates: dependency upgrades and vulnerability audit, log rotation/retention, protocol integration and load tests, metrics and health checks, and externally validated network containment.

## Security

Deploy only on infrastructure you own or are authorized to monitor. Keep the decoy separate from production networks and use dedicated fictional credentials.

- [Deployment and containment](docs/DEPLOYMENT.md)
- [Responsible disclosure](SECURITY.md)

No software license has been selected; contact the maintainer for reuse permissions.

---

<div align="center">
  <sub>Maintained by <a href="https://github.com/AmpedWasTaken">AmpedWasTaken</a></sub>
</div>
