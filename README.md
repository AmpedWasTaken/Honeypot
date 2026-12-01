# Honeypot

[![CI](https://github.com/AmpedWasTaken/Honeypot/actions/workflows/ci.yml/badge.svg)](https://github.com/AmpedWasTaken/Honeypot/actions/workflows/ci.yml)
![Go](https://img.shields.io/badge/Go-1.26%2B-00ADD8?logo=go&logoColor=white)
![Protocols](https://img.shields.io/badge/protocols-SSH%20%7C%20FTP-333333)

**A lightweight SSH and FTP deception sensor written in Go.**

Honeypot emulates a Linux environment, records interactions with decoy services, and produces structured security events for defensive monitoring and research. It does not expose a real shell, run submitted commands, or store uploaded payloads.

> **Deployment status:** Hardened development release. Use the isolated lab setup first. Public deployment requires passing CI, dependency review, network containment, and operational acceptance testing. Do not install on a production workload or a trusted network.

## Capabilities

| Component | Implementation |
| --- | --- |
| SSH sensor | Interactive shell and single-command simulation; configurable decoy authentication |
| FTP sensor | Read-only browsing and retrieval of synthetic files; passive transfers with peer validation |
| Virtual filesystem | Immutable, memory-backed Linux fixtures; no mapping of client paths to host files |
| Security telemetry | JSON Lines authentication, command, file-operation, session and security logs |
| Resource controls | Bounded accepted connections, tracked sessions, input lengths and session lifetimes |
| Containment | No host command execution, no real outbound requests from simulated commands, no active FTP or payload storage |
| Operations | Configuration validation, signal handling, startup error propagation, Docker and Compose |

## Architecture

```mermaid
flowchart LR
    Client[SSH / FTP client] --> SSH[SSH listener]
    Client --> FTP[FTP listener]
    SSH --> Shell[Simulated shell]
    FTP --> ReadOnly[Read-only FTP]
    Shell --> FS[Immutable virtual filesystem]
    ReadOnly --> FS
    SSH --> Session[Bounded session manager]
    FTP --> Session
    SSH --> Logs[JSONL event logs]
    FTP --> Logs
    Session --> Logs
    Logs --> Collector[External collector / SIEM]
```

All files served by the sensor are synthetic. The application session manager is not an operating-system sandbox. Use separate infrastructure and external resource and network controls.

## Quick start

Requirements: a supported Go release (1.26 or newer recommended), or Docker with Compose. The default configuration binds to loopback only.

```bash
git clone https://github.com/AmpedWasTaken/Honeypot.git
cd Honeypot
go mod download
go run . -check-config
go run .
```

In a second terminal:

```bash
ssh -p 2222 admin@127.0.0.1
# Decoy password: admin
# Try: pwd, whoami, ls /etc, cat /etc/hostname, exit

curl --ftp-pasv --user admin:admin ftp://127.0.0.1:2121/
```

Only use the supplied fictional credentials or other dedicated decoy accounts. Never reuse actual account passwords.

To build a standalone binary:

```bash
go build -trimpath -o honeypot .
./honeypot -config config.yaml
```

On Windows use `go build -trimpath -o honeypot.exe .` and `.\honeypot.exe -config config.yaml`.

## Container deployment

```bash
docker compose up --build -d
docker compose logs -f
docker compose down
```

Compose runs the service as a non-root user with a read-only container root, dropped capabilities, no-new-privileges, CPU/memory/PID limits, and a dedicated log volume. Published ports are bound to loopback by default. FTP clients should prefer EPSV when using NAT because PASV advertises the server-side local address.

The container is a defense-in-depth layer, not a complete isolation boundary. See [deployment guidance](docs/DEPLOYMENT.md) before changing any public bindings.

## Configuration

Run `./honeypot -check-config -config config.yaml` before restarting. Unknown YAML fields are rejected.

| Setting | Default | Description |
| --- | --- | --- |
| `server.ssh.host` / `port` | `127.0.0.1:2222` | SSH control endpoint |
| `server.ftp.host` / `port` | `127.0.0.1:2121` | FTP control endpoint |
| `server.ftp.passive_ports` | `30000–30100` | Inclusive passive data range |
| `server.ftp.max_connections` | `100` | Accepted FTP connection limit |
| `server.ssh.host_key_file` | `data/ssh_host_ed25519_key` | Dedicated persistent SSH host key |
| `server.ssh.max_auth_tries` | `3` | SSH authentication attempt limit |
| `server.ssh.password_auth` | `true` | Enable decoy password auth |
| `server.ssh.public_key_auth` | `false` in example | Optional decoy key acceptance for configured usernames, not real identity validation |
| `sandbox.max_sessions` | `50` | Shared tracked session cap and SSH connection cap |
| `sandbox.session_timeout` | `30m` | Connection lifetime and inactive-session cleanup |
| `filesystem.create_common_dirs` | `true` | Load built-in synthetic fixtures |
| `auth.users` | Example decoy accounts | Accepted simulated logins |

Log destinations are configured under `logging`. The current enhanced logger always emits JSONL event files. Legacy `logging.file`, `level`, `json_format`, `log_network_activity`, `filesystem.root_path`, `fake_users`, `fake_processes`, `server.ssh.banner`, `sandbox.memory_limit` and `disk_quota` are retained for config compatibility, not enforced controls. Apply OS/container limits and log quotas instead. SSH host identity is stored in `server.ssh.host_key_file` (default `data/ssh_host_ed25519_key`). A dedicated key is generated on first start and reused across restarts. The Compose identity volume persists it. Keep this key private, use a unique key per installation, and never reuse a real server key.

## Telemetry

The default event destinations are:

| File | Content |
| --- | --- |
| `logs/auth.log` | Decoy authentication attempts and outcomes |
| `logs/commands.log` | SSH commands and FTP control operations |
| `logs/files.log` | File operation attempts and transfer results |
| `logs/sessions.log` | Session lifecycle and summaries |
| `logs/security.log` | Security events from the shell simulation |

Representative synthetic event:

```json
{"timestamp":"2026-01-01T12:00:00Z","level":"info","message":"Authentication attempt","session_id":"ftp_example","client_ip":"192.0.2.10:54321","username":"admin","operation":"password","success":false}
```

```bash
tail -f logs/auth.log
jq -c 'select(.success == false)' logs/auth.log
jq -r '.command // empty' logs/commands.log
```

Forward JSONL files to your own collector, such as a SIEM or log forwarder. The repository does not include one. Authentication passwords are not deliberately retained in event fields; arbitrary command text may contain secrets or personal data. Treat event files as sensitive and untrusted input. Never publish raw session logs.

## Development

```bash
go test ./...
go test -race ./...
go vet ./...
go build ./...
go run . -check-config
```

CI runs module lock verification, build, tests, race detection, vet and dependency vulnerability checks. Integration tests connect only to local ephemeral listeners, pin the generated SSH host key, exercise authentication and verify that forwarding remains disabled. A failed or missing check is a release blocker, not evidence that the project is secure.

```text
main.go               CLI and process lifecycle
internal/config/      Strict YAML loading and validation
internal/server/      Listener orchestration and connection limits
internal/ssh/         SSH protocol and simulated shell
internal/ftp/         Read-only FTP protocol and passive data transfers
internal/filesystem/  In-memory synthetic filesystem
internal/sandbox/     Bounded session tracking and expiry
internal/logger/      Structured security event logging
docs/                 Deployment and operational guidance
```

## Limitations and roadmap

Current scope is low/medium-interaction deception, not a general-purpose sandbox or an intrusion-prevention product. FTP is plaintext, active mode is disabled, uploads and mutations are rejected, and command outputs are simulated. No claim is made that the sensor is indistinguishable from a real server.

Next release gates: dependency upgrades and vulnerability audit, log rotation/retention, protocol integration and load tests, metrics and health checks, and externally validated network containment.

## Security and responsible use

Deploy only on infrastructure you own or are authorized to monitor. Do not connect decoys to production networks or reuse production credentials. Review [SECURITY.md](SECURITY.md) for reporting and [deployment guidance](docs/DEPLOYMENT.md) for containment.

Maintained by [AmpedWasTaken](https://github.com/AmpedWasTaken). No software license has been selected in this repository; contact the maintainer for reuse permissions.
