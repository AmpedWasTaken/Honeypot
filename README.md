# Honeypot SSH/FTP Server

A sophisticated honeypot server written in Go that simulates a Linux system with SSH and FTP services. This honeypot is designed to capture and log malicious activities while providing a realistic Linux environment simulation.

## Features

- **SSH Server**: Full SSH server with PTY support and command simulation
- **FTP Server**: Complete FTP server with passive/active modes
- **Linux Simulation**: Fake filesystem with realistic Linux directory structure and files
- **Advanced Logging**: Comprehensive logging of all activities with JSON format
- **Sandboxing**: Session isolation and resource management
- **Security Monitoring**: Detailed tracking of authentication attempts and commands

## Quick Start

1. **Install Dependencies**:
   ```bash
   go mod tidy
   ```

2. **Configure the Server**:
   Edit `config.yaml` to customize server settings, ports, and logging options.

3. **Run the Honeypot**:
   ```bash
   go run main.go
   ```

4. **Access the Services**:
   - SSH: `ssh admin@localhost -p 2222` (password: admin)
   - FTP: `ftp localhost 2121` (username: admin, password: admin)
   
   **Valid Credentials:**
   - admin/admin
   - root/root
   - user/user
   - guest/guest

## Configuration

The server can be configured using the `config.yaml` file:

### Server Configuration
- **SSH Port**: Default 2222
- **FTP Port**: Default 2121
- **Banner**: Customizable server banner
- **Authentication**: Password and public key authentication

### Logging Configuration
- **Log Level**: info, warn, error, debug
- **Log Format**: JSON or text
- **File Output**: Configurable log file location
- **Activity Tracking**: Commands, file operations, network activity

### Sandbox Configuration
- **Session Limits**: Maximum concurrent sessions
- **Timeout**: Session timeout duration
- **Resource Limits**: Memory and disk quotas

## Security Features

### Authentication Logging
- All login attempts are logged with timestamps
- Failed authentication attempts are tracked
- Session metadata is captured

### Command Monitoring
- All executed commands are logged
- Command history is maintained per session
- File access patterns are tracked

### Network Activity
- Connection attempts are monitored
- Data transfer activities are logged
- Passive and active FTP modes are supported

## Fake Linux Environment

The honeypot provides a realistic Linux environment including:

- **System Files**: `/etc/passwd`, `/etc/shadow`, `/etc/hosts`
- **Process Information**: `/proc/version`, `/proc/cpuinfo`, `/proc/meminfo`
- **User Directories**: Home directories with `.bashrc` files
- **Log Files**: Realistic system logs in `/var/log/`

## Logging Output

All activities are logged in JSON format with the following fields:

```json
{
  "timestamp": "2024-01-01T12:00:00Z",
  "level": "info",
  "message": "Command executed",
  "session_id": "ssh_1234567890",
  "client_ip": "192.168.1.100",
  "username": "user",
  "command": "ls -la",
  "success": true,
  "metadata": {}
}
```

## Building and Deployment

### Build the Binary
```bash
go build -o honeypot main.go
```

### Run with Custom Config
```bash
./honeypot -config /path/to/config.yaml
```

### Docker Deployment
```dockerfile
FROM golang:1.21-alpine AS builder
WORKDIR /app
COPY . .
RUN go mod tidy && go build -o honeypot main.go

FROM alpine:latest
RUN apk --no-cache add ca-certificates
WORKDIR /root/
COPY --from=builder /app/honeypot .
COPY --from=builder /app/config.yaml .
EXPOSE 2222 2121
CMD ["./honeypot"]
```

## Monitoring and Analysis

The honeypot generates detailed logs that can be analyzed for:

- **Attack Patterns**: Common commands and file access patterns
- **Geographic Analysis**: Source IP analysis
- **Timeline Analysis**: Attack progression over time
- **Threat Intelligence**: IOCs and attack techniques

## Security Considerations

⚠️ **Important**: This honeypot is designed for research and monitoring purposes. 

- Never run on production systems
- Isolate the honeypot from your main network
- Monitor logs regularly for security insights
- Use proper network segmentation

## License

This project is for educational and research purposes. Use responsibly and in accordance with applicable laws and regulations.
