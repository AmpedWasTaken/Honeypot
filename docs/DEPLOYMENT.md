# Deployment and operations

## Safe baseline

Use a disposable VM or a dedicated segmented host. Start with the loopback configuration. Do not run as root, mount the Docker socket, attach host directories containing secrets, or put the sensor on a production network.

Before exposing a listener, require:
- A firewall permitting only the selected inbound decoy ports and the configured FTP passive range.
- Default-deny outbound network policy (including cloud metadata, internal networks and the Internet). Verify enforcement from inside the deployment.
- Explicit CPU, memory, process and disk/log limits. The legacy YAML memory and disk settings are not enforced.
- A dedicated non-root service account, private log storage and a retention schedule.
- Passing build, unit/race/integration tests and dependency vulnerability review.
- A documented incident procedure, operator and rollback plan.

Compose publishes only loopback ports. Public exposure is an operator decision and requires network validation. Container isolation is not a substitute for VM/network segregation. Use EPSV for FTP behind NAT. FTP sends credentials in plaintext; only use fictional decoy credentials.

## Data handling

Events may contain IP addresses, usernames, commands and other untrusted data. Do not use real credentials in the sensor. Access should be restricted to authorized analysts; encrypt log storage where appropriate, set a retention period and delete expired events. Configure log rotation and a disk quota outside the process. Rotation requires reopening the event files by restarting the service or using an appropriate collector/rotation strategy. Monitor storage usage, write errors and process exits.

Do not upload raw logs to Git or a public issue. Historical Git commits may still contain previously tracked artifacts; removing them from the current tree is not history erasure.

## Acceptance checks

1. Validate config and verify both control ports bind. Occupy one configured port in a lab and verify startup fails instead of reporting readiness.
2. Connect with dedicated decoy credentials. Check JSONL authentication and session events and confirm failed authentication is logged.
3. Exercise FTP browsing using EPSV; verify upload and mutation attempts are rejected. Verify active mode is rejected.
4. Verify client paths only access synthetic fixtures, including when using platform-specific path forms.
5. Exercise connection limits, session expiration, abrupt disconnects and shutdown under load.
6. Confirm firewall denies outbound traffic and access to private services.
7. Confirm logs are readable only by the operator and that retention/disk limits work.

Do not label the deployment production-ready until these checks and CI pass. Re-run after dependency, protocol or deployment changes.
