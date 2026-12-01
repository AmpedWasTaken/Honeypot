# Security policy

This project intentionally listens for untrusted traffic. Its security boundary is containment: protocol handlers must never execute client input as host commands, access host files via client paths, or establish outbound connections on behalf of clients.

## Reporting vulnerabilities

Use the repository's **Security > Report a vulnerability** option if private vulnerability reporting is enabled. Otherwise contact the maintainer privately through the GitHub profile and request a private reporting channel. Do not post exploit details, raw logs, credentials or sensitive information in public issues.

Include the affected commit, expected and observed behavior, impact, and a minimal reproduction in a local authorized environment. Avoid testing systems without permission. The maintainer has not committed to an SLA.

## Deployment

Only deploy on isolated authorized infrastructure. Review the [deployment checklist](docs/DEPLOYMENT.md). No guarantee of production security or ongoing support is implied.
