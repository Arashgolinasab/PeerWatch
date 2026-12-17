# Security policy

Keep live configuration, API credentials, logs, device exports, SQLite databases, phone identifiers and production IPs outside version control. Use least-privilege GDMS API access and a restricted Resend sending key. The installer uses root-only configuration and state directories; verify ownership and permissions after upgrades. TLS verification remains enabled. Do not enable automatic unblocking or reboot without separate security and operational approval.

Report vulnerabilities privately to the repository maintainer (GitHub private vulnerability reporting, if enabled). Do not post credentials, live request URLs or operational logs in public issues. Rotate affected keys if exposed.

This code has not undergone an independent security audit.
