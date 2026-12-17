# Changelog

## Unreleased — Automatic recovery

- Use a two-minute incident threshold and 30-minute per-device cooldown for new installations.
- Require live GDMS online confirmation for reboot. Separate confirmed offline alerts from uncertain status and retry failed SMTP delivery while the extension is down.

- Enroll trusted site addresses and optional Grandstream MACs with the recovery wizard.
- Check active calls, live device identity, cooldowns and firewall scope before acting.
- Reserve attempts durably and escalate ambiguous results. Existing installs must enroll targets.


## 1.0.0-rc.1 — Public preview

- Replace deployment-specific details with generic examples.
- Default to monitoring when the remediation setting is omitted.
- Prefer reachable PJSIP contacts when recording an address.
- Track accepted outage alerts for recovery notifications.

- Generalized SIP monitoring, incident storage, firewall diagnostics and remediation simulation.
- Reconstructed successful GDMS GET authentication, scoped POST inventory and per-device SIP account mapping.
- Independent interactive GDMS and Resend setup with secure credential storage.
- Safe defaults, example configuration, operational documentation and local regression tests.

The packaged version is not a byte-for-byte export of the deployed server.
