# Operations

## Files

- `/opt/peerwatch`: installed source
- `/etc/peerwatch/config.json`: runtime settings, mode 0600
- `/etc/peerwatch/gdms.json`: optional GDMS credentials, mode 0600
- `/var/lib/peerwatch/peerwatch.db`: local operational state
- `/var/log/peerwatch.log`: application logs; configure host log rotation

## Rollout

Start with read-only monitoring. Review which peers are present, exclude trunks or unqualified endpoints when appropriate, and check alerts for an intentional lab outage and recovery. Peers initially seen offline are recorded but do not open a new incident until observed online and subsequently down. This is an intentional adoption policy; investigate pre-existing outages manually. Incomplete PJSIP CLI output is skipped. Coverage of unusual Asterisk output and firewall variants needs staging validation.

To simulate remediation, set `remediate=true`, `remediate_dry_run=true`, `remediate_reboot=false`, then restart **PeerWatch only**. An inventory row may require explicit `auto_remediate` opt-in for individual actions. Never enable live changes without a reviewed security policy, maintenance window and per-device validation. `/etc/peerwatch/PAUSE` pauses remediation (monitoring continues). Shared MAC devices require special care because a reboot can affect multiple extensions. The code retains experimental live remediation paths; they are not validated for this release.

## Diagnostics

```bash
sudo asterisk -rx 'pjsip show contacts'
sudo journalctl -u peerwatch --since '1 hour ago'
sudo python3 /opt/peerwatch/gdms_sync.py --api --dry-run
```

## Upgrade and rollback

Stop PeerWatch; back up `/opt/peerwatch`, `/etc/peerwatch`, the unit file and SQLite database with restricted permissions. Install the new version and verify logs after starting. If needed, stop the service, restore the matching source/config/database backup, run `sudo systemctl daemon-reload`, and start PeerWatch. Backups contain secrets and operational data; never commit them. The installer does not provide automated rollback. Logs and database retention are operator responsibilities.

## Known limitations

Asterisk parsing relies on CLI output, not AMI event streaming. Inventory is a cache and does not automatically delete stale mappings. Notification retry is limited to the remediation escalation path; there is no durable mail outbox. SMTP acceptance is not delivery confirmation. The monitor runs as root for local diagnostics. Run only on a trusted host and review root-executed source before installation.
