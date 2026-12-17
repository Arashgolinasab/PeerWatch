# Operations

## Files

- `/opt/peerwatch`: installed source
- `/etc/peerwatch/config.json`: runtime settings, mode 0600
- `/etc/peerwatch/gdms.json`: optional GDMS credentials, mode 0600
- `/var/lib/peerwatch/peerwatch.db`: local operational state
- `/var/log/peerwatch.log`: application logs; configure host log rotation

## Rollout

Start with read-only monitoring. Review which peers are present, exclude trunks or unqualified endpoints when appropriate, and check alerts for an intentional lab outage and recovery. Peers initially seen offline are recorded but do not open a new incident until observed online and subsequently down. This is an intentional adoption policy; investigate pre-existing outages manually. Incomplete PJSIP CLI output is skipped. Coverage of unusual Asterisk output and firewall variants needs staging validation.

## Upgrade and enroll the entire inventory

Run `sudo bash install.sh --upgrade-all N` from a verified release directory, replacing N with the expected number of inventory lines. This stops PeerWatch during review. Check every displayed address against your trusted fixed site IPs and verify device ownership before entering `ENABLE`. Cancel if anything differs. The upgrade preserves credentials, sets a 120 second grace period and a 30 minute device cooldown, and activates live recovery. It backs up the database, code and configuration under /root. On installation failure it restores code and configuration and restarts the service. It does not reverse external actions or roll back the database.

Shared adapters require explicit approval on every line, the same site address, matching live account membership and no visible active calls on any line. One failed line can trigger a reboot of the entire adapter, briefly interrupting all lines. The cooldown applies to the physical MAC. Group approval is granted only to existing shared mappings. New accounts require another review.

## Automatic recovery

Run one monitor per database. Stop the service and run `sudo python3 /opt/peerwatch/setup.py recovery` for each extension. The wizard writes root-only configuration. The legacy inventory flag does not authorize recovery. The authoritative setting is `recovery_targets`. Example using documentation-only addresses:

```json
{"recovery_targets":{"1001":{"ip":"192.0.2.10","mac":"02:00:00:00:00:01"}}}
```

On upgrade, set `grace_seconds` to 120 and `reboot_cooldown_minutes` to 30 in the existing configuration. The minutes field takes precedence. If omitted, an existing `reboot_cooldown_hours` remains effective. Restart PeerWatch after saving.

| Asterisk at incident time | Live GDMS result | Decision for a mapped phone |
|---|---|---|
| Reachable | Any | No offline alert. Close open incident and send recovery if notified. |
| UNREACHABLE or explicit Unavailable | Offline | Recheck CLI, send one [OFFLINE] message, skip actions. |
| Active, busy, ringing, on hold or idle (Not in use) | Any | No reboot. A usable contact takes precedence over a failed contact. |
| UNKNOWN, missing binding without explicit downtime or unrecognized state | Any | Send [CHECK] after the grace period. Never unblock or reboot. |
| NonQual or Unmonitored | Any | Send [QUALIFY] for disabled qualification. |
| Invalid | Any | Send [CONFIG] for an invalid endpoint. |
| Forbidden or Rejected | Any | Authentication alert only for watched peers. |
| Down | Unknown or failed lookup | Send [CHECK]. No reboot. |
| Down | Online | Apply enrollment and recovery rules. Recheck GDMS before reboot. |

CLI warnings are separate from outages. Each continuous warning sends one accepted email after the grace period. UNKNOWN remains silent for never-registered peers. Inconclusive readings pause pending actions and restart the grace period when explicit downtime returns.

Once an incident alert is accepted, no repeat or automatic action occurs in that incident. A new incident requires observed SIP recovery followed by another outage. A failed SMTP attempt is retried on subsequent down polls. An unconfigured SMTP sender cannot deliver alerts. Unmapped extensions retain ordinary SIP monitoring. An explicit unblock-only policy can operate without a GDMS mapping.

1. After the first healthy registration, wait for two minutes of observed downtime. The last known address must match the approved fixed site address and a healthy observation within one hour. Explicit authentication failures, unrecognized states and trunks do not qualify. An absent PJSIP binding may indicate several causes, including authentication problems that the CLI cannot distinguish.
2. Clear only matching Fail2Ban jails named `asterisk` or `asterisk-iptables`, or the FreePBX `xt_recent` ATTACKER block with its REPEAT counter. Other detected blocks require manual review. Never add permanent trust. The minimum repeat interval per address is five minutes. After a successful unblock, allow three minutes for registration.
3. If no block was detected or recovery is still pending, verify a single enrolled MAC, an exact match between live GDMS accounts, inventory and enrolled lines, continuing Asterisk downtime and no visible active channel for the extension. Require positive live GDMS online status before reboot. Missing CLI access, busy phones, unverified accounts and unapproved shared devices escalate. Calls outside this PBX and calls starting after the check cannot be ruled out.
4. Reserve the request before submitting a reboot. An ambiguous response consumes the cooldown to avoid duplicate tasks. Defaults allow one request per MAC per 30 minutes across distinct incidents and two globally per ten minutes. Wait five minutes for Asterisk to confirm recovery. If unresolved, escalate on the next poll. Times are approximate and depend on polling and API latency.
5. Inspect the journal and incident attempts. Successful automatic recoveries close silently. Failed actions are recorded even without SMTP. Configure SMTP for escalation and subsequent recovery messages. Provider outages, physical disconnects and credential corrections require operator intervention.

For simulation set `remediate_dry_run` to true and restart the service. For monitoring only set `remediate` to false. To remove one binding, stop PeerWatch, run the recovery wizard, enter the extension and type `REMOVE` at the address prompt. Restart after changing configuration.

**Emergency stop** — `sudo touch /etc/peerwatch/PAUSE` blocks new actions while monitoring continues. Pending action stages escalate. Already submitted requests cannot be recalled. Remove the file to resume future actions.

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
