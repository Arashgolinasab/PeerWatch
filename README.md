# PeerWatch

**Release candidate · Automatic recovery for enrolled extensions · Python 3.9+**

A phone goes offline. Did it recover within two minutes? Was it ever online? Is its last known IP on a local blocklist?

PeerWatch records the first observed state, waits through short interruptions and opens an incident only after a previously reachable peer stays down past the grace period. When the peer returns, it closes the incident and can send a recovery email.


For Asterisk and FreePBX, PeerWatch combines local registration and reachability observations with firewall diagnostics, optional Grandstream Device Management System (GDMS) inventory synchronization, and SMTP notifications.

## Features

- Poll Asterisk for SIP endpoint state; apply a configurable outage grace period and track recurring incidents.
- Persist peer history, incidents, trusted IP observations and device inventory in SQLite.
- Inspect Fail2Ban, ipset, iptables and FreePBX Responsive Firewall where available.
- Map GDMS SIP user IDs to device MAC addresses, including multi-account devices.
- Send SMTP alerts, with independent interactive Resend setup.
- Clear approved SIP bans, request a Grandstream reboot if needed, then verify recovery through Asterisk. Escalate unresolved incidents via SMTP when configured.

Only explicit SIP unavailability or unreachability can trigger recovery. Ambiguous CLI readings, disabled qualification and invalid endpoints produce [diagnostic warnings](docs/OPERATIONS.md) without rebooting the phone.

## Architecture

```mermaid
flowchart LR
    A[Asterisk CLI] --> P[PeerWatch]
    F[Firewall and Fail2Ban] --> P
    G[Grandstream GDMS] --> I[Inventory sync]
    I --> D[(SQLite)]
    P <--> D
    P --> M[SMTP alerts]
    P --> R{Enrolled extension?}
    R -->|Yes| L{GDMS device online?}
    L -->|Offline or unknown| M
    L -->|Online| U[Check and clear eligible SIP blocks]
    U --> V[Recheck reachability]
    V -->|Still down and safe| T[Single GDMS reboot request]
    T --> A
```

## Requirements

Linux with systemd, Python 3.9+ (standard library only; CI tests Python 3.9 and 3.11), Asterisk CLI access, and root privileges for firewall diagnostics. Debian 12 / FreePBX is the intended deployment family. Optional: Fail2Ban and legacy netfilter utilities, GDMS developer credentials, and a verified SMTP sender. No pip dependencies.

## Install

Review the source and configuration first. From the repository root on the PBX:

```bash
sudo bash install.sh
```

The installer copies files into `/opt/peerwatch`, installs a systemd unit, and preserves existing configuration. It does not start PeerWatch or restart Asterisk. Stop PeerWatch and back up existing files before an upgrade.

### Optional GDMS integration

```bash
sudo python3 /opt/peerwatch/setup.py gdms
sudo python3 /opt/peerwatch/gdms_sync.py --api --dry-run
sudo python3 /opt/peerwatch/gdms_sync.py --api
```

The wizard saves credentials after successful authentication, lists organizations, and asks for the organization ID. A successful inventory check enables hourly sync. It reuses stored credentials on subsequent runs. GDMS setup is independent of email setup.

### Optional email integration

```bash
sudo python3 /opt/peerwatch/setup.py smtp
```

Enter a verified Resend sender, recipient and API key. SMTP acceptance does not guarantee inbox delivery; confirm receipt. Other SMTP providers can be configured manually using `config.example.json` as a reference.

### Enable automatic recovery

**One-time setup per extension.** Stop PeerWatch before running any wizard. For remote reboot, configure GDMS and run the inventory sync above. Set up SMTP for incident escalation.

```bash
sudo python3 /opt/peerwatch/setup.py recovery
```

Enter a numeric extension, its trusted fixed IPv4 as seen by Asterisk and the device MAC. Leave the MAC blank for unblock only. Confirm with `ENABLE`. Repeat for each approved extension. Enrollment switches all configured targets to live mode. Existing installations retain their settings until configured. An empty target list monitors and alerts only.

A ban applies to a whole address, including devices sharing NAT. Enroll only site addresses you control. Test on a lab extension first. See [recovery rules and rollback](docs/OPERATIONS.md#automatic-recovery).

After two minutes of observed downtime, PeerWatch checks the mapped device in GDMS. For an explicit Asterisk `UNREACHABLE` or `Unavailable` result plus GDMS offline, it sends one offline alert without unblocking or rebooting. SMTP must be configured. Recovery generates a follow-up when Asterisk sees the extension up again.

Only positive GDMS online confirmation permits a reboot. Missing status or API failure triggers a separate check alert. Reboots still require enrollment, a verified account list, idle lines across the entire device and no remaining block. See [decision rules](docs/OPERATIONS.md#automatic-recovery).

### Start and verify

```bash
sudo systemctl enable --now peerwatch
sudo systemctl status peerwatch --no-pager
sudo journalctl -u peerwatch -n 100 --no-pager
```

Stop monitoring with `sudo systemctl disable --now peerwatch`.

## Configuration

| Setting | Default | Purpose |
|---|---|---|
| `poll_interval` | 30 seconds | SIP polling interval |
| `grace_seconds` | 120 seconds | Observed downtime before incident |
| `reboot_cooldown_minutes` | 30 | Minimum time between requests per MAC across separate incidents |
| `flap_threshold` | 4 | Recurring incidents threshold |
| `flap_window_hours` | 24 | Recurrence window |
| `ignore_peers` | empty | Regex patterns for exclusions |
| `send_email` | false | Enable SMTP notifications |
| `gdms_refresh_minutes` | 0 | Disabled until setup; 60 after successful GDMS setup |
| `remediate` | true | Run recovery for enrolled extensions |
| `remediate_dry_run` | false | Set true to simulate actions |
| `remediate_reboot` | true | Allow reboot for enrolled MACs after live checks |
| `recovery_targets` | empty | Approved extension, IPv4 and optional MAC bindings |

See [operations](docs/OPERATIONS.md), [GDMS integration](docs/GDMS.md), and [security](SECURITY.md).

## Tests

```bash
python3 -m unittest discover -s tests -v
python3 -m compileall -q .
bash -n install.sh
```

Tests use synthetic Asterisk output, simulated SMTP results, mock GDMS responses and temporary SQLite databases, not a real PBX. No credentials or network access are required.

## Release status

This repository reconstructs the integration paths verified during a live deployment, with generalized settings and an independent setup wizard. The packaged build has local automated tests; it has not itself been revalidated end-to-end on a production PBX. Remote reboot, live unblocking, and compatibility with other GDMS versions are not certified. Use a staging host before production upgrades.

## License

No open-source license has been granted for this preview.
