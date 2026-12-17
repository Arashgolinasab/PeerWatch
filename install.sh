#!/bin/bash
# PeerWatch installer for Debian/systemd Asterisk hosts
# Run as root from the unpacked peerwatch directory.
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "Run as root (sudo -i first)"; exit 1; }
cd "$(dirname "$0")"
if [[ ${1:-} == --upgrade-all ]]; then
    : "${2:?Specify the expected inventory line count}"
    umask 077
    app=/opt/peerwatch
    cfg=/etc/peerwatch/config.json
    files=(peerwatch.py remediation.py gdms_sync.py blocklist.py setup.py)
    systemctl is-active --quiet peerwatch
    test -f "$cfg"
    test ! -e /etc/peerwatch/PAUSE || { echo "Recovery paused. No changes."; exit 1; }
    python3 -m unittest discover -s tests -q 2>&1 | tail -6
    backup=$(mktemp -d /root/peerwatch-backup.XXXXXXXX)
    echo "Backup $backup"
    cp -a "$cfg" "$backup/config.json"
    for f in "${files[@]}"; do cp -a "$app/$f" "$backup/"; done
    rollback() {
        trap - EXIT INT TERM HUP
        echo "Restoring previous code and configuration"
        systemctl stop peerwatch
        for f in "${files[@]}"; do cp -a "$backup/$f" "$app/"; done
        cp -a "$backup/config.json" "$cfg"
        systemctl start peerwatch
        exit 1
    }
    trap rollback EXIT
    trap 'exit 1' INT TERM HUP
    systemctl stop peerwatch
    python3 - "$backup" <<'PY'
import sys, json, sqlite3
from pathlib import Path
cfg = json.loads(Path('/etc/peerwatch/config.json').read_text())
db = Path(cfg.get('db_path', '/var/lib/peerwatch/peerwatch.db'))
src = sqlite3.connect(db.as_uri() + '?mode=ro', uri=True)
dst = sqlite3.connect(sys.argv[1]+'/peerwatch.db')
src.backup(dst)
if dst.execute('PRAGMA integrity_check').fetchone()[0] != 'ok':
    raise SystemExit('Database backup failed')
src.close()
dst.close()
PY
    python3 setup.py recovery-all --expected "$2" </dev/tty
    install -m 755 "${files[@]}" "$app/"
    systemctl start peerwatch
    sleep 12
    systemctl is-active peerwatch
    python3 - "$2" <<'PY'
import sys, json, sqlite3
from pathlib import Path
cfg = json.loads(Path('/etc/peerwatch/config.json').read_text())
db = Path(cfg.get('db_path', '/var/lib/peerwatch/peerwatch.db'))
con = sqlite3.connect(db.as_uri() + '?mode=ro', uri=True)
con.execute('SELECT cli_notified FROM peers LIMIT 1')
if len(cfg['recovery_targets']) != int(sys.argv[1]):
    raise SystemExit('Enrollment count mismatch')
print('Enrolled lines:', len(cfg['recovery_targets']))
print('Physical devices:', len({t['mac'] for t in cfg['recovery_targets'].values()}))
print('Grace seconds:', cfg['grace_seconds'], 'Cooldown minutes:', cfg['reboot_cooldown_minutes'])
print('Dry run:', cfg['remediate_dry_run'], 'Reboot:', cfg['remediate_reboot'])
PY
    trap - EXIT INT TERM HUP
    echo "Upgrade complete"
    exit 0
fi
if systemctl is-active --quiet peerwatch; then echo "Stop peerwatch before upgrading"; exit 1; fi

echo "== Preflight"
python3 --version
asterisk -rx "core show version" | head -1
echo -n "PJSIP endpoints: "; asterisk -rx "pjsip show endpoints" | grep -c "^ *Endpoint:" || true
if [ -d /proc/net/xt_recent ]; then echo "xt_recent lists: $(ls /proc/net/xt_recent | tr '\n' ' ')"; else echo "WARNING: /proc/net/xt_recent missing - Responsive Firewall blocks will not be seen"; fi
command -v fail2ban-client >/dev/null && fail2ban-client status | grep "Jail list" || echo "WARNING: fail2ban-client not found"
command -v ipset >/dev/null || echo "note: ipset not installed (fine if the firewall does not use it)"
command -v iptables-save >/dev/null || echo "note: iptables-save not found"

echo "== Installing to /opt/peerwatch"
install -d -m 755 /opt/peerwatch
install -d -m 700 /etc/peerwatch /var/lib/peerwatch
install -m 755 peerwatch.py blocklist.py remediation.py gdms_sync.py setup.py /opt/peerwatch/
if [ -f /etc/peerwatch/config.json ]; then
  echo "keeping existing /etc/peerwatch/config.json (new one saved as config.json.new)"
  install -m 600 config.example.json /etc/peerwatch/config.json.new
else
  install -m 600 config.example.json /etc/peerwatch/config.json
fi
install -m 644 peerwatch.service /etc/systemd/system/peerwatch.service
systemctl daemon-reload

echo "== Done. Next:"
echo "  sudo python3 /opt/peerwatch/setup.py gdms  # optional GDMS setup"
echo "  sudo python3 /opt/peerwatch/setup.py smtp  # optional Resend setup"
echo "  sudo python3 /opt/peerwatch/setup.py recovery  # enroll each approved extension for live actions"
echo "  sudo systemctl enable --now peerwatch"
echo "  journalctl -u peerwatch -f      # or: tail -f /var/log/peerwatch.log"
