#!/bin/bash
# PeerWatch installer for Debian/systemd Asterisk hosts
# Run as root from the unpacked peerwatch directory.
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "Run as root (sudo -i first)"; exit 1; }
cd "$(dirname "$0")"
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
