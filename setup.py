#!/usr/bin/env python3
"""Configure each optional integration independently on an interactive terminal."""
import argparse
import getpass
import json
import os
import smtplib
import ssl
import subprocess
import sys
import tempfile
from email.message import EmailMessage
from pathlib import Path
from gdms_sync import GDMS, rows_from_api, norm_mac
from ipaddress import IPv4Address
import re

CONFIG = Path('/etc/peerwatch/config.json')
GDMS_CONFIG = Path('/etc/peerwatch/gdms.json')

def save(path, data):
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix='.peerwatch-')
    try:
        with os.fdopen(fd, 'w') as f:
            json.dump(data, f, indent=2)
            f.write('\n')
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)

def secret(prompt, strip=False):
    value = getpass.getpass(prompt)
    if strip:
        value = value.strip()
    if not value:
        raise SystemExit('Empty credential; setup stopped.')
    return value

def gdms_setup(cfg):
    if GDMS_CONFIG.exists() and input('Reuse saved GDMS credentials? [Y/n]: ').strip().lower() != 'n':
        gdms = json.loads(GDMS_CONFIG.read_text())
    else:
        gdms = dict(domain=input('GDMS domain [www.gdms.cloud]: ').strip() or 'www.gdms.cloud',
                    username=input('GDMS username: ').strip(),
                    client_id=secret('GDMS API ID: ', True),
                    client_secret=secret('GDMS Secret Key: ', True),
                    password=secret('GDMS account password: '))
    api = GDMS(gdms)
    api.authenticate()
    save(GDMS_CONFIG, gdms)
    print('Authentication successful; credentials saved.')
    orgs = api.orgs()
    for org in orgs:
        print('Organization:', org.get('organization'), '| ID:', org.get('id'))
    selected = input('Organization ID [%s]: ' % (gdms.get('org_id') or 'required')).strip()
    org_id = int(selected) if selected else gdms.get('org_id')
    if not org_id or str(org_id) not in {str(o.get('id')) for o in orgs}:
        raise SystemExit('Select an organization returned by the API. Credentials remain saved.')
    gdms['org_id'] = org_id
    api.org_id = org_id
    save(GDMS_CONFIG, gdms)
    rows = list(rows_from_api(gdms, api))
    print('Inventory test: %d SIP account mappings' % len(rows))
    if not rows:
        raise SystemExit('No mappings found. Credentials remain saved; sync not enabled.')
    cfg.update(gdms_config=str(GDMS_CONFIG), gdms_refresh_minutes=60)
    save(CONFIG, cfg)
    print('GDMS sync configured.')

def smtp_setup(cfg):
    sender = input('Verified sender email: ').strip()
    recipient = input('Alert recipient email: ').strip()
    if not sender or not recipient:
        raise SystemExit('Sender and recipient required.')
    key = secret('Resend API Key: ', True)
    msg = EmailMessage()
    msg['From'], msg['To'] = sender, recipient
    msg['Subject'] = '[PeerWatch] SMTP test'
    msg.set_content('PeerWatch SMTP integration test.')
    with smtplib.SMTP('smtp.resend.com', 587, timeout=20) as smtp:
        smtp.starttls(context=ssl.create_default_context())
        smtp.login('resend', key)
        if smtp.send_message(msg):
            raise RuntimeError('Recipient rejected')
    cfg.update(smtp_host='smtp.resend.com', smtp_port=587, smtp_user='resend', smtp_pass=key,
               smtp_starttls=True, mail_from=sender, mail_to=[recipient], send_email=True)
    save(CONFIG, cfg)
    print('SMTP accepted test; configuration saved. Check recipient inbox.')

def recovery_setup(cfg):
    """Enroll an extension once. Never learn permission from an inbound packet."""
    targets = dict(cfg.get('recovery_targets', {}))
    print('Enrolled extensions:', ', '.join(sorted(targets)) or 'none')
    peer = input('Numeric SIP extension: ').strip()
    if not re.fullmatch(r'[0-9]{1,20}', peer):
        raise SystemExit('Invalid extension.')
    raw = input('Fixed trusted site IPv4, or REMOVE: ').strip()
    if raw == 'REMOVE':
        targets.pop(peer, None)
    else:
        ip = IPv4Address(raw)
        if ip.is_unspecified or ip.is_multicast or ip.is_loopback or ip.is_reserved:
            raise SystemExit('Invalid site address.')
        raw_mac = input('GDMS MAC for reboot (blank for unblock only): ').strip().upper()
        mac = norm_mac(raw_mac)
        if raw_mac and (not mac or raw_mac not in (mac, mac.replace(':', ''))):
            raise SystemExit('Invalid MAC.')
        print('Live recovery for', peer, ip, mac or 'unblock only')
        print('May clear SIP blocks for the entire IP. Existing targets will also be live.')
        if input('Type ENABLE to save: ') != 'ENABLE':
            raise SystemExit('Cancelled.')
        targets[peer] = dict(ip=str(ip), mac=mac)
        cfg.update(remediate=True, remediate_dry_run=False, remediate_reboot=True)
    cfg['recovery_targets'] = targets
    save(CONFIG, cfg)
    print('Recovery policy saved.')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('integration', choices=['gdms', 'smtp', 'recovery'])
    args = parser.parse_args()
    if os.geteuid() != 0 or not sys.stdin.isatty():
        raise SystemExit('Run with sudo in an interactive terminal.')
    if subprocess.run(['systemctl','is-active','--quiet','peerwatch']).returncode == 0:
        raise SystemExit('Stop PeerWatch before setup.')
    os.umask(0o077)
    try:
        cfg = json.loads(CONFIG.read_text())
        dict(gdms=gdms_setup, smtp=smtp_setup, recovery=recovery_setup)[args.integration](cfg)
    except Exception as exc:
        raise SystemExit('Setup failed: %s (status: %s)' % (type(exc).__name__, getattr(exc, 'code', getattr(exc, 'smtp_code', 'n/a')))) from None
    print('Service has not been started.')

if __name__ == '__main__':
    main()
