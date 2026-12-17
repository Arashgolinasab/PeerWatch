#!/usr/bin/python3
"""
SIP peer monitor for FreePBX with chan_sip and chan_pjsip.
Only enrolled targets can receive automatic recovery actions.
See README.md for requirements and operational limits.
"""

import json
import logging
import os
import re
import signal
import smtplib
import ssl
import sqlite3
import subprocess
import sys
import time
from datetime import datetime, timezone
from email.message import EmailMessage

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import blocklist                       # noqa: E402
import remediation                     # noqa: E402
from gdms_sync import (GDMS, ensure_schema, refresh as gdms_refresh,  # noqa: E402
                       validate_credentials as gdms_sync_validate)

# --------------------------------------------------------------------------
# Config
# --------------------------------------------------------------------------

DEFAULTS = {
    "db_path": "/var/lib/peerwatch/peerwatch.db",
    "poll_interval": 30,          # seconds between polls
    "grace_seconds": 120,         # peer must be down this long before an incident opens
    "flap_window_hours": 24,
    "flap_threshold": 4,          # >= this many incidents in the window = chronic
    "fail2ban_jails": [],         # [] = auto-discover all active jails
    "ignore_peers": [],           # exact names or regex, e.g. ["^trunk_", "9999"]
    "smtp_host": "localhost",
    "smtp_port": 25,
    "smtp_user": None,
    "smtp_pass": None,
    "smtp_starttls": False,
    "mail_from": "peerwatch@localhost",
    "mail_to": ["noc@example.com"],
    "send_email": False,
    "log_path": "/var/log/peerwatch.log",

    # Fresh installs run recovery only for explicitly enrolled devices.
    "remediate": True,
    "remediate_dry_run": False,
    "remediate_reboot": True,
    "recovery_targets": {},
    "unblock_dedupe_seconds": 300,   # one unblock per IP per window, not per peer
    "reboot_cooldown_minutes": 30,
    "global_window_minutes": 10,
    "global_max_reboots": 2,
    "gdms_config": "/etc/peerwatch/gdms.json",
    "gdms_refresh_minutes": 0,      # cache refresh cadence; 0 disables
}

CONFIG_PATH = os.environ.get("PEERWATCH_CONFIG", "/etc/peerwatch/config.json")

if sys.version_info < (3, 6):
    sys.exit("peerwatch needs Python 3.6+ (f-strings); found %s"
             % sys.version.split()[0])


def load_config():
    cfg = dict(DEFAULTS)
    if os.path.exists(CONFIG_PATH):
        with open(CONFIG_PATH) as fh:
            overrides = json.load(fh)
            if "reboot_cooldown_minutes" not in overrides and "reboot_cooldown_hours" in overrides:
                overrides["reboot_cooldown_minutes"] = int(float(overrides["reboot_cooldown_hours"]) * 60)
            cfg.update(overrides)
    if type(cfg["reboot_cooldown_minutes"]) is not int or cfg["reboot_cooldown_minutes"] < 1:
        raise ValueError("reboot_cooldown_minutes must be a positive integer")
    return cfg


CFG = load_config()

# config["fail2ban_jails"] used to be honoured only by peerwatch's own
# fail2ban reader. That reader is gone (blocklist is now the single source of
# truth for block detection), so hand the setting over.
blocklist.JAIL_OVERRIDE = CFG["fail2ban_jails"]

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
    handlers=[
        logging.FileHandler(CFG["log_path"]),
        logging.StreamHandler(sys.stdout),
    ],
)
log = logging.getLogger("peerwatch")

IGNORE_RES = [re.compile(p) for p in CFG["ignore_peers"]]


def now():
    return datetime.now(timezone.utc)


TS_FMT = "%Y-%m-%d %H:%M:%S"


def iso(dt):
    """Naive-looking UTC string so SQLite date functions and plain string
    comparison both behave."""
    return dt.astimezone(timezone.utc).strftime(TS_FMT)


def parse_ts(text):
    return datetime.strptime(text, TS_FMT).replace(tzinfo=timezone.utc)


def is_ignored(peer):
    return any(r.search(peer) for r in IGNORE_RES)


# --------------------------------------------------------------------------
# Asterisk collectors
# --------------------------------------------------------------------------

IP_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")

# Host column of `sip show peers`: bare IP on some builds, IP:port on others,
# "(Unspecified)" when the peer has never registered, or a hostname.
HOST_IP_RE = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3})(?::\d+)?$")


def host_ip(host):
    """
    Extract a bare IPv4 from a chan_sip Host column value.

    Was IP_RE.fullmatch(host), which returned None for "192.0.2.55:5060" and so
    silently dropped the IP on any build that renders the port there. A
    dropped IP never reaches ip_history, and ip_history is exactly what gates
    auto-unblocking later - so the failure surfaced as "refusing to unblock a
    phone that registered fine for months", not as a parse error.

    Deliberately strict: bare IP or IP:port only. Hostnames are rejected
    rather than mined for digits, because whatever comes out of here becomes
    a trusted-IP record.
    """
    m = HOST_IP_RE.match((host or "").strip())
    if not m:
        return None
    ip = m.group(1)
    if any(int(octet) > 255 for octet in ip.split(".")):
        return None
    return ip


def ast(cmd, timeout=15):
    """Run an Asterisk CLI command, return stdout ('' on failure)."""
    try:
        out = subprocess.run(
            ["asterisk", "-rx", cmd],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            universal_newlines=True, timeout=timeout, check=False,
        )
        if out.returncode != 0:
            log.warning("asterisk -rx %r rc=%s", cmd, out.returncode)
            return ""
        return out.stdout
    except (subprocess.TimeoutExpired, FileNotFoundError) as exc:
        log.error("asterisk -rx %r failed: %s", cmd, exc)
        return ""


def classify_chansip(line):
    """
    Map a `sip show peers` row to (status, up).

    status None means "unjudgeable - skip this peer entirely".

    Down is not one condition, and the difference decides the remediation:

      UNREACHABLE   was registered, qualify now failing. Network or power.
                    A reboot is the right move.
      UNKNOWN       never seen / no current registration. Check only.
      FORBIDDEN     the device IS reaching us and being refused on
      REJECTED      credentials. A reboot fixes nothing, and the source IP
                    may be an attacker brute-forcing this extension rather
                    than the customer's phone. Never unblock, never reboot.
      Lagged        qualify IS replying, just slowly. The phone is registered
                    and can take calls. Treating it as down would open a false
                    incident - which the previous `\\bOK\\b`-only test did.
      Unmonitored   qualify disabled. Report a qualification warning.
      UNPARSED      a status word we do not recognise. NOT the same as
                    Unmonitored: the peer is not OK and we do not know why.
                    It alerts after the grace period but never remediates.

    Keyword search rather than column position: the Host column may read
    "(Unspecified)" and Forcerport reads "Auto (No)", so split() offsets are
    not stable. The one risk is a Description column echoing a status word;
    the Stage 3 frequency count is there to rule that out.
    """
    if re.search(r"\bUnmonitored\b", line, re.I):
        return "NONQUAL", False
    for name in ("FORBIDDEN", "REJECTED", "INVALID", "UNREACHABLE", "UNAVAILABLE"):
        if re.search(r"\b%s\b" % name, line, re.I):
            return name, False
    if re.search(r"\bLagged\b", line, re.I):
        return "LAGGED", True
    # Case-sensitive on purpose so UNKNOWN cannot satisfy it.
    if re.search(r"\bOK\b", line):
        return "OK", True
    if re.search(r"\bUNKNOWN\b", line, re.I):
        return "UNKNOWN", False
    return "UNPARSED", False


# An unrecognised status is usually a whole class of peers at once, and the
# poll runs every 30s, so logging per peer per tick would bury the log in
# minutes. One line per peer per hour keeps it visible without drowning it.
UNPARSED_LOG_COOLDOWN = 3600
_unparsed_last_logged = {}


def _should_log_unparsed(peer):
    last = _unparsed_last_logged.get(peer)
    now_m = time.monotonic()
    if last is not None and (now_m - last) < UNPARSED_LOG_COOLDOWN:
        return False
    _unparsed_last_logged[peer] = now_m
    return True


def collect_chansip():
    """
    Parse `sip show peers`.
      Name/username   Host          Dyn Forcerport Comedia ACL Port Status
      1001/1001       192.0.2.55      D  Auto (No)  No      A   5060 OK (12 ms)
      1002/1002       (Unspecified)  D  Auto (No)  No      A   0    UNKNOWN
    Returns {peer: {"tech","up","ip","status"}}
    """
    peers = {}
    out = ast("sip show peers")
    # Asterisk 21+ has no chan_sip. The CLI then answers
    # "No such command 'sip show peers' ..." and that line must not be
    # parsed as a peer named "No".
    if not out.strip() or out.lstrip().startswith("No such command"):
        return peers
    for line in out.splitlines():
        line = line.rstrip()
        if not line or line.startswith("Name/username") or "sip peers" in line.lower():
            continue
        parts = line.split()
        if len(parts) < 3:
            continue
        name = parts[0].split("/")[0].strip()
        if not name or name.lower() in ("name", "total"):
            continue
        host = parts[1]
        ip = host_ip(host)
        # Dyn column. Extensions register dynamically and show 'D'; statically
        # configured peers (trunks) leave it blank, which shifts every later
        # column left by one. Structural, so unlike a name regex it cannot
        # silently swallow a real extension that happens to match a pattern.
        kind = "extension" if parts[2] == "D" else "trunk"
        status, up = classify_chansip(line)
        raw = None
        if status == "UNPARSED":
            # Keep the row verbatim (whitespace collapsed) so the alert can
            # show what we could not read. The peer is still tracked and will
            # still alert; remediation is what gets withheld.
            raw = re.sub(r"\s+", " ", line).strip()[:200]
            if _should_log_unparsed(name):
                log.warning("sip show peers: unrecognised status for %s - "
                            "will alert but not remediate. Raw: %s",
                            name, raw)
        peers[name] = {"tech": "chan_sip", "up": up, "ip": ip,
                       "status": status, "raw_status": raw, "kind": kind}
    return peers


def collect_pjsip():
    """
    Parse `pjsip show contacts` (authoritative for reachability + IP):
      Contact:  1001/sip:1001@192.0.2.55:5060  <hash> Avail  13.905
    Then fold in `pjsip show endpoints` so endpoints with zero contacts
    (fully unregistered) are still reported as down.
    """
    peers = {}
    states = {"avail": "OK", "available": "OK", "unavail": "UNREACHABLE",
              "unavailable": "UNAVAILABLE", "unreachable": "UNREACHABLE",
              "unknown": "UNKNOWN", "nonqual": "NONQUAL", "invalid": "INVALID",
              "forbidden": "FORBIDDEN", "rejected": "REJECTED", "lagged": "LAGGED"}
    active = {"in use", "inuse", "busy", "ringing", "on hold", "onhold",
              "ring+inuse", "ringinuse", "ring+in use"}

    def observation(status, ip=None, raw=None):
        return {"tech": "pjsip", "up": status in ("OK", "LAGGED", "ACTIVE"),
                "ip": ip, "status": status, "raw_status": raw, "kind": "extension"}

    def priority(info):
        if info["up"]:
            return 3
        if remediation.is_auth_failure(info["status"]):
            return 2
        return int(remediation.blocks_remediation(info["status"]))

    contacts = ast("pjsip show contacts")
    endpoints = ast("pjsip show endpoints")
    if (not contacts.strip() or "Endpoint:" not in endpoints
            or not ("Contact:" in contacts or re.search(r"Objects found:\s*0\b", contacts))):
        log.warning("Incomplete PJSIP snapshot; skipping PJSIP observations")
        return {}
    for line in contacts.splitlines():
        line = line.strip()
        if not line.startswith("Contact:"):
            continue
        body = line[len("Contact:"):].strip()
        aor = body.split("/", 1)[0].strip()
        if not aor or not body:
            continue
        # Asterisk prints its column header as
        #   ' Contact:  <Aor/ContactUri...> <Hash....> <Status> <RTT(ms)..>'
        # which survives strip() and startswith("Contact:"). Parsing it
        # produced a phantom peer literally named "<Aor" that no status line
        # could ever mark up, so it opened an incident that never closed.
        if aor.startswith("<"):
            continue
        # Ignore the URI, optional hash and trailing RTT when parsing state.
        fields = body.split()
        if "/" not in fields[0]:
            continue
        m = IP_RE.search(fields[0])
        tokens = fields[1:]
        if tokens and re.fullmatch(r"(?:nan|[0-9]+(?:\.[0-9]+)?)", tokens[-1], re.I):
            tokens.pop()
        if len(tokens) > 1 and re.fullmatch(r"[0-9a-f]{6,}|<hash>", tokens[0], re.I):
            tokens.pop(0)
        label = " ".join(tokens).lower()
        status = states.get(label, "UNPARSED")
        info = observation(status, m.group(1) if m else None,
                           label[:80] if status == "UNPARSED" else None)
        prev = peers.get(aor)
        if not prev or priority(info) > priority(prev):
            peers[aor] = info

    for line in endpoints.splitlines():
        line = line.strip()
        if not line.startswith("Endpoint:"):
            continue
        body = line[len("Endpoint:"):].strip()
        if not body:
            continue
        name = body.split()[0].split("/", 1)[0].strip()
        # Same header problem as above: ' Endpoint:  <Endpoint/CID...>'.
        if not name or name.startswith("<"):
            continue
        label = " ".join(body.split()[1:]).lower()
        label = re.sub(r"\b\d+ of \S+.*$", "", label).strip()
        prev = peers.get(name)
        if label in active:
            # Suppress recovery even when a simultaneous contact says Unavail.
            peers[name] = observation("ACTIVE", prev["ip"] if prev and prev["up"] else None)
        elif label in ("not in use", "notinuse", "avail", "available"):
            if not prev or prev["status"] in remediation.OUTAGE_STATUSES:
                peers[name] = observation("OK")
        elif label in ("unavail", "unavailable", "unreachable"):
            if not prev:
                peers[name] = observation(states[label])
        elif not label:
            if not prev:
                peers[name] = observation("UNKNOWN")
        elif not prev or not prev["up"]:
            status = states.get(label, "UNPARSED")
            peers[name] = observation(status, raw=label[:80] if status == "UNPARSED" else None)

    return peers


def collect_all():
    peers = {}
    peers.update(collect_chansip())
    # pjsip wins on name collision (mixed setups usually migrate sip -> pjsip)
    peers.update(collect_pjsip())
    return {k: v for k, v in peers.items() if not is_ignored(k)}


def active_channels(peer):
    """Rough count of live channels for a peer - used later by Phase 2 to
    avoid rebooting a phone that is mid-call. Exposed now for the report."""
    out = ast("core show channels concise")
    return sum(1 for ln in out.splitlines() if f"/{peer}-" in ln or f"/{peer}@" in ln)


# --------------------------------------------------------------------------
# Block detection
#
# peerwatch used to carry its own fail2ban reader (f2b / list_jails /
# banned_map) and consult nothing else, so incidents.banned_in and the Phase 1
# email both described only Intrusion Detection and were blind to the
# Responsive Firewall - the subsystem responsible for roughly half of real
# blocks. blocklist.check() is now the single source of truth, and it is
# called once per newly opened incident rather than for the whole fleet on
# every tick, which is also cheaper.
# --------------------------------------------------------------------------

SECLOG_CANDIDATES = [
    "/var/log/asterisk/security_log",
    "/var/log/asterisk/security",
    "/var/log/asterisk/full",
]


def ips_from_security_log(peer, limit_lines=4000):
    """
    Fallback IP discovery. When a peer has been down since before peerwatch
    started, we have no stored IP - but failed registration attempts are
    logged with both the account name and the source IP.
    """
    found = []
    for path in SECLOG_CANDIDATES:
        if not os.path.exists(path):
            continue
        try:
            out = subprocess.run(["tail", "-n", str(limit_lines), path],
                                 stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE,
                                 universal_newlines=True, timeout=10)
        except Exception:
            continue
        for line in out.stdout.splitlines():
            if peer not in line:
                continue
            for ip in IP_RE.findall(line):
                if ip not in found and not ip.startswith("127."):
                    found.append(ip)
        if found:
            break
    return found[-3:]


# --------------------------------------------------------------------------
# Storage
# --------------------------------------------------------------------------

SCHEMA = """
CREATE TABLE IF NOT EXISTS peers (
    name           TEXT PRIMARY KEY,
    tech           TEXT,
    up             INTEGER NOT NULL,
    since          TEXT NOT NULL,   -- when current up/down state began
    last_seen_up   TEXT,
    last_ip        TEXT,
    status         TEXT,            -- classified driver status: OK, LAGGED,
                                    -- UNREACHABLE, UNKNOWN, FORBIDDEN,
                                    -- REJECTED, UNPARSED
    raw_status     TEXT,            -- verbatim row, only when UNPARSED
    peer_kind      TEXT,            -- extension | trunk (from the Dyn column)
    watch_state    TEXT,            -- DORMANT | ADOPTED | WATCHED
    updated_at     TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ip_history (
    peer       TEXT NOT NULL,
    ip         TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen  TEXT NOT NULL,
    PRIMARY KEY (peer, ip)
);

CREATE TABLE IF NOT EXISTS incidents (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    peer        TEXT NOT NULL,
    tech        TEXT,
    opened_at   TEXT NOT NULL,
    down_since  TEXT NOT NULL,
    closed_at   TEXT,
    last_ip     TEXT,
    banned_in   TEXT,              -- everything blocking the IP at open time,
                                   -- e.g. "fail2ban:asterisk-iptables, ipset:fail2ban-SIP"
    state       TEXT NOT NULL,     -- OPEN | CLOSED
    peer_status TEXT,              -- driver status at open time; decides
                                   -- whether remediation may run at all
    raw_status  TEXT,              -- verbatim row, only when UNPARSED
    peer_kind   TEXT,              -- extension | trunk
    unblock_result TEXT,           -- what the unblock stage actually did
    resolution  TEXT,
    stage       TEXT,              -- UNBLOCK | WAIT_UNBLOCK | REBOOT | ...
    stage_since TEXT,
    attempts    TEXT,              -- JSON log of everything tried
    notified    INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS reboots (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    mac         TEXT NOT NULL,
    peer        TEXT,
    at          TEXT NOT NULL,
    incident_id INTEGER
);
-- Unblock attempts, keyed by IP rather than by peer. Many extensions sit
-- behind one public address, so a ban
-- on that address opens five incidents at once. Unblocking is per-IP, so the
-- second through fifth attempts are pure duplication.
CREATE TABLE IF NOT EXISTS unblocks (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ip          TEXT NOT NULL,
    peer        TEXT,
    at          TEXT NOT NULL,
    incident_id INTEGER,
    ok          INTEGER,
    dry_run     INTEGER DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_unblocks_ip_at ON unblocks(ip, at);
CREATE INDEX IF NOT EXISTS idx_reboots_mac_at ON reboots(mac, at);
CREATE INDEX IF NOT EXISTS idx_inc_peer_state ON incidents(peer, state);

-- The mapping table. Fill this in; Phase 2 remediation depends on it.
CREATE TABLE IF NOT EXISTS inventory (
    peer            TEXT PRIMARY KEY,
    mac             TEXT,          -- GDMS key, format XY:XY:XY:XY:XY:XY
    model           TEXT,
    site            TEXT,
    customer_name   TEXT,
    customer_email  TEXT,
    customer_phone  TEXT,          -- E.164, optional local contact field
    static_ip       TEXT,          -- if set, whitelist instead of repeat-unban
    auto_remediate  INTEGER DEFAULT 0,
    notes           TEXT
);
"""


# Columns added after the first release. CREATE TABLE IF NOT EXISTS will not
# add them to a database that already exists, and SQLite 3.7.17 has no
# "ADD COLUMN IF NOT EXISTS", so they are applied by hand. Same pattern
# gdms_sync.ensure_schema already uses for inventory.
LATE_COLUMNS = {
    "peers":     {"status": "TEXT", "raw_status": "TEXT",
                  "peer_kind": "TEXT", "watch_state": "TEXT",
                  "cli_notified": "INTEGER DEFAULT 0"},
    "incidents": {"peer_status": "TEXT", "raw_status": "TEXT",
                  "peer_kind": "TEXT", "unblock_result": "TEXT"},
}


def ensure_late_columns(con):
    for table, columns in LATE_COLUMNS.items():
        have = {r[1] for r in con.execute("PRAGMA table_info(%s)" % table)}
        for col, decl in columns.items():
            if col not in have:
                con.execute("ALTER TABLE %s ADD COLUMN %s %s"
                            % (table, col, decl))


def db_connect():
    os.makedirs(os.path.dirname(CFG["db_path"]), exist_ok=True)
    con = sqlite3.connect(CFG["db_path"])
    con.row_factory = sqlite3.Row
    con.executescript(SCHEMA)
    ensure_late_columns(con)
    ensure_schema(con)   # keeps inventory columns in step with gdms_sync
    return con


def remember_ip(con, peer, ip, ts):
    """
    Upsert without UPSERT. SQLite 3.7.17 (RHEL/CentOS 7) predates
    ON CONFLICT DO UPDATE by six years, so this is UPDATE-then-INSERT.
    Do not replace it with UPSERT syntax.
    """
    if not ip:
        return
    cur = con.execute(
        "UPDATE ip_history SET last_seen=? WHERE peer=? AND ip=?",
        (ts, peer, ip))
    if cur.rowcount == 0:
        con.execute(
            "INSERT INTO ip_history(peer, ip, first_seen, last_seen) "
            "VALUES(?,?,?,?)", (peer, ip, ts, ts))


def best_known_ip(con, peer, current):
    if current:
        return current
    row = con.execute(
        "SELECT last_ip FROM peers WHERE name=? AND last_ip IS NOT NULL", (peer,)
    ).fetchone()
    if row and row["last_ip"]:
        return row["last_ip"]
    row = con.execute(
        "SELECT ip FROM ip_history WHERE peer=? ORDER BY last_seen DESC LIMIT 1", (peer,)
    ).fetchone()
    if row:
        return row["ip"]
    guesses = ips_from_security_log(peer)
    return guesses[-1] if guesses else None


WATCHED, ADOPTED, DORMANT = "WATCHED", "ADOPTED", "DORMANT"


def watch_state_for(previous, up, ip):
    """
    Decide whether a peer is something we may raise an outage about.

    An incident is an observed up -> down TRANSITION, never the mere fact of
    finding a peer down. Pre-existing outages are recorded separately.

      WATCHED   peerwatch has seen this peer registered at least once. Only
                these can open incidents. One-way and permanent.
      ADOPTED   down at first sight, but chan_sip still holds a registration
                binding (Host is an IP, not "(Unspecified)"), so it really did
                register at some point and qualify is failing now. A genuine
                fault, but one that predates us - adopted, reported once, not
                paged.
      DORMANT   down at first sight with no binding at all. An extension that
                has never registered. Not an outage, and never alerts.

    The Host binding is what makes ADOPTED and DORMANT separable on the very
    first tick, before any history exists.
    """
    if previous == WATCHED or up:
        return WATCHED
    return ADOPTED if ip else DORMANT


def flap_count(con, peer):
    return con.execute(
        "SELECT COUNT(*) c FROM incidents WHERE peer=? AND opened_at >= "
        "datetime(?, ?)",
        (peer, iso(now()), "-%d hours" % CFG["flap_window_hours"]),
    ).fetchone()["c"]


# --------------------------------------------------------------------------
# Notification
# --------------------------------------------------------------------------

def send_mail(subject, body):
    if not CFG["send_email"]:
        log.info("[mail suppressed] %s", subject)
        return True
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = CFG["mail_from"]
    msg["To"] = ", ".join(CFG["mail_to"])
    msg.set_content(body)
    try:
        with smtplib.SMTP(CFG["smtp_host"], CFG["smtp_port"], timeout=20) as s:
            if CFG["smtp_starttls"]:
                s.starttls(context=ssl.create_default_context())
            if CFG["smtp_user"]:
                s.login(CFG["smtp_user"], CFG["smtp_pass"])
            if s.send_message(msg):
                raise RuntimeError("SMTP recipient rejected")
        log.info("mail sent: %s", subject)
        return True
    except Exception as exc:
        log.error("mail failed (%s): %s", subject, type(exc).__name__)
        return False


def open_report(con, peer, tech, status, raw_status, ip, hits,
                down_since, incident_id):
    inv = con.execute("SELECT * FROM inventory WHERE peer=?", (peer,)).fetchone()
    flaps = flap_count(con, peer)
    lines = [
        f"Peer {peer} has been unreachable since {down_since} (UTC).",
        "",
        f"  incident   #{incident_id}",
        f"  driver     {tech}",
        f"  status     {status}",
        f"  last IP    {ip or 'unknown'}",
    ]
    if remediation.is_unclassified(status):
        lines += [f"  blocked    {blocklist.describe(hits)}" if hits
                  else "  blocked    no",
                  "",
                  ">>> peerwatch could not classify this peer's status word.",
                  ">>> It is NOT OK, but the reason is unknown - so nothing "
                  "was unblocked",
                  ">>> and nothing was rebooted. Acting on a parse we know "
                  "failed could",
                  ">>> clear the wrong firewall entry or restart a working "
                  "phone.",
                  ">>>",
                  ">>> Raw row (whitespace collapsed):",
                  f">>>   {raw_status or '(not captured)'}",
                  ">>>",
                  ">>> If this status is legitimate, add it to "
                  "classify_chansip() in peerwatch.py."]
    elif remediation.is_auth_failure(status):
        # Deliberately no unban command here. On an auth failure the IP on
        # record may be an attacker who was banned for guessing this
        # extension, and an email that hands you a ready-made unban command
        # for it is a trap at 2am.
        lines += [f"  blocked    {blocklist.describe(hits)}" if hits
                  else "  blocked    no",
                  "",
                  f">>> {status}: the device is REACHING us and being refused "
                  "on credentials.",
                  ">>> This is not a firewall or power problem. Either the "
                  "secret changed,",
                  ">>> or someone is brute-forcing this extension.",
                  ">>> No unblock and no reboot were attempted. Check the "
                  "secret against the",
                  ">>> device config, and check the source IP before "
                  "unbanning anything."]
    elif hits:
        lines += [f"  blocked    {blocklist.describe(hits)}",
                  "",
                  ">>> Likely cause: the device IP is currently blocked.",
                  ">>> Manual fix:"]
        lines += [f">>>   {c}" for c in blocklist.manual_unblock_commands(ip, hits)]
    elif ip:
        lines += ["  blocked    no (checked Intrusion Detection, Responsive "
                  "Firewall, ipset, iptables)",
                  "",
                  ">>> Not a firewall block. Next step: reboot via GDMS."]
    else:
        lines += ["  blocked    n/a (no IP known for this peer yet)"]

    if inv:
        lines += ["",
                  "Inventory:",
                  f"  MAC        {inv['mac'] or '-'}",
                  f"  model      {inv['model'] or '-'}",
                  f"  customer   {inv['customer_name'] or '-'}",
                  f"  contact    {inv['customer_phone'] or '-'} "
                  f"{inv['customer_email'] or ''}"]
    else:
        lines += ["", "No inventory entry. GDMS reboot requires a verified mapping."]

    if flaps >= CFG["flap_threshold"]:
        lines += ["",
                  f"!! CHRONIC: {flaps} incidents in the last "
                  f"{CFG['flap_window_hours']}h. This needs a root-cause fix, "
                  "not another unban."]
    return "\n".join(lines)


# --------------------------------------------------------------------------
# Main loop
# --------------------------------------------------------------------------

RUNNING = True
_GDMS = None


def gdms_client():
    """Built on first use so a missing credentials file only breaks the
    reboot step, not the whole monitor."""
    global _GDMS
    if _GDMS is None:
        with open(CFG["gdms_config"]) as fh:
            _GDMS = GDMS(json.load(fh))
    return _GDMS


class _NoGDMS:
    def is_online(self, mac):
        return None

    def reboot(self, macs):
        raise RuntimeError("GDMS credentials not configured (%s)"
                           % CFG["gdms_config"])


def get_gdms():
    try:
        return gdms_client()
    except Exception as exc:
        log.debug("GDMS unavailable: %s", exc)
        return _NoGDMS()


def stop(signum, frame):
    global RUNNING
    RUNNING = False
    log.info("shutting down")


def maybe_refresh_inventory(con):
    """Keep the local device cache in step with GDMS. No manual export."""
    if not CFG["gdms_refresh_minutes"]:
        return
    try:
        with open(CFG["gdms_config"]) as fh:
            cfg = json.load(fh)
    except Exception:
        return   # no credentials yet; CSV import remains available
    try:
        stats = gdms_refresh(con, cfg, CFG["gdms_refresh_minutes"])
        if stats:
            log.info("GDMS cache refreshed: new=%(new)d updated=%(updated)d "
                     "shared-MAC=%(shared_mac)d", stats)
    except Exception as exc:
        log.warning("GDMS cache refresh failed (using stale cache): %s", exc)


def report_first_sight(entries):
    """
    Adoption must not be the same thing as going blind.

    Peers first seen while already down never open an incident. That is
    correct - they are pre-existing conditions, not events - but it means the
    one class that matters, ADOPTED (a live registration binding whose qualify
    is failing), would otherwise pass in complete silence. So DORMANT is a
    count and ADOPTED is named, at WARNING.

    Logged, not mailed: the unit is Restart=always, and a crash loop would
    otherwise mail this on every restart.
    """
    dormant = [e for e in entries if e[1] == DORMANT]
    adopted = [e for e in entries if e[1] == ADOPTED]
    if dormant:
        log.info("adopted %d peer(s) with no registration binding - never "
                 "registered, will not alert unless they come up first: %s",
                 len(dormant), ", ".join(sorted(e[0] for e in dormant)))
    for peer, _state, status, ip in sorted(adopted):
        log.warning("ADOPTED %s: already down when peerwatch started "
                    "(status=%s, binding still held for %s). Pre-existing, so "
                    "no incident was opened - verify this one by hand.",
                    peer, status, ip)


def still_down(inc):
    current = collect_all().get(inc["peer"])
    return bool(current and not current["up"] and current["kind"] == "extension"
                and current["tech"] == inc["tech"]
                and current["status"] == inc["peer_status"]
                and current["ip"] in (None, inc["last_ip"]))


def cli_warning(con, peer, status, since, raw):
    tag, detail = {
        "NONQUAL": ("QUALIFY", "Contact qualification is disabled."),
        "INVALID": ("CONFIG", "Check the endpoint configuration."),
        "UNKNOWN": ("CHECK", "Asterisk could not confirm reachability."),
    }.get(status, ("CHECK", "Unrecognized SIP state: %s" % (raw or status)))
    if CFG["send_email"] and send_mail(
            f"[{tag}] SIP peer {peer} - {status}",
            f"{status} since {since} UTC. {detail} No unblock or reboot requested."):
        con.execute("UPDATE peers SET cli_notified=1 WHERE name=?", (peer,))


def tick(con):
    ts = iso(now())
    maybe_refresh_inventory(con)
    observed = collect_all()
    if not observed:
        log.warning("no peers returned - Asterisk unreachable? skipping tick")
        return

    stored = {r["name"]: r for r in con.execute("SELECT * FROM peers")}
    first_sight_down = []

    for peer, info in observed.items():
        up = 1 if info["up"] else 0
        ip = info["ip"]
        prev = stored.get(peer)

        # Only record the IP as trusted when the peer is actually UP. A down
        # peer still shows its last host, and an attacker guessing this
        # extension would show theirs - neither proves a good registration.
        if ip and up:
            remember_ip(con, peer, ip, ts)

        if prev is None:
            # First sight. An incident must never open here: we have no
            # evidence of a transition, only of a current condition.
            state = watch_state_for(None, up, ip)
            con.execute(
                "INSERT INTO peers(name,tech,up,since,last_seen_up,last_ip,"
                "status,raw_status,peer_kind,watch_state,updated_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (peer, info["tech"], up, ts, ts if up else None, ip,
                 info["status"], info["raw_status"], info["kind"], state, ts),
            )
            if not up:
                first_sight_down.append((peer, state, info["status"], ip))
            continue

        changed = prev["up"] != up
        diagnostic = remediation.is_unclassified(info["status"])
        if prev["status"] != info["status"] and (
                diagnostic or remediation.is_unclassified(prev["status"])):
            changed = True
            con.execute("UPDATE peers SET cli_notified=0 WHERE name=?", (peer,))
        since = ts if changed else prev["since"]
        state = watch_state_for(prev["watch_state"], up,
                                ip or prev["last_ip"])
        con.execute(
            "UPDATE peers SET tech=?, up=?, since=?, last_seen_up=?, last_ip=?,"
            " status=?, raw_status=?, peer_kind=?, watch_state=?,"
            " updated_at=? WHERE name=?",
            (info["tech"], up, since,
             ts if up else prev["last_seen_up"],
             ip or prev["last_ip"], info["status"], info["raw_status"],
             info["kind"], state, ts, peer),
        )

        if diagnostic:
            # Do not open, close or advance an incident on inconclusive data.
            if ((state == WATCHED or info["status"] != "UNKNOWN")
                    and (changed or not prev["cli_notified"])
                    and (now() - parse_ts(since)).total_seconds() >= CFG["grace_seconds"]):
                cli_warning(con, peer, info["status"], since, info["raw_status"])
            continue

        open_inc = con.execute(
            "SELECT * FROM incidents WHERE peer=? AND state='OPEN'", (peer,)
        ).fetchone()

        if up:
            if open_inc:
                remediation.close(con, open_inc, CFG, send_mail)
                log.info("RESOLVED %s (incident #%s, stage was %s)",
                         peer, open_inc["id"], open_inc["stage"])
            continue

        # --- peer is down ---
        if open_inc:
            if (info["status"] in remediation.OUTAGE_STATUSES
                    and (now() - parse_ts(since)).total_seconds() < CFG["grace_seconds"]):
                continue
            if CFG["remediate"] and open_inc["stage"] not in ("ESCALATE", "ESCALATED"):
                con.execute("UPDATE incidents SET peer_status=?, peer_kind=?, tech=? WHERE id=?",
                            (info["status"], info["kind"], info["tech"], open_inc["id"]))
                open_inc = con.execute("SELECT * FROM incidents WHERE id=?", (open_inc["id"],)).fetchone()
            if open_inc["stage"] == "PRESENCE_ALERT":
                remediation.retry_presence_alert(con, open_inc, CFG, send_mail)
            elif CFG["remediate"]:
                remediation.advance(con, open_inc, CFG, get_gdms(), send_mail, still_down)
            continue

        if state != WATCHED:
            # Never observed registered. DORMANT means unconfigured; ADOPTED
            # means it was already down before we started watching. Neither is
            # a new event. Both become alertable the instant the peer is seen
            # up once, which promotes it to WATCHED permanently.
            continue

        down_since = parse_ts(since)
        if (now() - down_since).total_seconds() < CFG["grace_seconds"]:
            continue  # inside grace window - self-healing peers never page

        resolved_ip = best_known_ip(con, peer, ip)
        # Every subsystem, not just fail2ban - and only for the one peer that
        # is actually opening an incident.
        hits = blocklist.check(resolved_ip) if resolved_ip else []
        cur = con.execute(
            "INSERT INTO incidents(peer,tech,opened_at,down_since,last_ip,"
            "banned_in,state,peer_status,raw_status,peer_kind,stage,"
            "stage_since,notified) "
            "VALUES(?,?,?,?,?,?, 'OPEN', ?,?,?, 'UNBLOCK', ?, 0)",
            (peer, info["tech"], ts, since, resolved_ip,
             blocklist.describe(hits) if hits else None,
             info["status"], info["raw_status"], info["kind"], ts),
        )
        inc_id = cur.lastrowid
        log.info("INCIDENT #%s opened for %s (status=%s ip=%s blocked=%s)",
                 inc_id, peer, info["status"], resolved_ip,
                 blocklist.describe(hits))

        fresh = con.execute("SELECT * FROM incidents WHERE id=?", (inc_id,)).fetchone()
        if CFG["remediate"] is True and peer in CFG["recovery_targets"]:
            remediation.advance(con, fresh, CFG, get_gdms(), send_mail, still_down)
        elif remediation.presence_alert(con, fresh, CFG, get_gdms(), send_mail, still_down):
            continue
        else:
            if remediation.is_auth_failure(info["status"]):
                tag = "AUTH"
            elif remediation.is_unclassified(info["status"]):
                tag = "UNCLASSIFIED"
            elif hits:
                tag = "BLOCKED"
            else:
                tag = "DOWN"
            accepted = send_mail(
                f"[{tag}] SIP peer {peer} unreachable ({info['status']})",
                open_report(con, peer, info["tech"], info["status"],
                            info["raw_status"], resolved_ip, hits,
                            since, inc_id),
            )

            con.execute("UPDATE incidents SET stage=? WHERE id=?",
                        ("ESCALATED" if accepted else "ESCALATE", inc_id))
            if accepted and CFG["send_email"]:
                con.execute("UPDATE incidents SET notified=1 WHERE id=?", (inc_id,))

    if first_sight_down:
        report_first_sight(first_sight_down)

    con.commit()


def check_gdms_config():
    """
    Validate the GDMS credentials file at startup if it exists, and say so
    loudly if it is unusable - rather than letting a paste artifact surface as
    an opaque HTTP error during an incident.

    Logged, not fatal: monitoring is the product on this deployment, and a bad
    credentials file must not stop peers being watched.
    """
    path = CFG["gdms_config"]
    if not os.path.exists(path):
        log.info("no GDMS credentials at %s - reboot stage is disabled and "
                 "inventory comes from the local cache only", path)
        return
    try:
        with open(path) as fh:
            gdms_sync_validate(json.load(fh), path)
        log.info("GDMS credentials at %s look well-formed", path)
    except ValueError as exc:
        log.error("GDMS credentials are unusable, fix before enabling the "
                  "reboot stage: %s", exc)
    except Exception as exc:
        log.error("could not read GDMS credentials at %s: %s", path, exc)


def smtp_preflight():
    """
    Prove the alert path is reachable at startup, whether or not send_email is
    on, so a broken path is discovered now rather than by an alert that never
    arrives.

    peerwatch alerts via smtplib to smtp_host:smtp_port. The incumbent scripts
    use the `mail` command, which hands off to the sendmail binary and the
    local pickup queue - a different path entirely. One working proves nothing
    about the other.

    Connectivity only: connect, EHLO, NOOP, quit. Sends nothing, and cannot
    prove relay, SPF or delivery - only that something is listening and
    speaking SMTP.
    """
    if not CFG["send_email"]:
        return True
    host, port = CFG["smtp_host"], CFG["smtp_port"]
    try:
        with smtplib.SMTP(host, port, timeout=10) as srv:
            srv.ehlo_or_helo_if_needed()
            if CFG["smtp_starttls"]:
                srv.starttls(context=ssl.create_default_context())
            if CFG["smtp_user"]:
                srv.login(CFG["smtp_user"], CFG["smtp_pass"])
            srv.noop()
    except Exception as exc:
        log.error("SMTP preflight FAILED (%s:%s): %s -- alerts will NOT be "
                  "delivered%s. Fix before relying on this.",
                  host, port, exc,
                  "" if CFG["send_email"] else " once send_email is enabled")
        return False
    log.info("SMTP preflight OK (%s:%s), from=%s to=%s, send_email=%s",
             host, port, CFG["mail_from"], ", ".join(CFG["mail_to"]),
             CFG["send_email"])
    return True


def main():
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    check_gdms_config()
    smtp_preflight()
    con = db_connect()
    mode = ("remediation DRY-RUN" if CFG["remediate_dry_run"] else "REMEDIATION LIVE") \
        if CFG["remediate"] else "READ-ONLY"
    if CFG["remediate"] and not CFG["recovery_targets"]:
        mode = "MONITORING (no enrolled devices)"
    log.info("peerwatch starting (%s, grace=%ss, interval=%ss)",
             mode, CFG["grace_seconds"], CFG["poll_interval"])
    while RUNNING:
        started = time.time()
        try:
            tick(con)
        except Exception:
            con.rollback()
            log.exception("tick failed")
        sleep_for = max(1, CFG["poll_interval"] - (time.time() - started))
        for _ in range(int(sleep_for)):
            if not RUNNING:
                break
            time.sleep(1)
    con.close()


if __name__ == "__main__":
    main()
