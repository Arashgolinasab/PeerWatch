#!/usr/bin/python3
"""
remediation.py - the state machine that actually fixes things.

Design intent: fix it silently, escalate only on failure.

    peer down 2 min
        |
        v
    [UNBLOCK]  is the IP blocked anywhere? clear it.
        |          (skipped instantly if nothing is blocking)
        v  wait 3 min, re-check
    [REBOOT]   GDMS reboot task by MAC
        |
        v  wait 5 min, re-check
    [ESCALATE] one email: here is everything I tried, it is still down

If the peer comes back at any point the incident closes and the remaining
steps are cancelled. No email is sent for anything the machine fixed by
itself - those land in the database.

Every stage transition is appended to the incident's attempt log, so the
escalation email reads like a handover note rather than an alert.
"""

import json
import re
from ipaddress import IPv4Address
import os
import subprocess
import time
from datetime import datetime, timedelta, timezone
import logging

import blocklist

TS_FMT = "%Y-%m-%d %H:%M:%S"
PAUSE_FILE = "/etc/peerwatch/PAUSE"

# Down is not one condition. These two mean the device is REACHING us and
# being refused on credentials - the opposite of a network or power fault.
#
#   - A reboot cannot fix a wrong secret, so it is pure disruption.
#   - FORBIDDEN is exactly what trips fail2ban, so the IP on record may be an
#     attacker who was banned for guessing this extension. Unblocking it would
#     hand the door back to them. ip_is_trustworthy() would refuse an IP it
#     never watched register, but that is incidental protection; this is the
#     intentional kind.
AUTH_FAILURE_STATUSES = frozenset({"FORBIDDEN", "REJECTED"})

# Statuses peerwatch could not classify. Distinct from Unmonitored, which is
# "qualify is off, no opinion is possible" and is dropped before it ever gets
# here. UNPARSED means we know the peer is not OK and do not know why.
#
# Such a peer alerts but never remediates. Skipping it outright would put a
# blind spot in a system whose whole job is not missing outages - you would
# hear about it from the customer. Treating it as down would act on a parse we
# already know failed. So: raise the alarm, touch nothing.
#
OUTAGE_STATUSES = frozenset({"UNREACHABLE", "UNAVAILABLE"})
UNCLASSIFIED_STATUSES = frozenset({"UNKNOWN", "UNPARSED", "INVALID", "NONQUAL"})


def _norm(status):
    return (status or "").strip().upper()


def is_auth_failure(status):
    return _norm(status) in AUTH_FAILURE_STATUSES


def is_unclassified(status):
    return _norm(status) in UNCLASSIFIED_STATUSES


def blocks_remediation(status):
    return _norm(status) not in OUTAGE_STATUSES

# stage -> how long to wait before judging the step a failure
STAGE_WAIT = {
    "WAIT_UNBLOCK": 180,   # 3 min
    "WAIT_REBOOT": 300,    # 5 min
}


def reboot_enabled(cfg):
    return cfg.get("remediate_reboot") is True


def _next_after_unblock(cfg):
    return "REBOOT" if reboot_enabled(cfg) else "ESCALATE"


def now():
    return datetime.now(timezone.utc)


def ts():
    return now().strftime(TS_FMT)


def parse(text):
    return datetime.strptime(text, TS_FMT).replace(tzinfo=timezone.utc)


def paused():
    """Kill switch. `touch /etc/peerwatch/PAUSE` halts all actions instantly
    without stopping monitoring."""
    return os.path.exists(PAUSE_FILE)


# --------------------------------------------------------------------------
# Attempt log
# --------------------------------------------------------------------------

def log_attempt(con, inc_id, stage, message):
    row = con.execute("SELECT attempts FROM incidents WHERE id=?",
                      (inc_id,)).fetchone()
    entries = json.loads(row["attempts"]) if row and row["attempts"] else []
    logging.getLogger("peerwatch").info("Incident #%s [%s] %s", inc_id, stage, message)
    entries.append({"at": ts(), "stage": stage, "msg": message})
    con.execute("UPDATE incidents SET attempts=? WHERE id=?",
                (json.dumps(entries), inc_id))
    return entries


def set_unblock_result(con, inc_id, text):
    """One-line summary of what the unblock stage actually did, so the
    escalation email can state it without the reader parsing the attempt log."""
    con.execute("UPDATE incidents SET unblock_result=? WHERE id=?",
                (text, inc_id))


def set_stage(con, inc_id, stage):
    con.execute("UPDATE incidents SET stage=?, stage_since=? WHERE id=?",
                (stage, ts(), inc_id))


def stage_expired(inc):
    wait = STAGE_WAIT.get(inc["stage"])
    if wait is None:
        return True
    return (now() - parse(inc["stage_since"])).total_seconds() >= wait


# --------------------------------------------------------------------------
# Guardrails
# --------------------------------------------------------------------------

def rate_ok(con, mac, cfg):
    """Count reservations, including requests without a definitive response."""
    minutes = cfg["reboot_cooldown_minutes"]
    per_dev = con.execute(
        "SELECT 1 FROM reboots WHERE mac=? AND at > datetime(?, ?) LIMIT 1",
        (mac, ts(), "-%d minutes" % minutes)).fetchone()
    if per_dev:
        return False, "reboot request within the last %d minutes" % minutes

    globally = con.execute(
        "SELECT COUNT(*) c FROM reboots WHERE at >= datetime(?, ?)",
        (ts(), "-%d minutes" % cfg["global_window_minutes"])).fetchone()["c"]
    if globally >= cfg["global_max_reboots"]:
        return False, ("global reboot cap reached (%d in %d min) - this looks "
                       "like a network-wide problem, not a single device"
                       % (globally, cfg["global_window_minutes"]))
    return True, ""


def idle(peers):
    """Fail closed on missing CLI, command errors or malformed channel output."""
    try:
        p = subprocess.run(["asterisk", "-rx", "core show channels concise"],
                           capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return False
    return (p.returncode == 0 and not p.stderr.strip()
            and all("!" in line and not any(re.search(r"/" + re.escape(peer) + r"[-@!]", line)
                                       for peer in peers)
                    for line in p.stdout.splitlines() if line.strip()))


def refuse(con, inc, reason):
    log_attempt(con, inc["id"], inc["stage"], reason)
    set_stage(con, inc["id"], "ESCALATE")


def eligible(con, inc, cfg):
    peer = inc["peer"]
    target = cfg.get("recovery_targets", {}).get(peer)
    if (not target or inc["peer_kind"] != "extension" or not re.fullmatch(r"[0-9]{1,20}", peer)
            or inc["peer_status"] not in OUTAGE_STATUSES):
        return False
    try:
        ip = IPv4Address(target["ip"])
    except (KeyError, ValueError, TypeError):
        return False
    if (str(ip) != inc["last_ip"] or ip.is_unspecified or ip.is_multicast
            or ip.is_loopback or ip.is_reserved):
        return False
    row = con.execute("SELECT up,last_ip,last_seen_up FROM peers WHERE name=?", (peer,)).fetchone()
    return bool(row and not row["up"] and row["last_ip"] == str(ip)
                and row["last_seen_up"] and 0 <= (now() - parse(row["last_seen_up"])).total_seconds() <= 3600
                and ip_is_trustworthy(con, inc)[0])


def ip_is_trustworthy(con, inc):
    """
    Only auto-unblock an IP we personally watched register successfully as
    this peer. An IP merely scraped from failed-attempt logs might belong to
    an attacker guessing that extension - unbanning it would be handing the
    door back to them.
    """
    ip = inc["last_ip"]
    if not ip:
        return False, "no IP known"
    seen = con.execute(
        "SELECT 1 FROM ip_history WHERE peer=? AND ip=? AND last_seen >= datetime(?, '-1 hour')",
        (inc["peer"], ip, ts())).fetchone()
    if seen:
        return True, ""
    return False, ("IP %s was never observed registering as %s - it may be an "
                   "attacker guessing this extension. Not auto-unblocking."
                   % (ip, inc["peer"]))


# --------------------------------------------------------------------------
# Stages
# --------------------------------------------------------------------------

def recent_unblock(con, ip, cfg):
    """
    Has this IP already been unblocked, for any peer, inside the window?

    Blocks are per-IP; incidents are per-peer. Multiple extensions may share
    a public IP, so one block can produce several incidents.
    """
    window = int(cfg.get("unblock_dedupe_seconds", 300))
    return con.execute(
        "SELECT peer, at, ok FROM unblocks WHERE ip=? AND dry_run=? AND at >= datetime(?, ?) "
        "ORDER BY at DESC LIMIT 1",
        (ip, int(cfg.get("remediate_dry_run", True)), ts(), "-%d seconds" % max(window, 300))).fetchone()


def do_unblock(con, inc, cfg, dry_run, still_down):
    ip = inc["last_ip"]

    # Checked before the hit test on purpose. A sibling incident may have
    # cleared this IP seconds ago, in which case check() now returns nothing -
    # and treating "not blocked" as "so reboot it" would restart a phone that
    # is about to re-register on its own. Wait instead.
    if ip:
        prior = recent_unblock(con, ip, cfg)
        if prior and not prior["ok"]:
            return refuse(con, inc, "Previous unblock failed or was interrupted")
        if prior:
            log_attempt(con, inc["id"], "UNBLOCK",
                        "%s was already unblocked at %s for %s - several peers "
                        "share this address, so this is the same block. Not "
                        "repeating it; waiting for the re-registration."
                        % (ip, prior["at"], prior["peer"]))
            set_stage(con, inc["id"], "WAIT_UNBLOCK")
            return

    hits = blocklist.check(ip) if ip else []

    if not hits:
        pressure = blocklist.repeat_pressure(ip) if ip else None
        note = ""
        if pressure is not None:
            note = (" (but sitting at %d hits in %s - %d promotes it to a "
                    "24h block)" % (pressure, blocklist.XT_COUNTER_LIST,
                                    blocklist.XT_REPEAT_PROMOTE_HITS))
        set_unblock_result(con, inc["id"], "not blocked")
        log_attempt(con, inc["id"], "UNBLOCK",
                    "%s not blocked%s" % (ip or "no IP known", note))
        set_stage(con, inc["id"], _next_after_unblock(cfg))
        return

    allowed = {("xt_recent", blocklist.XT_BLOCK_LIST), ("fail2ban", "asterisk"),
               ("fail2ban", "asterisk-iptables")}
    if not set(hits).issubset(allowed):
        return refuse(con, inc, "Unapproved firewall block type or jail")
    if not still_down(inc) or paused() or not eligible(con, inc, cfg):
        return refuse(con, inc, "Cannot reconfirm outage before unblock")
    # Commit a reservation before external I/O. A crash must not replay a write.
    row = con.execute("INSERT INTO unblocks(ip,peer,at,incident_id,ok,dry_run) "
                      "VALUES(?,?,?,?,0,?)", (ip, inc["peer"], ts(), inc["id"], int(dry_run)))
    set_stage(con, inc["id"], "ESCALATE")
    con.commit()
    try:
        ok, lines = blocklist.unblock(ip, hits, dry_run=dry_run)
    except Exception as exc:
        return refuse(con, inc, "Unblock error: " + type(exc).__name__)
    con.execute("UPDATE unblocks SET ok=? WHERE id=?", (int(ok), row.lastrowid))
    con.execute("UPDATE incidents SET banned_in=? WHERE id=?",
                (blocklist.describe(hits), inc["id"]))
    log_attempt(con, inc["id"], "UNBLOCK",
                "was blocked by %s; unblock %s\n    %s"
                % (blocklist.describe(hits),
                   "simulated" if dry_run else ("ok" if ok else "FAILED"),
                   "\n    ".join(lines)))

    # unblock() returns False when the IP is STILL blocked afterwards - it
    # re-checks. The old code discarded that and advanced regardless, so a
    # half-cleared IP (fail2ban dropped, Responsive Firewall still holding it)
    # burned three minutes and then rebooted a phone that could not have
    # registered anyway. Rebooting cannot clear a firewall block, so hand it
    # straight to a human with the attempt log intact.
    # dry_run always returns ok=True, so this cannot fire during dry runs.
    if not ok:
        set_unblock_result(con, inc["id"],
                           "was blocked by %s, clear attempt FAILED"
                           % blocklist.describe(hits))
        log_attempt(con, inc["id"], "UNBLOCK",
                    "IP is still blocked after the unblock attempt - "
                    "escalating rather than waiting on a block that is still "
                    "in place")
        set_stage(con, inc["id"], "ESCALATE")
        return

    set_unblock_result(
        con, inc["id"],
        "was blocked by %s, %s" % (blocklist.describe(hits),
                                   "WOULD have been cleared (dry-run)"
                                   if dry_run else "cleared successfully"))
    set_stage(con, inc["id"], "WAIT_UNBLOCK")


def do_reboot(con, inc, cfg, dry_run, gdms, still_down):
    # Second gate. advance() already refuses these; this one means a future
    # caller cannot reach the reboot path around it.
    if blocks_remediation(inc["peer_status"]):
        log_attempt(con, inc["id"], "REBOOT",
                    "refusing to reboot: peer status %s is %s"
                    % (inc["peer_status"],
                       "a credential refusal, not a reachability fault"
                       if is_auth_failure(inc["peer_status"])
                       else "unclassified, so we do not know a reboot is the "
                            "right action"))
        set_stage(con, inc["id"], "ESCALATE")
        return

    # Trunks are statically configured peers - no Dyn flag in `sip show peers`.
    # There is no customer handset behind one, so there is nothing to reboot.
    # The inventory check below would refuse anyway (a trunk has no GDMS
    # device), but relying on that would make this an accident rather than a
    # decision.
    if (inc["peer_kind"] or "") == "trunk":
        log_attempt(con, inc["id"], "REBOOT",
                    "peer is a trunk (statically configured, no Dyn flag) - "
                    "there is no device to reboot. "
                    "rebooting never will.")
        set_stage(con, inc["id"], "ESCALATE")
        return

    inv = con.execute("SELECT * FROM inventory WHERE peer=?",
                      (inc["peer"],)).fetchone()

    if not inv or not inv["mac"]:
        log_attempt(con, inc["id"], "REBOOT",
                    "no GDMS device for this peer - cannot reboot remotely")
        set_stage(con, inc["id"], "ESCALATE")
        return
    mac = inv["mac"]
    target = cfg["recovery_targets"][inc["peer"]]
    if not reboot_enabled(cfg) or target.get("mac") != mac:
        return refuse(con, inc, "No matching enrolled device for reboot")
    members = {r["peer"] for r in con.execute(
        "SELECT peer FROM inventory WHERE mac=?", (mac,))}
    approved = {peer for peer, entry in cfg["recovery_targets"].items()
                if entry.get("mac") == mac}
    if members != approved or (inv["shared_mac"] and len(members) < 2):
        return refuse(con, inc, "Inventory differs from enrolled device accounts")
    if len(members) > 1 and not all(
            cfg["recovery_targets"][peer].get("allow_shared") is True
            and cfg["recovery_targets"][peer].get("ip") == target["ip"]
            and re.fullmatch(r"[0-9]{1,20}", peer) for peer in members):
        return refuse(con, inc, "Shared reboot requires approval for every line")
    try:
        if not gdms.org_id:
            return refuse(con, inc, "GDMS organization not configured")
        accounts = gdms.account_status(mac)
        live = [str(a.get("sipUserId") or a.get("userId") or "").strip()
                for a in accounts]
        if set(live) != members or len(live) != len(members):
            return refuse(con, inc, "Live account list differs from approved lines")
    except Exception as exc:
        return refuse(con, inc, "GDMS verification failed: " + type(exc).__name__)
    if blocklist.check(inc["last_ip"]):
        return refuse(con, inc, "Address still blocked")
    if not still_down(inc) or not eligible(con, inc, cfg):
        return refuse(con, inc, "Cannot reconfirm outage before reboot")
    if not idle(members):
        return refuse(con, inc, "Active channel or idle status unknown")

    ok, why = rate_ok(con, mac, cfg)
    if not ok:
        log_attempt(con, inc["id"], "REBOOT", "not rebooting: %s" % why)
        set_stage(con, inc["id"], "ESCALATE")
        return

    if dry_run:
        log_attempt(con, inc["id"], "REBOOT",
                    "WOULD send GDMS REBOOT task for %s" % mac)
        set_stage(con, inc["id"], "WAIT_REBOOT")
        return

    if paused():
        return refuse(con, inc, "Recovery paused")
    con.execute("INSERT INTO reboots(mac, peer, at, incident_id) "
                "VALUES(?,?,?,?)", (mac, inc["peer"], ts(), inc["id"]))
    set_stage(con, inc["id"], "ESCALATE")
    log_attempt(con, inc["id"], "REBOOT", "Reserved one GDMS request for %s" % mac)
    con.commit()
    try:
        gdms.reboot([mac])
        log_attempt(con, inc["id"], "REBOOT",
                    "GDMS reboot task sent for %s (%s)"
                    % (mac, inv["model"] or "unknown model"))
        set_stage(con, inc["id"], "WAIT_REBOOT")
    except Exception as exc:
        log_attempt(con, inc["id"], "REBOOT", "GDMS reboot unconfirmed: %s" % type(exc).__name__)
        set_stage(con, inc["id"], "ESCALATE")


def build_escalation(con, inc, cfg=None):
    """
    The escalation email IS the product on this deployment - there is no
    reboot stage to fall back on, so everything needed to act has to be in
    one place: who is down, for how long, on which address, whether anything
    was blocking it and by which mechanism, what the unblock did, and who the
    customer is.
    """
    cfg = cfg or {}
    inv = con.execute("SELECT * FROM inventory WHERE peer=?",
                      (inc["peer"],)).fetchone()
    entries = json.loads(inc["attempts"]) if inc["attempts"] else []
    down_min = int((now() - parse(inc["down_since"])).total_seconds() / 60)

    auth = is_auth_failure(inc["peer_status"])
    unclassified = is_unclassified(inc["peer_status"])
    if auth:
        headline = "%s is refusing to authenticate." % inc["peer"]
    elif unclassified:
        headline = ("%s is down and peerwatch could not classify its status."
                    % inc["peer"])
    else:
        headline = "%s is still down. Over to you." % inc["peer"]

    scope = ("unblock, then device reboot" if reboot_enabled(cfg)
             else "unblock only (device reboot not configured)")
    lines = [
        headline,
        "",
        "  peer        %s%s" % (inc["peer"],
                                " (trunk)" if inc["peer_kind"] == "trunk"
                                else ""),
        "  down for    %d minutes (since %s UTC)" % (down_min, inc["down_since"]),
        "  driver      %s" % (inc["tech"] or "-"),
        "  status      %s" % (inc["peer_status"] or "-"),
        "  last IP     %s" % (inc["last_ip"] or "unknown"),
        "  blocked     %s" % (inc["banned_in"] or "no"),
        "  unblock     %s" % (inc["unblock_result"] or "not attempted"),
        "  remediation %s" % scope,
        "  detection   %s" % blocklist.coverage_summary(),
    ]
    if unclassified:
        lines += [
            "",
            "peerwatch does not recognise the status word in this peer's row,",
            "so it deliberately did NOT unblock anything and did NOT reboot",
            "the device - acting on a parse it knows failed could clear the",
            "wrong firewall entry or restart a working phone. It alerted",
            "instead. The raw line, whitespace collapsed:",
            "",
            "    %s" % (inc["raw_status"] or "(not captured)"),
            "",
            "Treat this as an unhandled case: if the status is legitimate,",
            "it needs adding to classify_chansip() in peerwatch.py.",
        ]
    if auth:
        lines += [
            "",
            "This is a CREDENTIAL refusal, not a network or power fault. The",
            "device is reaching the PBX and being turned away. Nothing was",
            "unblocked and nothing was rebooted, on purpose:",
            "",
            "  - a reboot cannot fix a wrong secret",
            "  - %s is what trips fail2ban, so the IP above may belong to"
            % (inc["peer_status"] or "this status"),
            "    someone brute-forcing this extension rather than to your",
            "    customer. Confirm whose it is BEFORE unbanning it.",
            "",
            "Check the secret on the device against the extension config.",
        ]
    if inv:
        lines += [
            "",
            "  device      %s  %s" % (inv["mac"] or "-", inv["model"] or ""),
            "  customer    %s  %s" % (inv["customer_name"] or "-",
                                      inv["customer_phone"] or ""),
            "  site        %s" % (inv["site"] or "-"),
            "  GDMS said   %s (as of last sync)" % (inv["gdms_status"] or "-"),
        ]
    else:
        lines += ["", "  device      no inventory entry for this peer"]

    if inc["banned_in"]:
        lines += ["", "Review SIP authentication and firewall logs before changing access policy."]

    lines += ["", "What was tried automatically:", ""]
    for e in entries:
        lines.append("  %s  [%s]" % (e["at"], e["stage"]))
        for ln in e["msg"].split("\n"):
            lines.append("      %s" % ln)
    lines += ["", "Nothing further is automated for this peer. Over to you."]

    if inv and inv["customer_phone"]:
        lines += ["", "Customer contact: %s" % inv["customer_phone"]]
    return "\n".join(lines)


# --------------------------------------------------------------------------
# Entry point, called once per incident per tick
# --------------------------------------------------------------------------

def retry_presence_alert(con, inc, cfg, send_mail):
    """Retry the original observation, never turn an SMTP failure into a reboot."""
    if inc["notified"]:
        return
    event = json.loads(inc["attempts"])[-1]
    peer = inc["peer"]
    offline = event["stage"] == "DEVICE_OFFLINE"
    subject = ("[OFFLINE] Device offline - extension " if offline else
               "[CHECK] Device status unconfirmed - extension ") + peer
    body = ("Extension %s has been unreachable since %s UTC.\n"
            "Checked at %s UTC. %s\nNo reboot was requested.\n"
            % (peer, inc["down_since"], event["at"], event["msg"]))
    body += ("Check power, PoE, cabling and site connectivity." if offline else
             "Check the GDMS connection and device mapping.")
    if cfg.get("send_email") and not send_mail(subject, body):
        return
    con.execute("UPDATE incidents SET notified=? WHERE id=?",
                (int(bool(cfg.get("send_email"))), inc["id"]))
    set_stage(con, inc["id"], "ESCALATED")


def presence_alert(con, inc, cfg, gdms, send_mail, still_down):
    """Return True when this incident must not proceed to a corrective action."""
    status = inc["peer_status"]
    if status not in OUTAGE_STATUSES or inc["peer_kind"] != "extension":
        return False
    row = con.execute("SELECT mac FROM inventory WHERE peer=?", (inc["peer"],)).fetchone()
    target = cfg.get("recovery_targets", {}).get(inc["peer"], {})
    mac = target.get("mac") or (row and row["mac"])
    if not mac:
        return False  # Unmapped peers can alert or use an explicit unblock-only policy.
    presence = None
    try:
        if row and mac == row["mac"] and gdms.org_id:
            presence = gdms.is_online(mac)
    except Exception as exc:
        logging.getLogger("peerwatch").warning("GDMS status unavailable: %s", type(exc).__name__)
    if presence is True:
        return False
    if not still_down(inc):
        return True  # Discard a stale observation. Reassess on the next poll.
    offline = presence is False
    reason = "Asterisk reports %s. " % status + (
        "GDMS reports offline." if offline else "GDMS presence could not be verified.")
    log_attempt(con, inc["id"], "DEVICE_OFFLINE" if offline else "STATUS_UNCONFIRMED", reason)
    set_stage(con, inc["id"], "PRESENCE_ALERT")
    fresh = con.execute("SELECT * FROM incidents WHERE id=?", (inc["id"],)).fetchone()
    retry_presence_alert(con, fresh, cfg, send_mail)
    return True


def advance(con, inc, cfg, gdms, send_mail, still_down):
    """Move one open incident forward by at most one stage."""
    if cfg.get("remediate") is not True:
        return
    dry_run = cfg.get("remediate_dry_run") is not False
    stage = inc["stage"] or "UNBLOCK"
    status = inc["peer_status"]

    # Some statuses never enter the unblock/reboot chain. Checked here rather
    # than inside each stage so there is one gate, and again inside do_reboot
    # so a future caller cannot route around it. Both paths still escalate,
    # so nothing goes unreported - they skip the actions, not the alarm.
    if blocks_remediation(status) and stage in ("UNBLOCK", "REBOOT"):
        if is_auth_failure(status):
            why = ("peer status is %s - the device is reaching us and being "
                   "refused on credentials. A reboot cannot fix a wrong "
                   "secret, and the IP on record may be an attacker who was "
                   "banned for guessing this extension. Skipping unblock and "
                   "reboot; escalating as an auth failure." % status)
        else:
            why = ("peer status could not be classified (raw: %r). The peer is "
                   "not OK, but acting on a parse we know failed could unblock "
                   "the wrong IP or reboot a working phone. Skipping unblock "
                   "and reboot; escalating so it is not missed."
                   % (inc["raw_status"] or status))
        log_attempt(con, inc["id"], stage, why)
        set_stage(con, inc["id"], "ESCALATE")
        return

    if stage in ("UNBLOCK", "REBOOT"):
        if presence_alert(con, inc, cfg, gdms, send_mail, still_down):
            return
        if paused() or not eligible(con, inc, cfg):
            return refuse(con, inc, "Paused, unapproved target or stale registration")
    if stage == "UNBLOCK":
        do_unblock(con, inc, cfg, dry_run, still_down)

    elif stage == "WAIT_UNBLOCK":
        if stage_expired(inc):
            log_attempt(con, inc["id"], "WAIT_UNBLOCK",
                        "still down %d s after unblock" % STAGE_WAIT[stage])
            set_stage(con, inc["id"], _next_after_unblock(cfg))

    elif stage == "REBOOT":
        do_reboot(con, inc, cfg, dry_run, gdms, still_down)

    elif stage == "WAIT_REBOOT":
        if stage_expired(inc):
            log_attempt(con, inc["id"], "WAIT_REBOOT",
                        "still down %d s after reboot" % STAGE_WAIT[stage])
            set_stage(con, inc["id"], "ESCALATE")

    elif stage == "ESCALATE":
        if not inc["notified"]:
            fresh = con.execute("SELECT * FROM incidents WHERE id=?",
                                (inc["id"],)).fetchone()
            if is_auth_failure(status):
                subject = ("[AUTH] %s - refused on credentials (%s)"
                           % (inc["peer"], status))
            elif is_unclassified(status):
                subject = ("[UNCLASSIFIED] %s is down - peerwatch could not "
                           "read its status" % inc["peer"])
            elif reboot_enabled(cfg):
                subject = ("[DOWN] %s - automatic recovery failed"
                           % inc["peer"])
            else:
                # No reboot stage exists, so nothing "failed" - it is simply
                # still down after the one thing we can do. The IP goes in the
                # subject because it is the first thing you need at 2am.
                subject = ("[DOWN] %s still down (%s)"
                           % (inc["peer"], inc["last_ip"] or "no IP known"))
            if not send_mail(subject, build_escalation(con, fresh, cfg)):
                return
            con.execute("UPDATE incidents SET notified=1 WHERE id=?",
                        (inc["id"],))
            set_stage(con, inc["id"], "ESCALATED")


def close(con, inc, cfg, send_mail):
    """Peer came back. Record which stage fixed it; stay quiet unless the
    human was already told about this incident."""
    stage = inc["stage"] or "UNBLOCK"
    result = "reachable again at stage %s" % stage
    log_attempt(con, inc["id"], "RESOLVED", result)
    con.execute("UPDATE incidents SET state='CLOSED', closed_at=?, stage=?,"
                " resolution=? WHERE id=?",
                (ts(), "CLOSED", result, inc["id"]))

    if inc["notified"]:
        send_mail("[RESOLVED] %s is back" % inc["peer"],
                  "%s re-registered at %s UTC, after you were already "
                  "notified.\nObservation: %s\n"
                  % (inc["peer"], ts(), result))
