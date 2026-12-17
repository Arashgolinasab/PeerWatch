#!/usr/bin/python3
"""
remediation.py - the state machine that actually fixes things.

Design intent: fix it silently, escalate only on failure.

    peer down 5 min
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
itself - those land in the database and the weekly summary instead.

Every stage transition is appended to the incident's attempt log, so the
escalation email reads like a handover note rather than an alert.
"""

import json
import os
import subprocess
import time
from datetime import datetime, timedelta, timezone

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
# If Stage 3 shows UNKNOWN is ambiguous on this box, add it to this set. That
# is the only edit required - both gates and all three mail paths read it.
UNCLASSIFIED_STATUSES = frozenset({"UNPARSED"})

# Everything barred from the unblock/reboot chain, for whatever reason.
NO_REMEDIATION_STATUSES = AUTH_FAILURE_STATUSES | UNCLASSIFIED_STATUSES


def _norm(status):
    return (status or "").strip().upper()


def is_auth_failure(status):
    return _norm(status) in AUTH_FAILURE_STATUSES


def is_unclassified(status):
    return _norm(status) in UNCLASSIFIED_STATUSES


def blocks_remediation(status):
    return _norm(status) in NO_REMEDIATION_STATUSES

# stage -> how long to wait before judging the step a failure
STAGE_WAIT = {
    "WAIT_UNBLOCK": 180,   # 3 min
    "WAIT_REBOOT": 300,    # 5 min
}


def reboot_enabled(cfg):
    """Remote reboot is opt-in; the GDMS task payload is unverified."""
    return bool(cfg.get("remediate_reboot", False))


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
    """One reboot per device per N hours, plus a global cap so a carrier-side
    outage cannot trigger a fleet-wide reboot storm."""
    per_dev = con.execute(
        "SELECT COUNT(*) c FROM reboots WHERE mac=? AND at >= datetime(?, ?)",
        (mac, ts(), "-%d hours" % cfg["reboot_cooldown_hours"])).fetchone()["c"]
    if per_dev:
        return False, ("device rebooted within the last %dh"
                       % cfg["reboot_cooldown_hours"])

    globally = con.execute(
        "SELECT COUNT(*) c FROM reboots WHERE at >= datetime(?, ?)",
        (ts(), "-%d minutes" % cfg["global_window_minutes"])).fetchone()["c"]
    if globally >= cfg["global_max_reboots"]:
        return False, ("global reboot cap reached (%d in %d min) - this looks "
                       "like a network-wide problem, not a single device"
                       % (globally, cfg["global_window_minutes"]))
    return True, ""


def busy(peer):
    """Never reboot a phone that is on a call."""
    try:
        p = subprocess.run(["asterisk", "-rx", "core show channels concise"],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           universal_newlines=True, timeout=15)
    except Exception:
        return False
    return any("/%s-" % peer in ln or "/%s@" % peer in ln
               for ln in p.stdout.splitlines())


def shared_mac_blockers(con, inc, mac):
    """A GRP with lines 1003 and 1005 shares one MAC. Rebooting for 1003
    would drop 1005's call. Only reboot when every peer on the MAC is down."""
    peers = [r["peer"] for r in con.execute(
        "SELECT peer FROM inventory WHERE mac=?", (mac,))]
    still_up = []
    for p in peers:
        if p == inc["peer"]:
            continue
        row = con.execute("SELECT up FROM peers WHERE name=?", (p,)).fetchone()
        if row and row["up"]:
            still_up.append(p)
    return still_up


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
        "SELECT 1 FROM ip_history WHERE peer=? AND ip=?",
        (inc["peer"], ip)).fetchone()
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
        "SELECT peer, at FROM unblocks WHERE ip=? AND at >= datetime(?, ?) "
        "ORDER BY at DESC LIMIT 1",
        (ip, ts(), "-%d seconds" % window)).fetchone()


def do_unblock(con, inc, cfg, dry_run):
    ip = inc["last_ip"]

    # Checked before the hit test on purpose. A sibling incident may have
    # cleared this IP seconds ago, in which case check() now returns nothing -
    # and treating "not blocked" as "so reboot it" would restart a phone that
    # is about to re-register on its own. Wait instead.
    if ip:
        prior = recent_unblock(con, ip, cfg)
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

    trusted, why = ip_is_trustworthy(con, inc)
    if not trusted:
        set_unblock_result(con, inc["id"],
                           "blocked by %s, NOT cleared (%s)"
                           % (blocklist.describe(hits), why))
        log_attempt(con, inc["id"], "UNBLOCK",
                    "blocked by %s but NOT unblocking: %s"
                    % (blocklist.describe(hits), why))
        set_stage(con, inc["id"], _next_after_unblock(cfg))
        return

    ok, lines = blocklist.unblock(ip, hits, dry_run=dry_run)
    # Recorded even in dry-run, unlike reboots. A dry run is meant to show you
    # what would happen, and "one unblock, four peers waiting on it" IS what
    # would happen - five WOULD-RUN lines for one address would misrepresent it.
    con.execute("INSERT INTO unblocks(ip, peer, at, incident_id, ok, dry_run) "
                "VALUES(?,?,?,?,?,?)",
                (ip, inc["peer"], ts(), inc["id"], 1 if ok else 0,
                 1 if dry_run else 0))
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


def do_reboot(con, inc, cfg, dry_run, gdms):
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
                    "there is no device to reboot. Unblocking still applies; "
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
    if not inv["auto_remediate"]:
        log_attempt(con, inc["id"], "REBOOT",
                    "auto_remediate is off for this peer - not rebooting")
        set_stage(con, inc["id"], "ESCALATE")
        return

    mac = inv["mac"]

    if inv["shared_mac"]:
        others = shared_mac_blockers(con, inc, mac)
        if others:
            log_attempt(con, inc["id"], "REBOOT",
                        "device shared with %s which is still registered - "
                        "rebooting would drop their line" % ", ".join(others))
            set_stage(con, inc["id"], "ESCALATE")
            return

    # Live status beats the cache here. A device with no internet cannot be
    # rebooted remotely - that is the "customer must power cycle it" case,
    # and finding out now saves five minutes of waiting for nothing.
    online = None
    try:
        online = gdms.is_online(mac)
    except Exception as exc:
        log_attempt(con, inc["id"], "REBOOT",
                    "could not reach GDMS for a live status check (%s) - "
                    "falling back to cached status %s"
                    % (exc, inv["gdms_status"] or "unknown"))
    if online is False:
        log_attempt(con, inc["id"], "REBOOT",
                    "GDMS reports this device OFFLINE - it has no path to the "
                    "internet, so a remote reboot cannot reach it. The "
                    "customer needs to power cycle it.")
        set_stage(con, inc["id"], "ESCALATE")
        return

    if busy(inc["peer"]):
        log_attempt(con, inc["id"], "REBOOT", "peer has an active channel - "
                    "deferring, will retry next pass")
        return  # stay in REBOOT, try again next tick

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

    try:
        gdms.reboot([mac])
        con.execute("INSERT INTO reboots(mac, peer, at, incident_id) "
                    "VALUES(?,?,?,?)", (mac, inc["peer"], ts(), inc["id"]))
        log_attempt(con, inc["id"], "REBOOT",
                    "GDMS reboot task sent for %s (%s)"
                    % (mac, inv["model"] or "unknown model"))
        set_stage(con, inc["id"], "WAIT_REBOOT")
    except Exception as exc:
        log_attempt(con, inc["id"], "REBOOT", "GDMS reboot FAILED: %s" % exc)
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

    banned_in = inc["banned_in"] or ""
    if banned_in and inc["last_ip"]:
        seen = con.execute("SELECT COUNT(*) c FROM unblocks WHERE ip=?",
                           (inc["last_ip"],)).fetchone()["c"]
        if "xt_recent" in banned_in:
            # The Responsive Firewall blocks any source sending unregistered
            # traffic for 24 hours. Unlike fail2ban it is not about
            # authentication failures, so this says nothing about the
            # Intrusion Detection ignore list - a stale password, a NAT
            # timeout or a registration storm is enough.
            lines += [
                "",
                "The Responsive Firewall was holding this address, not "
                "fail2ban.",
                "That list blocks any source sending unregistered traffic for "
                "24h,",
                "so a stale secret, a NAT timeout or a registration storm is "
                "enough",
                "to land a legitimate phone in it.",
            ]
        else:
            lines += [
                "",
                "fail2ban was holding this address, which means it is NOT in "
                "the",
                "Intrusion Detection ignore list. That usually means a device "
                "on an",
                "address we have not seen before.",
            ]
        if seen > 1:
            lines.append("")
            lines.append("This address has now been cleared %d times - it "
                         "keeps coming back." % seen)
        lines += [
            "",
            "If this address is legitimate and stable, the durable fix is to",
            "whitelist it rather than keep clearing it:",
            "",
            "    fwconsole firewall trust %s" % inc["last_ip"],
            "",
            "Confirm it belongs to the customer first.",
        ]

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

def advance(con, inc, cfg, gdms, send_mail):
    """Move one open incident forward by at most one stage."""
    if paused():
        return
    dry_run = cfg.get("remediate_dry_run", True)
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

    if stage == "UNBLOCK":
        do_unblock(con, inc, cfg, dry_run)

    elif stage == "WAIT_UNBLOCK":
        if stage_expired(inc):
            log_attempt(con, inc["id"], "WAIT_UNBLOCK",
                        "still down %d s after unblock" % STAGE_WAIT[stage])
            set_stage(con, inc["id"], _next_after_unblock(cfg))

    elif stage == "REBOOT":
        do_reboot(con, inc, cfg, dry_run, gdms)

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
    fixed_by = {
        "WAIT_UNBLOCK": "unblocking the IP",
        "REBOOT": "unblocking the IP",
        "WAIT_REBOOT": "the GDMS reboot",
        "UNBLOCK": "itself",
    }.get(stage, "itself")

    log_attempt(con, inc["id"], "RESOLVED", "peer re-registered - fixed by %s"
                % fixed_by)
    con.execute("UPDATE incidents SET state='CLOSED', closed_at=?, stage=?,"
                " resolution=? WHERE id=?",
                (ts(), "CLOSED", "recovered: %s" % fixed_by, inc["id"]))

    if inc["notified"]:
        send_mail("[RESOLVED] %s is back" % inc["peer"],
                  "%s re-registered at %s UTC, after you were already "
                  "notified.\nRecovered by: %s\n"
                  % (inc["peer"], ts(), fixed_by))
