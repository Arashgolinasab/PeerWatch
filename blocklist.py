#!/usr/bin/python3
"""
blocklist.py - one interface over every way FreePBX can block an IP.

FreePBX blocks through two independent subsystems that share no state:

  1. Intrusion Detection   -> fail2ban            (Connectivity > Firewall >
                                                   Intrusion Detection)
  2. Responsive Firewall   -> ipset/iptables      (Firewall > Status >
                                                   Blocked Hosts)

Checking only fail2ban misses roughly half of real blocks. This module
checks both, plus a direct netfilter probe that catches anything either
subsystem (or a future one) has actually installed in the kernel.

Detection strategy, in order of reliability:
  - `ipset test`  : asks the kernel directly. Exit code 0 = the IP is in
                    that set. This is the ground truth and catches both
                    subsystems at once.
  - fail2ban-client : tells us *which jail*, so we can unban precisely.
  - iptables-save   : catches plain rules not backed by an ipset.

Can be run standalone for a quick manual check:
    ./blocklist.py 192.0.2.10
    ./blocklist.py --unblock 192.0.2.10
"""

import functools
import logging
import os
import re
import subprocess
import sys
import time

# Named _log, not log: unblock() uses `log` for its local list of result lines.
_log = logging.getLogger("peerwatch.blocklist")


def run(cmd, timeout=15):
    """
    Return (rc, stdout). Never raises.

    Note: capture_output= and text= are Python 3.7+. This server runs 3.6,
    so the older spellings are used deliberately - do not "modernise" them.
    """
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, universal_newlines=True,
                           timeout=timeout, check=False)
        return p.returncode, p.stdout
    except (subprocess.TimeoutExpired, FileNotFoundError, PermissionError):
        return 127, ""


def have(binary):
    return run(["which", binary])[0] == 0


# --------------------------------------------------------------------------
# Detection
# --------------------------------------------------------------------------

# Set by peerwatch from config["fail2ban_jails"] at startup. Empty = discover
# the jail list from fail2ban itself. Kept as a module global so the standalone
# CLI keeps working with no config file.
JAIL_OVERRIDE = []


def fail2ban_jails():
    if JAIL_OVERRIDE:
        return list(JAIL_OVERRIDE)
    rc, out = run(["fail2ban-client", "status"])
    if rc != 0:
        return []
    m = re.search(r"Jail list:\s*(.+)", out)
    return [j.strip() for j in m.group(1).split(",") if j.strip()] if m else []


# [ \t]* not \s*: \s matches newlines, so on a jail with zero bans - where the
# "IP list:" line is empty - a \s* would run straight past the line ending and
# capture the NEXT line, turning "`- Total banned: 0" into four "banned IPs".
_BANNED_COUNT_RE = re.compile(r"Currently banned:[ \t]*(\d+)")
# "IP list:" is the fail2ban 0.8.x spelling; "Banned IP list:" is 0.9+.
_IP_LIST_RE = re.compile(r"(?:Banned[ \t]+)?IP list:[ \t]*(.*)$")
# Second line of defence: an entry must at least be shaped like an address.
_IPISH_RE = re.compile(r"^[0-9a-fA-F.:]+$")


def _looks_like_ip(token):
    return bool(_IPISH_RE.match(token)) and ("." in token or ":" in token)


def parse_jail_status(out):
    """
    Read one `fail2ban-client status <jail>` block -> (parsed_ok, {ips}).

    parsed_ok=False means the output could not be read. That must never be
    confused with "zero bans", which is the whole reason this returns a pair.

    fail2ban 0.8.14 (this server) prints:

        `- action
           |- Currently banned: 6
           |  `- IP list:       192.0.2.20 192.0.2.21 ...
           `- Total banned:     12

    The label is "IP list:", nested under "Currently banned:". The previous
    regex looked for "Banned IP list:" - the 0.9+ spelling - so it matched
    nothing, and every ban on this box reported as "not blocked" with no
    error raised anywhere.

    A quiet jail prints "Currently banned: 0" with an EMPTY "IP list:" line.
    That is a successful parse of an empty set. Anchoring on the count is what
    tells the two apart: a count of 0 with no IPs is fine, a count above 0
    with no IPs means the format has moved again and we should say so.
    """
    count = None
    ips = set()
    for line in out.splitlines():
        if count is None:
            m = _BANNED_COUNT_RE.search(line)
            if m:
                count = int(m.group(1))
                continue
        lm = _IP_LIST_RE.search(line)
        if lm:
            ips |= {t for t in lm.group(1).split() if _looks_like_ip(t)}
    if count is None:
        return False, set()
    if count > 0 and not ips:
        return False, set()
    return True, ips


def fail2ban_hits(ip):
    """[('fail2ban', jail), ...] for every jail currently banning ip."""
    hits = []
    # fail2ban >= 1.0 can answer in one shot. Not a command in 0.8.x, where it
    # exits non-zero and this falls through to the per-jail walk.
    rc, out = run(["fail2ban-client", "banned"])
    if rc == 0 and ip in out:
        for chunk in re.finditer(r"'([^']+)':\s*\[([^\]]*)\]", out):
            jail, ips = chunk.group(1), chunk.group(2)
            if ip in re.findall(r"[0-9.]+", ips):
                hits.append(("fail2ban", jail))
        if hits:
            return hits

    unreadable = []
    for jail in fail2ban_jails():
        rc, out = run(["fail2ban-client", "status", jail])
        if rc != 0:
            unreadable.append(jail)
            continue
        ok, ips = parse_jail_status(out)
        if not ok:
            unreadable.append(jail)
            continue
        if ip in ips:
            hits.append(("fail2ban", jail))

    if unreadable:
        # Loud on purpose. fail2ban is the only detector with any coverage on
        # this host, so a jail we cannot read is a hole in the only thing
        # watching - not a detail.
        _log.error("could not read fail2ban status for jail(s): %s. Bans held "
                   "there will be reported as NOT BLOCKED.",
                   ", ".join(unreadable))
    return hits


def ipset_names():
    rc, out = run(["ipset", "list", "-n"])
    return out.split() if rc == 0 else []


# Set types that can hold an IP address at all. A bitmap:port set cannot, and
# `ipset test` against one errors every time - so testing it is both useless
# and misleading when counting coverage.
_IP_CAPABLE_TYPES = ("hash:ip", "hash:net", "bitmap:ip", "list:set")


def ipset_sets():
    """[{'name','type','entries'}] from `ipset list -t` (headers only)."""
    rc, out = run(["ipset", "list", "-t"])
    if rc != 0:
        return []
    sets, cur = [], None
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("Name:"):
            if cur:
                sets.append(cur)
            cur = {"name": line.split(":", 1)[1].strip(), "type": "",
                   "entries": None}
        elif cur is None:
            continue
        elif line.startswith("Type:"):
            cur["type"] = line.split(":", 1)[1].strip()
        elif line.startswith("Number of entries:"):
            try:
                cur["entries"] = int(line.split(":", 1)[1].strip())
            except ValueError:
                pass
    if cur:
        sets.append(cur)
    return sets


def ip_capable_sets():
    return [s for s in ipset_sets() if s["type"].startswith(_IP_CAPABLE_TYPES)]


def ipset_hits(ip):
    """[('ipset', setname), ...]. `ipset test` returns 0 when the IP is in."""
    hits = []
    for s in ip_capable_sets():
        rc, _ = run(["ipset", "test", s["name"], ip], timeout=5)
        if rc == 0:
            hits.append(("ipset", s["name"]))
    return hits


def iptables_hits(ip):
    rc, out = run(["iptables-save"])
    if rc != 0:
        return []
    for line in out.splitlines():
        if ip in line and ("DROP" in line or "REJECT" in line):
            return [("iptables", "raw rule")]
    return []


# --------------------------------------------------------------------------
# Responsive Firewall: xt_recent
#
# The Responsive Firewall does NOT use ipset or plain iptables rules on this
# box. It uses the kernel's xt_recent module, and the UI's "Blocked Attackers"
# list is the ATTACKER kernel list. From iptables-save:
#
#   -A fpbxratelimit -m recent --rcheck --seconds 86400 --hitcount 1   --name ATTACKER -j fpbxattacker
#   -A fpbxratelimit -m recent --rcheck --seconds 86400 --hitcount 200 --name REPEAT   -j fpbxattacker
#   -A fpbxknownreg  -m recent --remove --name REPEAT
#   -A fpbxknownreg  -m recent --remove --name ATTACKER
#
# ATTACKER holds blocked addresses only, with no whitelist interleaved. That
# is what makes it safe to read directly, and it is why this replaces the
# stubbed fwconsole f2bstatus reader: f2bstatus mixes ignored and banned
# addresses in one output, so matching it risked reporting a trusted address
# as blocked. Reading the kernel list is both safer and cheaper.
#
# Note fpbxknownreg: a successful registration clears the source from all four
# lists. That is FreePBX's own definition of "legitimate again", and removal
# below mirrors it.
# --------------------------------------------------------------------------

XT_RECENT_DIR = "/proc/net/xt_recent"
XT_BLOCK_LIST = "ATTACKER"       # 24h block; the UI's "Blocked Attackers"
XT_COUNTER_LIST = "REPEAT"       # hit counter; 200 hits promotes to ATTACKER
XT_REPEAT_PROMOTE_HITS = 200


def _xt_path(name):
    return os.path.join(XT_RECENT_DIR, name)


def xt_recent_available(name=XT_BLOCK_LIST):
    return os.access(_xt_path(name), os.R_OK)


def xt_recent_lookup(name, ip):
    """
    Is `ip` in the xt_recent list `name`? -> hit count, or None if absent.

    Streams the file and stops at the matching line. Deliberately a
    single-address lookup rather than a dict of everything blocked: peerwatch
    must never hold an enumeration of ATTACKER, because holding one invites
    acting on it, and the unblock rule is strictly "the IP attached to this
    open incident, or nothing".

    Line format, confirmed on this host:
      src=192.0.2.22 ttl: 113 last_seen: 5897187422 oldest_pkt: 172 5878717214, ...
    Everything after oldest_pkt is 200+ kernel timestamps; they are counted,
    never retained.
    """
    path = _xt_path(name)
    try:
        with open(path) as fh:
            for line in fh:
                if not line.startswith("src="):
                    continue
                fields = line.split()
                candidate = fields[0][4:]
                if candidate != ip:
                    continue
                try:
                    i = fields.index("oldest_pkt:")
                    return max(0, len(fields) - (i + 2))
                except ValueError:
                    return max(0, len(fields) - 7)
    except (IOError, OSError) as exc:
        _log.error("cannot read %s (%s). Responsive Firewall blocks will be "
                   "reported as NOT BLOCKED.", path, exc)
    return None


def xt_recent_hits(ip):
    """Blocking lists only. REPEAT is a counter, not a block."""
    return ([("xt_recent", XT_BLOCK_LIST)]
            if xt_recent_lookup(XT_BLOCK_LIST, ip) is not None else [])


def repeat_pressure(ip):
    """
    REPEAT hit count for `ip`, or None. Not a block - context.

    An address sitting at 180 hits is not blocked yet but is one burst away
    from being promoted to ATTACKER, which is worth saying in an escalation
    email.
    """
    return xt_recent_lookup(XT_COUNTER_LIST, ip)


COVERAGE_LOG_COOLDOWN = 3600
_coverage_last_logged = [None]

# The hourly rate limit is process-local, which is right for the daemon and
# useless for the CLI: every `./blocklist.py <ip>` is a fresh interpreter, so
# the window never carries and the caveat prints on every single run. In CLI
# mode the logger stays quiet entirely and __main__ prints one compact line
# AFTER the answer instead.
_cli_mode = [False]


def detector_coverage():
    """
    Which block detectors can actually see anything here -> (working, blind).

    Not cosmetic. A blind spot that returns a clean answer is worse than one
    that errors, and "not blocked" meaning "not in fail2ban" while a second
    mechanism was actively blocking is the exact failure this reports.

    ipset stays listed as a gap only when it genuinely has nothing to test
    against - on this host it holds one bitmap:port set for Let's Encrypt.
    That is now cosmetic rather than serious, because the Responsive Firewall
    turned out to live in xt_recent, which is read directly.
    """
    working, blind = [], []

    jails = fail2ban_jails()
    if jails:
        working.append("fail2ban (%d jails)" % len(jails))
    else:
        blind.append("fail2ban (no jails found)")

    if xt_recent_available():
        working.append("xt_recent (Responsive Firewall)")
    else:
        blind.append("xt_recent (%s unreadable)" % _xt_path(XT_BLOCK_LIST))

    sets = ip_capable_sets()
    if sets:
        working.append("ipset (%d set(s))" % len(sets))

    rc, _ = run(["iptables-save"])
    if rc == 0:
        working.append("iptables")
    else:
        blind.append("iptables-save (unavailable)")

    return working, blind


def coverage_summary():
    """One compact line, for the CLI and the escalation email. Shrinks to just
    the working detectors once there is no gap left to warn about."""
    working, blind = detector_coverage()
    text = ", ".join(working) or "nothing working"
    if blind:
        text += "; blind: " + ", ".join(blind)
    return text


def _warn_if_blind():
    if _cli_mode[0]:
        return
    now_m = time.monotonic()
    last = _coverage_last_logged[0]
    if last is not None and (now_m - last) < COVERAGE_LOG_COOLDOWN:
        return
    working, blind = detector_coverage()
    if not blind:
        return
    _coverage_last_logged[0] = now_m
    _log.warning("block detection incomplete - %s. \"not blocked\" means only "
                 "that the working detectors found nothing.",
                 coverage_summary())


def check(ip):
    """
    Every mechanism currently blocking ip -> [(kind, detail), ...]

    All detectors run, always. The previous version only consulted
    iptables/Responsive Firewall when fail2ban and ipset had found nothing,
    which meant an IP blocked by BOTH subsystems - the normal outcome when a
    phone retries a bad password - reported only the fail2ban half, and
    unblock() then cleared only that half and left the phone blocked.
    Intrusion Detection and Responsive Firewall share no state; neither one
    finding a block tells you anything about the other.

    An empty result triggers a rate-limited warning describing what was
    actually consulted, so "not blocked" is never mistaken for "nothing is
    blocking it" while detectors are missing.
    """
    if not ip:
        return []
    hits = []
    seen = set()
    for detector in (fail2ban_hits, xt_recent_hits, ipset_hits,
                     iptables_hits):
        for hit in detector(ip):
            if hit not in seen:
                seen.add(hit)
                hits.append(hit)
    if not hits:
        _warn_if_blind()
    return hits


def describe(hits):
    if not hits:
        return "not blocked"
    return ", ".join("%s:%s" % (k, d) for k, d in hits)


# --------------------------------------------------------------------------
# Removal
# --------------------------------------------------------------------------

def _run_step(cmd):
    rc, _ = run(cmd, timeout=60)
    return rc == 0, "%s -> rc=%d" % (" ".join(cmd), rc)


def _xt_write(path, command):
    """
    Send one command to an xt_recent proc file.

    procfs ignores O_TRUNC, so opening "w" and writing "-<ip>" removes that
    one entry - this is precisely what `echo -ip > /proc/...` does. On a
    REGULAR file the identical call truncates the whole thing instead. The
    guard exists because those two behaviours are indistinguishable from the
    caller and the failure mode is destroying the file: a misconfigured
    XT_RECENT_DIR must not be able to wipe anything.
    """
    if not os.path.abspath(path).startswith("/proc/"):
        raise IOError("refusing to write to %r: not a /proc path" % path)
    with open(path, "w") as fh:
        fh.write(command)


def _xt_remove_step(list_name, ip):
    """Kernel removal interface: write "-<ip>" to /proc/net/xt_recent/<list>,
    then re-read to confirm. The write returning no error is not evidence."""
    path = _xt_path(list_name)
    try:
        _xt_write(path, "-%s\n" % ip)
    except (IOError, OSError) as exc:
        return False, "write -%s > %s FAILED: %s" % (ip, path, exc)
    still = xt_recent_lookup(list_name, ip)
    if still is not None:
        return False, ("write -%s > %s returned no error but the address is "
                       "STILL present (%d hits)" % (ip, path, still))
    return True, "-%s > %s -> cleared" % (ip, path)


def _removal_steps(kind, detail, ip):
    """
    [(human_readable_command, runner)] for one (kind, detail) hit.
    runner() -> (ok, log_line). Empty list = no automatic removal.

    `fwconsole firewall unblock` used to sit here for the responsive and ipset
    cases. It does not exist on FreePBX 15, so every one of those removals
    returned non-zero and left the address blocked. Everything below is a
    confirmed interface on this host.
    """
    if kind == "fail2ban":
        cmd = ["fail2ban-client", "set", detail, "unbanip", ip]
        return [(" ".join(cmd), functools.partial(_run_step, cmd))]
    if kind == "ipset":
        cmd = ["ipset", "del", detail, ip]
        return [(" ".join(cmd), functools.partial(_run_step, cmd))]
    if kind == "xt_recent":
        # BOTH lists, always. An address in ATTACKER normally carries a high
        # REPEAT count, and the 200-hit rule re-blocks it on the next packet -
        # so clearing ATTACKER alone yields an unblock that reports success
        # and silently undoes itself. fpbxknownreg clears all four lists on a
        # successful registration; this mirrors the two that matter.
        return [("echo -%s > %s" % (ip, _xt_path(lst)),
                 functools.partial(_xt_remove_step, lst, ip))
                for lst in (XT_BLOCK_LIST, XT_COUNTER_LIST)]
    return []


def manual_unblock_commands(ip, hits):
    """The commands a human would run to clear ip, for the alert email. Same
    mapping unblock() uses, so the mail can never drift from the code."""
    out = []
    for kind, detail in hits:
        steps = _removal_steps(kind, detail, ip)
        if not steps:
            line = ("(no automatic removal for %s:%s - clear by hand)"
                    % (kind, detail))
            if line not in out:
                out.append(line)
            continue
        for human, _runner in steps:
            if human not in out:
                out.append(human)
    return out


def unblock(ip, hits=None, dry_run=False):
    """
    Clear ip from every mechanism blocking it.
    Returns (ok, [log lines]).
    """
    hits = check(ip) if hits is None else hits
    log = []
    if not hits:
        return True, ["%s was not blocked" % ip]

    ok = True
    for kind, detail in hits:
        steps = _removal_steps(kind, detail, ip)
        if not steps:
            ok = False
            log.append("no automatic removal for %s:%s" % (kind, detail))
            continue

        for human, runner in steps:
            if dry_run:
                log.append("WOULD RUN: %s" % human)
                continue
            step_ok, line = runner()
            ok = ok and step_ok
            log.append(line)

    if dry_run:
        return True, log

    remaining = check(ip)
    if remaining:
        log.append("STILL BLOCKED: %s" % describe(remaining))
        ok = False

    # A residual REPEAT count is not a block, so check() will not report it -
    # but leaving it means the 200-hit rule promotes the address straight back
    # into ATTACKER on the next packet. An unblock that undoes itself must not
    # report success.
    residue = repeat_pressure(ip)
    if residue is not None:
        log.append("STILL IN %s (%d hits): the address would be re-blocked on "
                   "the next burst" % (XT_COUNTER_LIST, residue))
        ok = False

    if ok:
        log.append("%s is now clear" % ip)
    return ok, log


def trust(ip, dry_run=False):
    """Permanent whitelist. The right answer for a customer with a static IP
    who keeps getting banned - better than unbanning them forever."""
    cmd = ["fwconsole", "firewall", "trust", ip]
    if dry_run:
        return True, ["WOULD RUN: %s" % " ".join(cmd)]
    rc, out = run(cmd, timeout=60)
    return rc == 0, ["%s -> rc=%d" % (" ".join(cmd), rc)]


if __name__ == "__main__":
    _cli_mode[0] = True
    args = sys.argv[1:]
    do_unblock = "--unblock" in args
    args = [a for a in args if not a.startswith("--")]
    if not args:
        sys.exit("usage: blocklist.py [--unblock] <ip>")
    target = args[0]
    found = check(target)
    # Answer first, caveat second, one line each. At 2am the result is what
    # you need, not four lines of preamble to scroll past.
    print("%s: %s" % (target, describe(found)))
    print("  detection: %s" % coverage_summary())
    if do_unblock and found:
        ok, lines = unblock(target, found)
        print("\n".join(lines))
        sys.exit(0 if ok else 1)
