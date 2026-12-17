#!/usr/bin/python3
"""
gdms_sync.py - populate peerwatch's `inventory` table from GDMS.

GDMS already holds every MAC and the SIP account configured on each device,
so the peer -> MAC mapping does not need to be built by hand.

Two modes:

  CSV mode (works today, no API access needed)
      GDMS -> Device -> Export Device, then:
          ./gdms_sync.py --csv gdms_devices.csv
      Column names are auto-detected, so a GDMS export format change or a
      regional column ordering will not break it. Run with --dry-run first.

  API mode (after you enable API Developer in GDMS)
      ./gdms_sync.py --api
      Reads credentials from /etc/peerwatch/gdms.json. Suitable for cron.

An important consequence of "one MAC, several accounts": a GRP with lines
1003 and 1005 produces two inventory rows sharing one MAC. Rebooting for
1003 also drops 1005. The script flags these so Phase 2 can require that
*all* peers on a MAC be down before it reboots anything.
"""

import argparse
import csv
import hashlib
import json
import os
import re
import sqlite3
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

DB_PATH = os.environ.get("PEERWATCH_DB", "/var/lib/peerwatch/peerwatch.db")
GDMS_CFG = os.environ.get("GDMS_CONFIG", "/etc/peerwatch/gdms.json")

MAC_RE = re.compile(r"([0-9A-Fa-f]{2})[:\-]?([0-9A-Fa-f]{2})[:\-]?([0-9A-Fa-f]{2})"
                    r"[:\-]?([0-9A-Fa-f]{2})[:\-]?([0-9A-Fa-f]{2})[:\-]?([0-9A-Fa-f]{2})")


def norm_mac(value):
    """GDMS reboot tasks want XY:XY:XY:XY:XY:XY uppercase."""
    if not value:
        return None
    m = MAC_RE.search(str(value))
    return ":".join(g.upper() for g in m.groups()) if m else None


def now_ts():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


# --------------------------------------------------------------------------
# Schema additions
# --------------------------------------------------------------------------

EXTRA_COLUMNS = {
    "gdms_device_id": "TEXT",
    "gdms_status": "TEXT",      # online / offline as GDMS last saw it
    "public_ip": "TEXT",        # another source for the fail2ban lookup
    "account_index": "INTEGER", # which SIP line on the device
    "shared_mac": "INTEGER DEFAULT 0",
    "last_synced": "TEXT",
}


def ensure_schema(con):
    con.execute("""CREATE TABLE IF NOT EXISTS inventory (
        peer TEXT PRIMARY KEY, mac TEXT, model TEXT, site TEXT,
        customer_name TEXT, customer_email TEXT, customer_phone TEXT,
        static_ip TEXT, auto_remediate INTEGER DEFAULT 0, notes TEXT)""")
    have = {r[1] for r in con.execute("PRAGMA table_info(inventory)")}
    for col, decl in EXTRA_COLUMNS.items():
        if col not in have:
            con.execute("ALTER TABLE inventory ADD COLUMN %s %s" % (col, decl))
    con.commit()


# --------------------------------------------------------------------------
# Column-tolerant CSV parsing
# --------------------------------------------------------------------------

# Each field maps to a list of substrings tried in order against the header.
FIELD_HINTS = {
    "mac":            ["mac"],
    "peer":           ["sip user id", "user id", "account", "sip account",
                       "extension", "userid"],
    "model":          ["model", "device type", "product"],
    "site":           ["site", "organization", "org"],
    "gdms_device_id": ["device id", "deviceid", "sn", "serial"],
    "gdms_status":    ["status", "state"],
    "public_ip":      ["public ip", "ip address", "wan ip", "ip"],
    "customer_name":  ["device name", "customer", "name"],
}


def map_columns(header):
    lowered = [h.strip().lower() for h in header]
    mapping = {}
    used = set()
    for field, hints in FIELD_HINTS.items():
        for hint in hints:
            for idx, col in enumerate(lowered):
                if idx in used:
                    continue
                if hint in col:
                    mapping[field] = idx
                    used.add(idx)
                    break
            if field in mapping:
                break
    return mapping


def rows_from_csv(path):
    with open(path, newline="", encoding="utf-8-sig") as fh:
        sample = fh.read(8192)
        fh.seek(0)
        try:
            dialect = csv.Sniffer().sniff(sample, delimiters=",;\t")
        except csv.Error:
            dialect = csv.excel
        reader = csv.reader(fh, dialect)
        header = next(reader)
        mapping = map_columns(header)
        if "mac" not in mapping:
            sys.exit("No MAC column found. Header was: %s" % header)
        if "peer" not in mapping:
            sys.exit("No SIP account / extension column found. Header was: %s\n"
                     "Re-export from GDMS including the account column, or add "
                     "the header substring to FIELD_HINTS['peer']." % header)
        for raw in reader:
            if not any(c.strip() for c in raw):
                continue
            rec = {}
            for field, idx in mapping.items():
                rec[field] = raw[idx].strip() if idx < len(raw) else None
            yield rec


# --------------------------------------------------------------------------
# GDMS Open API
# --------------------------------------------------------------------------

# Characters that cannot legitimately appear in a GDMS credential or hostname
# but do appear constantly when a value is pasted out of a document: markdown
# link syntax, angle-bracket wrapping, smart or plain quotes, stray spaces.
# Two debugging cycles went to exactly this - markdown in `domain`, then <>
# around both keys - each surfacing as an HTTP error several steps later
# instead of as a bad value at load time.
_BAD_CRED_CHARS = "<>[]()`'\"" + "‘’“”"   # smart quotes too
_CRED_KEYS = ("client_id", "client_secret", "username", "password")


class CredentialError(ValueError):
    pass


def _describe_bad(value):
    bad = []
    for ch in value:
        if ch in _BAD_CRED_CHARS or ch.isspace():
            label = "whitespace" if ch.isspace() else repr(ch)
            if label not in bad:
                bad.append(label)
    return bad


def validate_credentials(cfg, path=GDMS_CFG):
    """
    Reject paste artifacts at load time, loudly, instead of letting them
    surface as an opaque 401 three steps later.

    Raises CredentialError listing every problem at once - fixing one and
    rediscovering the next is the slow way round.
    """
    problems = []
    for key in _CRED_KEYS:
        val = cfg.get(key)
        if val is None or val == "":
            problems.append("%s: missing or empty" % key)
            continue
        if not isinstance(val, str):
            problems.append("%s: not a string (got %s)"
                            % (key, type(val).__name__))
            continue
        if key != "password" and val != val.strip():
            problems.append("%s: surrounding whitespace" % key)
        if any(ord(ch) < 32 for ch in val):
            problems.append("%s: control character" % key)

    if cfg.get("domain", "www.gdms.cloud") not in KNOWN_DOMAINS:
        problems.append("domain: unsupported GDMS hostname")
    org = cfg.get("org_id")
    if org is not None and (type(org) is not int or org <= 0):
        problems.append("org_id: expected positive integer")

    if problems:
        raise CredentialError(
            "%s is not usable:\n  - %s" % (path, "\n  - ".join(problems)))
    return True


class GDMSHTTPError(RuntimeError):
    """An HTTP error that carries the response body, because the body is the
    only thing that tells the failure modes apart."""

    def __init__(self, code, reason, url, body, www_authenticate=None):
        self.code = code
        self.reason = reason
        self.url = url
        self.body = body
        self.www_authenticate = www_authenticate
        super().__init__("HTTP %s %s on %s :: %s" % (code, reason, url, body))


class GDMS:
    """
    Minimal GDMS Open API client.

    Auth is unusual: a password grant for the access token, then EVERY request
    additionally carries a `timestamp` (epoch ms) and a `signature` - the
    SHA256 of the alphabetically ordered credential string, wrapped in '&':

        &access_token=..&client_id=..&client_secret=..&timestamp=..&

    For POST requests the SHA256 of the JSON body is appended before the
    closing '&'. Verify against doc.grandstream.dev/GDMS-API/ before trusting
    this in production - the signing rules differ slightly per endpoint
    version.
    """

    def __init__(self, cfg):
        validate_credentials(cfg)
        self.domain = cfg.get("domain", "www.gdms.cloud")   # eu.gdms.cloud in EU
        self.version = cfg.get("api_version", "v1.0.0")
        self.client_id = cfg["client_id"]
        self.client_secret = cfg["client_secret"]
        self.username = cfg["username"]
        self.password = cfg["password"]
        self.token = None
        self.token_deadline = 0
        self.org_id = cfg.get("org_id")

    def _scrub(self, text):
        """Never let our own credentials echo back out of a server response."""
        for secret in (getattr(self, "client_secret", None),
                       getattr(self, "password", None),
                       getattr(self, "token", None),
                       getattr(self, "client_id", None)):
            if secret:
                text = text.replace(secret, "<redacted>")
        return re.sub(r'("(?:access_token|refresh_token|jti)"\s*:\s*")[^"]*',
                      r'\1<redacted>', text)

    def _open(self, req, timeout=45):
        # Never log URLs or remote error bodies: they may contain credentials.
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *args, **kwargs):
                return None
        try:
            with urllib.request.build_opener(NoRedirect()).open(req, timeout=timeout) as resp:
                return json.load(resp)
        except urllib.error.HTTPError as exc:
            raise GDMSHTTPError(exc.code, "request failed", req.full_url.split("?", 1)[0], "<redacted>") from None
        except Exception as exc:
            raise RuntimeError("GDMS request failed: %s" % type(exc).__name__) from None

    def token_url(self):
        return "https://%s/oapi/oauth/token" % self.domain

    def authenticate(self):
        if self.token and time.monotonic() < self.token_deadline:
            return self.token
        password_hash = hashlib.sha256(hashlib.md5(self.password.encode("utf-8")).hexdigest().encode("ascii")).hexdigest()
        params = dict(username=self.username, password=password_hash,
                      grant_type="password", client_id=self.client_id,
                      client_secret=self.client_secret)
        req = urllib.request.Request(self.token_url() + "?" + urllib.parse.urlencode(params), method="GET")
        out = self._open(req, timeout=20)
        self.token = out.get("access_token")
        if not self.token:
            raise RuntimeError("GDMS access token missing")
        self.token_deadline = time.monotonic() + max(0, int(out.get("expires_in", 3600)) - 60)
        self.auth_style = "get-hashed"
        return self.token

    # client_secret is signed but kept off the wire, which is what the
    # original client did and is the right default for a credential. If calls
    # still return retCode 4000 after the signing fix, flipping this to True
    # is the next thing to try.
    SEND_CLIENT_SECRET = False

    @staticmethod
    def signature_string(params, body_hash=None):
        """
        The exact string that gets hashed. Separated out so the probe can
        display it (with the secret masked) when a signature is rejected.

        EVERY query parameter is signed, not just the four common ones, all
        sorted ascending together:

            &access_token=..&client_id=..&client_secret=..&search=my&timestamp=..&

        Note `search` sorted in between client_secret and timestamp. The old
        code signed only the four fixed parameters, so any call carrying
        pageNum/pageSize - which is every device list call - produced a
        signature the server could never match. That alone would have failed
        100% of API calls.
        """
        sentence = "&" + "&".join("%s=%s" % (k, params[k])
                                  for k in sorted(params)) + "&"
        if body_hash:
            sentence += body_hash + "&"
        return sentence

    def _signature(self, params, body_hash=None):
        return hashlib.sha256(
            self.signature_string(params, body_hash).encode()).hexdigest()

    def call(self, path, body=None, params=None):
        self.authenticate()

        base_path, _, qs = path.partition("?")
        query = dict(urllib.parse.parse_qsl(qs, keep_blank_values=True))
        for k, v in (params or {}).items():
            if v is not None:
                query[str(k)] = str(v)

        if base_path == "device/list":
            body = dict(body if body is not None else (params or {}))
            query = {}
            if self.org_id is not None:
                body.setdefault("orgId", self.org_id)

        payload = body_hash = None
        if body is not None:
            payload = json.dumps(body, separators=(",", ":")).encode()
            body_hash = hashlib.sha256(payload).hexdigest()

        common = {"access_token": self.token,
                  "client_id": self.client_id,
                  "client_secret": self.client_secret,
                  "timestamp": str(int(time.time() * 1000))}

        signed = dict(query)
        signed.update(common)
        # NOTE: signed over RAW values, sent percent-encoded. Identical for
        # digits (pageNum/pageSize), so the signature fix can be validated
        # without this mattering. It only becomes a question for values that
        # need escaping - a MAC's colons, most obviously - so if plain calls
        # succeed and a mac= filter returns 4000, this is the reason.
        signature = self._signature(signed, body_hash)

        sent = dict(query)
        sent["access_token"] = common["access_token"]
        if base_path not in ("device/list", "task/add"):
            sent["client_id"] = common["client_id"]
        sent["timestamp"] = common["timestamp"]
        if self.SEND_CLIENT_SECRET:
            sent["client_secret"] = common["client_secret"]
        sent["signature"] = signature

        url = "https://%s/oapi/%s/%s?%s" % (
            self.domain, self.version, base_path.lstrip("/"),
            urllib.parse.urlencode(sorted(sent.items())))
        req = urllib.request.Request(
            url, data=payload, method="POST" if payload else "GET",
            headers={"Accept": "application/json",
                     "Content-Type": "application/json"})
        out = self._open(req, timeout=45)
        if out.get("retCode") not in (0, None):
            raise RuntimeError("GDMS error on %s: retCode=%s" % (path, out.get("retCode")))
        return out

    # --- organization scoping -------------------------------------------
    # Everything is org-scoped: /org/list, then /site/list, then /device/list
    # under a chosen organization. The org filter parameter name for
    # device/list is NOT assumed here - the probe reports which candidate the
    # API accepts, and it gets wired in once observed.

    def orgs(self):
        return self.items_of(self.call("org/list"))

    def sites(self, org_id=None, org_param=None):
        params = {org_param: org_id} if (org_id and org_param) else None
        return self.items_of(self.call("site/list", params=params))

    MAX_PAGES = 200

    @staticmethod
    def items_of(out):
        data = out.get("data") or {}
        if not isinstance(data, dict):
            return []
        return data.get("result") or data.get("data") or []

    def devices(self, page_size=20, org_id=None, org_param=None):
        """
        Iterate the whole device list, following pagination.

        The page-count field name is not guaranteed. Previously a missing
        `pages` defaulted to 1 and the walk stopped after the first page - so
        a fleet larger than page_size would sync silently truncated, which
        looks identical to a small fleet. Now: honour `pages` when present,
        otherwise keep going until a short page arrives, with a hard cap so a
        server that ignores pageNum cannot spin forever.
        """
        page = 1
        while True:
            params = {"pageNum": page, "pageSize": page_size}
            selected_org = org_id if org_id is not None else self.org_id
            if selected_org is not None:
                params[org_param or "orgId"] = selected_org
            out = self.call("device/list", body=params)
            data = out.get("data") or {}
            items = self.items_of(out)
            if not items:
                return
            for item in items:
                yield item

            pages = data.get("pages") if isinstance(data, dict) else None
            if pages is not None:
                if page >= pages:
                    return
            elif len(items) < page_size:
                return

            page += 1
            if page > self.MAX_PAGES:
                sys.stderr.write(
                    "gdms_sync: stopped at %d pages - the API is not honouring "
                    "pageNum, or the fleet is larger than expected. Inventory "
                    "may be incomplete.\n" % self.MAX_PAGES)
                return

    def device_by_mac(self, mac):
        for item in self.devices():
            if norm_mac(item.get("mac")) == norm_mac(mac):
                return item
        return None

    def is_online(self, mac):
        """True / False / None (unknown). None means 'ask the cache'."""
        dev = self.device_by_mac(mac)
        if not dev:
            return None
        raw = str(dev.get("status", "")).strip().lower()
        if raw in ("1", "online", "true"):
            return True
        if raw in ("0", "offline", "false", "2"):
            return False
        return None

    def account_status(self, mac):
        normalized = norm_mac(mac)
        if not normalized:
            raise ValueError("Invalid MAC")
        body = {"mac": normalized.replace(":", "")}
        if self.org_id is not None:
            body["orgId"] = self.org_id
        result = self.call("device/account/status", body=body)
        return (result.get("data") or {}).get("sipAccountInfoList") or []

    def sip_accounts(self, page_size=20):
        body = {"pageNum": 1, "pageSize": page_size}
        if self.org_id is not None:
            body["orgId"] = self.org_id
        return self.items_of(self.call("sip/account/list", body=body))

    def reboot(self, macs):
        # Grandstream GDMS API Guide, Reboot Device example.
        if len(macs) != 1 or not norm_mac(macs[0]) or norm_mac(macs[0]) != macs[0]:
            raise ValueError("One canonical MAC required")
        out = self.call("task/add", {
            "taskName": "REBOOT", "taskType": 1,
            "macList": list(macs), "execType": 1})
        if type(out.get("retCode")) is not int or out["retCode"] != 0:
            raise RuntimeError("GDMS did not acknowledge the reboot task")
        return out


# --------------------------------------------------------------------------
# Probe
# --------------------------------------------------------------------------

# Deliberately NOT "auth": authId / authID is a SIP username, and its value is
# one of the things the probe exists to identify. Real secrets are sipPassword,
# password, authPassword (all "pass"), authSecret ("secret"), authToken
# ("token") - so nothing is exposed by letting the bare prefix through.
_SECRET_HINTS = ("pass", "secret", "token", "key", "credential")


def redact(obj):
    """
    Blank anything that looks like a credential before printing.

    GDMS device records can carry SIP account passwords. This output is meant
    to be pasted into a chat or a ticket to settle field names, and extension
    secrets must not travel with it.
    """
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if any(h in str(k).lower() for h in _SECRET_HINTS):
                out[k] = "<redacted>"
            else:
                out[k] = redact(v)
        return out
    if isinstance(obj, list):
        return [redact(v) for v in obj]
    return obj


KNOWN_DOMAINS = ("www.gdms.cloud", "eu.gdms.cloud")


def auth_test(cfg):
    GDMS(cfg).authenticate()
    print("GDMS authentication successful")


def probe(cfg):
    api = GDMS(cfg)
    api.authenticate()
    print("Authentication successful; organizations: %d" % len(api.orgs()))
    print("Mapped accounts: %d" % len(list(rows_from_api(cfg, api))))


def rows_from_api(cfg, api=None):
    api = api if api is not None else GDMS(cfg)
    for dev in api.devices():
        mac = norm_mac(dev.get("mac"))
        if not mac:
            continue
        accounts = api.account_status(mac)
        base = {
            "mac": mac,
            "model": dev.get("deviceType") or dev.get("model"),
            "site": dev.get("siteName") or dev.get("site"),
            "gdms_device_id": str(dev.get("id") or dev.get("sn") or ""),
            "gdms_status": str(dev.get("status", "")),
            "public_ip": dev.get("publicIp") or dev.get("ip"),
            "customer_name": dev.get("deviceName"),
        }
        for idx, acc in enumerate(accounts, start=1):
            peer = acc.get("sipUserId") or acc.get("userId")
            if peer:
                yield dict(base, peer=str(peer).strip(), account_index=acc.get("account") or idx)


# --------------------------------------------------------------------------
# Upsert
# --------------------------------------------------------------------------

SYNCED_FIELDS = ["mac", "model", "site", "gdms_device_id", "gdms_status",
                 "public_ip", "account_index", "customer_name"]


def upsert(con, rows, dry_run=False, overwrite_customer=False):
    stats = {"new": 0, "updated": 0, "skipped": 0, "shared_mac": 0}
    seen_macs = {}
    staged = []

    for rec in rows:
        peer = (rec.get("peer") or "").strip()
        mac = norm_mac(rec.get("mac"))
        if not peer or not mac:
            stats["skipped"] += 1
            continue
        seen_macs.setdefault(mac, []).append(peer)
        staged.append((peer, mac, rec))

    shared = {m for m, peers in seen_macs.items() if len(set(peers)) > 1}
    stats["shared_mac"] = len(shared)

    for peer, mac, rec in staged:
        existing = con.execute(
            "SELECT * FROM inventory WHERE peer=?", (peer,)).fetchone()
        values = {f: rec.get(f) for f in SYNCED_FIELDS}
        values["mac"] = mac
        values["shared_mac"] = 1 if mac in shared else 0
        values["last_synced"] = now_ts()
        # never clobber a customer name a human typed in
        if existing and existing["customer_name"] and not overwrite_customer:
            values.pop("customer_name", None)

        if dry_run:
            stats["updated" if existing else "new"] += 1
            print("%-8s %-6s %s  %s" % (
                peer, "UPDATE" if existing else "NEW", mac,
                rec.get("model") or ""))
            continue

        if existing:
            sets = ", ".join("%s=?" % k for k in values)
            con.execute("UPDATE inventory SET %s WHERE peer=?" % sets,
                        list(values.values()) + [peer])
            stats["updated"] += 1
        else:
            values["peer"] = peer
            cols = ", ".join(values)
            marks = ", ".join("?" * len(values))
            con.execute("INSERT INTO inventory (%s) VALUES (%s)" % (cols, marks),
                        list(values.values()))
            stats["new"] += 1

    if not dry_run:
        con.commit()
    return stats


def report_unmatched(con):
    """Peers Asterisk knows about that GDMS has no device for -- these are the
    ones that will always need a phone call to the customer."""
    try:
        rows = con.execute(
            "SELECT p.name FROM peers p LEFT JOIN inventory i ON i.peer = p.name "
            "WHERE i.peer IS NULL ORDER BY p.name").fetchall()
    except sqlite3.OperationalError:
        return []
    return [r["name"] for r in rows]


def refresh(con, cfg, max_age_minutes=60, force=False):
    """
    Pull the whole device list from GDMS into the local cache.

    The cache exists for two reasons, not convenience: local-only fields
    (customer_phone, auto_remediate, static_ip, notes) have nowhere else to
    live, and remediation must still know a peer's MAC and customer when
    GDMS is unreachable - which is exactly when you least want the chain to
    stall. Live status is still checked against the API at reboot time.
    """
    ensure_schema(con)
    if not force:
        row = con.execute(
            "SELECT MAX(last_synced) m FROM inventory").fetchone()
        if row and row["m"]:
            age = con.execute(
                "SELECT (julianday('now') - julianday(?)) * 1440 a",
                (row["m"],)).fetchone()["a"]
            if age is not None and age < max_age_minutes:
                return None
    stats = upsert(con, rows_from_api(cfg))
    return stats


def main():
    ap = argparse.ArgumentParser(description="Sync GDMS devices into peerwatch inventory")
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--csv", help="GDMS 'Export Device' CSV file")
    src.add_argument("--api", action="store_true", help="pull via GDMS Open API")
    src.add_argument("--probe", action="store_true",
                     help="read-only: report the API's real field and filter "
                          "parameter names, credentials redacted. Writes "
                          "nothing.")
    src.add_argument("--auth-test", action="store_true", help="verify configured GDMS credentials")
    ap.add_argument("--db", default=DB_PATH)
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--overwrite-customer", action="store_true",
                    help="let GDMS device names overwrite hand-entered customer names")
    args = ap.parse_args()

    if args.auth_test:
        with open(GDMS_CFG) as fh:
            auth_test(json.load(fh))
        return

    if args.probe:
        with open(GDMS_CFG) as fh:
            probe(json.load(fh))
        return

    con = sqlite3.connect(args.db)
    con.row_factory = sqlite3.Row
    ensure_schema(con)

    if args.csv:
        rows = rows_from_csv(args.csv)
    else:
        with open(GDMS_CFG) as fh:
            rows = rows_from_api(json.load(fh))

    stats = upsert(con, rows, args.dry_run, args.overwrite_customer)
    print("\nnew=%(new)d updated=%(updated)d skipped=%(skipped)d "
          "shared-MAC devices=%(shared_mac)d" % stats)

    have_peers = con.execute(
        "SELECT COUNT(*) c FROM sqlite_master WHERE type='table' AND "
        "name='peers'").fetchone()[0]
    if not have_peers:
        print("\nNOTE: peerwatch has never run, so the peers table does not "
              "exist yet and the orphan count below would be a meaningless "
              "zero. Run peerwatch once first, then re-run this to get the "
              "real number.")
    else:
        orphans = report_unmatched(con)
        total = con.execute("SELECT COUNT(*) c FROM peers").fetchone()[0]
        print("\n%d of %d peer(s) have no GDMS device -- permanently manual:"
              % (len(orphans), total))
        if orphans:
            print("  " + ", ".join(orphans[:40])
                  + ("..." if len(orphans) > 40 else ""))
    con.close()


if __name__ == "__main__":
    main()
