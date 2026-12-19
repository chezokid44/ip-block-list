#!/usr/bin/env python3
"""IP blocklist scanner: log scanning, SQLite database, export and git upload.

Reads SSH login failures (from /var/log/auth.log, or from journald when that
file does not exist) and Apache/nginx access logs. It counts failures per IP
in SQLite and lists an IP once it reaches the threshold (default 3). Listed
IPs never expire. IPs on the allowlist are never counted or listed.

Python 3 standard library only.

Usage:
  ipblocklist.py [-c CONFIG] scan [-v]   read new log lines and update the DB
  ipblocklist.py [-c CONFIG] list [--all]
                                         print listed IPs, one per line, or
                                         every IP seen with its counts
  ipblocklist.py [-c CONFIG] show IP     show the counters for one IP
  ipblocklist.py [-c CONFIG] stats       show totals
  ipblocklist.py [-c CONFIG] allow list|add IP [-m NOTE]|remove IP
                                         show or edit the allowlist
  ipblocklist.py [-c CONFIG] users list|add NAME|remove NAME
                                         show or edit the watched SSH usernames
  ipblocklist.py [-c CONFIG] usernames list [--all]
                                         SSH usernames tried in failed logins
  ipblocklist.py [-c CONFIG] usernames allow list|add NAME|remove NAME
                                         usernames never published
  ipblocklist.py [-c CONFIG] proxy list|update-cloudflare
                                         show the trusted proxy ranges, or
                                         download Cloudflare's current ranges
  ipblocklist.py [-c CONFIG] export [-o FILE] [--no-header]
                                         write listed IPs to blocklist.txt
                                         (and tried usernames to usernames.txt)
  ipblocklist.py [-c CONFIG] publish [--no-scan] [-v]
                                         scan, export, then commit and push the
                                         blocklist to its git repo

The default config path is /etc/ip-blocklist/config.ini. Every setting has a
default, so the file is optional (see config.example.ini).
"""

import argparse
import configparser
import contextlib
import fcntl
import fnmatch
import glob
import ipaddress
import json
import os
import pwd
import re
import shlex
import subprocess
import sys
import tempfile
import time
from collections import defaultdict
from datetime import datetime, timezone
import sqlite3

DEFAULT_CONFIG_PATH = "/etc/ip-blocklist/config.ini"

DEFAULTS = {
    "general": {
        "database": "/var/lib/ip-blocklist/blocklist.db",
        "threshold": "3",
        "allowlist": "/etc/ip-blocklist/allowlist.txt",
        # Skip private, loopback, link-local and other non-public addresses.
        "ignore_private": "yes",
    },
    "ssh": {
        "enabled": "yes",
        # auto: use log_files if any exist, otherwise journald.
        "source": "auto",
        "log_files": "/var/log/auth.log",
        "journal_identifiers": "sshd sshd-session",
        # Usernames to watch: an attempt on one of these counts as a failure
        # even when sshd logs no "Failed ..." line for it (key-only servers).
        "watch_users_file": "/etc/ip-blocklist/watch-users.txt",
    },
    "http": {
        "enabled": "yes",
        "log_files": "/var/log/apache2/*access.log /var/log/nginx/*access.log",
        "statuses": "404",
        # Paths browsers request on their own; a 404 on these is not counted.
        "ignore_paths": "/favicon.ico /robots.txt /apple-touch-icon*.png",
    },
    "proxy": {
        # Reverse proxies, load balancers and tunnels in front of the web
        # server (IPs/CIDRs). A request logged from one of these is counted
        # against the client IP the proxy passed on (CF-Connecting-IP,
        # X-Forwarded-For or X-Real-IP, when the log records them), and the
        # proxy itself is never counted or listed.
        "trusted_proxies": "",
        # yes: also trust Cloudflare's published ranges and CF-Connecting-IP.
        "cloudflare": "no",
        # Cloudflare's ranges, refreshed by `proxy update-cloudflare` and by
        # the daily publish. The built-in copy is used until it exists.
        "cloudflare_ranges_file": "/var/lib/ip-blocklist/cloudflare-ips.txt",
    },
    "export": {
        # Put this inside your local copy of the git repo.
        "output": "/var/lib/ip-blocklist/repo/blocklist/blocklist.txt",
        # '#' comment lines at the top: title, count, last change time.
        "header": "yes",
        "title": "IP blocklist: IPs with 3 or more failed logins or 404 errors",
        # Add "# reason" after each IP, e.g. "1.2.3.4 # SSH failed login".
        "reasons": "yes",
        # yes = keep the entries already in the file (for example ones
        # uploaded by another server) and only add to them; no = replace the
        # file with this server's own list. Allowlisted IPs are always removed.
        "merge": "yes",
    },
    "usernames": {
        # Keep the usernames tried in failed SSH logins and publish the ones
        # tried from at least min_ips different IPs as a second list.
        "enabled": "yes",
        # Empty = usernames.txt next to [export] output.
        "output": "",
        "min_ips": "2",
        # Names (or patterns like mike*) that are never published.
        "allowlist": "/etc/ip-blocklist/usernames-allow.txt",
        # Never publish the name of a login account on this server
        # (UID 1000 and up), so the list can't give away real usernames.
        "skip_local_users": "yes",
        "title": "SSH usernames tried in failed logins",
    },
    "git": {
        # The repo is the git clone that contains [export] output.
        "remote": "origin",
        "branch": "main",
        "author_name": "IP Blocklist Bot",
        "author_email": "ip-blocklist@localhost",
        # Private key of a GitHub deploy key with write access. Leave empty
        # to use root's normal SSH setup or a credential helper.
        "ssh_key": "",
        "timeout": "300",
    },
}

# ---------------------------------------------------------------- parsing

SSHD_TAG = re.compile(r"\bsshd(?:-session)?\[(\d+)\]: ")
# How a connection that tried an existing user ends when no password or key
# was accepted. Counted only for watched usernames, and only when nothing
# else from the same sshd process was counted already.
SSH_SESSION_END = re.compile(
    r"^(?:Connection closed by|Disconnected from|Connection reset by) "
    r"authenticating user (\S+) (\S+) port \d+")
REPEATED = re.compile(r"^message repeated (\d+) times: \[ ?(.*?) ?\]$")
SSH_FAILURES = [
    # One line per failed attempt for an existing user.
    re.compile(r"^Failed \S+ for (?!invalid user )\S.* from (\S+)(?: port \d+)?"),
    # One line per connection for a user that does not exist. "Failed ... for
    # invalid user" lines are not counted, so this attempt is counted once.
    re.compile(r"^Invalid user .*? from (\S+)(?: port \d+)?"),
]

# The username an sshd line is about, for the usernames list: (name, ip).
SSH_USERNAME = [
    re.compile(r"^Failed \S+ for (?:invalid user )?(.*?) from (\S+)(?: port \d+|$)"),
    re.compile(r"^Invalid user (.*?) from (\S+)(?: port \d+|$)"),
    re.compile(r"^(?:Connection closed by|Disconnected from|Connection reset by) "
               r"(?:authenticating|invalid) user (.*?) (\S+) port \d+"),
]
# What may appear in the published usernames list. Anything else (spaces,
# '@' as in email addresses, control characters) is kept out of it.
PUBLISHABLE_USERNAME = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,31}\$?$")

HTTP_LINE = re.compile(
    r'^(?:\S+ )?(\S+) \S+ \S+ \[[^\]]*\] "((?:[^"\\]|\\.)*)" (\d{3})(?: |$)'
)
# The rest of an access log line after the status: quoted fields ("referer"),
# name="value" fields (x_forwarded_for="1.2.3.4") and bare words. A quoted
# field is read whole, so text inside a user agent can never pose as a field.
LOG_TOKEN = re.compile(r'\s*(?:"(?:[^"\\]|\\.)*"|([A-Za-z][\w-]*)="((?:[^"\\]|\\.)*)"|\S+)')
# name="value" fields that carry the client IP a proxy passed on.
PROXY_FIELDS = ("cf_connecting_ip", "x_forwarded_for", "x_real_ip")


def normalize_ip(text):
    """Return an ipaddress object for text, or None. IPv4-mapped IPv6 becomes
    IPv4, so the same address is always stored the same way."""
    text = text.strip().strip("[]")
    text = text.split("%", 1)[0]
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return None
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return ip


def parse_ssh_message(message):
    """Parse an sshd message (without the syslog prefix).
    Returns (ip, count) or None."""
    message = message.strip()
    count = 1
    m = REPEATED.match(message)
    if m:
        count, message = int(m.group(1)), m.group(2)
    for pattern in SSH_FAILURES:
        m = pattern.match(message)
        if m:
            ip = normalize_ip(m.group(1))
            return (ip, count) if ip else None
    return None


def split_auth_log_line(line):
    """(message, pid) for an sshd line of auth.log, or None."""
    m = SSHD_TAG.search(line)
    if not m:
        return None
    return line[m.end():], m.group(1)


def parse_watched_attempt(message, watch_users):
    """(ip, username) when a connection for a watched username ended without
    logging in, else None."""
    if not watch_users:
        return None
    m = SSH_SESSION_END.match(message.strip())
    if not m or m.group(1) not in watch_users:
        return None
    ip = normalize_ip(m.group(2))
    return (ip, m.group(1)) if ip else None


def parse_ssh_username(message):
    """(username, ip) for an sshd line that names the user tried, else None."""
    message = message.strip()
    m = REPEATED.match(message)
    if m:
        message = m.group(2)
    for pattern in SSH_USERNAME:
        m = pattern.match(message)
        if m:
            ip = normalize_ip(m.group(2))
            return (m.group(1), ip) if ip and m.group(1) else None
    return None


def parse_auth_log_line(line):
    m = SSHD_TAG.search(line)
    if not m:
        return None
    return parse_ssh_message(line[m.end():])


def log_fields(rest):
    """name="value" fields of the end of an access log line, names in lower
    case with '-' as '_'. Only PROXY_FIELDS are kept."""
    fields = {}
    for m in LOG_TOKEN.finditer(rest):
        if m.group(1):
            name = m.group(1).lower().replace("-", "_")
            if name in PROXY_FIELDS:
                fields[name] = m.group(2)
    return fields


def parse_http_line(line, statuses, ignore_paths=()):
    """Parse a combined/common/vhost_combined access log line.
    Returns (ip, 1, status, fields) when the status is one of statuses, else
    None. ip is the address that connected; fields holds the client IP
    headers the log recorded (see log_fields)."""
    m = HTTP_LINE.match(line)
    if not m or int(m.group(3)) not in statuses:
        return None
    parts = m.group(2).split(" ")
    if len(parts) >= 2 and ignore_paths:
        path = parts[1].split("?", 1)[0]
        if any(fnmatch.fnmatchcase(path, p) for p in ignore_paths):
            return None
    ip = normalize_ip(m.group(1))
    if not ip:
        return None
    return (ip, 1, int(m.group(3)), log_fields(line[m.end():]))


def header_ip(text):
    """An IP from a header value: "1.2.3.4", "1.2.3.4:5678", "[2001:db8::1]:80".
    None for "-", empty or anything else."""
    text = text.strip()
    ip = normalize_ip(text)
    if ip is None and text.count(":") == 1:  # IPv4 with a port
        ip = normalize_ip(text.split(":")[0])
    if ip is None and text.startswith("[") and "]:" in text:
        ip = normalize_ip(text[1:text.index("]")])
    return ip


def real_client_ip(peer, fields, proxies, cloudflare=False):
    """The client behind a request. A peer that is not a trusted proxy is the
    client. From a trusted proxy, the client is CF-Connecting-IP (Cloudflare
    only), else the right-most X-Forwarded-For entry that is not a trusted
    proxy (entries further left are whatever the client sent, so they can be
    faked), else X-Real-IP. None when the log does not say: only proxies."""
    if peer not in proxies:
        return peer
    if cloudflare:
        ip = header_ip(fields.get("cf_connecting_ip", ""))
        if ip is not None and ip not in proxies:
            return ip
    chain = [p for p in fields.get("x_forwarded_for", "").split(",") if p.strip()]
    for item in reversed(chain):
        ip = header_ip(item)
        if ip is None:
            break  # junk: nothing to the left of it can be trusted
        if ip not in proxies:
            return ip
    ip = header_ip(fields.get("x_real_ip", ""))
    if ip is not None and ip not in proxies:
        return ip
    return None


# -------------------------------------------------------------- allowlist

class Allowlist:
    """IPs and CIDR ranges, one per line. '#' starts a comment."""

    def __init__(self, path=None):
        self.networks = []
        if path and os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                for n, line in enumerate(f, 1):
                    entry = line.split("#", 1)[0].strip()
                    if not entry:
                        continue
                    try:
                        net = ipaddress.ip_network(entry, strict=False)
                    except ValueError:
                        warn(f"allowlist {path}:{n}: not an IP or CIDR: {entry!r}")
                        continue
                    self.networks.append(net)

    def __contains__(self, ip):
        return any(ip.version == n.version and ip in n for n in self.networks)


# Cloudflare's published ranges (https://www.cloudflare.com/ips/), as of
# 2026-12-11. `proxy update-cloudflare` downloads the current list.
CLOUDFLARE_RANGES = """
173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 141.101.64.0/18
108.162.192.0/18 190.93.240.0/20 188.114.96.0/20 197.234.240.0/22
198.41.128.0/17 162.158.0.0/15 104.16.0.0/13 104.24.0.0/14 172.64.0.0/13
131.0.72.0/22 2400:cb00::/32 2606:4700::/32 2803:f800::/32 2405:b500::/32
2405:8100::/32 2a06:98c0::/29 2c0f:f248::/32
""".split()
CLOUDFLARE_URLS = ("https://www.cloudflare.com/ips-v4", "https://www.cloudflare.com/ips-v6")


class TrustedProxies(Allowlist):
    """[proxy] trusted_proxies, plus Cloudflare's ranges when enabled."""

    def __init__(self, cfg):
        super().__init__()
        self.cloudflare = cfg.getboolean("proxy", "cloudflare")
        self.cloudflare_source = None
        for entry in cfg.get("proxy", "trusted_proxies").replace(",", " ").split():
            try:
                self.networks.append(parse_allow_entry(entry))
            except ValueError:
                warn(f"[proxy] trusted_proxies: not an IP or CIDR: {entry!r}")
        if self.cloudflare:
            path = cfg.get("proxy", "cloudflare_ranges_file")
            nets = read_ranges(path)
            self.cloudflare_source = path if nets else "built-in list"
            self.networks.extend(nets or [ipaddress.ip_network(n) for n in CLOUDFLARE_RANGES])


def read_ranges(path):
    """CIDR ranges from a file (one per line, '#' comments); [] if missing."""
    nets = []
    for line in _read_lines_of(path) if path else []:
        net = _entry_of(line)
        if net is not None:
            nets.append(net)
    return nets


def protected(cfg):
    """Everything that must never be counted or listed: the allowlist and the
    trusted proxies."""
    allow = Allowlist(cfg.get("general", "allowlist"))
    allow.networks.extend(TrustedProxies(cfg).networks)
    return allow


def update_cloudflare_ranges(path, timeout=20):
    """Download Cloudflare's ranges into path. Returns how many ranges."""
    import urllib.request
    nets = []
    for url in CLOUDFLARE_URLS:
        req = urllib.request.Request(url, headers={"User-Agent": "ip-blocklist"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            text = r.read(100000).decode("ascii", "replace")
        got = [ipaddress.ip_network(l.strip()) for l in text.splitlines() if l.strip()]
        if not got:
            raise ValueError(f"{url} returned no ranges")
        nets.extend(got)
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    _write_atomic(path, f"# Cloudflare IP ranges, downloaded {stamp}\n"
                  + "".join(f"{n}\n" for n in nets))
    return len(nets)


def refresh_cloudflare_ranges(cfg, max_age=7 * 86400):
    """Best effort, from the daily publish: refresh Cloudflare's ranges when
    they are enabled and more than a week old. Never fails the run."""
    if not cfg.getboolean("proxy", "cloudflare"):
        return
    path = cfg.get("proxy", "cloudflare_ranges_file")
    try:
        if time.time() - os.stat(path).st_mtime < max_age:
            return
    except FileNotFoundError:
        pass
    try:
        update_cloudflare_ranges(path)
    except (OSError, ValueError) as e:
        warn(f"could not refresh Cloudflare's IP ranges ({e}); "
             "using the copy already there")


def parse_allow_entry(text):
    """An IP or CIDR as an ip_network, IPv4-mapped IPv6 turned into IPv4."""
    ip = normalize_ip(text)
    if ip is not None:
        return ipaddress.ip_network(ip)
    try:
        return ipaddress.ip_network(text.strip(), strict=False)
    except ValueError:
        raise ValueError(f"not an IP address or CIDR range: {text!r}")


def format_allow_entry(net):
    return str(net.network_address) if net.prefixlen == net.max_prefixlen else str(net)


def _entry_of(line):
    entry = line.split("#", 1)[0].strip()
    if not entry:
        return None
    try:
        return parse_allow_entry(entry)
    except ValueError:
        return None


def allowlist_add(path, text, note=""):
    """Add an IP/CIDR to the allowlist file. Returns (added, covering) where
    covering is the existing entry that already allows it, if any."""
    net = parse_allow_entry(text)
    for existing in Allowlist(path).networks:
        if existing.version == net.version and net.subnet_of(existing):
            return False, existing
    lines = _read_lines_of(path)
    if lines and not lines[-1].endswith("\n"):
        lines[-1] += "\n"
    note = " ".join(note.split())  # one line, no surprises
    lines.append(format_allow_entry(net) + (f"  # {note}" if note else "") + "\n")
    _write_atomic(path, "".join(lines))
    return True, None


def allowlist_remove(path, text):
    """Remove an exact IP/CIDR entry (and its comment) from the allowlist.
    Returns how many lines were removed."""
    net = parse_allow_entry(text)
    lines = _read_lines_of(path)
    keep = [l for l in lines if _entry_of(l) != net]
    removed = len(lines) - len(keep)
    if removed:
        _write_atomic(path, "".join(keep))
    return removed


USERNAME = re.compile(r"^[^\s#:]{1,64}$")


def read_watch_users(path):
    """Usernames from the watch list file: one per line, '#' comments."""
    users = []
    for line in _read_lines_of(path) if path else []:
        name = line.split("#", 1)[0].strip()
        if name and name not in users:
            users.append(name)
    return users


def watch_users_add(path, name):
    name = name.strip()
    if not USERNAME.match(name):
        raise ValueError(f"not a valid username: {name!r}")
    if name in read_watch_users(path):
        return False
    lines = _read_lines_of(path)
    if lines and not lines[-1].endswith("\n"):
        lines[-1] += "\n"
    lines.append(name + "\n")
    _write_atomic(path, "".join(lines))
    return True


def watch_users_remove(path, name):
    lines = _read_lines_of(path)
    keep = [l for l in lines if l.split("#", 1)[0].strip() != name.strip()]
    if len(keep) != len(lines):
        _write_atomic(path, "".join(keep))
    return len(lines) - len(keep)


def _read_lines_of(path):
    try:
        with open(path, encoding="utf-8") as f:
            return f.readlines()
    except FileNotFoundError:
        return []


def _write_atomic(path, text):
    """Replace path with text, keeping its owner and permissions."""
    try:
        st = os.stat(path)
    except FileNotFoundError:
        st = None
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".allowlist-", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        os.chmod(tmp, st.st_mode & 0o7777 if st else 0o644)
        if st and os.geteuid() == 0:
            os.chown(tmp, st.st_uid, st.st_gid)
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp)
        raise


# --------------------------------------------------------------- database

SCHEMA = """
CREATE TABLE IF NOT EXISTS ips (
    ip            TEXT PRIMARY KEY,           -- unique: one row per IP
    ssh_failures  INTEGER NOT NULL DEFAULT 0,
    http_failures INTEGER NOT NULL DEFAULT 0,
    first_seen    TEXT NOT NULL,
    last_seen     TEXT NOT NULL,
    listed_at     TEXT,                       -- set once, never cleared
    watch_failures INTEGER NOT NULL DEFAULT 0, -- part of ssh_failures
    watch_users   TEXT NOT NULL DEFAULT '',   -- watched names tried, "admin root"
    http_statuses TEXT NOT NULL DEFAULT '',   -- per status, "401:1 404:3"
    reason        TEXT NOT NULL DEFAULT ''    -- why it is counted/listed
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS ips_listed ON ips(listed_at);
CREATE TABLE IF NOT EXISTS file_state (
    path   TEXT PRIMARY KEY,
    inode  INTEGER NOT NULL,
    offset INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS usernames (
    name       TEXT PRIMARY KEY,              -- a username tried over SSH
    attempts   INTEGER NOT NULL DEFAULT 0,    -- connections that tried it
    first_seen TEXT NOT NULL,
    last_seen  TEXT NOT NULL
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS username_ips (
    name TEXT NOT NULL,
    ip   TEXT NOT NULL,                       -- an IP that tried the name
    PRIMARY KEY (name, ip)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS journal_state (
    name   TEXT PRIMARY KEY,
    cursor TEXT NOT NULL
);
"""

# Columns added after 1.0: (name, definition) for upgrading old databases.
NEW_COLUMNS = [
    ("watch_failures", "INTEGER NOT NULL DEFAULT 0"),
    ("watch_users", "TEXT NOT NULL DEFAULT ''"),
    ("http_statuses", "TEXT NOT NULL DEFAULT ''"),
    ("reason", "TEXT NOT NULL DEFAULT ''"),
]


def _upgrade_schema(conn):
    have = {row[1] for row in conn.execute("PRAGMA table_info(ips)")}
    missing = [(n, d) for n, d in NEW_COLUMNS if n not in have]
    if not missing:
        return
    with conn:
        for name, definition in missing:
            conn.execute(f"ALTER TABLE ips ADD COLUMN {name} {definition}")
        # Rows from before reasons were kept: describe them from their counts.
        # (Before 1.3 only 404s were counted for HTTP unless configured.)
        rows = conn.execute(
            "SELECT ip, ssh_failures, http_failures FROM ips").fetchall()
        conn.executemany("UPDATE ips SET http_statuses = ?, reason = ? WHERE ip = ?", (
            (f"404:{http}" if http else "",
             make_reason(ssh, 0, (), {404: http} if http else {}), ip)
            for ip, ssh, http in rows))


def parse_statuses(text):
    out = {}
    for part in text.split():
        status, _, n = part.partition(":")
        if status.isdigit() and n.isdigit():
            out[int(status)] = out.get(int(status), 0) + int(n)
    return out


def format_statuses(statuses):
    return " ".join(f"{s}:{n}" for s, n in sorted(statuses.items()) if n)


def make_reason(ssh, watch, watch_users, statuses):
    """Short, stable description of why an IP is counted, for example
    "SSH failed login, SSH watched user (root), HTTP 404". Counts are left
    out so the published list only changes when a new kind of failure
    shows up."""
    parts = []
    if ssh - watch > 0:
        parts.append("SSH failed login")
    if watch > 0:
        names = sorted(set(watch_users))
        parts.append("SSH watched user" + (f" ({', '.join(names)})" if names else ""))
    for status in sorted(st for st, n in statuses.items() if n):
        parts.append(f"HTTP {status}")
    return ", ".join(parts)


def save_counts(conn, counts, now, threshold):
    """Add this run's counts to the database, one row per IP."""
    for ip, c in counts.items():
        row = conn.execute(
            "SELECT ssh_failures, http_failures, watch_failures, watch_users, "
            "http_statuses, listed_at, first_seen FROM ips WHERE ip = ?", (ip,)).fetchone()
        if row:
            ssh, http, watch, users, statuses, listed_at, first_seen = row
            users, statuses = users.split(), parse_statuses(statuses)
        else:
            ssh = http = watch = 0
            users, statuses, listed_at, first_seen = [], {}, None, now
        ssh += c["ssh"]
        http += c["http"]
        watch += c["watch"]
        users = sorted(set(users) | c["users"])
        for status, n in c["statuses"].items():
            statuses[status] = statuses.get(status, 0) + n
        if listed_at is None and ssh + http >= threshold:
            listed_at = now
        conn.execute(
            "INSERT OR REPLACE INTO ips (ip, ssh_failures, http_failures, first_seen, "
            "last_seen, listed_at, watch_failures, watch_users, http_statuses, reason) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (ip, ssh, http, first_seen, now, listed_at, watch, " ".join(users),
             format_statuses(statuses), make_reason(ssh, watch, users, statuses)))



def save_usernames(conn, names, now):
    """Add this run's tried usernames: {name: {"attempts": n, "ips": set()}}."""
    for name, u in names.items():
        conn.execute(
            "INSERT INTO usernames (name, attempts, first_seen, last_seen) "
            "VALUES (?, ?, ?, ?) ON CONFLICT(name) DO UPDATE SET "
            "attempts = attempts + excluded.attempts, last_seen = excluded.last_seen",
            (name, u["attempts"], now, now))
        conn.executemany("INSERT OR IGNORE INTO username_ips (name, ip) VALUES (?, ?)",
                         ((name, ip) for ip in u["ips"]))


def open_db(path):
    try:
        if os.path.dirname(path):
            os.makedirs(os.path.dirname(path), exist_ok=True)
        conn = sqlite3.connect(path)
        conn.executescript(SCHEMA)
        _upgrade_schema(conn)
    except (OSError, sqlite3.Error) as e:
        hint = ""
        if os.geteuid() != 0:
            hint = (" The database belongs to the ip-blocklist user; run the "
                    "command with sudo, for example: sudo ip-blocklist stats")
        raise SystemExit(f"error: cannot open the database {path}: {e}.{hint}")
    return conn


def ip_sort_key(text):
    ip = ipaddress.ip_address(text)
    return (ip.version, int(ip))


# ---------------------------------------------------------------- reading

def read_log_file(conn, path, on_line):
    """Call on_line for each complete line added to path since the last run.
    Handles rotation (finishes the old file if it is now path.1) and
    truncation. Returns (lines_read, state) where state is saved later in
    the same transaction as the counts."""
    row = conn.execute(
        "SELECT inode, offset FROM file_state WHERE path = ?", (path,)
    ).fetchone()
    lines = 0
    with open(path, "rb") as f:
        st = os.fstat(f.fileno())
        offset = 0
        if row:
            old_inode, old_offset = row
            if old_inode == st.st_ino:
                # Same file. If it shrank it was truncated: start again.
                offset = old_offset if st.st_size >= old_offset else 0
            else:
                lines += _finish_rotated(path + ".1", old_inode, old_offset, on_line)
        n, offset = _read_lines(f, offset, on_line)
        lines += n
    return lines, (path, st.st_ino, offset)


def _finish_rotated(old_path, inode, offset, on_line):
    try:
        with open(old_path, "rb") as f:
            if os.fstat(f.fileno()).st_ino != inode:
                return 0
            return _read_lines(f, offset, on_line)[0]
    except FileNotFoundError:
        return 0


def _read_lines(f, offset, on_line):
    """Read complete lines from offset. A partly written last line is left
    for the next run."""
    f.seek(offset)
    n = 0
    for raw in f:
        if not raw.endswith(b"\n"):
            break
        offset += len(raw)
        n += 1
        on_line(raw.decode("utf-8", "replace"))
    return n, offset


def read_journal(conn, identifiers, on_message):
    """Call on_message for each sshd journal entry since the last run.
    Returns (entries_read, cursor or None)."""
    row = conn.execute(
        "SELECT cursor FROM journal_state WHERE name = 'ssh'"
    ).fetchone()
    cmd = ["journalctl", "--no-pager", "-q", "-o", "json",
           "--output-fields=MESSAGE,_PID"]
    cmd += [f"SYSLOG_IDENTIFIER={i}" for i in identifiers]
    if row:
        cmd.append(f"--after-cursor={row[0]}")
    cursor, n = None, 0
    with tempfile.TemporaryFile() as err:
        with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=err,
                              text=True, errors="replace") as proc:
            for line in proc.stdout:
                try:
                    entry = json.loads(line)
                except ValueError:
                    continue
                msg = entry.get("MESSAGE")
                if isinstance(msg, list):  # journald sends non-UTF-8 as bytes
                    msg = bytes(msg).decode("utf-8", "replace")
                if isinstance(msg, str):
                    on_message(msg, entry.get("_PID"))
                    n += 1
                cursor = entry.get("__CURSOR") or cursor
        if proc.wait() != 0:
            err.seek(0)
            raise RuntimeError("journalctl failed: "
                               + err.read().decode("utf-8", "replace").strip())
    return n, cursor


# ------------------------------------------------------------------- scan

class Scanner:
    def __init__(self, cfg, verbose=False):
        self.cfg = cfg
        self.verbose = verbose
        self.threshold = cfg.getint("general", "threshold")
        self.proxies = TrustedProxies(cfg)
        self.allow = protected(cfg)  # allowlist + trusted proxies
        self.ignore_private = cfg.getboolean("general", "ignore_private")
        self.statuses = {int(s) for s in cfg.get("http", "statuses").split()}
        self.ignore_paths = cfg.get("http", "ignore_paths").split()
        self.counts = defaultdict(lambda: {"ssh": 0, "http": 0, "watch": 0,
                                           "users": set(), "statuses": {}})
        self.skipped = 0
        self.errors = 0
        self.watch_users = set(read_watch_users(cfg.get("ssh", "watch_users_file")))
        self.watch_hits = 0
        self.counted_pids = set()  # sshd processes already counted this run
        self.record_usernames = cfg.getboolean("usernames", "enabled")
        self.usernames = defaultdict(lambda: {"attempts": 0, "ips": set()})
        self.username_conns = set()  # (pid, name, ip) already counted
        self.proxied = 0           # failures counted against the real client
        self.proxy_unknown = 0     # from a trusted proxy, client not in the log

    def log(self, msg):
        if self.verbose:
            print(msg)

    def ssh_message(self, message, pid):
        if self.record_usernames:
            self.username(message, pid)
        result = parse_ssh_message(message)
        if result:
            self.add(result, 0)
            if pid:
                self.counted_pids.add(pid)
            return
        watched = parse_watched_attempt(message, self.watch_users)
        if watched and not (pid and pid in self.counted_pids):
            self.add((watched[0], 1), 0, watched_user=watched[1])
            self.watch_hits += 1
            if pid:
                self.counted_pids.add(pid)

    def username(self, message, pid):
        """Note the username an sshd line names, once per connection, unless
        the IP is private or allowlisted."""
        tried = parse_ssh_username(message)
        if not tried:
            return
        name, ip = tried
        if (self.ignore_private and not ip.is_global) or ip in self.allow:
            return
        if pid:
            key = (pid, name, str(ip))
            if key in self.username_conns:
                return
            self.username_conns.add(key)
        u = self.usernames[name]
        u["attempts"] += 1
        u["ips"].add(str(ip))

    def ssh_line(self, line):
        parts = split_auth_log_line(line)
        if parts:
            self.ssh_message(*parts)

    def add(self, result, kind, watched_user=None):
        """Count a failure. kind 0 = SSH, 1 = HTTP (result is then
        (ip, count, status))."""
        if not result:
            return
        ip, count = result[0], result[1]
        if kind == 1 and ip in self.proxies:
            client = real_client_ip(ip, result[3], self.proxies, self.proxies.cloudflare)
            if client is None:
                self.proxy_unknown += count
                return
            ip = client
            self.proxied += count
        if (self.ignore_private and not ip.is_global) or ip in self.allow:
            self.skipped += count
            return
        c = self.counts[str(ip)]
        if kind == 0:
            c["ssh"] += count
            if watched_user:
                c["watch"] += count
                c["users"].add(watched_user)
        else:
            c["http"] += count
            status = result[2]
            c["statuses"][status] = c["statuses"].get(status, 0) + count

    def _read(self, conn, path, on_line, file_states, label):
        """Read one log file; a file we may not read is a warning, not a crash."""
        try:
            n, state = read_log_file(conn, path, on_line)
        except OSError as e:
            warn(f"cannot read {path}: {e.strerror}. The service user needs "
                 "to be in the adm group.")
            self.errors += 1
            return 0
        file_states.append(state)
        self.log(f"{label} {path}: {n} new lines")
        return n

    def run(self, conn):
        file_states, journal_cursor = [], None
        total_lines = 0

        if self.cfg.getboolean("ssh", "enabled"):
            files = expand(self.cfg.get("ssh", "log_files"))
            source = self.cfg.get("ssh", "source")
            if source == "auto":
                source = "file" if files else "journald"
            on_line = self.ssh_line
            if source == "file":
                for path in files:
                    n = self._read(conn, path, on_line, file_states, "ssh ")
                    total_lines += n
            elif source == "journald":
                ids = self.cfg.get("ssh", "journal_identifiers").split()
                try:
                    n, journal_cursor = read_journal(
                        conn, ids, self.ssh_message)
                except (OSError, RuntimeError) as e:
                    warn(f"cannot read the journal: {e}")
                    self.errors += 1
                    n = 0
                total_lines += n
                self.log(f"ssh  journald: {n} new entries")
            else:
                raise ValueError(f"[ssh] source must be auto, file or journald, not {source!r}")

        if self.cfg.getboolean("http", "enabled"):
            on_line = lambda l: self.add(
                parse_http_line(l, self.statuses, self.ignore_paths), 1)
            for path in expand(self.cfg.get("http", "log_files")):
                total_lines += self._read(conn, path, on_line, file_states, "http")

        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        listed_before = count_listed(conn)
        with conn:  # one transaction: counts and read positions together
            save_counts(conn, self.counts, now, self.threshold)
            save_usernames(conn, self.usernames, now)
            conn.executemany(
                "INSERT OR REPLACE INTO file_state (path, inode, offset) VALUES (?, ?, ?)",
                file_states)
            if journal_cursor:
                conn.execute(
                    "INSERT OR REPLACE INTO journal_state (name, cursor) VALUES ('ssh', ?)",
                    (journal_cursor,))
            removed = remove_allowlisted(conn, self.allow)
        listed_after = count_listed(conn)

        failures = sum(c["ssh"] + c["http"] for c in self.counts.values())
        print(f"Read {total_lines} new lines. Counted {failures} failures from "
              f"{len(self.counts)} IPs (skipped {self.skipped} allowlisted or private). "
              + (f"{self.watch_hits} of them on watched SSH usernames. " if self.watch_hits else "")
              + (f"{self.proxied} counted against the client behind a trusted proxy. "
                 if self.proxied else "")
              + (f"Not counted: {self.proxy_unknown} from a trusted proxy that did not log "
                 "the client IP (see README: behind a proxy). " if self.proxy_unknown else "")
              + f"Newly listed: {listed_after - listed_before}. Total listed: {listed_after}."
              + (f" Usernames tried: {len(self.usernames)}." if self.usernames else "")
              + (f" Removed {removed} allowlisted or trusted-proxy IPs from the database."
                 if removed else ""))
        return listed_after - listed_before


def expand(patterns):
    """Expand space-separated paths/globs to existing files, no duplicates."""
    seen = []
    for pattern in patterns.split():
        for path in sorted(glob.glob(pattern)):
            if os.path.isfile(path) and path not in seen:
                seen.append(path)
    return seen


def count_listed(conn):
    return conn.execute("SELECT COUNT(*) FROM ips WHERE listed_at IS NOT NULL").fetchone()[0]


def remove_allowlisted(conn, allow):
    """Drop IPs that were counted before they were added to the allowlist
    (or to the trusted proxies)."""
    if not allow.networks:
        return 0
    doomed = [(ip,) for (ip,) in conn.execute("SELECT ip FROM ips")
              if ipaddress.ip_address(ip) in allow]
    conn.executemany("DELETE FROM ips WHERE ip = ?", doomed)
    gone = [(ip,) for (ip,) in conn.execute("SELECT DISTINCT ip FROM username_ips")
            if ipaddress.ip_address(ip) in allow]
    conn.executemany("DELETE FROM username_ips WHERE ip = ?", gone)
    return len(doomed)


def listed_ips(conn, allow=None):
    rows = conn.execute("SELECT ip FROM ips WHERE listed_at IS NOT NULL")
    ips = {ip for (ip,) in rows
           if not (allow and ipaddress.ip_address(ip) in allow)}
    return sorted(ips, key=ip_sort_key)


# ----------------------------------------------------------------- export

def existing_entries(path):
    """{entry: text after '#'} for the entry lines of an existing list file,
    so a merge keeps another server's reasons."""
    found = {}
    for line in _read_body(path) or []:
        entry, _, note = line.partition("#")
        entry = entry.strip()
        if entry and entry not in found:
            found[entry] = note.strip()
    return found


def kept_ips(path, allow=None):
    """{ip: reason} of the IPs already in the list file that a merge keeps:
    valid and not allowlisted."""
    kept = {}
    for text, note in existing_entries(path).items():
        ip = normalize_ip(text)
        if ip is None or (allow and ip in allow):
            continue
        kept.setdefault(str(ip), note)
    return kept


def export_blocklist(conn, path, allow=None, header=True, title="", reasons=True,
                     merge=False):
    """Write listed IPs to path, one per line, sorted, no duplicates, each
    followed by "# reason" when reasons is on. With merge, the IPs already
    in the file stay (unless allowlisted), so several servers can feed one
    list and none of them removes what the others added.
    The file is only rewritten when its entries change, so the header
    time (and git) only change when the list does. The write is atomic: a
    reader never sees a half-written file. Returns (changed, count)."""
    reason_of = dict(conn.execute(
        "SELECT ip, reason FROM ips WHERE listed_at IS NOT NULL"))
    ips = []
    seen = set()
    for text in listed_ips(conn, allow):
        ip = normalize_ip(text)          # belt and braces: canonical form
        if ip is None or str(ip) in seen:
            continue
        seen.add(str(ip))
        ips.append(str(ip))
    if merge:
        for ip, note in kept_ips(path, allow).items():
            if ip not in seen:
                seen.add(ip)
                ips.append(ip)
                reason_of[ip] = note
    ips.sort(key=ip_sort_key)
    body = [f"{ip} # {reason_of[ip]}" if reasons and reason_of.get(ip) else ip
            for ip in ips]

    if _read_body(path) == body and _has_header(path) == header:
        return False, len(ips)

    lines = []
    if header:
        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        if title:
            lines.append(f"# {title}")
        lines.append(f"# Entries: {len(ips)}")
        lines.append(f"# Updated: {now}")
        if reasons:
            lines.append("# Format: IP # reason (ignore everything from '#' to the end of a line)")
    lines.extend(body)

    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".blocklist-", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="ascii", newline="\n") as f:
            f.write("\n".join(lines) + "\n")
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp)
        raise
    return True, len(ips)


# ------------------------------------------------------------ usernames

def usernames_output(cfg):
    path = cfg.get("usernames", "output").strip()
    if path:
        return path
    return os.path.join(os.path.dirname(cfg.get("export", "output")), "usernames.txt")


def local_login_users():
    """Login accounts of this machine (UID 1000 and up, not nobody)."""
    try:
        return {p.pw_name for p in pwd.getpwall() if 1000 <= p.pw_uid < 65534}
    except OSError:
        return set()


def matches_any(name, patterns):
    return any(fnmatch.fnmatchcase(name, p) for p in patterns)


def username_rows(conn):
    """(name, attempts, ip count, first_seen, last_seen) for every name seen."""
    return conn.execute(
        "SELECT u.name, u.attempts, COUNT(i.ip), u.first_seen, u.last_seen "
        "FROM usernames u LEFT JOIN username_ips i ON i.name = u.name "
        "GROUP BY u.name ORDER BY u.name").fetchall()


def username_status(name, ips, cfg, allowed=None, local=None):
    """Why a name is or isn't published: 'listed' or the reason it is not."""
    if allowed is None:
        allowed = read_watch_users(cfg.get("usernames", "allowlist"))
    if local is None:
        local = local_login_users() if cfg.getboolean("usernames", "skip_local_users") else set()
    if matches_any(name, allowed):
        return "allowlisted"
    if name in local:
        return "local account"
    if not PUBLISHABLE_USERNAME.match(name):
        return "odd characters"
    if ips < cfg.getint("usernames", "min_ips"):
        return f"tried from {ips} IP{'' if ips == 1 else 's'}"
    return "listed"


def listed_usernames(conn, cfg):
    allowed = read_watch_users(cfg.get("usernames", "allowlist"))
    local = local_login_users() if cfg.getboolean("usernames", "skip_local_users") else set()
    return sorted(name for name, _, ips, _, _ in username_rows(conn)
                  if username_status(name, ips, cfg, allowed, local) == "listed")


def export_usernames(conn, cfg, path, header=True, merge=False):
    """Write the published usernames to path, one per line, sorted. Like the
    IP list, only rewritten when the names change, and with merge the names
    already in the file stay unless they are allowlisted or a local account.
    Returns (changed, count)."""
    names = listed_usernames(conn, cfg)
    if merge:
        allowed = read_watch_users(cfg.get("usernames", "allowlist"))
        local = (local_login_users() if cfg.getboolean("usernames", "skip_local_users")
                 else set())
        names = sorted(set(names) | {
            n for n in existing_entries(path)
            if PUBLISHABLE_USERNAME.match(n) and not matches_any(n, allowed)
            and n not in local})
    if _read_body(path) == names and _has_header(path) == header:
        return False, len(names)
    lines = []
    if header:
        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        min_ips = cfg.getint("usernames", "min_ips")
        lines.append(f"# {cfg.get('usernames', 'title')}"
                     f" (from {min_ips} or more different IPs)")
        lines.append(f"# Entries: {len(names)}")
        lines.append(f"# Updated: {now}")
    lines.extend(names)
    _write_list(path, lines)
    return True, len(names)


def _write_list(path, lines):
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".blocklist-", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="ascii", newline="\n") as f:
            f.write("\n".join(lines) + "\n")
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp)
        raise


def ips_in_text(text):
    """The IPs of a blocklist file's text: comments and blank lines dropped."""
    return [l.split("#", 1)[0].strip() for l in text.splitlines()
            if l.split("#", 1)[0].strip()]


def read_exported_ips(path):
    """The IPs of an existing export, or None if there is none."""
    try:
        with open(path, encoding="ascii", errors="replace") as f:
            return ips_in_text(f.read())
    except FileNotFoundError:
        return None


def _read_body(path):
    """The entry lines (IP and any reason) of an existing export."""
    try:
        with open(path, encoding="ascii", errors="replace") as f:
            return [l.rstrip("\n") for l in f if l.strip() and not l.startswith("#")]
    except FileNotFoundError:
        return None


def _has_header(path):
    try:
        with open(path, encoding="ascii", errors="replace") as f:
            return f.read(1) == "#"
    except FileNotFoundError:
        return None


# -------------------------------------------------------------------- git

class GitError(Exception):
    pass


class Git:
    def __init__(self, repo, cfg):
        self.repo = repo
        self.timeout = cfg.getint("git", "timeout")
        self.env = dict(os.environ, GIT_TERMINAL_PROMPT="0", LC_ALL="C")
        key = cfg.get("git", "ssh_key").strip()
        if key:
            self.env["GIT_SSH_COMMAND"] = (
                f"ssh -i {shlex.quote(key)} -o IdentitiesOnly=yes -o BatchMode=yes "
                "-o StrictHostKeyChecking=accept-new")
        self.identity = ["-c", f"user.name={cfg.get('git', 'author_name')}",
                         "-c", f"user.email={cfg.get('git', 'author_email')}"]

    def __call__(self, *args, check=True):
        try:
            r = subprocess.run(["git", "-C", self.repo, *self.identity, *args],
                               capture_output=True, text=True, env=self.env,
                               timeout=self.timeout)
        except subprocess.TimeoutExpired:
            raise GitError(f"git {args[0]} timed out after {self.timeout}s")
        if check and r.returncode != 0:
            raise GitError(f"git {' '.join(args)} failed: "
                           f"{(r.stderr or r.stdout).strip()}")
        return r

    def ok(self, *args):
        return self(*args, check=False).returncode == 0


def repo_root(path):
    directory = os.path.dirname(os.path.abspath(path))
    while not os.path.isdir(directory):  # the folder is made on first export
        directory = os.path.dirname(directory)
    r = subprocess.run(["git", "-C", directory, "rev-parse", "--show-toplevel"],
                       capture_output=True, text=True)
    if r.returncode != 0:
        reason = r.stderr.strip().splitlines()[0] if r.stderr.strip() else ""
        if "dubious ownership" in r.stderr:
            raise GitError(f"the git clone at {directory} is owned by another "
                           "user. Run: chown -R ip-blocklist: <clone> "
                           f"({reason})")
        raise GitError(f"{directory} is not inside a git clone. Clone your "
                       f"repo there first (see [export] output). ({reason})")
    return r.stdout.strip()


def publish(conn, cfg, log=print, replace=False):
    """Export the blocklist into its git clone, commit if it changed and
    push. Safe to rerun: a commit that failed to push is pushed next time.
    Returns a one-line summary."""
    path = os.path.abspath(cfg.get("export", "output"))
    remote, branch = cfg.get("git", "remote"), cfg.get("git", "branch")
    repo = repo_root(path)
    git = Git(repo, cfg)
    rel = os.path.relpath(path, repo)
    merge = cfg.getboolean("export", "merge") and not replace

    current = git("symbolic-ref", "--short", "HEAD").stdout.strip()
    if current != branch:
        raise GitError(f"{repo} is on branch {current!r}, expected {branch!r} "
                       "([git] branch)")

    # Catch up with the remote first (for example a README you edited on
    # GitHub). A brand-new empty repo has no branch yet; that is fine.
    git("fetch", "--quiet", remote)
    remote_ref = f"refs/remotes/{remote}/{branch}"
    remote_exists = git.ok("rev-parse", "--verify", "--quiet", remote_ref)
    has_commits = git.ok("rev-parse", "--verify", "--quiet", "HEAD")
    if remote_exists:
        if has_commits:
            _rebase(git, remote_ref)
        else:
            git("reset", "--quiet", "--hard", remote_ref)

    # What is committed now, to describe the change in the commit message.
    shown = git("show", f"HEAD:{rel}", check=False) if has_commits or remote_exists else None
    before = (set(ips_in_text(shown.stdout))
              if shown is not None and shown.returncode == 0 else set())
    changed, count = export_blocklist(
        conn, path, protected(cfg),
        cfg.getboolean("export", "header"), cfg.get("export", "title"),
        cfg.getboolean("export", "reasons"), merge)
    after = set(read_exported_ips(path) or [])
    paths = [rel]
    parts = [f"{count} IPs (+{len(after - before)} -{len(before - after)})"]

    if cfg.getboolean("usernames", "enabled"):
        upath = os.path.abspath(usernames_output(cfg))
        urel = os.path.relpath(upath, repo)
        if urel.startswith(".."):
            warn(f"{upath} is not inside the git clone {repo}; usernames not uploaded.")
        else:
            shown = (git("show", f"HEAD:{urel}", check=False)
                     if has_commits or remote_exists else None)
            ubefore = (set(ips_in_text(shown.stdout))
                       if shown is not None and shown.returncode == 0 else set())
            _, ucount = export_usernames(conn, cfg, upath,
                                         cfg.getboolean("export", "header"), merge)
            uafter = set(read_exported_ips(upath) or [])
            if uafter != ubefore:
                parts.append(f"{ucount} usernames "
                             f"(+{len(uafter - ubefore)} -{len(ubefore - uafter)})")
            paths.append(urel)

    git("add", "--", *paths)
    committed = False
    if not git.ok("diff", "--cached", "--quiet", "--", *paths):
        msg = "Update blocklist: " + ", ".join(parts)
        git("commit", "--quiet", "-m", msg, "--", *paths)
        committed = True
        log(msg)

    if not git.ok("rev-parse", "--verify", "--quiet", "HEAD"):
        return "Nothing to publish yet."
    ahead = (int(git("rev-list", "--count", f"{remote_ref}..HEAD").stdout)
             if remote_exists else 1)
    if not ahead:
        return f"Blocklist unchanged ({count} IPs); nothing to push."

    if not git.ok("push", "--quiet", remote, f"HEAD:refs/heads/{branch}"):
        # Someone pushed in between: catch up once and try again.
        git("fetch", "--quiet", remote)
        _rebase(git, remote_ref)
        git("push", "--quiet", remote, f"HEAD:refs/heads/{branch}")
    git("branch", "--quiet", f"--set-upstream-to={remote}/{branch}", check=False)
    return (f"Pushed {'new' if committed else 'earlier'} blocklist commit "
            f"to {remote}/{branch} ({count} IPs).")


def _rebase(git, onto):
    if not git.ok("rebase", "--quiet", "--autostash", onto):
        git("rebase", "--abort", check=False)
        raise GitError(f"could not rebase local commits onto {onto}; "
                       "fix the clone by hand")


# -------------------------------------------------------------------- cli

@contextlib.contextmanager
def scan_lock(db_path, wait=1800):
    """Yield True once we hold the lock, or False if another run still holds
    it after `wait` seconds. Waiting (not skipping) matters: the daily
    publish must not be lost because the hourly scan happened to be running."""
    deadline = time.monotonic() + wait
    with open(db_path + ".lock", "w") as lock:
        while True:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    yield False
                    return
                time.sleep(1)
        yield True

def load_config(path):
    cfg = configparser.ConfigParser(interpolation=None)
    cfg.read_dict(DEFAULTS)
    if path:
        if not cfg.read(path):
            if path != DEFAULT_CONFIG_PATH:
                raise SystemExit(f"config file not found: {path}")
    return cfg


def warn(msg):
    print(f"warning: {msg}", file=sys.stderr)


SERVICE_USER = "ip-blocklist"


def drop_to_service_user():
    """When started as root (for example with sudo), carry on as the
    ip-blocklist service user, so that files the command creates (database,
    lock, git commits) stay owned by the user the timers run as. Does nothing
    if that user does not exist (a manual install that runs as root)."""
    if os.geteuid() != 0 or os.environ.get("IP_BLOCKLIST_STAY_ROOT"):
        return
    try:
        pw = pwd.getpwnam(SERVICE_USER)
    except KeyError:
        return
    os.initgroups(SERVICE_USER, pw.pw_gid)  # adm, systemd-journal
    os.setgid(pw.pw_gid)
    os.setuid(pw.pw_uid)
    os.environ["HOME"] = pw.pw_dir
    os.environ["USER"] = os.environ["LOGNAME"] = SERVICE_USER


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("-c", "--config", default=DEFAULT_CONFIG_PATH)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("scan", help="read new log lines and update the database")
    p.add_argument("-v", "--verbose", action="store_true")
    p = sub.add_parser("list", help="print listed IPs, one per line")
    p.add_argument("-a", "--all", action="store_true",
                   help="every IP seen, with failure counts and whether it is listed")
    p = sub.add_parser("allow", help="show or edit the allowlist")
    allow = p.add_subparsers(dest="action", required=True)
    allow.add_parser("list", help="show the allowlist entries")
    q = allow.add_parser("add", help="add an IP or CIDR range")
    q.add_argument("entry")
    q.add_argument("-m", "--note", default="", help="comment saved next to the entry")
    q = allow.add_parser("remove", help="remove an IP or CIDR range")
    q.add_argument("entry")
    p = sub.add_parser("users", help="show or edit the watched SSH usernames")
    users = p.add_subparsers(dest="action", required=True)
    users.add_parser("list", help="show the watched usernames")
    q = users.add_parser("add", help="watch a username, e.g. root or admin")
    q.add_argument("names", nargs="+")
    q = users.add_parser("remove", help="stop watching a username")
    q.add_argument("names", nargs="+")
    p = sub.add_parser("usernames", help="SSH usernames tried in failed logins, and "
                       "the usernames allowlist")
    un = p.add_subparsers(dest="action", required=True)
    q = un.add_parser("list", help="the usernames that are published")
    q.add_argument("-a", "--all", action="store_true",
                   help="every username tried, with counts and whether it is published")
    q = un.add_parser("allow", help="usernames never published: allow list|add|remove")
    q.add_argument("allow_action", choices=["list", "add", "remove"])
    q.add_argument("names", nargs="*", help="usernames, or patterns like mike*")
    p = sub.add_parser("proxy", help="show the trusted proxies, or update Cloudflare's ranges")
    proxy = p.add_subparsers(dest="action", required=True)
    proxy.add_parser("list", help="show the trusted proxy ranges")
    proxy.add_parser("update-cloudflare", help="download Cloudflare's current IP ranges")
    p = sub.add_parser("show", help="show counters for one IP")
    p.add_argument("ip")
    sub.add_parser("stats", help="show totals")
    p = sub.add_parser("export", help="write listed IPs to the blocklist text file")
    p.add_argument("-o", "--output", help="file to write (default: [export] output)")
    p.add_argument("--no-header", action="store_true", help="no comment lines at the top")
    p.add_argument("--no-reasons", action="store_true", help="no '# reason' after each IP")
    p.add_argument("--replace", action="store_true",
                   help="write only this server's list, dropping entries already in "
                        "the file (default with [export] merge = yes: add to them)")
    p = sub.add_parser("publish", help="scan, export, commit and push to the git repo")
    p.add_argument("--no-scan", action="store_true", help="skip the scan, just export and push")
    p.add_argument("--replace", action="store_true",
                   help="upload only this server's list, dropping entries others added")
    p.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args(argv)

    cfg = load_config(args.config)
    if args.cmd == "users":
        return users_command(args, cfg.get("ssh", "watch_users_file"))
    if args.cmd == "usernames" and args.action == "allow":
        # Also root's file.
        return username_allow_command(args, cfg.get("usernames", "allowlist"))
    if args.cmd == "allow":
        # The allowlist is root's file: edit it before giving up root.
        rc = allow_command(args, cfg.get("general", "allowlist"))
        if rc is not None:
            return rc
    drop_to_service_user()
    if args.cmd == "proxy":
        return proxy_command(args, cfg)
    db_path = cfg.get("general", "database")
    conn = open_db(db_path)
    try:
        return run_command(args, cfg, db_path, conn)
    finally:
        conn.close()


def proxy_command(args, cfg):
    if args.action == "update-cloudflare":
        path = cfg.get("proxy", "cloudflare_ranges_file")
        try:
            n = update_cloudflare_ranges(path)
        except (OSError, ValueError) as e:
            print(f"error: could not download Cloudflare's ranges: {e}", file=sys.stderr)
            return 1
        print(f"Saved {n} Cloudflare ranges to {path}."
              + ("" if cfg.getboolean("proxy", "cloudflare") else
                 " They are only used with [proxy] cloudflare = yes."))
        return 0
    proxies = TrustedProxies(cfg)
    if not proxies.networks:
        print("No trusted proxies. Set [proxy] trusted_proxies or cloudflare = yes "
              "if the web server is behind a proxy or tunnel.")
        return 0
    for net in proxies.networks:
        print(format_allow_entry(net))
    if proxies.cloudflare:
        print(f"(Cloudflare ranges from {proxies.cloudflare_source})")
    return 0


def allow_command(args, path):
    """Handle `allow`. Returns an exit code, or None when the database still
    needs updating (after an add)."""
    if args.action == "list":
        lines = [l.rstrip("\n") for l in _read_lines_of(path)]
        entries = [l for l in lines if _entry_of(l) is not None]
        if not entries:
            print(f"The allowlist ({path}) is empty.")
        for l in entries:
            print(l.strip())
        return 0
    try:
        if args.action == "add":
            added, covering = allowlist_add(path, args.entry, args.note)
            if not added:
                print(f"{args.entry} is already allowed by {format_allow_entry(covering)}.")
                return 0
            print(f"Added {format_allow_entry(parse_allow_entry(args.entry))} to {path}.")
            return None
        if allowlist_remove(path, args.entry):
            print(f"Removed {format_allow_entry(parse_allow_entry(args.entry))} from {path}.")
        else:
            print(f"{args.entry} is not in the allowlist (only exact entries can "
                  "be removed; see: ip-blocklist allow list).")
            return 1
        return 0
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    except PermissionError:
        print(f"error: cannot write {path}. Run the command with sudo.", file=sys.stderr)
        return 1


def users_command(args, path):
    if args.action == "list":
        names = read_watch_users(path)
        if not names:
            print(f"No SSH usernames are watched ({path}).")
        for n in names:
            print(n)
        return 0
    rc = 0
    try:
        for name in args.names:
            if args.action == "add":
                if watch_users_add(path, name):
                    print(f"Watching SSH username {name}.")
                else:
                    print(f"{name} is already watched.")
            elif watch_users_remove(path, name):
                print(f"Stopped watching {name}.")
            else:
                print(f"{name} is not on the watch list.")
                rc = 1
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    except PermissionError:
        print(f"error: cannot write {path}. Run the command with sudo.", file=sys.stderr)
        return 1
    if args.action == "add" and rc == 0:
        print("Attempts on these names count from the next scan onwards.")
    return rc


def username_allow_command(args, path):
    if args.allow_action == "list":
        names = read_watch_users(path)
        if not names:
            print(f"No usernames are on the usernames allowlist ({path}).")
        for n in names:
            print(n)
        return 0
    if not args.names:
        print(f"error: give one or more usernames to {args.allow_action}", file=sys.stderr)
        return 2
    rc = 0
    try:
        for name in args.names:
            if args.allow_action == "add":
                if watch_users_add(path, name):
                    print(f"{name} will never be published.")
                else:
                    print(f"{name} is already on the usernames allowlist.")
            elif watch_users_remove(path, name):
                print(f"Took {name} off the usernames allowlist.")
            else:
                print(f"{name} is not on the usernames allowlist.")
                rc = 1
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    except PermissionError:
        print(f"error: cannot write {path}. Run the command with sudo.", file=sys.stderr)
        return 1
    if args.allow_action == "add" and rc == 0:
        print("The next upload leaves it out of the public usernames list.")
    return rc


def print_usernames(conn, cfg, show_all):
    if not cfg.getboolean("usernames", "enabled"):
        print("Usernames are not recorded ([usernames] enabled = no).")
        return
    rows = username_rows(conn)
    allowed = read_watch_users(cfg.get("usernames", "allowlist"))
    local = local_login_users() if cfg.getboolean("usernames", "skip_local_users") else set()
    status = {r[0]: username_status(r[0], r[2], cfg, allowed, local) for r in rows}
    if not show_all:
        for name, *_ in rows:
            if status[name] == "listed":
                print(name)
        return
    width = max([len(r[0]) for r in rows] + [8])
    print(f"{'USERNAME':<{width}}  {'TRIES':>6}  {'IPS':>5}  {'LAST SEEN':<20}  PUBLISHED")
    for name, attempts, ips, _, last_seen in rows:
        st = status[name]
        shown = "yes" if st == "listed" else f"no ({st})"
        print(f"{name:<{width}}  {attempts:>6}  {ips:>5}  {last_seen:<20}  {shown}")
    print(f"{len(rows)} usernames tried, {sum(1 for v in status.values() if v == 'listed')} "
          f"published (tried from {cfg.getint('usernames', 'min_ips')} or more IPs).")


def print_all_ips(conn):
    rows = conn.execute(
        "SELECT ip, ssh_failures, http_failures, listed_at, last_seen, reason FROM ips").fetchall()
    rows.sort(key=lambda r: ip_sort_key(r[0]))
    width = max([len(r[0]) for r in rows] + [2])
    print(f"{'IP':<{width}}  {'SSH':>5}  {'HTTP':>5}  {'TOTAL':>5}  {'LISTED':<10}  "
          f"{'LAST SEEN':<20}  REASON")
    for ip, ssh, http, listed_at, last_seen, reason in rows:
        listed = listed_at[:10] if listed_at else "no"
        print(f"{ip:<{width}}  {ssh:>5}  {http:>5}  {ssh + http:>5}  {listed:<10}  "
              f"{last_seen:<20}  {reason}")
    print(f"{len(rows)} IPs seen, {sum(1 for r in rows if r[3])} listed.")


def run_command(args, cfg, db_path, conn):
    if args.cmd in ("scan", "publish"):
        with scan_lock(db_path) as locked:
            if not locked:
                print("error: another run held the lock for 30 minutes; giving up.",
                      file=sys.stderr)
                return 1
            scan_errors = 0
            if args.cmd == "publish":
                refresh_cloudflare_ranges(cfg)
            if args.cmd == "scan" or not args.no_scan:
                scanner = Scanner(cfg, args.verbose)
                scanner.run(conn)
                scan_errors = scanner.errors
            if args.cmd == "scan" and scan_errors:
                return 1
            if args.cmd == "publish":
                try:
                    print(publish(conn, cfg, replace=args.replace))
                except GitError as e:
                    print(f"error: {e}", file=sys.stderr)
                    return 1
    elif args.cmd == "usernames":
        print_usernames(conn, cfg, args.all)
    elif args.cmd == "list" and args.all:
        print_all_ips(conn)
    elif args.cmd == "list":
        for ip in listed_ips(conn, protected(cfg)):
            print(ip)
    elif args.cmd == "allow":  # an add: drop it from the database too
        removed = remove_allowlisted(conn, protected(cfg))
        conn.commit()
        if removed:
            print(f"Removed {removed} IP(s) from the database; the next "
                  "upload drops them from the public list.")
    elif args.cmd == "export":
        path = args.output or cfg.get("export", "output")
        header = cfg.getboolean("export", "header") and not args.no_header
        merge = cfg.getboolean("export", "merge") and not args.replace
        changed, count = export_blocklist(
            conn, path, protected(cfg),
            header, cfg.get("export", "title"),
            cfg.getboolean("export", "reasons") and not args.no_reasons,
            merge)
        print(f"{'Wrote' if changed else 'Unchanged:'} {path} ({count} IPs)")
        if cfg.getboolean("usernames", "enabled") and not args.output:
            upath = usernames_output(cfg)
            changed, count = export_usernames(conn, cfg, upath, header, merge)
            print(f"{'Wrote' if changed else 'Unchanged:'} {upath} ({count} usernames)")
    elif args.cmd == "show":
        ip = normalize_ip(args.ip)
        if not ip:
            raise SystemExit(f"not an IP: {args.ip}")
        row = conn.execute(
            "SELECT ip, ssh_failures, http_failures, first_seen, last_seen, listed_at, "
            "watch_failures, watch_users, http_statuses, reason "
            "FROM ips WHERE ip = ?", (str(ip),)).fetchone()
        if not row:
            print(f"{ip}: no failures recorded")
        else:
            print(f"{row[0]}: ssh={row[1]} http={row[2]} first_seen={row[3]} "
                  f"last_seen={row[4]} listed={'yes, ' + row[5] if row[5] else 'no'}")
            detail = []
            if row[6]:
                detail.append(f"watched-user attempts={row[6]} ({row[7]})")
            if row[8]:
                detail.append(f"http by status: {row[8]}")
            if detail:
                print("  " + "; ".join(detail))
            print(f"  reason: {row[9] or '-'}")
    elif args.cmd == "stats":
        total, ssh, http = conn.execute(
            "SELECT COUNT(*), COALESCE(SUM(ssh_failures),0), COALESCE(SUM(http_failures),0) FROM ips"
        ).fetchone()
        print(f"IPs seen: {total}\nListed: {count_listed(conn)}\n"
              f"SSH failures: {ssh}\nHTTP failures: {http}\n"
              f"Threshold: {cfg.getint('general', 'threshold')}")
        if cfg.getboolean("usernames", "enabled"):
            print(f"Usernames tried: {conn.execute('SELECT COUNT(*) FROM usernames').fetchone()[0]}\n"
                  f"Usernames published: {len(listed_usernames(conn, cfg))}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
