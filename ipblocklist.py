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
  ipblocklist.py [-c CONFIG] export [-o FILE] [--no-header]
                                         write listed IPs to blocklist.txt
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
    "export": {
        # Put this inside your local copy of the git repo.
        "output": "/var/lib/ip-blocklist/repo/blocklist/blocklist.txt",
        # '#' comment lines at the top: title, count, last change time.
        "header": "yes",
        "title": "IP blocklist: IPs with 3 or more failed logins or 404 errors",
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

HTTP_LINE = re.compile(
    r'^(?:\S+ )?(\S+) \S+ \S+ \[[^\]]*\] "((?:[^"\\]|\\.)*)" (\d{3})(?: |$)'
)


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


def parse_auth_log_line(line):
    m = SSHD_TAG.search(line)
    if not m:
        return None
    return parse_ssh_message(line[m.end():])


def parse_http_line(line, statuses, ignore_paths=()):
    """Parse a combined/common/vhost_combined access log line.
    Returns (ip, 1) when the status is one of statuses, else None."""
    m = HTTP_LINE.match(line)
    if not m or int(m.group(3)) not in statuses:
        return None
    parts = m.group(2).split(" ")
    if len(parts) >= 2 and ignore_paths:
        path = parts[1].split("?", 1)[0]
        if any(fnmatch.fnmatchcase(path, p) for p in ignore_paths):
            return None
    ip = normalize_ip(m.group(1))
    return (ip, 1) if ip else None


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
    listed_at     TEXT                        -- set once, never cleared
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS ips_listed ON ips(listed_at);
CREATE TABLE IF NOT EXISTS file_state (
    path   TEXT PRIMARY KEY,
    inode  INTEGER NOT NULL,
    offset INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS journal_state (
    name   TEXT PRIMARY KEY,
    cursor TEXT NOT NULL
);
"""

UPSERT = """
INSERT INTO ips (ip, ssh_failures, http_failures, first_seen, last_seen, listed_at)
VALUES (:ip, :ssh, :http, :now, :now, CASE WHEN :ssh + :http >= :th THEN :now END)
ON CONFLICT(ip) DO UPDATE SET
    ssh_failures  = ssh_failures + excluded.ssh_failures,
    http_failures = http_failures + excluded.http_failures,
    last_seen     = excluded.last_seen,
    listed_at     = COALESCE(listed_at, CASE
        WHEN ssh_failures + http_failures
             + excluded.ssh_failures + excluded.http_failures >= :th
        THEN excluded.last_seen END)
"""


def open_db(path):
    try:
        if os.path.dirname(path):
            os.makedirs(os.path.dirname(path), exist_ok=True)
        conn = sqlite3.connect(path)
        conn.executescript(SCHEMA)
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
        self.allow = Allowlist(cfg.get("general", "allowlist"))
        self.ignore_private = cfg.getboolean("general", "ignore_private")
        self.statuses = {int(s) for s in cfg.get("http", "statuses").split()}
        self.ignore_paths = cfg.get("http", "ignore_paths").split()
        self.counts = defaultdict(lambda: [0, 0])  # ip -> [ssh, http]
        self.skipped = 0
        self.errors = 0
        self.watch_users = set(read_watch_users(cfg.get("ssh", "watch_users_file")))
        self.watch_hits = 0
        self.counted_pids = set()  # sshd processes already counted this run

    def log(self, msg):
        if self.verbose:
            print(msg)

    def ssh_message(self, message, pid):
        result = parse_ssh_message(message)
        if result:
            self.add(result, 0)
            if pid:
                self.counted_pids.add(pid)
            return
        watched = parse_watched_attempt(message, self.watch_users)
        if watched and not (pid and pid in self.counted_pids):
            self.add((watched[0], 1), 0)
            self.watch_hits += 1
            if pid:
                self.counted_pids.add(pid)

    def ssh_line(self, line):
        parts = split_auth_log_line(line)
        if parts:
            self.ssh_message(*parts)

    def add(self, result, kind):
        if not result:
            return
        ip, count = result
        if (self.ignore_private and not ip.is_global) or ip in self.allow:
            self.skipped += count
            return
        self.counts[str(ip)][kind] += count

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
            conn.executemany(UPSERT, (
                {"ip": ip, "ssh": c[0], "http": c[1], "now": now, "th": self.threshold}
                for ip, c in self.counts.items()))
            conn.executemany(
                "INSERT OR REPLACE INTO file_state (path, inode, offset) VALUES (?, ?, ?)",
                file_states)
            if journal_cursor:
                conn.execute(
                    "INSERT OR REPLACE INTO journal_state (name, cursor) VALUES ('ssh', ?)",
                    (journal_cursor,))
            removed = remove_allowlisted(conn, self.allow)
        listed_after = count_listed(conn)

        failures = sum(sum(c) for c in self.counts.values())
        print(f"Read {total_lines} new lines. Counted {failures} failures from "
              f"{len(self.counts)} IPs (skipped {self.skipped} allowlisted or private). "
              + (f"{self.watch_hits} of them on watched SSH usernames. " if self.watch_hits else "")
              + f"Newly listed: {listed_after - listed_before}. Total listed: {listed_after}."
              + (f" Removed {removed} allowlisted IPs from the database." if removed else ""))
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
    """Drop IPs that were counted before they were added to the allowlist."""
    if not allow.networks:
        return 0
    doomed = [(ip,) for (ip,) in conn.execute("SELECT ip FROM ips")
              if ipaddress.ip_address(ip) in allow]
    conn.executemany("DELETE FROM ips WHERE ip = ?", doomed)
    return len(doomed)


def listed_ips(conn, allow=None):
    rows = conn.execute("SELECT ip FROM ips WHERE listed_at IS NOT NULL")
    ips = {ip for (ip,) in rows
           if not (allow and ipaddress.ip_address(ip) in allow)}
    return sorted(ips, key=ip_sort_key)


# ----------------------------------------------------------------- export

def export_blocklist(conn, path, allow=None, header=True, title=""):
    """Write listed IPs to path, one per line, sorted, no duplicates.
    The file is only rewritten when the set of IPs changes, so the header
    time (and git) only change when the list does. The write is atomic: a
    reader never sees a half-written file. Returns (changed, count)."""
    ips = []
    seen = set()
    for text in listed_ips(conn, allow):
        ip = normalize_ip(text)          # belt and braces: canonical form
        if ip is None or str(ip) in seen:
            continue
        seen.add(str(ip))
        ips.append(str(ip))
    ips.sort(key=ip_sort_key)

    if read_exported_ips(path) == ips and _has_header(path) == header:
        return False, len(ips)

    lines = []
    if header:
        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        if title:
            lines.append(f"# {title}")
        lines.append(f"# Entries: {len(ips)}")
        lines.append(f"# Updated: {now}")
    lines.extend(ips)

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


def read_exported_ips(path):
    """The IP lines of an existing export, or None if there is none."""
    try:
        with open(path, encoding="ascii", errors="replace") as f:
            return [l.strip() for l in f if l.strip() and not l.startswith("#")]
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


def publish(conn, cfg, log=print):
    """Export the blocklist into its git clone, commit if it changed and
    push. Safe to rerun: a commit that failed to push is pushed next time.
    Returns a one-line summary."""
    path = os.path.abspath(cfg.get("export", "output"))
    remote, branch = cfg.get("git", "remote"), cfg.get("git", "branch")
    repo = repo_root(path)
    git = Git(repo, cfg)
    rel = os.path.relpath(path, repo)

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
    before = ({l.strip() for l in shown.stdout.splitlines()
               if l.strip() and not l.startswith("#")}
              if shown is not None and shown.returncode == 0 else set())
    changed, count = export_blocklist(
        conn, path, Allowlist(cfg.get("general", "allowlist")),
        cfg.getboolean("export", "header"), cfg.get("export", "title"))
    after = set(read_exported_ips(path) or [])

    git("add", "--", rel)
    committed = False
    if not git.ok("diff", "--cached", "--quiet", "--", rel):
        added, removed = len(after - before), len(before - after)
        msg = f"Update blocklist: {count} IPs (+{added} -{removed})"
        git("commit", "--quiet", "-m", msg, "--", rel)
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
    p = sub.add_parser("show", help="show counters for one IP")
    p.add_argument("ip")
    sub.add_parser("stats", help="show totals")
    p = sub.add_parser("export", help="write listed IPs to the blocklist text file")
    p.add_argument("-o", "--output", help="file to write (default: [export] output)")
    p.add_argument("--no-header", action="store_true", help="IPs only, no comment lines")
    p = sub.add_parser("publish", help="scan, export, commit and push to the git repo")
    p.add_argument("--no-scan", action="store_true", help="skip the scan, just export and push")
    p.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args(argv)

    cfg = load_config(args.config)
    if args.cmd == "users":
        return users_command(args, cfg.get("ssh", "watch_users_file"))
    if args.cmd == "allow":
        # The allowlist is root's file: edit it before giving up root.
        rc = allow_command(args, cfg.get("general", "allowlist"))
        if rc is not None:
            return rc
    drop_to_service_user()
    db_path = cfg.get("general", "database")
    conn = open_db(db_path)
    try:
        return run_command(args, cfg, db_path, conn)
    finally:
        conn.close()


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


def print_all_ips(conn):
    rows = conn.execute(
        "SELECT ip, ssh_failures, http_failures, listed_at, last_seen FROM ips").fetchall()
    rows.sort(key=lambda r: ip_sort_key(r[0]))
    width = max([len(r[0]) for r in rows] + [2])
    print(f"{'IP':<{width}}  {'SSH':>5}  {'HTTP':>5}  {'TOTAL':>5}  {'LISTED':<10}  LAST SEEN")
    for ip, ssh, http, listed_at, last_seen in rows:
        listed = listed_at[:10] if listed_at else "no"
        print(f"{ip:<{width}}  {ssh:>5}  {http:>5}  {ssh + http:>5}  {listed:<10}  {last_seen}")
    print(f"{len(rows)} IPs seen, {sum(1 for r in rows if r[3])} listed.")


def run_command(args, cfg, db_path, conn):
    if args.cmd in ("scan", "publish"):
        with scan_lock(db_path) as locked:
            if not locked:
                print("error: another run held the lock for 30 minutes; giving up.",
                      file=sys.stderr)
                return 1
            scan_errors = 0
            if args.cmd == "scan" or not args.no_scan:
                scanner = Scanner(cfg, args.verbose)
                scanner.run(conn)
                scan_errors = scanner.errors
            if args.cmd == "scan" and scan_errors:
                return 1
            if args.cmd == "publish":
                try:
                    print(publish(conn, cfg))
                except GitError as e:
                    print(f"error: {e}", file=sys.stderr)
                    return 1
    elif args.cmd == "list" and args.all:
        print_all_ips(conn)
    elif args.cmd == "list":
        for ip in listed_ips(conn, Allowlist(cfg.get("general", "allowlist"))):
            print(ip)
    elif args.cmd == "allow":  # an add: drop it from the database too
        removed = remove_allowlisted(conn, Allowlist(cfg.get("general", "allowlist")))
        conn.commit()
        if removed:
            print(f"Removed {removed} IP(s) from the database; the next "
                  "upload drops them from the public list.")
    elif args.cmd == "export":
        path = args.output or cfg.get("export", "output")
        header = cfg.getboolean("export", "header") and not args.no_header
        changed, count = export_blocklist(
            conn, path, Allowlist(cfg.get("general", "allowlist")),
            header, cfg.get("export", "title"))
        print(f"{'Wrote' if changed else 'Unchanged:'} {path} ({count} IPs)")
    elif args.cmd == "show":
        ip = normalize_ip(args.ip)
        if not ip:
            raise SystemExit(f"not an IP: {args.ip}")
        row = conn.execute(
            "SELECT ip, ssh_failures, http_failures, first_seen, last_seen, listed_at "
            "FROM ips WHERE ip = ?", (str(ip),)).fetchone()
        if not row:
            print(f"{ip}: no failures recorded")
        else:
            print(f"{row[0]}: ssh={row[1]} http={row[2]} first_seen={row[3]} "
                  f"last_seen={row[4]} listed={'yes, ' + row[5] if row[5] else 'no'}")
    elif args.cmd == "stats":
        total, ssh, http = conn.execute(
            "SELECT COUNT(*), COALESCE(SUM(ssh_failures),0), COALESCE(SUM(http_failures),0) FROM ips"
        ).fetchone()
        print(f"IPs seen: {total}\nListed: {count_listed(conn)}\n"
              f"SSH failures: {ssh}\nHTTP failures: {http}\n"
              f"Threshold: {cfg.getint('general', 'threshold')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
