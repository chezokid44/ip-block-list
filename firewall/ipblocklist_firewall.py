#!/usr/bin/python3
"""Keep this machine's firewall in step with the public IP blocklist.

Usage: sudo ip-blocklist-firewall [-c CONFIG] COMMAND

Commands:
  sync      download the list and update the firewall (the timer runs this)
  restore   load the last downloaded list into the firewall, without
            downloading (runs at boot, before the network comes up)
  status    show the backend, how many IPs are blocked, and the last sync
  check IP  say whether an IP is blocked, allowed, or not listed
  log       show what each sync blocked and unblocked (--drops: packets
            dropped from listed IPs; -f: keep watching)
  remove    take the blocklist rules and sets out of the firewall
  config    show or change settings: config show | get NAME |
            set NAME VALUE | reset NAME (changes apply straight away)
  block     what listed IPs are blocked from: block all | ssh | web | both
  allow     IPs never blocked: allow list | add IP [-m NOTE] | remove IP
  usernames block IPs that try a listed SSH username: usernames status |
            list | blocked | unblock IP|all | allow list|add NAME|remove NAME
  watch     follow the SSH log and block IPs that try a listed username
            (the ip-blocklist-firewall-usernames service runs this)
  update    install the newest ip-blocklist-firewall release from GitHub

The firewall is made to match the list exactly: IPs added to the list are
blocked, and IPs taken off it are unblocked. Your allowlist and private,
loopback and link-local addresses are never blocked. If a download fails or
looks wrong, the firewall keeps the last good list.
"""

import argparse
import configparser
import datetime
import fcntl
import fnmatch
import hashlib
import ipaddress
import json
import os
import pwd
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import textwrap
import time
import urllib.error
import urllib.request

VERSION = "@VERSION@"
PACKAGE = "ip-blocklist-firewall"
REPO = "chezokid44/ip-block-list"
DEFAULT_CONFIG_PATH = "/etc/ip-blocklist-firewall/config.ini"
DEFAULT_URL = (f"https://raw.githubusercontent.com/{REPO}/main/"
               "blocklist/blocklist.txt")
DEFAULT_USERNAMES_URL = (f"https://raw.githubusercontent.com/{REPO}/main/"
                         "blocklist/usernames.txt")

DEFAULTS = {
    "source": {
        "url": DEFAULT_URL,
        # How often the timer syncs (change with: config set interval 30min).
        "interval": "hourly",
        "timeout": "60",
        # A download with fewer IPs than this share of the last good list is
        # treated as broken (for example a truncated file) and not applied.
        "min_keep_ratio": "0.5",
    },
    "firewall": {
        "backend": "auto",
        "action": "drop",
        # What listed IPs are cut off from: all (every port), ssh, web, or
        # both (ssh + web). Ports for ssh and web are set below.
        "block": "all",
        "ssh_ports": "22",
        "web_ports": "80 443",
        "allowlist": "/etc/ip-blocklist-firewall/allowlist.txt "
                     "/etc/ip-blocklist/allowlist.txt",
        "max_entries": "200000",
    },
    "state": {
        "directory": "/var/lib/ip-blocklist-firewall",
    },
    "log": {
        # What each sync did: IPs blocked and unblocked, and errors.
        "file": "/var/log/ip-blocklist-firewall.log",
        # Write up to this many dropped packets a minute to the kernel log
        # (shown by `ip-blocklist-firewall log --drops`). 0 = off.
        "drops_per_minute": "10",
    },
    "usernames": {
        # yes: an IP that tries a username on the usernames list over SSH
        # is blocked straight away, like a listed IP (see block).
        "block_usernames": "yes",
        "usernames_url": DEFAULT_USERNAMES_URL,
        # Usernames (or patterns like mike*) that never get an IP blocked.
        "usernames_allowlist": "/etc/ip-blocklist-firewall/usernames-allow.txt "
                               "/etc/ip-blocklist/usernames-allow.txt",
        # Never block for a name that is a login account here (UID 1000+),
        # so mistyping your own password can't lock you out.
        "skip_local_users": "yes",
        # Where sshd logs: auto (the journal, else /var/log/auth.log),
        # journald, or a log file path.
        "ssh_log": "auto",
    },
}

# Names used in the firewall. Kept short: ipset names max 31 characters.
NFT_TABLE = "ip_blocklist"
IPSET4 = "ip-blocklist4"
IPSET6 = "ip-blocklist6"
IPT_CHAIN = "IP-BLOCKLIST"
IPT_DROP_CHAIN = "IP-BLOCKLIST-DROP"


class Error(Exception):
    pass


# ---------------------------------------------------------------- config

class Config:
    def __init__(self, path):
        cp = configparser.ConfigParser()
        cp.read_dict(DEFAULTS)
        if path and os.path.exists(path):
            try:
                cp.read(path)
            except configparser.Error as e:
                raise Error(f"{path}: {e}")
        self.path = path
        self.url = cp.get("source", "url").strip()
        self.interval = parse_interval(cp.get("source", "interval"))
        self.timeout = cp.getint("source", "timeout")
        self.min_keep_ratio = cp.getfloat("source", "min_keep_ratio")
        self.backend = cp.get("firewall", "backend").strip().lower()
        if self.backend not in ("auto", "nftables", "ipset", "iptables"):
            raise Error(f"[firewall] backend must be auto, nftables, ipset or "
                        f"iptables, not {self.backend!r}")
        self.action = cp.get("firewall", "action").strip().lower()
        if self.action not in ("drop", "reject"):
            raise Error(f"[firewall] action must be drop or reject, not {self.action!r}")
        self.block = cp.get("firewall", "block").strip().lower().replace(" ", "")
        if self.block in ("ssh,web", "web,ssh", "ssh+web"):
            self.block = "both"
        if self.block not in ("all", "ssh", "web", "both"):
            raise Error(f"[firewall] block must be all, ssh, web or both, not {self.block!r}")
        ssh_ports = parse_ports(cp.get("firewall", "ssh_ports"), "ssh_ports")
        web_ports = parse_ports(cp.get("firewall", "web_ports"), "web_ports")
        self.ports = {"all": None, "ssh": ssh_ports, "web": web_ports,
                      "both": sorted(set(ssh_ports) | set(web_ports))}[self.block]
        self.allowlist_files = cp.get("firewall", "allowlist").split()
        self.max_entries = cp.getint("firewall", "max_entries")
        self.state_dir = cp.get("state", "directory").strip()
        self.log_file = cp.get("log", "file").strip()
        self.log_drops = cp.getint("log", "drops_per_minute")
        if not 0 <= self.log_drops <= 10000:
            raise Error("[log] drops_per_minute must be between 0 and 10000")
        try:
            self.block_usernames = cp.getboolean("usernames", "block_usernames")
            self.skip_local_users = cp.getboolean("usernames", "skip_local_users")
        except ValueError as e:
            raise Error(f"[usernames] {e} (use yes or no)")
        self.usernames_url = cp.get("usernames", "usernames_url").strip()
        self.usernames_allow_files = cp.get("usernames", "usernames_allowlist").split()
        self.ssh_log = cp.get("usernames", "ssh_log").strip() or "auto"
        if self.ssh_log not in ("auto", "journald") and not self.ssh_log.startswith("/"):
            raise Error("[usernames] ssh_log must be auto, journald or a file path")

    @property
    def usernames_cache(self):
        return os.path.join(self.state_dir, "usernames.txt")

    @property
    def username_blocks_file(self):
        return os.path.join(self.state_dir, "username-blocks.txt")

    @property
    def cache_file(self):
        return os.path.join(self.state_dir, "blocklist.txt")

    @property
    def state_file(self):
        return os.path.join(self.state_dir, "state.json")

    @property
    def lock_file(self):
        return os.path.join(self.state_dir, "lock")


# ---------------------------------------------------------------- parsing

def parse_ports(text, name):
    ports = []
    for word in text.replace(",", " ").split():
        if not word.isdigit() or not 1 <= int(word) <= 65535:
            raise Error(f"[firewall] {name}: not a port number: {word}")
        ports.append(int(word))
    if not ports:
        raise Error(f"[firewall] {name} is empty")
    return sorted(set(ports))


def describe_scope(ports):
    if ports is None:
        return "all ports"
    return "TCP port" + ("s " if len(ports) > 1 else " ") + ", ".join(map(str, ports))


def parse_network(text):
    """IP or CIDR -> ip_network, or None. IPv4-mapped IPv6 becomes IPv4."""
    text = text.strip().strip("[]")
    if not text:
        return None
    try:
        net = ipaddress.ip_network(text, strict=False)
    except ValueError:
        return None
    if net.version == 6 and net.prefixlen == 128 and net.network_address.ipv4_mapped:
        net = ipaddress.ip_network(net.network_address.ipv4_mapped)
    return net


def never_block(net):
    """Addresses that are never blocked, whatever the list says."""
    a = net.network_address
    if a.is_private or a.is_loopback or a.is_link_local or a.is_multicast \
            or a.is_unspecified or a.is_reserved:
        return True
    if net.prefixlen < (8 if net.version == 4 else 32):
        return True  # a range this big would cut off half the internet
    return False


def parse_blocklist(text):
    """Return (networks, bad_line_count). Everything from '#' to the end of a
    line is ignored, so the list works with or without reasons."""
    nets, bad = set(), 0
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        net = parse_network(line.split()[0])
        if net is None:
            bad += 1
        else:
            nets.add(net)
    return nets, bad


def parse_reasons(text):
    """{ip text: reason} from the '# reason' after each IP, where there is one."""
    reasons = {}
    for line in (text or "").splitlines():
        ip, sep, reason = line.partition("#")
        net = parse_network(ip.split()[0]) if ip.split() else None
        if net is not None and reason.strip():
            reasons[net_text(net)] = reason.strip()
    return reasons


def read_allowlist(paths):
    nets = []
    for path in paths:
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                text = f.read()
        except FileNotFoundError:
            continue
        except OSError as e:
            raise Error(f"Cannot read allowlist {path}: {e}")
        for line in text.splitlines():
            line = line.split("#", 1)[0].strip()
            if not line:
                continue
            net = parse_network(line.split()[0])
            if net is None:
                print(f"warning: {path}: not an IP or CIDR: {line}", file=sys.stderr)
            else:
                nets.append(net)
    return nets


def filter_networks(nets, allow):
    """Drop never-blocked and allowlisted entries, and entries already covered
    by a bigger range on the list. Returns (kept, skipped)."""
    kept, skipped = set(), 0
    for net in nets:
        if never_block(net) or any(
                a.version == net.version and net.overlaps(a) for a in allow):
            skipped += 1
        else:
            kept.add(net)
    ranges = [n for n in kept if n.prefixlen < n.max_prefixlen]
    if ranges:
        kept = {n for n in kept if not any(
            r != n and r.version == n.version and n.subnet_of(r) for r in ranges)}
    return kept, skipped


def sort_key(net):
    return (net.version, int(net.network_address), net.prefixlen)


def net_text(net):
    """Single addresses without /32 or /128, ranges as CIDR."""
    if net.prefixlen == net.max_prefixlen:
        return str(net.network_address)
    return str(net)


# ---------------------------------------------------------------- usernames

USERNAME = re.compile(r"^[^\s#:]{1,64}$")
# What a name on the downloaded list may look like (as the scanner publishes).
LIST_USERNAME = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,31}\$?$")
SSHD_TAG = re.compile(r"\bsshd(?:-session)?\[(\d+)\]: ")
REPEATED = re.compile(r"^message repeated \d+ times: \[ ?(.*?) ?\]$")
# sshd lines that name the username a connection tried: (name, ip).
SSH_USERNAME = [
    re.compile(r"^Failed \S+ for (?:invalid user )?(.*?) from (\S+)(?: port \d+|$)"),
    re.compile(r"^Invalid user (.*?) from (\S+)(?: port \d+|$)"),
    re.compile(r"^(?:Connection closed by|Disconnected from|Connection reset by) "
               r"(?:authenticating|invalid) user (.*?) (\S+) port \d+"),
]
USERNAME_REASON = "tried SSH username "


def parse_ssh_username(message):
    """(username, ip network) for an sshd message naming the user tried."""
    message = message.strip()
    m = REPEATED.match(message)
    if m:
        message = m.group(1)
    for pattern in SSH_USERNAME:
        m = pattern.match(message)
        if m:
            net = parse_network(m.group(2))
            if net is None or not m.group(1) or net.prefixlen != net.max_prefixlen:
                return None
            return m.group(1), net
    return None


def parse_usernames(text):
    """(names, bad_line_count) of a usernames list: one per line, '#' comments."""
    names, bad = set(), 0
    for line in (text or "").splitlines():
        word = line.split("#", 1)[0].strip()
        if not word:
            continue
        if LIST_USERNAME.match(word):
            names.add(word)
        else:
            bad += 1
    return names, bad


def read_name_patterns(paths):
    """Usernames and patterns (mike*) from allowlist files; missing files skipped."""
    out = []
    for path in paths:
        for line in read_text(path).splitlines():
            word = line.split("#", 1)[0].strip()
            if word and word not in out:
                out.append(word)
    return out


def name_allowed(name, patterns):
    return any(fnmatch.fnmatchcase(name, p) for p in patterns)


def local_login_users():
    """Login accounts of this machine (UID 1000 and up, not nobody)."""
    try:
        return {p.pw_name for p in pwd.getpwall() if 1000 <= p.pw_uid < 65534}
    except OSError:
        return set()


def read_username_blocks(cfg):
    """{ip text: (username, since)} of IPs blocked for trying a listed name."""
    blocks = {}
    for line in read_text(cfg.username_blocks_file).splitlines():
        ip, _, rest = line.partition("#")
        net = parse_network(ip.strip()) if ip.strip() else None
        if net is None:
            continue
        m = re.match(rf"\s*{USERNAME_REASON}(\S+)(?: since (.*))?$", rest)
        blocks[net_text(net)] = (m.group(1), (m.group(2) or "").strip()) if m else ("?", "")
    return blocks


def write_username_blocks(cfg, blocks):
    lines = ["# IPs blocked by ip-blocklist-firewall for trying a listed SSH username.",
             "# Unblock with: sudo ip-blocklist-firewall usernames unblock IP"]
    for ip in sorted(blocks, key=lambda t: sort_key(parse_network(t))):
        name, since = blocks[ip]
        lines.append(f"{ip} # {USERNAME_REASON}{name}" + (f" since {since}" if since else ""))
    write_atomic(cfg.username_blocks_file, "\n".join(lines) + "\n")


def full_list(cfg, cached):
    """The downloaded list plus, when username blocking is on, the IPs this
    machine blocked for trying a listed username. None if there is neither."""
    extra = read_text(cfg.username_blocks_file) if cfg.block_usernames else ""
    if cached is None and not extra.strip():
        return None
    return (cached or "") + "\n" + extra


# ---------------------------------------------------------------- download

def download(url, timeout, etag=None):
    """Return (status, text, etag). status 304 means unchanged."""
    if url.startswith("file://") or url.startswith("/"):
        path = url[7:] if url.startswith("file://") else url
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                return 200, f.read(), None
        except OSError as e:
            raise Error(f"Cannot read {path}: {e.strerror}")
    headers = {"User-Agent": f"{PACKAGE}/{VERSION}"}
    if etag:
        headers["If-None-Match"] = etag
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            data = r.read(64 * 1024 * 1024)
            return r.status, data.decode("utf-8", "replace"), r.headers.get("ETag")
    except urllib.error.HTTPError as e:
        if e.code == 304:
            return 304, None, etag
        raise Error(f"Download failed: HTTP {e.code} from {url}")
    except (urllib.error.URLError, OSError) as e:
        raise Error(f"Download failed: {getattr(e, 'reason', e)}")


# ---------------------------------------------------------------- running

def run(cmd, input_text=None, check=True):
    try:
        r = subprocess.run(cmd, input=input_text, capture_output=True, text=True)
    except FileNotFoundError:
        if check:
            raise Error(f"{cmd[0]} is not installed")
        return subprocess.CompletedProcess(cmd, 127, "", f"{cmd[0]} not found")
    if check and r.returncode != 0:
        msg = (r.stderr or r.stdout).strip()
        raise Error(f"{' '.join(cmd[:2])} failed: {msg}")
    return r


def have(cmd):
    return shutil.which(cmd) is not None


# ---------------------------------------------------------------- backends

LOG_PREFIX = "ip-blocklist drop: "


def iptables_rules(tool, chain):
    """Rules in a chain, as argument lists without '-A CHAIN'."""
    r = run([tool, "-w", "-S", chain], check=False)
    out = []
    for line in r.stdout.splitlines():
        if line.startswith(f"-A {chain} "):
            out.append(shlex.split(line)[2:])
    return out


def sync_rules(tool, chain, wanted, mine):
    """Make the rules of ours in `chain` (those for which mine(rule) is true)
    be exactly `wanted`, in order, at the top. When they already are, nothing
    is touched, so blocking never stops for a moment and packet counters
    keep counting. Otherwise the new rules go in first and the old ones come
    out after."""
    rules = iptables_rules(tool, chain)
    ours = [r for r in rules if mine(r)]
    if ours == wanted and rules[:len(wanted)] == wanted:
        return
    for rule in reversed(wanted):
        run([tool, "-w", "-I", chain, "1"] + rule)
    # Delete the old ones by position, bottom up, so the new copies stay.
    rules = iptables_rules(tool, chain)
    for i in range(len(rules) - 1, len(wanted) - 1, -1):
        if mine(rules[i]):
            run([tool, "-w", "-D", chain, str(i + 1)], check=False)


def iptables_counters(tool, chain, pick):
    """Sum the packet counters of the rules in `chain` for which pick(rule)."""
    r = run([tool, "-w", "-S", chain, "-v"], check=False)
    if r.returncode != 0:
        return None
    total = 0
    for line in r.stdout.splitlines():
        if not line.startswith(f"-A {chain} "):
            continue
        words = shlex.split(line)
        if "-c" in words:
            i = words.index("-c")
            packets = int(words[i + 1])
            del words[i:i + 3]
        else:
            packets = 0
        if pick(words[2:]):
            total += packets
    return total


def target_args(action, tool):
    """-j DROP, or -j REJECT spelled the way `iptables -S` prints it, so the
    rule we want can be found again in the listing."""
    if action == "drop":
        return ["-j", "DROP"]
    with_ = "icmp6-port-unreachable" if tool.startswith("ip6") else "icmp-port-unreachable"
    return ["-j", "REJECT", "--reject-with", with_]


def log_args(rate):
    """iptables arguments for a rate-limited LOG rule, as -S prints them."""
    return ["-m", "limit", "--limit", f"{rate}/min", "-j", "LOG",
            "--log-prefix", LOG_PREFIX, "--log-level", "6"]


def port_match(ports):
    """iptables arguments that limit a rule to TCP ports (none for all)."""
    if ports is None:
        return []
    if len(ports) == 1:
        return ["-p", "tcp", "-m", "tcp", "--dport", str(ports[0])]
    return ["-p", "tcp", "-m", "multiport", "--dports", ",".join(map(str, ports))]


class Nftables:
    """One table, inet ip_blocklist, with v4/v6 sets and input/forward chains.
    The first load builds the table in one nft transaction. After that only
    the IPs that changed are added or deleted (again in one transaction), so
    the drop counters keep counting. Other tables are not touched."""
    name = "nftables"

    def __init__(self, action, ports=None, log_rate=0):
        self.action = action
        self.ports = ports
        self.log_rate = log_rate

    def _rules(self, family, setname, match):
        verdict = "drop" if self.action == "drop" else "reject"
        out = []
        if self.log_rate:
            out.append(f"    {family} saddr @{setname} {match}limit rate {self.log_rate}/minute "
                       f'log prefix "{LOG_PREFIX}" level info')
        out.append(f"    {family} saddr @{setname} {match}counter {verdict}")
        return out

    def signature(self):
        """Changes when the rules (not the IPs) need to change."""
        return f"{self.action}|{self.ports}|{self.log_rate}"

    def script(self, nets):
        v4 = [net_text(n) for n in sorted(nets, key=sort_key) if n.version == 4]
        v6 = [net_text(n) for n in sorted(nets, key=sort_key) if n.version == 6]
        if self.ports is None:
            match = ""
        else:
            match = "tcp dport { " + ", ".join(map(str, self.ports)) + " } "
        out = [
            f"table inet {NFT_TABLE}",          # make sure it exists ...
            f"delete table inet {NFT_TABLE}",   # ... so this can't fail
            f"table inet {NFT_TABLE} {{",
            f'  comment "{self.signature()}"',
        ]
        for name, kind, items in (("v4", "ipv4_addr", v4), ("v6", "ipv6_addr", v6)):
            out.append(f"  set {name} {{")
            out.append(f"    type {kind}")
            out.append("    flags interval")
            if items:
                out.append("    elements = {")
                for i in range(0, len(items), 500):
                    out.append("      " + ", ".join(items[i:i + 500]) + ",")
                out.append("    }")
            out.append("  }")
        out += ["  chain input {",
                "    type filter hook input priority filter - 10; policy accept;"]
        out += self._rules("ip", "v4", match) + self._rules("ip6", "v6", match)
        out.append("  }")
        if self.ports is None:
            # Also traffic passed on to containers or VMs (Docker etc.).
            out += ["  chain forward {",
                    "    type filter hook forward priority filter - 10; policy accept;"]
            out += self._rules("ip", "v4", "") + self._rules("ip6", "v6", "")
            out.append("  }")
        out.append("}")
        return "\n".join(out) + "\n"

    def _list_table(self):
        r = run(["nft", "-j", "list", "table", "inet", NFT_TABLE], check=False)
        if r.returncode != 0:
            return None
        try:
            return json.loads(r.stdout).get("nftables", [])
        except ValueError:
            return None

    def loaded(self):
        """The networks in the sets now, or None if the table is missing, was
        built with other settings, or holds something we can't read."""
        items = self._list_table()
        if items is None:
            return None
        nets = set()
        for item in items:
            t = item.get("table")
            if t and t.get("name") == NFT_TABLE and t.get("comment") != self.signature():
                return None
            s = item.get("set")
            if not s or s.get("table") != NFT_TABLE:
                continue
            for e in s.get("elem", []):
                if isinstance(e, dict) and "elem" in e:
                    e = e["elem"].get("val")
                if isinstance(e, str):
                    nets.add(ipaddress.ip_network(e))
                elif isinstance(e, dict) and "prefix" in e:
                    p = e["prefix"]
                    nets.add(ipaddress.ip_network(f"{p['addr']}/{p['len']}"))
                else:
                    return None   # a range: rebuild rather than guess
        return nets

    def apply(self, nets, maxelem=None):
        current = self.loaded()
        if current is not None:
            add, delete = nets - current, current - nets
            if not add and not delete:
                return
            lines = []
            for verb, group in (("delete", delete), ("add", add)):
                for version, setname in ((4, "v4"), (6, "v6")):
                    items = [net_text(n) for n in sorted(group, key=sort_key)
                             if n.version == version]
                    for i in range(0, len(items), 500):
                        lines.append(f"{verb} element inet {NFT_TABLE} {setname} "
                                     "{ " + ", ".join(items[i:i + 500]) + " }")
            if run(["nft", "-f", "-"], "\n".join(lines) + "\n", check=False).returncode == 0:
                return
        script = self.script(nets)
        if run(["nft", "-f", "-"], script, check=False).returncode != 0:
            # nft before 0.9.7 has no table comments. Load without one (the
            # table is then rebuilt at every sync, which resets the counters).
            run(["nft", "-f", "-"], re.sub(r'(?m)^  comment ".*"\n', "", script))

    def remove(self):
        run(["nft", "-f", "-"],
            f"table inet {NFT_TABLE}\ndelete table inet {NFT_TABLE}\n")

    def count(self):
        nets = self.loaded()
        return None if nets is None else len(nets)

    def dropped(self):
        items = self._list_table()
        if items is None:
            return None
        total = 0
        for item in items:
            rule = item.get("rule")
            for expr in (rule or {}).get("expr", []):
                if "counter" in expr:
                    total += expr["counter"].get("packets", 0)
        return total


class Ipset:
    """ipset hash:net sets, filled under a new name and swapped in, with
    iptables/ip6tables rules pointing at them."""
    name = "ipset"

    def __init__(self, action, ports=None, log_rate=0):
        self.action = action
        self.ports = ports
        self.log_rate = log_rate

    def restore_text(self, nets, maxelem):
        lines = []
        for setname, family, version in ((IPSET4, "inet", 4), (IPSET6, "inet6", 6)):
            new = setname + "-new"
            opts = f"hash:net family {family} maxelem {maxelem}"
            lines.append(f"create {setname} {opts} -exist")
            lines.append(f"create {new} {opts} -exist")
            lines.append(f"flush {new}")
            for n in sorted(nets, key=sort_key):
                if n.version == version:
                    lines.append(f"add {new} {net_text(n)} -exist")
            lines.append(f"swap {new} {setname}")
            lines.append(f"destroy {new}")
        return "\n".join(lines) + "\n"

    def rules(self, tool, setname, ports):
        match = port_match(ports) + ["-m", "set", "--match-set", setname, "src"]
        out = []
        if self.log_rate:
            out.append(match + log_args(self.log_rate))
        out.append(match + target_args(self.action, tool))
        return out

    def _tools(self):
        return [(t, s) for t, s in (("iptables", IPSET4), ("ip6tables", IPSET6)) if have(t)]

    def apply(self, nets, maxelem=200000):
        run(["ipset", "restore"], self.restore_text(nets, max(65536, maxelem)))
        for tool, setname in self._tools():
            mine = lambda r, s=setname: s in r
            sync_rules(tool, "INPUT", self.rules(tool, setname, self.ports), mine)
            sync_rules(tool, "FORWARD",
                       self.rules(tool, setname, None) if self.ports is None else [], mine)

    def remove(self):
        for tool, setname in self._tools():
            for chain in ("INPUT", "FORWARD"):
                sync_rules(tool, chain, [], lambda r, s=setname: s in r)
        for setname in (IPSET4, IPSET6):
            run(["ipset", "destroy", setname], check=False)

    def count(self):
        total, found = 0, False
        for setname in (IPSET4, IPSET6):
            r = run(["ipset", "list", setname], check=False)
            if r.returncode != 0:
                continue
            found = True
            m = re.search(r"^Number of entries: (\d+)", r.stdout, re.M)
            total += int(m.group(1)) if m else 0
        return total if found else None

    def dropped(self):
        total, found = 0, False
        for tool, setname in self._tools():
            for chain in ("INPUT", "FORWARD"):
                n = iptables_counters(tool, chain,
                                      lambda r, s=setname: s in r and "LOG" not in r)
                if n is not None:
                    found = True
                    total += n
        return total if found else None


class Iptables:
    """Plain iptables/ip6tables, for machines without nft or ipset: one rule
    per IP in an IP-BLOCKLIST chain, replaced in one iptables-restore call.
    Listed IPs jump to IP-BLOCKLIST-DROP, which logs, counts and drops.
    Fine for a few thousand IPs; use nftables or ipset beyond that."""
    name = "iptables"

    def __init__(self, action, ports=None, log_rate=0):
        self.action = action
        self.ports = ports
        self.log_rate = log_rate

    def restore_text(self, nets, version):
        lines = ["*filter", f":{IPT_CHAIN} - [0:0]", f"-F {IPT_CHAIN}"]
        for n in sorted(nets, key=sort_key):
            if n.version == version:
                lines.append(f"-A {IPT_CHAIN} -s {n} -j {IPT_DROP_CHAIN}")
        lines.append("COMMIT")
        return "\n".join(lines) + "\n"

    def _tools(self):
        return [(t, v) for t, v in (("iptables", 4), ("ip6tables", 6))
                if have(t) and have(t + "-restore")]

    def jump(self):
        return port_match(self.ports) + ["-j", IPT_CHAIN]

    def drop_rules(self, tool):
        out = [log_args(self.log_rate)] if self.log_rate else []
        return out + [target_args(self.action, tool)]

    def apply(self, nets, maxelem=None):
        mine = lambda r: IPT_CHAIN in r
        for tool, version in self._tools():
            run([tool, "-w", "-N", IPT_DROP_CHAIN], check=False)
            sync_rules(tool, IPT_DROP_CHAIN, self.drop_rules(tool), lambda r: True)
            run([f"{tool}-restore", "-w", "--noflush"], self.restore_text(nets, version))
            sync_rules(tool, "INPUT", [self.jump()], mine)
            sync_rules(tool, "FORWARD", [self.jump()] if self.ports is None else [], mine)

    def remove(self):
        for tool, _ in self._tools():
            for chain in ("INPUT", "FORWARD"):
                sync_rules(tool, chain, [], lambda r: IPT_CHAIN in r)
            for chain in (IPT_CHAIN, IPT_DROP_CHAIN):
                run([tool, "-w", "-F", chain], check=False)
                run([tool, "-w", "-X", chain], check=False)

    def count(self):
        total, found = 0, False
        for tool, _ in self._tools():
            r = run([tool, "-w", "-S", IPT_CHAIN], check=False)
            if r.returncode != 0:
                continue
            found = True
            total += sum(1 for l in r.stdout.splitlines() if l.startswith("-A "))
        return total if found else None

    def dropped(self):
        total, found = 0, False
        for tool, _ in self._tools():
            n = iptables_counters(tool, IPT_DROP_CHAIN, lambda r: "LOG" not in r)
            if n is not None:
                found = True
                total += n
        return total if found else None


def pick_backend(cfg):
    name = cfg.backend
    if name == "auto":
        if have("nft"):
            name = "nftables"
        elif have("ipset") and have("iptables"):
            name = "ipset"
        elif have("iptables"):
            name = "iptables"
        else:
            raise Error("No firewall tool found. Install nftables: "
                        "sudo apt install nftables")
    need = {"nftables": ["nft"], "ipset": ["ipset", "iptables"],
            "iptables": ["iptables-restore"]}[name]
    for tool in need:
        if not have(tool):
            raise Error(f"backend {name} needs {tool}, which is not installed")
    return make_backend(name, cfg)


def make_backend(name, cfg):
    return {"nftables": Nftables, "ipset": Ipset, "iptables": Iptables}[name](cfg.action, cfg.ports, cfg.log_drops)


# ---------------------------------------------------------------- state

def load_state(cfg):
    try:
        with open(cfg.state_file, encoding="utf-8") as f:
            return json.load(f)
    except (FileNotFoundError, ValueError):
        return {}


def write_atomic(path, text):
    """Replace path with text in one step, keeping its permissions."""
    path = os.path.abspath(path)
    d = os.path.dirname(path)
    os.makedirs(d, exist_ok=True)
    try:
        mode = os.stat(path).st_mode & 0o7777
    except FileNotFoundError:
        mode = 0o644
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".tmp-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def save_state(cfg, state):
    write_atomic(cfg.state_file, json.dumps(state, indent=2, sort_keys=True) + "\n")


def read_cache(cfg):
    try:
        with open(cfg.cache_file, encoding="utf-8", errors="replace") as f:
            return f.read()
    except FileNotFoundError:
        return None


class Lock:
    def __init__(self, path):
        self.path = path

    def __enter__(self):
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        self.f = open(self.path, "w")
        deadline = time.time() + 300
        while True:
            try:
                fcntl.flock(self.f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return self
            except BlockingIOError:
                if time.time() > deadline:
                    raise Error("Another ip-blocklist-firewall is still running.")
                time.sleep(1)

    def __exit__(self, *exc):
        self.f.close()


def now_text():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


# ---------------------------------------------------------------- activity log

MAX_IPS_LOGGED = 200   # per sync, so a first sync of a huge list stays readable


def log_lines(cfg, lines):
    """Append lines to the activity log, each with the time in front."""
    if not cfg.log_file or not lines:
        return
    stamp = now_text()
    try:
        os.makedirs(os.path.dirname(cfg.log_file) or ".", exist_ok=True)
        fd = os.open(cfg.log_file, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644)
        with os.fdopen(fd, "a", encoding="utf-8") as f:
            for line in lines:
                f.write(f"{stamp} {line}\n")
    except OSError as e:
        print(f"warning: cannot write {cfg.log_file}: {e.strerror}", file=sys.stderr)


def change_lines(new, old, reasons):
    """'blocked IP (reason)' and 'unblocked IP' lines for what changed."""
    out = []
    for verb, group in (("blocked", new - old), ("unblocked", old - new)):
        items = sorted(group, key=lambda t: sort_key(parse_network(t)))
        for t in items[:MAX_IPS_LOGGED]:
            reason = reasons.get(t) if verb == "blocked" else None
            out.append(f"{verb} {t}" + (f" ({reason})" if reason else ""))
        if len(items) > MAX_IPS_LOGGED:
            out.append(f"... and {len(items) - MAX_IPS_LOGGED} more {verb}")
    return out


def dropped_text(backend):
    try:
        n = backend.dropped()
    except (Error, ValueError, KeyError):
        n = None
    if n is None:
        return ""
    return f", {n} packet{'' if n == 1 else 's'} dropped so far"


# ---------------------------------------------------------------- commands

def apply_text(cfg, backend, text, state):
    """Parse, filter and apply a list. Returns the set of networks blocked."""
    nets, bad = parse_blocklist(text)
    if bad:
        print(f"warning: skipped {bad} line(s) that are not IPs", file=sys.stderr)
    allow = read_allowlist(cfg.allowlist_files)
    nets, skipped = filter_networks(nets, allow)
    if len(nets) > cfg.max_entries:
        raise Error(f"The list has {len(nets)} entries, more than "
                    f"[firewall] max_entries = {cfg.max_entries}. Not applied.")
    backend.apply(nets, cfg.max_entries)
    previous = state.get("backend")
    if previous and previous != backend.name:
        # Switched backend: take the old one's rules out, after the new ones
        # are in, so nothing gets through in between.
        try:
            make_backend(previous, cfg).remove()
        except Error as e:
            print(f"warning: could not remove old {previous} rules: {e}", file=sys.stderr)
    old = set(state.get("blocked", []))
    new = {net_text(n) for n in nets}
    state.update({
        "backend": backend.name,
        "scope": describe_scope(cfg.ports),
        "blocked": sorted(new, key=lambda t: sort_key(parse_network(t))),
        "skipped": skipped,
        "applied_at": now_text(),
    })
    return new, old, skipped


def cmd_sync(cfg, args):
    backend = pick_backend(cfg)
    state = load_state(cfg)
    cached = read_cache(cfg)
    etag = state.get("etag") if cached is not None and state.get("url") == cfg.url else None
    try:
        status, text, new_etag = download(cfg.url, cfg.timeout, etag)
    except Error as e:
        if cached is None:
            raise
        print(f"{e}. Keeping the last good list.", file=sys.stderr)
        log_lines(cfg, [f"WARNING {e}. Keeping the last good list."])
        status, text, new_etag = None, None, etag

    if status == 200:
        nets, bad = parse_blocklist(text)
        old_count = len(parse_blocklist(cached)[0]) if cached else 0
        if not nets and bad:
            msg = "The download has no IPs in it (an error page?)."
        elif old_count and len(nets) < old_count * cfg.min_keep_ratio:
            msg = (f"The download has {len(nets)} IPs, far fewer than the "
                   f"{old_count} last time.")
        else:
            msg = None
        if msg and not args.force:
            if cached is None:
                raise Error(msg + " Not applied. Use --force to apply it anyway.")
            print(msg + " Keeping the last good list (use --force to apply it).",
                  file=sys.stderr)
            log_lines(cfg, [f"WARNING {msg} Keeping the last good list."])
        else:
            write_atomic(cfg.cache_file, text)
            cached = text
            state["etag"] = new_etag
            state["url"] = cfg.url
            state["downloaded_at"] = now_text()
    state["checked_at"] = now_text()

    if cfg.block_usernames:
        sync_usernames(cfg, state)
    text = full_list(cfg, cached)
    if text is None:
        raise Error("Nothing to apply yet.")
    # Always re-apply, even when the list is unchanged: this puts the rules
    # back if something (a firewall reload) took them out.
    new, old, skipped = apply_text(cfg, backend, text, state)
    state.pop("last_error", None)
    save_state(cfg, state)
    added, removed = len(new - old), len(old - new)
    summary = (f"{len(new)} IPs blocked on {describe_scope(cfg.ports)} with "
               f"{backend.name} (+{added} -{removed})"
               + (f", {skipped} skipped by allowlist or as private" if skipped else "")
               + dropped_text(backend))
    log_lines(cfg, change_lines(new, old, parse_reasons(text)) + [f"sync: {summary}"])
    print(summary)
    note = ensure_watcher(cfg)
    if note:
        log_lines(cfg, [note])
        print(note, file=sys.stderr if note.startswith("WARNING") else sys.stdout)
    return 0


def sync_usernames(cfg, state):
    """Download the usernames list (a failure keeps the last one)."""
    have_cache = os.path.exists(cfg.usernames_cache)
    etag = (state.get("usernames_etag")
            if have_cache and state.get("usernames_url") == cfg.usernames_url else None)
    try:
        status, text, new_etag = download(cfg.usernames_url, cfg.timeout, etag)
    except Error as e:
        print(f"Usernames list: {e}. Keeping the last one.", file=sys.stderr)
        log_lines(cfg, [f"WARNING usernames list: {e}. Keeping the last one."])
        return
    if status != 200:
        return
    names, bad = parse_usernames(text)
    if bad and not names:
        log_lines(cfg, ["WARNING the usernames download has no usernames in it "
                        "(an error page?). Keeping the last one."])
        print("Usernames list: the download has no usernames in it. Keeping the last one.",
              file=sys.stderr)
        return
    old, _ = parse_usernames(read_text(cfg.usernames_cache))
    write_atomic(cfg.usernames_cache, text)
    state.update({"usernames_etag": new_etag, "usernames_url": cfg.usernames_url,
                  "usernames_downloaded_at": now_text()})
    if names != old:
        log_lines(cfg, [f"usernames list: {len(names)} usernames "
                        f"(+{len(names - old)} -{len(old - names)})"])


def cmd_restore(cfg, args):
    text = full_list(cfg, read_cache(cfg))
    if text is None:
        print("No list downloaded yet; nothing to restore.")
        return 0
    backend = pick_backend(cfg)
    state = load_state(cfg)
    new, _, _ = apply_text(cfg, backend, text, state)
    state.pop("last_error", None)
    save_state(cfg, state)
    summary = (f"Restored {len(new)} blocked IPs on {describe_scope(cfg.ports)} "
               f"with {backend.name}.")
    log_lines(cfg, [f"restore: {summary}"])
    print(summary)
    return 0


def parse_time(text):
    try:
        return datetime.datetime.strptime(text, "%Y-%m-%d %H:%M:%S UTC").replace(
            tzinfo=datetime.timezone.utc)
    except (TypeError, ValueError):
        return None


def health(state, live, dropped, interval=3600):
    """One line saying whether the agent is working, and if not, why."""
    if state.get("last_error"):
        return f"PROBLEM: the last run failed: {state['last_error']}"
    checked = parse_time(state.get("checked_at"))
    if checked is None:
        return "PROBLEM: no sync has run yet. Run: sudo ip-blocklist-firewall sync"
    hours = (datetime.datetime.now(datetime.timezone.utc) - checked).total_seconds() / 3600
    if hours * 3600 > max(3 * 3600, 2 * interval + 600):
        return (f"PROBLEM: no sync for {hours:.0f} hours. Check the timer: "
                "systemctl status ip-blocklist-firewall.timer")
    blocked = len(state.get("blocked", []))
    if live is None:
        return "PROBLEM: the blocklist is not in the firewall. Run: sudo ip-blocklist-firewall sync"
    if live != blocked:
        return (f"PROBLEM: the firewall holds {live} IPs but the list has {blocked}. "
                "Run: sudo ip-blocklist-firewall sync")
    return "OK: the firewall is blocking every IP on the list" + (
        f" and has dropped {dropped} packets from them" if dropped else "")


def cmd_status(cfg, args):
    state = load_state(cfg)
    dropped = None
    try:
        backend = pick_backend(cfg)
        live = backend.count()
        name = backend.name
        dropped = backend.dropped()
    except Error as e:
        name, live = f"none ({e})", None
    print(health(state, live, dropped, cfg.interval))
    print()
    print(f"Version:          {VERSION}")
    print(f"List URL:         {cfg.url}")
    print(f"Backend:          {name}")
    print(f"Blocking:         {describe_scope(cfg.ports)} (block = {cfg.block})")
    every = {3600: "every hour", 86400: "every day"}.get(cfg.interval)
    if every is None:
        every = (f"every {cfg.interval // 3600} hours" if cfg.interval % 3600 == 0
                 else f"every {cfg.interval // 60} minutes")
    print(f"Sync:             {every}")
    print(f"Blocked in list:  {len(state.get('blocked', []))}")
    print(f"In firewall now:  {'not loaded' if live is None else live}")
    print(f"Skipped:          {state.get('skipped', 0)} (allowlist or private)")
    print(f"Last download:    {state.get('downloaded_at', 'never')}")
    print(f"Last check:       {state.get('checked_at', 'never')}")
    print(f"Last applied:     {state.get('applied_at', 'never')}")
    print(f"Packets dropped:  {'unknown' if dropped is None else dropped}"
          " (since the rules were loaded or the machine started)")
    print(f"Activity log:     {cfg.log_file or 'off'}   (ip-blocklist-firewall log)")
    print(f"Usernames:        {usernames_summary(cfg)}")
    if cfg.log_drops and dropped and os.geteuid() == 0:
        recent = read_kernel_drops(5)
        print("\nLatest blocked connections (all: ip-blocklist-firewall log --drops):")
        if recent:
            reasons = parse_reasons(read_cache(cfg))
            for line in recent:
                print("  " + format_drop(line, reasons))
        else:
            print("  none in the kernel log; run `log --drops` to see why")
    return 0


def read_kernel_drops(limit):
    """Recent dropped-packet lines from the kernel log, oldest first. Tries
    the journal, then the syslog files, then the kernel's own buffer."""
    tag = LOG_PREFIX.strip()
    if have("journalctl"):
        base = ["journalctl", "-k", "--no-pager", "-o", "short-iso", "-q"]
        r = run(base + ["-g", tag, "-n", str(limit)], check=False)
        if r.returncode != 0 or not r.stdout.strip():
            # Some journalctl builds have no -g; filter here instead.
            r = run(base + ["-n", "20000"], check=False)
        lines = [l for l in r.stdout.splitlines() if tag in l]
        if lines:
            return lines[-limit:]
    for path in ("/var/log/kern.log", "/var/log/syslog", "/var/log/messages"):
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                lines = [l.rstrip("\n") for l in f if tag in l]
        except OSError:
            continue
        if lines:
            return lines[-limit:]
    if have("dmesg"):
        r = run(["dmesg", "--time-format", "iso"], check=False)
        lines = [l for l in r.stdout.splitlines() if tag in l]
        if lines:
            return lines[-limit:]
    return []


def in_container():
    if have("systemd-detect-virt"):
        return run(["systemd-detect-virt", "--container", "-q"], check=False).returncode == 0
    return os.path.exists("/run/.containerenv") or os.path.exists("/.dockerenv")


def rules_have_logging(backend):
    """True/False if we can tell whether the loaded rules write to the log."""
    if isinstance(backend, Nftables):
        r = run(["nft", "list", "table", "inet", NFT_TABLE], check=False)
        return None if r.returncode != 0 else LOG_PREFIX.strip() in r.stdout
    tools = [("iptables", "INPUT"), ("iptables", IPT_DROP_CHAIN)]
    for tool, chain in tools:
        r = run([tool, "-w", "-S", chain], check=False)
        if r.returncode == 0 and LOG_PREFIX.strip() in r.stdout:
            return True
    return False


def explain_no_drops(cfg):
    """Why `log --drops` found nothing, as lines to print."""
    out = []
    if os.geteuid() != 0:
        return ["Run it with sudo: the kernel log can only be read by root "
                "(or the adm / systemd-journal groups)."]
    try:
        backend = pick_backend(cfg)
        dropped = backend.dropped()
        logging_on = rules_have_logging(backend)
    except Error as e:
        return [f"Can't check the firewall: {e}"]
    if not dropped:
        return ["Nothing has been dropped yet, so there is nothing to show."]
    out.append(f"The firewall has dropped {dropped} packets, but none of them are in the kernel log.")
    if logging_on is False:
        out.append("The loaded rules don't log. Run: sudo ip-blocklist-firewall sync")
    elif in_container():
        out.append("This machine is a container (LXC, Proxmox CT, Docker ...). Linux doesn't "
                   "pass firewall log messages from containers to the log by default. "
                   "On the HOST, run:\n"
                   "  sysctl -w net.netfilter.nf_log_all_netns=1\n"
                   "  echo net.netfilter.nf_log_all_netns=1 > /etc/sysctl.d/90-nf-log.conf")
    else:
        out.append("The kernel may not have a log backend loaded. Try: "
                   "sudo modprobe nf_log_syslog   (on older kernels: nf_log_ipv4 nf_log_ipv6)")
    out.append("`status` shows the full count either way.")
    return out


def format_drop(line, reasons):
    """'TIME  SRC -> PROTO port DPT  (reason)' from a kernel LOG line."""
    fields = dict(m.groups() for m in re.finditer(r"\b([A-Z]+)=(\S*)", line))
    src = fields.get("SRC")
    if not src:
        return line
    when = line.split()[0]
    proto = fields.get("PROTO", "?")
    port = f" port {fields['DPT']}" if "DPT" in fields else ""
    reason = reasons.get(src)
    return f"{when}  {src:<39} -> {proto}{port}" + (f"  ({reason})" if reason else "")


def cmd_log(cfg, args):
    if args.drops:
        if not cfg.log_drops:
            print("Logging of dropped packets is off ([log] drops_per_minute = 0).")
            return 0
        lines = read_kernel_drops(args.lines)
        if not lines:
            print("No dropped packets found in the kernel log.")
            for line in explain_no_drops(cfg):
                print(line)
            return 0
        reasons = parse_reasons(read_cache(cfg))
        for line in lines:
            print(format_drop(line, reasons))
        print(f"\nAt most {cfg.log_drops} dropped packets a minute are logged; "
              "`status` shows the full count.")
        return 0
    if not cfg.log_file:
        raise Error("The activity log is off ([log] file is empty).")
    if not os.path.exists(cfg.log_file):
        print(f"{cfg.log_file} doesn't exist yet: no sync has run.")
        return 0
    if args.follow:
        os.execvp("tail", ["tail", "-n", str(args.lines), "-F", cfg.log_file])
    with open(cfg.log_file, encoding="utf-8", errors="replace") as f:
        lines = f.readlines()[-args.lines:]
    sys.stdout.write("".join(lines))
    print(f"\n(IPs blocked and unblocked. For the connections that were blocked, run: "
          f"sudo {PACKAGE} log --drops)")
    return 0


def cmd_check(cfg, args):
    ip = parse_network(args.ip)
    if ip is None or ip.prefixlen != ip.max_prefixlen:
        raise Error(f"Not an IP address: {args.ip}")
    addr = ip.network_address
    for a in read_allowlist(cfg.allowlist_files):
        if a.version == ip.version and addr in a:
            print(f"{addr} is allowed (allowlist entry {a}); never blocked.")
            return 0
    if never_block(ip):
        print(f"{addr} is a private or special address; never blocked.")
        return 0
    for t in load_state(cfg).get("blocked", []):
        n = parse_network(t)
        if n.version == ip.version and addr in n:
            why = read_username_blocks(cfg).get(t) if cfg.block_usernames else None
            print(f"{addr} is blocked on {describe_scope(cfg.ports)}"
                  + ("" if t == str(addr) else f" (by {t})")
                  + (f", because it {USERNAME_REASON}{why[0]}" if why else "") + ".")
            return 0
    print(f"{addr} is not on the list.")
    return 1


def watcher_state():
    """'active', 'inactive', ... of the usernames service, or None without systemd."""
    if not (os.path.isdir("/run/systemd/system") and have("systemctl")):
        return None
    return run(["systemctl", "is-active", WATCH_SERVICE], check=False).stdout.strip() or "unknown"


def usernames_summary(cfg):
    if not cfg.block_usernames:
        return "off (block_usernames = no)"
    names, _ = parse_usernames(read_text(cfg.usernames_cache))
    blocked = len(read_username_blocks(cfg))
    text = (f"{len(names)} listed, {blocked} IP{'' if blocked == 1 else 's'} "
            "blocked for trying one")
    if cfg.block == "web":
        return text + "; NOT ACTIVE: block = web leaves SSH open (use all, ssh or both)"
    state = watcher_state()
    if state and state != "active":
        text += (f"; PROBLEM: the {WATCH_SERVICE} service is {state}. Start it with: "
                 f"sudo systemctl enable --now {WATCH_SERVICE}  (why it stopped: "
                 f"sudo journalctl -u {WATCH_SERVICE} -n 20)")
    return text


def ensure_watcher(cfg):
    """Start the usernames service if it should run and doesn't (for example
    after an upgrade that didn't start it). Returns a log line, or None."""
    if not cfg.block_usernames or cfg.block == "web" or os.geteuid() != 0:
        return None
    state = watcher_state()
    if state is None or state in ("active", "activating", "reloading"):
        return None
    r = run(["systemctl", "enable", "--now", WATCH_SERVICE], check=False)
    after = watcher_state()
    if r.returncode == 0 and after in ("active", "activating"):
        return f"usernames: the {WATCH_SERVICE} service was {state}; started it"
    return (f"WARNING usernames: the {WATCH_SERVICE} service is {after} and could not "
            f"be started: {(r.stderr or r.stdout).strip() or 'no error given'}. "
            f"See: journalctl -u {WATCH_SERVICE} -n 20")


def cmd_remove(cfg, args):
    for backend in (Nftables(cfg.action), Ipset(cfg.action), Iptables(cfg.action)):
        need = {"nftables": "nft", "ipset": "ipset", "iptables": "iptables"}[backend.name]
        if have(need):
            try:
                backend.remove()
            except Error as e:
                print(f"warning: {e}", file=sys.stderr)
    state = load_state(cfg)
    state.pop("blocked", None)
    state["applied_at"] = "removed " + now_text()
    log_lines(cfg, ["remove: blocklist taken out of the firewall"])
    if os.path.isdir(cfg.state_dir):
        save_state(cfg, state)
    print("Blocklist rules removed from the firewall. The timer will add them "
          "back at the next sync; to stop that, run:\n"
          "  sudo systemctl disable --now ip-blocklist-firewall.timer")
    return 0


def cmd_update(cfg, args):
    api = os.environ.get("IP_BLOCKLIST_RELEASE_API",
                         f"https://api.github.com/repos/{REPO}/releases/latest")

    def fetch(url, accept="application/octet-stream"):
        req = urllib.request.Request(url, headers={
            "Accept": accept, "User-Agent": f"{PACKAGE}-update"})
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.read()

    try:
        release = json.loads(fetch(api, "application/vnd.github+json"))
    except Exception as e:
        raise Error(f"Could not reach GitHub: {e}")
    latest = release["tag_name"].lstrip("vV")
    r = run(["dpkg-query", "-W", "-f=${Version}", PACKAGE], check=False)
    current = r.stdout.strip() if r.returncode == 0 else None
    print(f"Installed: {current or 'not installed'}   Latest release: {latest}")
    if current and not args.force and subprocess.run(
            ["dpkg", "--compare-versions", latest, "gt", current]).returncode != 0:
        print("Already up to date.")
        return 0
    if args.check:
        print(f"An update is available. Install it with: sudo {PACKAGE} update")
        return 0
    assets = {a["name"]: a["browser_download_url"] for a in release.get("assets", [])}
    debs = [n for n in assets if n.startswith(PACKAGE + "_") and n.endswith(".deb")]
    if not debs:
        raise Error(f"Release {release['tag_name']} has no {PACKAGE} .deb attached.")
    name = debs[0]
    print(f"Downloading {name} ...")
    data = fetch(assets[name])
    if name + ".sha256" in assets:
        expected = fetch(assets[name + ".sha256"]).decode().split()[0].lower()
        if hashlib.sha256(data).hexdigest() != expected:
            raise Error("Checksum does not match; not installing.")
        print("Checksum OK.")
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, name)
        with open(path, "wb") as f:
            f.write(data)
        os.chmod(tmp, 0o755)
        os.chmod(path, 0o644)
        if run(["dpkg-deb", "-f", path, "Package"]).stdout.strip() != PACKAGE:
            raise Error(f"Downloaded file is not the {PACKAGE} package; not installing.")
        env = dict(os.environ, DEBIAN_FRONTEND="noninteractive")
        if subprocess.run(["apt-get", "install", "-y", "--allow-downgrades",
                           "-o", "Dpkg::Options::=--force-confold", path],
                          env=env).returncode != 0:
            raise Error("apt-get install failed.")
    return 0


# ---------------------------------------------------------------- config from the command line

# What each setting means, for `config show` and the help text.
SETTING_HELP = {
    "url": "the list to follow",
    "interval": "how often to sync: 15min, 30min, 2h, hourly, daily ...",
    "timeout": "seconds before a download is given up",
    "min_keep_ratio": "refuse a download with fewer IPs than this share of the last one",
    "block": "what listed IPs are blocked from: all, ssh, web or both",
    "ssh_ports": "ports blocked for block = ssh or both",
    "web_ports": "ports blocked for block = web or both",
    "backend": "auto, nftables, ipset or iptables",
    "action": "drop (ignore silently) or reject (refuse straight away)",
    "allowlist": "allowlist files (IPs never blocked)",
    "max_entries": "refuse a list bigger than this",
    "directory": "where the last good list is kept",
    "file": "activity log file (empty = off)",
    "drops_per_minute": "dropped packets written to the kernel log a minute (0 = off)",
    "block_usernames": "block IPs that try a listed SSH username: yes or no",
    "usernames_url": "the usernames list to follow",
    "usernames_allowlist": "files of usernames that never get an IP blocked",
    "skip_local_users": "never block for a login account of this machine: yes or no",
    "ssh_log": "where sshd logs: auto, journald or a file path",
}
WATCH_SERVICE = "ip-blocklist-firewall-usernames.service"
TIMER_DROPIN = "/etc/systemd/system/ip-blocklist-firewall.timer.d/interval.conf"


def setting_names():
    """{key: section} for every setting, in display order."""
    return {k: sec for sec, keys in DEFAULTS.items() for k in keys}


def resolve_setting(name):
    """'block' or 'firewall.block' -> ('firewall', 'block')."""
    names = setting_names()
    name = name.strip().lower().replace("-", "_")
    if "." in name:
        sec, key = name.split(".", 1)
        if names.get(key) == sec:
            return sec, key
    elif name in names:
        return names[name], name
    raise Error(f"No setting called {name!r}. Settings: {', '.join(names)}")


def parse_interval(text):
    """'hourly', 'daily' or a duration like 30min / 2h -> seconds (hourly = 3600)."""
    t = text.strip().lower().replace(" ", "")
    if t in ("hourly", "daily"):
        return {"hourly": 3600, "daily": 86400}[t]
    m = re.fullmatch(r"(\d+)(m|min|mins|minutes?|h|hr|hours?|d|days?)", t)
    if not m:
        raise Error(f"interval: use something like 15min, 30min, 2h, hourly or daily, not {text!r}")
    n, unit = int(m.group(1)), m.group(2)[0]
    seconds = n * {"m": 60, "h": 3600, "d": 86400}[unit]
    if not 300 <= seconds <= 7 * 86400:
        raise Error("interval must be between 5min and 7 days")
    return seconds


def set_ini_value(text, section, key, value):
    """Return text with key in [section] set to value (None removes it).
    Comments, other settings and the layout are kept."""
    lines = text.splitlines(keepends=True)
    sec_re = re.compile(r"^\s*\[([^\]]+)\]")
    key_re = re.compile(rf"^\s*{re.escape(key)}\s*[=:]", re.I)
    current, sec_start, sec_end, found = None, None, None, None
    for i, line in enumerate(lines):
        m = sec_re.match(line)
        if m:
            if current == section and sec_end is None:
                sec_end = i
            current = m.group(1).strip()
            if current == section and sec_start is None:
                sec_start = i
            continue
        if current == section and found is None and key_re.match(line):
            found = i
    if sec_start is not None and sec_end is None:
        sec_end = len(lines)
    new_line = f"{key} = {value}\n" if value is not None else None
    if found is not None:
        end = found + 1   # also take continuation lines of a multi-line value
        while end < len(lines) and lines[end][:1] in (" ", "\t") and lines[end].strip() \
                and not lines[end].lstrip().startswith(("#", ";")):
            end += 1
        lines[found:end] = [new_line] if new_line else []
    elif new_line is None:
        pass
    elif sec_start is not None:
        at = sec_end
        while at > sec_start + 1 and not lines[at - 1].strip():
            at -= 1
        lines.insert(at, new_line)
    else:
        if lines and not lines[-1].endswith("\n"):
            lines[-1] += "\n"
        if lines and lines[-1].strip():
            lines.append("\n")
        lines += [f"[{section}]\n", new_line]
    return "".join(lines)


def read_text(path):
    try:
        with open(path, encoding="utf-8") as f:
            return f.read()
    except FileNotFoundError:
        return ""


def raw_settings(path):
    """{(section, key): value} as written in the file (not defaults)."""
    cp = configparser.ConfigParser()
    try:
        cp.read_string(read_text(path))
    except configparser.Error as e:
        raise Error(f"{path}: {e}")
    return {(s, k): cp.get(s, k) for s in cp.sections() for k in cp[s]}


def current_value(path, section, key):
    written = raw_settings(path)
    if (section, key) in written:
        return written[(section, key)], False
    return DEFAULTS[section][key], True


def apply_timer_interval(seconds):
    """Make the timer fire every `seconds` (hourly = the packaged default)."""
    if seconds == 3600:
        if os.path.exists(TIMER_DROPIN):
            os.unlink(TIMER_DROPIN)
    else:
        write_atomic(TIMER_DROPIN, textwrap.dedent(f"""\
            # Written by `ip-blocklist-firewall config set interval`. Don't edit.
            [Timer]
            OnCalendar=
            OnUnitActiveSec={seconds}s
            """))
    if os.path.isdir("/run/systemd/system") and have("systemctl"):
        run(["systemctl", "daemon-reload"], check=False)
        run(["systemctl", "restart", "ip-blocklist-firewall.timer"], check=False)


def cmd_config(cfg, args):
    path = args.config
    if args.action in (None, "show"):
        written = raw_settings(path)
        print(f"Settings in {path} (changed ones marked *):")
        last = None
        for key, sec in setting_names().items():
            if sec != last:
                print(f"\n[{sec}]")
                last = sec
            value = written.get((sec, key), DEFAULTS[sec][key])
            mark = "*" if (sec, key) in written and written[(sec, key)] != DEFAULTS[sec][key] else " "
            print(f" {mark} {key:<17}= {value:<28} # {SETTING_HELP.get(key, '')}")
        print(f"\nChange one with: sudo {PACKAGE} config set NAME VALUE")
        return 0
    sec, key = resolve_setting(args.name)
    if args.action == "get":
        value, _ = current_value(path, sec, key)
        print(value)
        return 0

    if os.geteuid() != 0 and not os.environ.get("IP_BLOCKLIST_FW_NO_ROOT"):
        raise Error(f"Run this as root: sudo {PACKAGE} config {args.action} ...")
    old_value, _ = current_value(path, sec, key)
    if args.action == "set":
        value = " ".join(args.value).strip()
        if key in ("ssh_ports", "web_ports"):
            value = " ".join(value.replace(",", " ").split())
        if key == "block":
            value = value.lower().replace(" ", "")
    else:  # reset
        value = None
    text = read_text(path)
    new_text = set_ini_value(text, sec, key, value)
    # Check the whole new config before writing it.
    fd, tmp = tempfile.mkstemp(prefix=".config-check-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(new_text)
        new_cfg = Config(tmp)
    finally:
        os.unlink(tmp)
    new_value = value if value is not None else DEFAULTS[sec][key]
    if new_text != text:
        write_atomic(path, new_text)
    if key == "interval":
        apply_timer_interval(new_cfg.interval)
    if new_value == old_value:
        print(f"{key} is already {new_value}.")
        return 0
    print(f"{key}: {old_value} -> {new_value}")
    log_lines(new_cfg, [f"config: {key} changed from {old_value!r} to {new_value!r}"])
    if key == "interval":
        print("The timer now uses the new interval.")
        return 0
    if sec == "usernames" or key == "block":
        restart_watcher(new_cfg)
    return apply_after_change(new_cfg, args, download=key in ("url", "usernames_url"),
                              rules=sec in ("firewall", "log") or key == "block_usernames")


def restart_watcher(cfg):
    """Start, restart or stop the usernames service to match the settings."""
    if watcher_state() is None:
        return
    if cfg.block_usernames:
        run(["systemctl", "enable", WATCH_SERVICE], check=False)
        run(["systemctl", "restart", WATCH_SERVICE], check=False)
    else:
        run(["systemctl", "disable", "--now", WATCH_SERVICE], check=False)


def apply_after_change(cfg, args, download=False, rules=True):
    """Put a settings change into effect straight away."""
    if getattr(args, "no_apply", False) or not rules and not download:
        if not download and not rules:
            print("Takes effect at the next sync.")
        return 0
    if full_list(cfg, read_cache(cfg)) is None and not download:
        print("No list downloaded yet; it will be applied at the next sync.")
        return 0
    with Lock(cfg.lock_file):
        if download:
            return cmd_sync(cfg, argparse.Namespace(force=False))
        backend = pick_backend(cfg)
        state = load_state(cfg)
        cached = full_list(cfg, read_cache(cfg))
        new, old, skipped = apply_text(cfg, backend, cached, state)
        save_state(cfg, state)
        summary = (f"Now {len(new)} IPs blocked on {describe_scope(cfg.ports)} with "
                   f"{backend.name} (+{len(new - old)} -{len(old - new)})")
        log_lines(cfg, change_lines(new, old, parse_reasons(cached)) + [f"apply: {summary}"])
        print(summary)
        return 0


def cmd_block(cfg, args):
    """Shortcut for config set block / ssh_ports / web_ports."""
    if args.mode is None and args.ssh_ports is None and args.web_ports is None:
        print(f"Blocking listed IPs on {describe_scope(cfg.ports)} (block = {cfg.block}).")
        return 0
    rc = 0
    for key, value in (("ssh_ports", args.ssh_ports), ("web_ports", args.web_ports),
                       ("block", args.mode)):
        if value is None:
            continue
        last = key == "block" or (key == "web_ports" and args.mode is None) or (
            key == "ssh_ports" and args.mode is None and args.web_ports is None)
        rc = cmd_config(cfg, argparse.Namespace(
            config=args.config, action="set", name=key, value=[value],
            no_apply=args.no_apply or not last))
        if rc:
            return rc
    return rc


def own_allowlist(cfg):
    if not cfg.allowlist_files:
        raise Error("No allowlist file is set ([firewall] allowlist).")
    return cfg.allowlist_files[0]


def cmd_allow(cfg, args):
    if args.action in (None, "list"):
        found = False
        for path in cfg.allowlist_files:
            lines = [l.rstrip("\n") for l in read_text(path).splitlines()
                     if l.split("#", 1)[0].strip()]
            if lines:
                found = True
                print(f"{path}:")
                for l in lines:
                    print(f"  {l}")
        if not found:
            print("The allowlist is empty. Add your own IP with: "
                  f"sudo {PACKAGE} allow add IP")
        print("Private addresses (10.x, 172.16-31.x, 192.168.x, loopback) are never blocked anyway.")
        return 0

    if os.geteuid() != 0 and not os.environ.get("IP_BLOCKLIST_FW_NO_ROOT"):
        raise Error(f"Run this as root: sudo {PACKAGE} allow {args.action} ...")
    path = own_allowlist(cfg)
    net = parse_network(args.entry)
    if net is None:
        raise Error(f"Not an IP address or CIDR range: {args.entry}")
    lines = read_text(path).splitlines(keepends=True)

    def entry_of(line):
        word = line.split("#", 1)[0].split()
        return parse_network(word[0]) if word else None

    if args.action == "add":
        for a in read_allowlist(cfg.allowlist_files):
            if a.version == net.version and net.subnet_of(a):
                print(f"{net_text(net)} is already allowed (by {net_text(a)}).")
                return 0
        if lines and not lines[-1].endswith("\n"):
            lines[-1] += "\n"
        note = " ".join((args.note or "").split())
        lines.append(net_text(net) + (f"  # {note}" if note else "") + "\n")
        write_atomic(path, "".join(lines))
        print(f"Added {net_text(net)} to {path}. It will never be blocked.")
        log_lines(cfg, [f"config: allowlist add {net_text(net)}" + (f" ({note})" if note else "")])
    else:
        keep = [l for l in lines if entry_of(l) != net]
        if len(keep) == len(lines):
            others = [p for p in cfg.allowlist_files[1:]
                      if any(entry_of(l) == net for l in read_text(p).splitlines())]
            where = f" It is in {others[0]}; edit that file." if others else ""
            raise Error(f"{net_text(net)} is not in {path} (only exact entries "
                        f"can be removed).{where}")
        write_atomic(path, "".join(keep))
        print(f"Removed {net_text(net)} from {path}.")
        log_lines(cfg, [f"config: allowlist remove {net_text(net)}"])
    return apply_after_change(cfg, args)


# ---------------------------------------------------------------- usernames: watch and commands

def follow_ssh_log(cfg):
    """Yield (message, pid) for each new sshd line, forever."""
    source = cfg.ssh_log
    if source == "auto":
        source = ("journald" if have("journalctl") and os.path.isdir("/run/systemd/journal")
                  else "/var/log/auth.log")
    if source == "journald":
        cmd = ["journalctl", "-f", "-n", "0", "-o", "json",
               "-t", "sshd", "-t", "sshd-session"]
        print("Following sshd in the journal.", flush=True)
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True,
                                encoding="utf-8", errors="replace")
        for line in proc.stdout:
            try:
                entry = json.loads(line)
            except ValueError:
                continue
            msg = entry.get("MESSAGE")
            if isinstance(msg, list):  # not valid UTF-8: sent as bytes
                msg = bytes(msg).decode("utf-8", "replace")
            if isinstance(msg, str):
                yield msg, entry.get("_PID")
        raise Error(f"journalctl stopped (exit code {proc.wait()})")
    print(f"Following sshd in {source}.", flush=True)
    for line in follow_file(source):
        m = SSHD_TAG.search(line)
        if m:
            yield line[m.end():], m.group(1)


def follow_file(path, poll=1.0):
    """Yield lines added to path from now on, following log rotation."""
    f, inode, from_start = None, None, False
    while True:
        if f is None:
            try:
                f = open(path, encoding="utf-8", errors="replace")
            except FileNotFoundError:
                time.sleep(poll)
                from_start = True  # a file that appears later is all new
                continue
            inode = os.fstat(f.fileno()).st_ino
            if not from_start:
                f.seek(0, os.SEEK_END)
        line = f.readline()
        if line:
            yield line
            continue
        try:
            rotated = os.stat(path).st_ino != inode
        except FileNotFoundError:
            rotated = True
        if rotated:
            f.close()
            f, from_start = None, True  # the new file: read it from its start
        else:
            time.sleep(poll)


class UsernameGuard:
    """Decides whether an sshd line means an IP should be blocked."""

    def __init__(self, cfg):
        self.cfg = cfg
        self._stamp = None
        self.reload()

    def _files(self):
        return [self.cfg.usernames_cache, *self.cfg.usernames_allow_files,
                *self.cfg.allowlist_files, self.cfg.state_file]

    def reload(self):
        stamp = []
        for path in self._files():
            try:
                st = os.stat(path)
                stamp.append((st.st_ino, st.st_mtime_ns))
            except OSError:
                stamp.append(None)
        if stamp == self._stamp:
            return
        self._stamp = stamp
        self.names, _ = parse_usernames(read_text(self.cfg.usernames_cache))
        self.allowed = read_name_patterns(self.cfg.usernames_allow_files)
        self.allow_ips = read_allowlist(self.cfg.allowlist_files)
        self.local = local_login_users() if self.cfg.skip_local_users else set()
        self.blocked = set(load_state(self.cfg).get("blocked", []))

    def check(self, message):
        """(ip text, username) to block, or None."""
        tried = parse_ssh_username(message)
        if not tried:
            return None
        name, net = tried
        self.reload()
        if name not in self.names or name in self.local or name_allowed(name, self.allowed):
            return None
        if never_block(net) or any(a.version == net.version and net.overlaps(a)
                                   for a in self.allow_ips):
            return None
        ip = net_text(net)
        if ip in self.blocked or any(
                "/" in b and net.subnet_of(parse_network(b))
                for b in self.blocked if parse_network(b).version == net.version):
            return None
        return ip, name


def block_for_username(cfg, ip, name):
    """Add ip to this machine's username blocks and put it in the firewall."""
    with Lock(cfg.lock_file):
        blocks = read_username_blocks(cfg)
        if ip in blocks:
            return False
        blocks[ip] = (name, now_text())
        write_username_blocks(cfg, blocks)
        backend = pick_backend(cfg)
        state = load_state(cfg)
        text = full_list(cfg, read_cache(cfg))
        new, old, _ = apply_text(cfg, backend, text, state)
        save_state(cfg, state)
    log_lines(cfg, [f"blocked {ip} ({USERNAME_REASON}{name})"])
    print(f"Blocked {ip}: {USERNAME_REASON}{name}", flush=True)
    return True


def cmd_watch(cfg, args):
    if not cfg.block_usernames:
        print("Username blocking is off (block_usernames = no); nothing to watch.")
        return 0
    if cfg.block == "web":
        print("block = web leaves SSH open, so IPs that try a listed username "
              "would not be cut off from SSH. Not watching. Use: "
              f"sudo {PACKAGE} block all (or ssh, both).")
        return 0
    guard = UsernameGuard(cfg)
    print(f"Watching for {len(guard.names)} listed SSH usernames.", flush=True)
    for message, _pid in follow_ssh_log(cfg):
        hit = guard.check(message)
        if not hit:
            continue
        try:
            if block_for_username(cfg, *hit):
                guard.blocked.add(hit[0])
        except Error as e:
            print(f"error: could not block {hit[0]}: {e}", file=sys.stderr, flush=True)
            log_lines(cfg, [f"ERROR blocking {hit[0]} ({USERNAME_REASON}{hit[1]}): {e}"])
    return 1


def own_usernames_allowlist(cfg):
    if not cfg.usernames_allow_files:
        raise Error("No usernames allowlist file is set ([usernames] usernames_allowlist).")
    return cfg.usernames_allow_files[0]


def cmd_usernames(cfg, args):
    action = args.action or "status"
    if action == "status":
        print(f"Username blocking: {usernames_summary(cfg)}")
        print(f"List URL:          {cfg.usernames_url}")
        state = load_state(cfg)
        print(f"Last download:     {state.get('usernames_downloaded_at', 'never')}")
        allowed = read_name_patterns(cfg.usernames_allow_files)
        print(f"Never blocked for: {', '.join(allowed) if allowed else '(none)'}"
              + ("  + login accounts of this machine" if cfg.skip_local_users else ""))
        svc = watcher_state()
        if svc is not None:
            print(f"Watcher service:   {svc} ({WATCH_SERVICE})")
            if svc != "active" and cfg.block != "web":
                print(f"\nStart it with: sudo systemctl enable --now {WATCH_SERVICE}")
                last = run(["journalctl", "-u", WATCH_SERVICE, "-n", "10", "--no-pager",
                            "-o", "short-iso"], check=False).stdout.strip()
                if last:
                    print("Its last log lines:\n" + textwrap.indent(last, "  "))
        print(f"\nIPs blocked here: sudo {PACKAGE} usernames blocked")
        return 0
    if action == "list":
        names, _ = parse_usernames(read_text(cfg.usernames_cache))
        if not names:
            print("No usernames list downloaded yet (it comes with the next sync).")
        allowed = read_name_patterns(cfg.usernames_allow_files)
        local = local_login_users() if cfg.skip_local_users else set()
        for n in sorted(names):
            note = (" (allowlisted: never blocked)" if name_allowed(n, allowed) else
                    " (login account here: never blocked)" if n in local else "")
            print(n + note)
        return 0
    if action == "blocked":
        blocks = read_username_blocks(cfg)
        if not blocks:
            print("No IPs have been blocked for trying a listed username.")
        for ip in sorted(blocks, key=lambda t: sort_key(parse_network(t))):
            name, since = blocks[ip]
            print(f"{ip:<40} tried {name:<20} {since}")
        return 0

    if os.geteuid() != 0 and not os.environ.get("IP_BLOCKLIST_FW_NO_ROOT"):
        raise Error(f"Run this as root: sudo {PACKAGE} usernames {action} ...")
    if action == "unblock":
        blocks = read_username_blocks(cfg)
        if args.target == "all":
            gone = list(blocks)
        else:
            net = parse_network(args.target)
            if net is None:
                raise Error(f"Not an IP address: {args.target} (or use: unblock all)")
            gone = [net_text(net)] if net_text(net) in blocks else []
            if not gone:
                raise Error(f"{net_text(net)} was not blocked for a username "
                            f"(see: {PACKAGE} usernames blocked).")
        for ip in gone:
            del blocks[ip]
        write_username_blocks(cfg, blocks)
        print(f"Unblocked {len(gone)} IP{'' if len(gone) == 1 else 's'}.")
        return apply_after_change(cfg, args)

    # allow
    if args.allow_action == "list":
        found = False
        for path in cfg.usernames_allow_files:
            names = read_name_patterns([path])
            if names:
                found = True
                print(f"{path}:")
                for n in names:
                    print(f"  {n}")
        if not found:
            print(f"The usernames allowlist is empty. Add your own with: "
                  f"sudo {PACKAGE} usernames allow add NAME")
        if cfg.skip_local_users:
            print("Login accounts of this machine (UID 1000 and up) are never blocked for anyway.")
        return 0
    if not args.names:
        raise Error(f"Give one or more usernames: usernames allow {args.allow_action} NAME")
    path = own_usernames_allowlist(cfg)
    lines = read_text(path).splitlines(keepends=True)
    current = read_name_patterns([path])
    changed = False
    for name in args.names:
        if not USERNAME.match(name):
            raise Error(f"Not a valid username: {name!r}")
        if args.allow_action == "add":
            if name in current:
                print(f"{name} is already on the usernames allowlist.")
                continue
            if lines and not lines[-1].endswith("\n"):
                lines[-1] += "\n"
            lines.append(name + "\n")
            current.append(name)
            print(f"Added {name}: trying it will never get an IP blocked.")
            log_lines(cfg, [f"config: usernames allowlist add {name}"])
        else:
            keep = [l for l in lines if l.split("#", 1)[0].strip() != name]
            if len(keep) == len(lines):
                raise Error(f"{name} is not in {path}.")
            lines = keep
            print(f"Removed {name} from {path}.")
            log_lines(cfg, [f"config: usernames allowlist remove {name}"])
        changed = True
    if not changed:
        return 0
    write_atomic(path, "".join(lines))
    if args.allow_action != "add":
        return 0
    # Unblock IPs that were blocked only for a name that is now allowed.
    blocks = read_username_blocks(cfg)
    gone = [ip for ip, (n, _) in blocks.items() if name_allowed(n, args.names)]
    if not gone:
        return 0
    for ip in gone:
        del blocks[ip]
    write_username_blocks(cfg, blocks)
    print(f"Unblocked {len(gone)} IP{'' if len(gone) == 1 else 's'} that had tried "
          f"{'it' if len(args.names) == 1 else 'them'}.")
    return apply_after_change(cfg, args)


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog=PACKAGE, description=__doc__.split("\n\n")[0],
        formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("-c", "--config", default=DEFAULT_CONFIG_PATH)
    ap.add_argument("--version", action="version", version=VERSION)
    sub = ap.add_subparsers(dest="command", required=True)
    p = sub.add_parser("sync", help="download the list and update the firewall")
    p.add_argument("--force", action="store_true",
                   help="apply the download even if it looks wrong")
    sub.add_parser("restore", help="load the last downloaded list (no download)")
    sub.add_parser("status", help="show what is blocked and when it last synced")
    p = sub.add_parser("check", help="say whether an IP is blocked")
    p.add_argument("ip")
    sub.add_parser("remove", help="take the blocklist out of the firewall")
    p = sub.add_parser("log", help="show what each sync blocked and unblocked")
    p.add_argument("-n", "--lines", type=int, default=40, help="how many lines (default 40)")
    p.add_argument("-f", "--follow", action="store_true", help="keep showing new lines")
    p.add_argument("--drops", action="store_true",
                   help="show recent packets dropped from listed IPs instead")
    p = sub.add_parser("config", help="show or change settings (config show | get | set | reset)")
    csub = p.add_subparsers(dest="action")
    csub.add_parser("show", help="show every setting and its value")
    q = csub.add_parser("get", help="print one setting")
    q.add_argument("name")
    q = csub.add_parser("set", help="change a setting and apply it")
    q.add_argument("name")
    q.add_argument("value", nargs="+")
    q.add_argument("--no-apply", action="store_true", help="only save; apply at the next sync")
    q = csub.add_parser("reset", help="put a setting back to its default and apply it")
    q.add_argument("name")
    q.add_argument("--no-apply", action="store_true", help="only save; apply at the next sync")
    p = sub.add_parser("block", help="choose what listed IPs are blocked from: all, ssh, web, both")
    p.add_argument("mode", nargs="?", choices=["all", "ssh", "web", "both"])
    p.add_argument("--ssh-ports", help="SSH ports, e.g. 22 or '22 2222'")
    p.add_argument("--web-ports", help="web ports, e.g. '80 443'")
    p.add_argument("--no-apply", action="store_true", help="only save; apply at the next sync")
    p = sub.add_parser("allow", help="show or change the allowlist (IPs never blocked)")
    asub = p.add_subparsers(dest="action")
    asub.add_parser("list", help="show the allowlist")
    q = asub.add_parser("add", help="never block an IP or CIDR range")
    q.add_argument("entry")
    q.add_argument("-m", "--note", help="a note saved next to it")
    q = asub.add_parser("remove", help="take an entry off the allowlist")
    q.add_argument("entry")
    p = sub.add_parser("usernames", help="block IPs that try a listed SSH username")
    usub = p.add_subparsers(dest="action")
    usub.add_parser("status", help="is username blocking on, and how many IPs it blocked")
    usub.add_parser("list", help="the usernames on the downloaded list")
    usub.add_parser("blocked", help="IPs blocked here for trying a listed username")
    q = usub.add_parser("unblock", help="unblock an IP blocked for a username (or all)")
    q.add_argument("target", metavar="IP|all")
    q = usub.add_parser("allow", help="usernames that never get an IP blocked: list | add | remove")
    q.add_argument("allow_action", choices=["list", "add", "remove"])
    q.add_argument("names", nargs="*", help="usernames, or patterns like mike*")
    sub.add_parser("watch", help="follow the SSH log and block IPs that try a "
                   "listed username (run by the usernames service)")
    p = sub.add_parser("update", help="install the newest release from GitHub")
    p.add_argument("--check", action="store_true", help="only say whether an update is available")
    p.add_argument("--force", action="store_true", help="reinstall even if up to date")
    args = ap.parse_args(argv)

    needs_root = args.command in ("sync", "restore", "remove", "watch") or (
        args.command == "update" and not args.check)
    if needs_root and os.geteuid() != 0 and not os.environ.get("IP_BLOCKLIST_FW_NO_ROOT"):
        print(f"Run this as root: sudo {PACKAGE} {args.command}", file=sys.stderr)
        return 1
    cfg = None
    try:
        try:
            cfg = Config(args.config)
        except Error as e:
            if args.command != "config":
                raise
            # Let `config set/reset` fix a broken setting.
            print(f"warning: {e}", file=sys.stderr)
        func = {"sync": cmd_sync, "restore": cmd_restore, "status": cmd_status,
                "check": cmd_check, "remove": cmd_remove, "update": cmd_update,
                "log": cmd_log, "config": cmd_config, "block": cmd_block,
                "allow": cmd_allow, "usernames": cmd_usernames,
                "watch": cmd_watch}[args.command]
        if args.command in ("sync", "restore", "remove"):
            with Lock(cfg.lock_file):
                return func(cfg, args)
        return func(cfg, args)
    except Error as e:
        print(f"error: {e}", file=sys.stderr)
        if args.command in ("sync", "restore") and cfg is not None:
            log_lines(cfg, [f"ERROR {args.command}: {e}"])
            try:
                state = load_state(cfg)
                state["last_error"] = f"{now_text()}: {e}"
                save_state(cfg, state)
            except OSError:
                pass
        return 1


if __name__ == "__main__":
    sys.exit(main())
