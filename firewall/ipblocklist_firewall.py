#!/usr/bin/python3
"""Keep this machine's firewall in step with the public IP blocklist.

Usage: sudo ip-blocklist-firewall [-c CONFIG] COMMAND

Commands:
  sync      download the list and update the firewall (the timer runs this)
  restore   load the last downloaded list into the firewall, without
            downloading (runs at boot, before the network comes up)
  status    show the backend, how many IPs are blocked, and the last sync
  check IP  say whether an IP is blocked, allowed, or not listed
  remove    take the blocklist rules and sets out of the firewall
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
import hashlib
import ipaddress
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

VERSION = "@VERSION@"
PACKAGE = "ip-blocklist-firewall"
REPO = "chezokid44/ip-block-list"
DEFAULT_CONFIG_PATH = "/etc/ip-blocklist-firewall/config.ini"
DEFAULT_URL = (f"https://raw.githubusercontent.com/{REPO}/main/"
               "blocklist/blocklist.txt")

DEFAULTS = {
    "source": {
        "url": DEFAULT_URL,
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
}

# Names used in the firewall. Kept short: ipset names max 31 characters.
NFT_TABLE = "ip_blocklist"
IPSET4 = "ip-blocklist4"
IPSET6 = "ip-blocklist6"
IPT_CHAIN = "IP-BLOCKLIST"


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
    """Drop never-blocked and allowlisted entries. Returns (kept, skipped)."""
    kept, skipped = set(), 0
    for net in nets:
        if never_block(net) or any(
                a.version == net.version and net.overlaps(a) for a in allow):
            skipped += 1
        else:
            kept.add(net)
    return kept, skipped


def sort_key(net):
    return (net.version, int(net.network_address), net.prefixlen)


def net_text(net):
    """Single addresses without /32 or /128, ranges as CIDR."""
    if net.prefixlen == net.max_prefixlen:
        return str(net.network_address)
    return str(net)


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

def iptables_rules(tool, chain):
    """Rules in a built-in chain, as argument lists without '-A CHAIN'."""
    r = run([tool, "-w", "-S", chain], check=False)
    out = []
    for line in r.stdout.splitlines():
        if line.startswith(f"-A {chain} "):
            out.append(shlex.split(line)[2:])
    return out


def sync_jump_rules(tool, chain, wanted, mine):
    """Make `chain` hold exactly one rule `wanted` of ours (at the top), and
    no other rule for which mine(rule) is true. When the rule is already
    there it is left alone, so blocking never stops for a moment."""
    rules = iptables_rules(tool, chain)
    if wanted is not None and wanted not in rules:
        run([tool, "-w", "-I", chain, "1"] + wanted)
        rules = [wanted] + rules
    kept = False
    for rule in rules:
        if rule == wanted and not kept:
            kept = True
        elif mine(rule):
            run([tool, "-w", "-D", chain] + rule, check=False)


def target_args(action, tool):
    """-j DROP, or -j REJECT spelled the way `iptables -S` prints it, so the
    rule we want can be found again in the listing."""
    if action == "drop":
        return ["-j", "DROP"]
    with_ = "icmp6-port-unreachable" if tool.startswith("ip6") else "icmp-port-unreachable"
    return ["-j", "REJECT", "--reject-with", with_]


def port_match(ports):
    """iptables arguments that limit a rule to TCP ports (none for all)."""
    if ports is None:
        return []
    if len(ports) == 1:
        return ["-p", "tcp", "-m", "tcp", "--dport", str(ports[0])]
    return ["-p", "tcp", "-m", "multiport", "--dports", ",".join(map(str, ports))]


class Nftables:
    """One table, inet ip_blocklist, with v4/v6 sets and an input chain.
    The whole table is replaced in one nft transaction, so the firewall never
    sees a half-loaded list. Other tables are not touched."""
    name = "nftables"

    def __init__(self, action, ports=None):
        self.action = action
        self.ports = ports

    def script(self, nets):
        v4 = [net_text(n) for n in sorted(nets, key=sort_key) if n.version == 4]
        v6 = [net_text(n) for n in sorted(nets, key=sort_key) if n.version == 6]
        verdict = "drop" if self.action == "drop" else "reject"
        if self.ports is None:
            match = ""
        else:
            match = "tcp dport { " + ", ".join(map(str, self.ports)) + " } "
        out = [
            f"table inet {NFT_TABLE}",          # make sure it exists ...
            f"delete table inet {NFT_TABLE}",   # ... so this can't fail
            f"table inet {NFT_TABLE} {{",
        ]
        for name, kind, items in (("v4", "ipv4_addr", v4), ("v6", "ipv6_addr", v6)):
            out.append(f"  set {name} {{")
            out.append(f"    type {kind}")
            out.append("    flags interval")
            out.append("    auto-merge")
            if items:
                out.append("    elements = {")
                for i in range(0, len(items), 500):
                    out.append("      " + ", ".join(items[i:i + 500]) + ",")
                out.append("    }")
            out.append("  }")
        out += [
            "  chain input {",
            "    type filter hook input priority filter - 10; policy accept;",
            f"    ip saddr @v4 {match}{verdict}",
            f"    ip6 saddr @v6 {match}{verdict}",
            "  }",
        ]
        if self.ports is None:
            # Also traffic passed on to containers or VMs (Docker etc.).
            out += [
                "  chain forward {",
                "    type filter hook forward priority filter - 10; policy accept;",
                f"    ip saddr @v4 {verdict}",
                f"    ip6 saddr @v6 {verdict}",
                "  }",
            ]
        out.append("}")
        return "\n".join(out) + "\n"

    def apply(self, nets, maxelem=None):
        run(["nft", "-f", "-"], self.script(nets))

    def remove(self):
        run(["nft", "-f", "-"],
            f"table inet {NFT_TABLE}\ndelete table inet {NFT_TABLE}\n")

    def count(self):
        r = run(["nft", "-j", "list", "table", "inet", NFT_TABLE], check=False)
        if r.returncode != 0:
            return None
        total = 0
        for item in json.loads(r.stdout).get("nftables", []):
            s = item.get("set")
            for e in (s or {}).get("elem", []):
                e = e.get("elem", {}).get("val", e) if isinstance(e, dict) else e
                if isinstance(e, dict) and "range" in e:
                    # auto-merge joins neighbouring IPs into one range
                    a, b = (ipaddress.ip_address(x) for x in e["range"])
                    total += int(b) - int(a) + 1
                else:
                    total += 1
        return total


class Ipset:
    """ipset hash:net sets, filled under a new name and swapped in, with one
    iptables/ip6tables rule each pointing at them."""
    name = "ipset"

    def __init__(self, action, ports=None):
        self.action = action
        self.ports = ports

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

    def rule(self, tool, setname):
        return port_match(self.ports) + [
            "-m", "set", "--match-set", setname, "src"] + target_args(self.action, tool)

    def _tools(self):
        return [(t, s) for t, s in (("iptables", IPSET4), ("ip6tables", IPSET6)) if have(t)]

    def apply(self, nets, maxelem=200000):
        run(["ipset", "restore"], self.restore_text(nets, max(65536, maxelem)))
        for tool, setname in self._tools():
            mine = lambda r, s=setname: s in r
            sync_jump_rules(tool, "INPUT", self.rule(tool, setname), mine)
            sync_jump_rules(tool, "FORWARD",
                            self.rule(tool, setname) if self.ports is None else None, mine)

    def remove(self):
        for tool, setname in self._tools():
            for chain in ("INPUT", "FORWARD"):
                sync_jump_rules(tool, chain, None, lambda r, s=setname: s in r)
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


class Iptables:
    """Plain iptables/ip6tables, for machines without nft or ipset: one rule
    per IP in an IP-BLOCKLIST chain, replaced in one iptables-restore call.
    Fine for a few thousand IPs; use nftables or ipset beyond that."""
    name = "iptables"

    def __init__(self, action, ports=None):
        self.action = action
        self.ports = ports

    def restore_text(self, nets, version):
        target = " ".join(target_args(self.action, "iptables" if version == 4 else "ip6tables"))
        lines = ["*filter", f":{IPT_CHAIN} - [0:0]", f"-F {IPT_CHAIN}"]
        for n in sorted(nets, key=sort_key):
            if n.version == version:
                lines.append(f"-A {IPT_CHAIN} -s {n} {target}")
        lines.append("COMMIT")
        return "\n".join(lines) + "\n"

    def _tools(self):
        return [(t, v) for t, v in (("iptables", 4), ("ip6tables", 6))
                if have(t) and have(t + "-restore")]

    def jump(self):
        return port_match(self.ports) + ["-j", IPT_CHAIN]

    def apply(self, nets, maxelem=None):
        mine = lambda r: IPT_CHAIN in r
        for tool, version in self._tools():
            run([f"{tool}-restore", "-w", "--noflush"], self.restore_text(nets, version))
            sync_jump_rules(tool, "INPUT", self.jump(), mine)
            sync_jump_rules(tool, "FORWARD", self.jump() if self.ports is None else None, mine)

    def remove(self):
        for tool, _ in self._tools():
            for chain in ("INPUT", "FORWARD"):
                sync_jump_rules(tool, chain, None, lambda r: IPT_CHAIN in r)
            run([tool, "-w", "-F", IPT_CHAIN], check=False)
            run([tool, "-w", "-X", IPT_CHAIN], check=False)

    def count(self):
        total, found = 0, False
        for tool, _ in self._tools():
            r = run([tool, "-w", "-S", IPT_CHAIN], check=False)
            if r.returncode != 0:
                continue
            found = True
            total += sum(1 for l in r.stdout.splitlines() if l.startswith("-A "))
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
    return {"nftables": Nftables, "ipset": Ipset, "iptables": Iptables}[name](cfg.action, cfg.ports)


# ---------------------------------------------------------------- state

def load_state(cfg):
    try:
        with open(cfg.state_file, encoding="utf-8") as f:
            return json.load(f)
    except (FileNotFoundError, ValueError):
        return {}


def write_atomic(path, text):
    d = os.path.dirname(path)
    os.makedirs(d, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".tmp-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        os.chmod(tmp, 0o644)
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
        else:
            write_atomic(cfg.cache_file, text)
            cached = text
            state["etag"] = new_etag
            state["url"] = cfg.url
            state["downloaded_at"] = now_text()
    state["checked_at"] = now_text()

    if cached is None:
        raise Error("Nothing to apply yet.")
    # Always re-apply, even when the list is unchanged: this puts the rules
    # back if something (a firewall reload) took them out.
    new, old, skipped = apply_text(cfg, backend, cached, state)
    save_state(cfg, state)
    added, removed = len(new - old), len(old - new)
    print(f"{len(new)} IPs blocked on {describe_scope(cfg.ports)} with "
          f"{backend.name} (+{added} -{removed})"
          + (f", {skipped} skipped by allowlist or as private" if skipped else ""))
    return 0


def cmd_restore(cfg, args):
    cached = read_cache(cfg)
    if cached is None:
        print("No list downloaded yet; nothing to restore.")
        return 0
    backend = pick_backend(cfg)
    state = load_state(cfg)
    new, _, _ = apply_text(cfg, backend, cached, state)
    save_state(cfg, state)
    print(f"Restored {len(new)} blocked IPs on {describe_scope(cfg.ports)} "
          f"with {backend.name}.")
    return 0


def cmd_status(cfg, args):
    state = load_state(cfg)
    try:
        backend = pick_backend(cfg)
        live = backend.count()
        name = backend.name
    except Error as e:
        name, live = f"none ({e})", None
    print(f"Version:          {VERSION}")
    print(f"List URL:         {cfg.url}")
    print(f"Backend:          {name}")
    print(f"Blocking:         {describe_scope(cfg.ports)} ([firewall] block = {cfg.block})")
    print(f"Blocked in list:  {len(state.get('blocked', []))}")
    print(f"In firewall now:  {'not loaded' if live is None else live}")
    print(f"Skipped:          {state.get('skipped', 0)} (allowlist or private)")
    print(f"Last download:    {state.get('downloaded_at', 'never')}")
    print(f"Last check:       {state.get('checked_at', 'never')}")
    print(f"Last applied:     {state.get('applied_at', 'never')}")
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
            print(f"{addr} is blocked on {describe_scope(cfg.ports)}"
                  + ("" if t == str(addr) else f" (by {t})") + ".")
            return 0
    print(f"{addr} is not on the list.")
    return 1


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
    p = sub.add_parser("update", help="install the newest release from GitHub")
    p.add_argument("--check", action="store_true", help="only say whether an update is available")
    p.add_argument("--force", action="store_true", help="reinstall even if up to date")
    args = ap.parse_args(argv)

    needs_root = args.command in ("sync", "restore", "remove") or (
        args.command == "update" and not args.check)
    if needs_root and os.geteuid() != 0 and not os.environ.get("IP_BLOCKLIST_FW_NO_ROOT"):
        print(f"Run this as root: sudo {PACKAGE} {args.command}", file=sys.stderr)
        return 1
    try:
        cfg = Config(args.config)
        func = {"sync": cmd_sync, "restore": cmd_restore, "status": cmd_status,
                "check": cmd_check, "remove": cmd_remove, "update": cmd_update}[args.command]
        if args.command in ("sync", "restore", "remove"):
            with Lock(cfg.lock_file):
                return func(cfg, args)
        return func(cfg, args)
    except Error as e:
        print(f"error: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
