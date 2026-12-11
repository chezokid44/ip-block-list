# ip-blocklist-firewall

Blocks the IPs on the public [ip-block-list](https://github.com/chezokid44/ip-block-list)
in your server's firewall, and keeps the firewall up to date as IPs are added.
Install it on any Debian or Ubuntu server that should block the list. It does
not need the log scanner (`ip-blocklist`), but both can run on the same machine.

## Install

Download `ip-blocklist-firewall_X.Y.Z_all.deb` from the
[latest release](https://github.com/chezokid44/ip-block-list/releases/latest), then:

```sh
sudo apt install ./ip-blocklist-firewall_X.Y.Z_all.deb
```

That's all. It downloads the list straight away, then every hour, and blocks
every listed IP on all ports. Check it with:

```sh
sudo ip-blocklist-firewall status
```

Before or after installing, **add your own IP to the allowlist** so you can
never lock yourself out:

```sh
sudo ip-blocklist-firewall allow add 203.0.113.7 -m "home"
```

Private addresses (192.168.x.x, 10.x.x.x and so on) are never blocked.

## Block SSH, websites, or everything

```sh
sudo ip-blocklist-firewall block ssh        # or: web, both, all
sudo ip-blocklist-firewall block both --ssh-ports 2222 --web-ports "80 443"
```

| Mode | Listed IPs are blocked from |
|-----------|-----------------------------|
| `all` (default) | every port, including containers (Docker) |
| `ssh`  | SSH only (`ssh_ports`, default `22`) |
| `web`  | websites only (`web_ports`, default `80 443`) |
| `both` | SSH and websites (`ssh_ports` + `web_ports`) |

The change applies straight away. Run `ip-blocklist-firewall block` on its
own to see the current mode.

## Block IPs that try known bad SSH usernames

The list repo also publishes [`blocklist/usernames.txt`](../blocklist/usernames.txt):
usernames that attackers try over SSH, such as `admin`, `oracle` or `ubuntu`.
The agent watches your SSH log, and the moment an IP tries one of those names
on your server, it blocks that IP, the same way as a listed IP. A bot that
has never been seen before is cut off on its first try, instead of waiting for
it to reach the public list.

This is on by default. The `ip-blocklist-firewall-usernames` service does it,
and the hourly sync downloads the usernames list.

```sh
sudo ip-blocklist-firewall usernames                  # on or off, how many names and blocked IPs
ip-blocklist-firewall usernames list                  # the names on the list
sudo ip-blocklist-firewall usernames blocked          # IPs blocked here for trying one, and which name
sudo ip-blocklist-firewall usernames unblock 45.1.2.3 # or: unblock all
```

**Names that never get anyone blocked.** Add your own usernames, and any
name you or your users might try from an IP that isn't on the allowlist.
Patterns like `mike*` work:

```sh
sudo ip-blocklist-firewall usernames allow add mike deploy "mike*"
ip-blocklist-firewall usernames allow list
sudo ip-blocklist-firewall usernames allow remove deploy
```

Adding a name also unblocks the IPs that were blocked for trying it. The names
are kept in `/etc/ip-blocklist-firewall/usernames-allow.txt` (and the
scanner's `/etc/ip-blocklist/usernames-allow.txt`, if it is installed here).

Things to know:

- The login accounts of this machine (UID 1000 and up) never get an IP blocked, so mistyping your own password can't lock you out. `root` is not one of them: if you log in as root with a password from IPs that aren't on the allowlist, add `root` to the usernames allowlist. (Set `skip_local_users = no` to turn the login-account rule off.)
- IPs on the IP allowlist and private addresses are never blocked, whatever name they try.
- An IP blocked for a username stays blocked, like listed IPs, until you unblock it or turn this off.
- The IP is blocked from what `block` says. With `block web`, SSH stays open, so username blocking does nothing; use `all`, `ssh` or `both`. `status` warns about this.
- Turn it off with `sudo ip-blocklist-firewall config set block_usernames no`. That also unblocks the IPs it blocked.

## Changing settings

Every setting can be changed from the command line. Each value is checked
before it is saved, comments in the file are kept, and the change applies
straight away:

```sh
sudo ip-blocklist-firewall config show                 # every setting, changed ones marked *
ip-blocklist-firewall config get block
sudo ip-blocklist-firewall config set interval 30min   # sync every 30 minutes (5min to 7 days, hourly, daily)
sudo ip-blocklist-firewall config set action reject
sudo ip-blocklist-firewall config set drops_per_minute 0
sudo ip-blocklist-firewall config reset interval       # back to the default
```

| Setting | Default | What it does |
|---------|---------|--------------|
| `block` | `all` | what listed IPs are blocked from: `all`, `ssh`, `web`, `both` |
| `ssh_ports` | `22` | ports for `ssh` and `both` |
| `web_ports` | `80 443` | ports for `web` and `both` |
| `interval` | `hourly` | how often to sync |
| `action` | `drop` | `drop` ignores the traffic; `reject` refuses it straight away |
| `backend` | `auto` | `nftables`, `ipset` or `iptables` |
| `url` | this repo's list | the list to follow |
| `drops_per_minute` | `10` | dropped packets written to the kernel log a minute (0 = off) |
| `file` | `/var/log/ip-blocklist-firewall.log` | activity log (empty = off) |
| `block_usernames` | `yes` | block IPs that try a listed SSH username |
| `skip_local_users` | `yes` | never block for a login account of this machine |
| `ssh_log` | `auto` | where sshd logs: `auto` (the journal, else `/var/log/auth.log`), `journald` or a file |
| `usernames_url`, `usernames_allowlist` | | the usernames list and the files of names never blocked for |
| `timeout`, `min_keep_ratio`, `max_entries`, `allowlist`, `directory` | | see `config show` |

The allowlist has its own commands:

```sh
sudo ip-blocklist-firewall allow add 203.0.113.7 -m "office"   # IP or CIDR range
sudo ip-blocklist-firewall allow remove 203.0.113.7
ip-blocklist-firewall allow list
```

Every change is written to the activity log. You can still edit
`/etc/ip-blocklist-firewall/config.ini` by hand and then run
`sudo ip-blocklist-firewall sync`, but set `interval` with `config set`, since
that also updates the timer.

## Checking it works

`sudo ip-blocklist-firewall status` starts with one line that says whether
everything is fine:

```
OK: the firewall is blocking every IP on the list and has dropped 1234 packets from them
```

or what's wrong (a failed download, no sync for hours, the firewall missing
IPs) and the command that fixes it. Below that it shows the number of IPs
blocked and packets dropped, and when it last downloaded the list.

`sudo ip-blocklist-firewall log` shows the activity log,
`/var/log/ip-blocklist-firewall.log`: every IP blocked or unblocked with the
reason it is on the list, a line for each hourly sync, and any warnings or
errors.

```
2026-12-11 20:00:04 UTC blocked 45.194.92.12 (HTTP 404)
2026-12-11 20:00:04 UTC sync: 36 IPs blocked on all ports with nftables (+1 -0), 1234 packets dropped so far
```

`sudo ip-blocklist-firewall log --drops` shows the latest packets the
firewall dropped from listed IPs, with the port they tried and why the IP is
listed:

```
2026-12-11T20:03:11+0000  45.194.92.12  -> TCP port 22  (HTTP 404)
```

Up to 10 dropped packets a minute are written to the kernel log for this
(`[log] drops_per_minute` in the config; 0 turns it off). Every dropped
packet is counted in `status` either way. The activity log is rotated
monthly and a year is kept.

## Commands

| Command | What it does |
|---------|--------------|
| `sudo ip-blocklist-firewall sync` | download the list and update the firewall (the hourly timer runs this) |
| `sudo ip-blocklist-firewall status` | whether it's working, what is blocked, packets dropped, last download |
| `sudo ip-blocklist-firewall log` | what each sync blocked and unblocked (`-n 100` for more lines, `-f` to keep watching) |
| `sudo ip-blocklist-firewall log --drops` | recent packets dropped from listed IPs |
| `ip-blocklist-firewall check IP` | whether an IP is blocked, allowed or not listed |
| `sudo ip-blocklist-firewall config show \| get \| set \| reset` | see or change settings |
| `sudo ip-blocklist-firewall block MODE` | block listed IPs from `all`, `ssh`, `web` or `both` |
| `sudo ip-blocklist-firewall allow add \| remove \| list` | IPs that are never blocked |
| `sudo ip-blocklist-firewall usernames` | username blocking: `status`, `list`, `blocked`, `unblock IP\|all`, `allow add\|remove\|list` |
| `sudo ip-blocklist-firewall remove` | take the blocklist out of the firewall (stop the timer too, or it comes back) |
| `sudo ip-blocklist-firewall update` | install the newest release from GitHub |

## How it works

- **Firewall**: uses nftables if it is installed (its own table,
  `inet ip_blocklist`), otherwise ipset with iptables (sets `ip-blocklist4`/`6`),
  otherwise plain iptables (chain `IP-BLOCKLIST`). Your own rules are not
  touched. Set `backend` in the config to choose one.
- **Updates**: the firewall is made to match the list, so new IPs are blocked
  and IPs taken off the list are unblocked. Only the IPs that changed are
  added or removed, in one step, so there's never a moment with nothing
  blocked and the drop counters keep counting.
- **Safety**: if a download fails, or has far fewer IPs than last time, the
  last good list stays in place. Ranges larger than /8 (IPv4) or /32 (IPv6)
  are ignored.
- **Reboot**: the last list is kept in `/var/lib/ip-blocklist-firewall` and
  loaded at boot before the network comes up, then refreshed 2 minutes later.
  If something reloads your firewall (for example `systemctl reload
  nftables`), the next hourly sync puts the blocklist back.
- **Uninstall**: `sudo apt remove ip-blocklist-firewall` takes the blocklist
  out of the firewall.
