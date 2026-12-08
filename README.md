# IP block list

A public list of IP addresses that have repeatedly failed to log in over SSH,
or probed a web server for pages that don't exist (HTTP 404). The list is
updated once a day. You can use it to block those addresses on your own
firewall.

**The list:** [`blocklist/blocklist.txt`](blocklist/blocklist.txt)

**Raw URL for scripts:**
`https://raw.githubusercontent.com/chezokid44/ip-block-list/main/blocklist/blocklist.txt`

## What gets listed

- An IP is listed after **3 failures** in total, counting failed SSH logins and HTTP 404 responses together.
- Listed IPs **never expire**.
- Private, loopback and other non-public addresses are never listed.
- 404s on `/favicon.ico`, `/robots.txt` and Apple touch icons don't count, because browsers ask for those on their own.

## File format

```
# IP blocklist: IPs with 3 or more failed logins or 404 errors
# Entries: 1234
# Updated: 2026-12-08 00:12:31 UTC
45.10.0.1
45.10.0.9
2a01:4f8::1
```

- Lines starting with `#` are comments. Skip them.
- After that there is one IP per line: IPv4 first, then IPv6, each in numeric order.
- No IP appears twice.
- The file only changes when the list changes, so its git history is a record of what was added and when.

## Using the list

All the examples below download the list, ignore the comment lines, and load
the IPs into a firewall set. Run them as root. To keep the list current, run
the same commands from a daily cron job.

### nftables

Run these commands once, to create the table and rules:

```sh
nft add table inet blocklist
nft add set inet blocklist v4 '{ type ipv4_addr; flags interval; }'
nft add set inet blocklist v6 '{ type ipv6_addr; flags interval; }'
nft add chain inet blocklist input '{ type filter hook input priority -10; policy accept; }'
nft add rule inet blocklist input ip saddr @v4 drop
nft add rule inet blocklist input ip6 saddr @v6 drop
```

Then run this to load the list, and again each time you refresh it:

```sh
URL=https://raw.githubusercontent.com/chezokid44/ip-block-list/main/blocklist/blocklist.txt
curl -fsSL "$URL" -o /tmp/blocklist.txt && {
  echo "flush set inet blocklist v4"
  echo "flush set inet blocklist v6"
  grep -v '^#' /tmp/blocklist.txt | grep -v ':' | sed 's/.*/add element inet blocklist v4 { & }/'
  grep -v '^#' /tmp/blocklist.txt | grep ':'    | sed 's/.*/add element inet blocklist v6 { & }/'
} > /tmp/blocklist.nft && nft -f /tmp/blocklist.nft
```

`nft -f` applies the whole file in one go, so if anything in it fails, nothing changes.

### iptables with ipset

Run these commands once:

```sh
ipset create blocklist4 hash:ip family inet  maxelem 1000000 -exist
ipset create blocklist6 hash:ip family inet6 maxelem 1000000 -exist
iptables  -I INPUT -m set --match-set blocklist4 src -j DROP
ip6tables -I INPUT -m set --match-set blocklist6 src -j DROP
```

Then run this to load the list, and again each time you refresh it:

```sh
URL=https://raw.githubusercontent.com/chezokid44/ip-block-list/main/blocklist/blocklist.txt
curl -fsSL "$URL" -o /tmp/blocklist.txt && {
  echo "create blocklist4-new hash:ip family inet maxelem 1000000 -exist"
  echo "create blocklist6-new hash:ip family inet6 maxelem 1000000 -exist"
  grep -v '^#' /tmp/blocklist.txt | grep -v ':' | sed 's/^/add blocklist4-new /'
  grep -v '^#' /tmp/blocklist.txt | grep ':'    | sed 's/^/add blocklist6-new /'
} | ipset restore -exist && ipset swap blocklist4-new blocklist4 && ipset swap blocklist6-new blocklist6 \
  && ipset destroy blocklist4-new && ipset destroy blocklist6-new
```

This fills new sets and then swaps them in, so the firewall is never left with an empty set partway through.

### Daily refresh

Save one of the load scripts above as `/usr/local/sbin/update-blocklist`, make
it executable, and add a cron job for it:

```sh
echo '30 1 * * * root /usr/local/sbin/update-blocklist' > /etc/cron.d/update-blocklist
```

Firewall sets are lost when the machine reboots. To reload them at boot, add
`@reboot root /usr/local/sbin/update-blocklist` to the same cron file. You'll
also need to save your firewall rules so they come back after a reboot (for
example with `netfilter-persistent` or `/etc/nftables.conf`).

## Listed by mistake?

[Open an issue](https://github.com/chezokid44/ip-block-list/issues) with the IP address, and it can be added to the allowlist.

---

## Running the scanner on your own server

The code in this repo builds the list. It runs on a Debian server (11 or
newer) with Python 3 and nothing else to install.

It reads:

- **SSH:** failures from `/var/log/auth.log`, or from journald if that file doesn't exist (Debian 12 and later have no `auth.log` by default).
- **Apache and nginx:** access logs in the default Debian locations (`/var/log/apache2/*access.log` and `/var/log/nginx/*access.log`). It understands the `combined`, `common` and `vhost_combined` formats.

It counts failures per IP in a small SQLite database. It remembers how far it
has read in each log, so running it again never counts the same line twice,
and it copes with log rotation.

### Setup

See [`systemd/README.md`](systemd/README.md). It covers creating the service
user, the config, a GitHub deploy key for uploads, and turning on the timers.
Once it is set up:

- **Scan:** 5 minutes after boot, then every hour.
- **Upload:** once a day, it scans, exports and pushes `blocklist/blocklist.txt` to this repo.
- **After a reboot:** runs missed while the machine was off happen as soon as it is back up.

### Commands

```sh
ipblocklist.py scan [-v]        # read new log lines, update the database
ipblocklist.py list             # print listed IPs
ipblocklist.py show 1.2.3.4     # failure counts for one IP
ipblocklist.py stats            # totals
ipblocklist.py export [-o FILE] # write the blocklist text file
ipblocklist.py publish          # scan, export, commit and push
```

Add `-c /path/to/config.ini` to use a config file other than `/etc/ip-blocklist/config.ini`.

### Configuration

Copy [`config.example.ini`](config.example.ini) to
`/etc/ip-blocklist/config.ini`. Every setting is optional. The ones you are
most likely to change are:

| Setting | Default | What it does |
|---------|---------|--------------|
| `[general] threshold` | `3` | Failures before an IP is listed |
| `[general] ignore_private` | `yes` | Skip private and local addresses |
| `[ssh] source` | `auto` | `file`, `journald`, or `auto` (the file if it exists, otherwise journald) |
| `[http] log_files` | Apache and nginx defaults | Paths or globs of access logs |
| `[http] statuses` | `404` | Add `401` to also count failed HTTP logins |
| `[http] ignore_paths` | favicon, robots.txt, touch icons | 404s on these paths don't count |
| `[export] output` | `/var/lib/ip-blocklist/repo/blocklist/blocklist.txt` | Where the list is written; must be inside the git clone for `publish` |
| `[git] ssh_key` | (none) | Deploy key used to push |

### Allowlist

Put your own addresses in `/etc/ip-blocklist/allowlist.txt`, for example a
test machine or your office network. List one IP or CIDR range per line, and
use `#` for comments (see
[`allowlist.example.txt`](allowlist.example.txt)). Allowlisted addresses are
never counted or listed. An address that is already listed is removed on the
next scan, and dropped from the next export.

### How failures are counted

- **SSH:** each `Failed password` (or `Failed publickey`, etc.) line for a real user counts as one failure. An `Invalid user` line counts once for a user that doesn't exist. The `Failed ... for invalid user` lines that follow it are not counted, so a single attempt is never counted twice.
- **HTTP:** each request that gets a 404 response counts as one failure.

### Tests

```sh
python3 -m unittest discover -s tests
```

## Repository layout

```
blocklist/blocklist.txt   the published list (updated daily by the bot)
ipblocklist.py            the scanner (single file, standard library only)
config.example.ini        example configuration
allowlist.example.txt     example allowlist
systemd/                  service and timer units, plus setup steps
tests/                    unit tests
RELEASES.md               what changed in each release
LICENSE                   MIT license
```

## License

[MIT](LICENSE). This covers the code and the blocklist itself: anyone may use,
copy or redistribute them, including commercially, as long as the copyright
notice is kept. The list is provided as is, with no warranty. Check it suits
your network before blocking with it.
