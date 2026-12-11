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
# Format: IP # reason (ignore everything from '#' to the end of a line)
45.10.0.1 # SSH failed login
45.10.0.9 # SSH watched user (root), HTTP 404
2a01:4f8::1 # HTTP 404
```

- There is one IP per line: IPv4 first, then IPv6, each in numeric order.
- After each IP, a `#` comment says why it is listed:
  - `SSH failed login`: failed SSH logins.
  - `SSH watched user (...)`: SSH attempts as a watched username such as `root`.
  - `HTTP 404`: requests for pages that don't exist.
- Ignore everything from `#` to the end of a line. The lines at the top are comments too.
- No IP appears twice.
- The file only changes when the list changes, including when an IP gets a new kind of reason, so its git history is a record of what was added and when.

## Using the list

### Easiest: install the firewall agent

On a Debian or Ubuntu server, install `ip-blocklist-firewall` from the
[latest release](https://github.com/chezokid44/ip-block-list/releases/latest):

```sh
sudo apt install ./ip-blocklist-firewall_X.Y.Z_all.deb
```

It downloads the list every hour, blocks new IPs as they are added, keeps
the blocks across reboots, and never blocks your allowlist or private
addresses. You can block listed IPs from everything, or only from SSH, only
from websites, or both (`block = all | ssh | web | both` in
`/etc/ip-blocklist-firewall/config.ini`). See [firewall/README.md](firewall/README.md).

To set up the firewall by hand instead, use one of the examples below.

All the examples below download the list, strip the `#` comments, and load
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
  sed 's/#.*//; s/[[:space:]]//g; /^$/d' /tmp/blocklist.txt | grep -v ':' | sed 's/.*/add element inet blocklist v4 { & }/'
  sed 's/#.*//; s/[[:space:]]//g; /^$/d' /tmp/blocklist.txt | grep ':'    | sed 's/.*/add element inet blocklist v6 { & }/'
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
  sed 's/#.*//; s/[[:space:]]//g; /^$/d' /tmp/blocklist.txt | grep -v ':' | sed 's/^/add blocklist4-new /'
  sed 's/#.*//; s/[[:space:]]//g; /^$/d' /tmp/blocklist.txt | grep ':'    | sed 's/^/add blocklist6-new /'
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

### Install

Download the `.deb` from the
[latest release](https://github.com/chezokid44/ip-block-list/releases/latest)
and install it:

```sh
sudo apt install ./ip-blocklist_1.0.0_all.deb
```

The package:

- Installs the scanner, and the `ip-blocklist`, `ip-blocklist-setup-repo` and `ip-blocklist-update` commands.
- Creates an `ip-blocklist` service user that is allowed to read the logs.
- Puts the config and allowlist in `/etc/ip-blocklist/`.
- Creates a GitHub deploy key and prints its public half.
- Starts the hourly scan straight away.

To turn on the daily upload:

1. Add the printed key to the repo under **Settings > Deploy keys > Add deploy key**, and tick **Allow write access**. You can show the key again with `cat /etc/ip-blocklist/deploy_key.pub`.
2. Run `sudo ip-blocklist-setup-repo`. It clones the repo into `/var/lib/ip-blocklist/repo`, checks that the key can push, and turns on the daily upload.

After that, the timers run on their own:

- **Scan:** 5 minutes after boot, then every hour.
- **Upload:** once a day, it scans, exports and pushes `blocklist/blocklist.txt` to this repo.
- **After a reboot:** runs missed while the machine was off happen as soon as it is back up.

Check on them with `systemctl list-timers 'ip-blocklist-*'`. See
[`systemd/README.md`](systemd/README.md) for more, or for installing without
the package.

### Update

```sh
sudo ip-blocklist-update           # install the newest release, if there is one
ip-blocklist-update --check        # only check
```

This downloads the `.deb` from the latest GitHub release and checks it against
the release's `.sha256` file. It then installs it with apt, keeping your config,
allowlist, database and deploy key.

### Uninstall

`sudo apt remove ip-blocklist` stops the timers and keeps your data and config.
`sudo apt purge ip-blocklist` also deletes the database, the clone, the deploy
key and `/etc/ip-blocklist`.

### Commands

Run these with `sudo`, for example `sudo ip-blocklist stats`. Started as
root, the command switches to the `ip-blocklist` user, so the files it creates
stay usable by the timers.

```sh
ip-blocklist scan [-v]          # read new log lines, update the database
ip-blocklist list               # print listed IPs
ip-blocklist list --all         # every IP seen: counts, listed or not, last seen
ip-blocklist show 1.2.3.4       # failure counts for one IP
ip-blocklist stats              # totals
ip-blocklist export [-o FILE]   # write the blocklist text file
ip-blocklist publish            # scan, export, commit and push
ip-blocklist allow list         # show the allowlist
ip-blocklist allow add 203.0.113.7 -m "my laptop"   # IP or CIDR, optional note
ip-blocklist allow remove 203.0.113.7
ip-blocklist users list         # show watched SSH usernames
ip-blocklist users add root admin
ip-blocklist users remove admin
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

Use the allowlist for your own addresses, for example a test machine or your
office network:

```sh
sudo ip-blocklist allow add 203.0.113.7 -m "test laptop"
sudo ip-blocklist allow add 198.51.100.0/24 -m "office"
sudo ip-blocklist allow list
sudo ip-blocklist allow remove 203.0.113.7
```

Allowlisted addresses are never counted or listed. Adding an address that is
already listed removes it from the database straight away, and the next daily
upload drops it from the public list. Removing an entry doesn't bring back
counts that were deleted. The address starts again from zero.

The entries are kept in `/etc/ip-blocklist/allowlist.txt`. You can also edit
that file by hand: put one IP or CIDR range per line, and use `#` for comments
(see [`allowlist.example.txt`](allowlist.example.txt)).

### Watched SSH usernames

You can give a list of usernames, such as `root` or `admin`, whose login
attempts always count as failures:

```sh
sudo ip-blocklist users add root admin
sudo ip-blocklist users list
sudo ip-blocklist users remove admin
```

This matters on servers that only allow key logins. A bot that tries `root`
there doesn't leave a "Failed password" line, only `Connection closed by
authenticating user root ... [preauth]`, so it would otherwise never be
counted. Each connection counts once, even if sshd logs several lines for it.
Like every other failure, an attempt counts toward the threshold of 3. Don't
watch a name you log in with yourself unless your own IPs are on the
allowlist.

The names are kept in `/etc/ip-blocklist/watch-users.txt`.

### How failures are counted

- **SSH:** each `Failed password` (or `Failed publickey`, etc.) line for a real user counts as one failure. An `Invalid user` line counts once for a user that doesn't exist. The `Failed ... for invalid user` lines that follow it are not counted, so a single attempt is never counted twice.
- **Watched usernames:** a connection that tried a watched name and didn't log in counts once, if it wasn't already counted above.
- **HTTP:** each request that gets a 404 response counts as one failure.

### Tests

```sh
python3 -m unittest discover -s tests
```

### Building the .deb (for a release)

```sh
packaging/build-deb.sh 1.0.0
```

This writes `dist/ip-blocklist_1.0.0_all.deb` and a `.sha256` file next to
it. Attach both files to the GitHub release with the matching tag, so that
`ip-blocklist-update` can find them.

## Repository layout

```
blocklist/blocklist.txt   the published list (updated daily by the bot)
ipblocklist.py            the scanner (single file, standard library only)
config.example.ini        example configuration
allowlist.example.txt     example allowlist
watch-users.example.txt   example watched SSH usernames
systemd/                  service and timer units, plus manual setup steps
packaging/                .deb build script, maintainer scripts, setup and update commands
tests/                    unit tests
RELEASES.md               what changed in each release
LICENSE                   MIT license
```

## License

[MIT](LICENSE). This covers the code and the blocklist itself: anyone may use,
copy or redistribute them, including commercially, as long as the copyright
notice is kept. The list is provided as is, with no warranty. Check it suits
your network before blocking with it.
