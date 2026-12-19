# Releases

Each step of the build is a release, tagged `vX.Y.Z` (lowercase `v`).

## How to make a release

Releases are made by GitHub Actions (`.github/workflows/release.yml`). To release a new version:

1. In the same pull request as the change, add a section for the new version at the top of the list below, headed `## vX.Y.Z: Title`, with an **Attach:** line, and add a row to the table.
2. Merge the pull request into `main`.

The workflow then takes the top version in this file and, if it has no release yet, runs the tests, builds both packages with `packaging/build-deb.sh VERSION`, tags the merge commit `vX.Y.Z`, and publishes the release with the section as its notes and the four `.deb` and `.sha256` files attached. The newest version is marked as the **latest release**, which `ip-blocklist-update` and `ip-blocklist-firewall update` download from. A version that already has a release is skipped, so daily blocklist uploads and reruns do nothing.

To release an older version, or to retry, open **Actions > Release > Run workflow** and give the version (for example `1.5.0`). Leave the commit empty to use the commit on `main` where the version's section first appeared, or give a commit to tag that one instead.

If the workflow can't run, make the release by hand: **Releases > Draft a new release**, create the tag on the commit from the table, use the section's heading as the title and its text (without the **Attach** line) as the notes, attach the files built by `packaging/build-deb.sh VERSION` from `dist/`, and mark the newest version as latest.

| Version | Step | Commit |
|---------|------|--------|
| v1.9.0 | Uploads add to the list instead of replacing it | merge of this PR |
| v1.8.1 | Firewall agent: start the usernames service if it is not running | merge of this PR |
| v1.8.0 | SSH usernames list and blocking IPs that try them | `2c0298d` (merge of PR #7) |
| v1.7.1 | Firewall agent: show blocked connections in status | `01df56a` (merge of PR #6) |
| v1.7.0 | Firewall agent: change settings from the command line | `826acc1` (merge of PR #5) |
| v1.6.0 | Firewall agent: activity log and health check | `b760fa2` (merge of PR #4) |
| v1.5.0 | Real client IP behind Cloudflare, proxies and tunnels | `ab5b64f` (merge of PR #2) |
| v1.4.0 | Firewall agent: block the list on any server | `3e85f19` (merge of PR #1) |
| v1.3.0 | Reason each IP is listed | latest `main` when released |
| v1.2.0 | Watched SSH usernames | latest `main` when released |
| v1.1.0 | List all IPs seen; manage the allowlist from the command line | latest `main` when released |
| v1.0.1 | Fix: database error when run without sudo | latest `main` when released |
| v1.0.0 | First full version: .deb installer and update command | latest `main` when released |
| v0.4.0 | Step 4: run as a service (survives reboot) | latest `main` when released |
| v0.3.0 | Step 3: publish (daily upload to this repo) | `0f092d4` |
| v0.2.0 | Step 2: export to blocklist/blocklist.txt | `46953cc` |
| v0.1.0 | Step 1: log scanner and SQLite database | `0e35d8f` |

## v1.9.0: Uploads add to the list instead of replacing it

- The daily upload (`publish`) and `export` now keep the IPs and usernames that are already in the list file and only add this server's new ones. Before, each upload replaced the file with the server's own list, so when two servers uploaded to the same repo, the one that ran last wiped what the other had added.
- Allowlisted IPs (and names on the usernames allowlist or local accounts) are still taken out of the list.
- Where an IP is in both, this server's reason is used; otherwise the reason already in the file is kept.
- New setting `[export] merge = yes`. Set it to `no`, or run `ip-blocklist publish --replace` (or `export --replace`) once, to upload only this server's own list.

**Attach:** `ip-blocklist_1.9.0_all.deb`, `ip-blocklist_1.9.0_all.deb.sha256`, `ip-blocklist-firewall_1.9.0_all.deb`, `ip-blocklist-firewall_1.9.0_all.deb.sha256`.

## v1.8.1: Firewall agent: start the usernames service if it is not running

- Each sync now checks the `ip-blocklist-firewall-usernames` service, and starts and enables it when username blocking is on but the service is not running (for example after an upgrade that left it stopped). The activity log says when it did.
- When the service is not running, `status` now gives the command to start it and to see why it stopped, and `sudo ip-blocklist-firewall usernames` shows its last log lines.
- With `block = web`, username blocking is off by design, so `status` no longer reports the stopped service as a problem.
- The scanner (`ip-blocklist`) is unchanged apart from the version number.

**Attach:** `ip-blocklist_1.8.1_all.deb`, `ip-blocklist_1.8.1_all.deb.sha256`, `ip-blocklist-firewall_1.8.1_all.deb`, `ip-blocklist-firewall_1.8.1_all.deb.sha256`.

## v1.8.0: SSH usernames list and blocking IPs that try them

Scanner (`ip-blocklist`):

- Every username tried in a failed SSH login is now kept in the database (from `Failed password`, `Invalid user` and `Connection closed by authenticating user` lines), once per connection. Attempts from allowlisted or private IPs are not kept.
- The daily upload publishes the names tried from 2 or more different IPs as a second list, `blocklist/usernames.txt`, next to the blocklist (`[usernames] min_ips`).
- Login accounts of the server (UID 1000 and up) are never published, and nor are names with odd characters or email addresses.
- New usernames allowlist for names that must never be published: `sudo ip-blocklist usernames allow add NAME` (patterns like `mike*` work), `allow remove`, `allow list`. Kept in `/etc/ip-blocklist/usernames-allow.txt`.
- `ip-blocklist usernames list` shows the published names, and `--all` shows every name tried with its count and why it is or isn't published. `stats` shows the totals.
- Names are recorded from this release on; earlier log lines are not read again.

Firewall agent (`ip-blocklist-firewall`):

- New `ip-blocklist-firewall-usernames` service: it follows the SSH log (the journal, or `/var/log/auth.log`) and blocks an IP the moment it tries a username on the usernames list. The IP is blocked like a listed IP and stays blocked. On by default; turn off with `sudo ip-blocklist-firewall config set block_usernames no`.
- Usernames allowlist for names that never get an IP blocked, such as your own: `sudo ip-blocklist-firewall usernames allow add NAME` (patterns work). Adding a name unblocks the IPs that were blocked for it.
- Login accounts of the machine (UID 1000 and up) never get an IP blocked, so a mistyped password can't lock you out. Allowlisted and private IPs are never blocked.
- `sudo ip-blocklist-firewall usernames` shows whether it is on, `usernames list` the names, `usernames blocked` the IPs it blocked and why, and `usernames unblock IP` (or `all`) unblocks them. `status` and `check IP` show it too.
- New settings: `block_usernames`, `usernames_url`, `usernames_allowlist`, `skip_local_users`, `ssh_log`.

**Attach:** `ip-blocklist_1.8.0_all.deb`, `ip-blocklist_1.8.0_all.deb.sha256`, `ip-blocklist-firewall_1.8.0_all.deb`, `ip-blocklist-firewall_1.8.0_all.deb.sha256`.

## v1.7.1: Firewall agent: show blocked connections in status

- `sudo ip-blocklist-firewall status` now also lists the 5 latest blocked connections (IP, port and why the IP is listed).
- `ip-blocklist-firewall log` ends with a pointer to `log --drops`, which lists the blocked connections. Plain `log` lists the IPs added and removed.
- When `log --drops` finds nothing, it now says why: not run with sudo, nothing dropped yet, rules that don't log, or a container whose host doesn't pass on firewall log messages (with the setting to fix it).
- `log --drops` now also finds the messages when `journalctl` has no search support, and falls back to `/var/log/messages` and `dmesg`.
- The scanner (`ip-blocklist`) is unchanged apart from the version number.

**Attach:** `ip-blocklist_1.7.1_all.deb`, `ip-blocklist_1.7.1_all.deb.sha256`, `ip-blocklist-firewall_1.7.1_all.deb`, `ip-blocklist-firewall_1.7.1_all.deb.sha256`.

## v1.7.0: Firewall agent: change settings from the command line

- `ip-blocklist-firewall config show` lists every setting with its value and what it does, and marks the ones you have changed. `config get NAME` prints one.
- `sudo ip-blocklist-firewall config set NAME VALUE` changes a setting, and `config reset NAME` puts it back to the default. The value is checked before it is saved, comments in the file are kept, and the change applies straight away. A new `url` is downloaded at once.
- `sudo ip-blocklist-firewall block ssh` (or `web`, `both`, `all`) is a shortcut for the block mode, with `--ssh-ports` and `--web-ports` to set the ports at the same time.
- `sudo ip-blocklist-firewall allow add IP [-m note]`, `allow remove IP` and `allow list` manage the allowlist. An IP added there is unblocked straight away.
- New setting `interval`: how often to sync (`hourly` by default; for example `config set interval 30min`, `2h` or `daily`). It updates the systemd timer, and `status` shows it.
- Every change is written to the activity log.
- The scanner (`ip-blocklist`) is unchanged apart from the version number.

**Attach:** `ip-blocklist_1.7.0_all.deb`, `ip-blocklist_1.7.0_all.deb.sha256`, `ip-blocklist-firewall_1.7.0_all.deb`, `ip-blocklist-firewall_1.7.0_all.deb.sha256`.

## v1.6.0: Firewall agent: activity log and health check

- `ip-blocklist-firewall` now keeps an activity log, `/var/log/ip-blocklist-firewall.log`: each IP it blocks or unblocks with the reason it is on the list, one line per hourly sync, and any warnings or errors. Show it with `sudo ip-blocklist-firewall log` (`-n 100` for more lines, `-f` to keep watching). It is rotated monthly and a year is kept.
- Every packet dropped from a listed IP is now counted. `status` shows the total, and its first line now says whether everything is working (`OK: ...`) or what's wrong and how to fix it (`PROBLEM: ...`).
- Up to 10 dropped packets a minute are written to the kernel log. `sudo ip-blocklist-firewall log --drops` shows them with the IP, the port it tried and why it is listed. Change the rate with `[log] drops_per_minute`, or set it to 0 to turn this off.
- Syncs now add and remove only the IPs that changed, instead of reloading the whole list, so the counters keep counting between syncs. The first sync after updating reloads the list once.
- Nothing to change in your config: the new `[log]` settings have defaults (see `firewall/config.example.ini`).
- The scanner (`ip-blocklist`) is unchanged apart from the version number.

**Attach:** `ip-blocklist_1.6.0_all.deb`, `ip-blocklist_1.6.0_all.deb.sha256`, `ip-blocklist-firewall_1.6.0_all.deb`, `ip-blocklist-firewall_1.6.0_all.deb.sha256`.

## v1.5.0: Real client IP behind Cloudflare, proxies and tunnels

- New `[proxy]` settings for a web server behind Cloudflare, a reverse proxy, a load balancer or a tunnel (such as Cloudflare Tunnel). `trusted_proxies` lists your proxies (`127.0.0.1 ::1` for a tunnel on the same machine). `cloudflare = yes` also trusts Cloudflare's published IP ranges.
- A failed request from a trusted proxy now counts against the real client: `CF-Connecting-IP` (Cloudflare only), else the right-most `X-Forwarded-For` entry that isn't a trusted proxy, else `X-Real-IP`. The headers are only read from trusted proxies, since any client can fake them.
- **Trusted proxies are never counted or listed.** Any already listed are removed at the next scan and drop off the public list at the next upload. A request from a proxy whose client IP isn't logged is not counted, and `scan` reports how many there were.
- The default Apache and nginx log formats don't record these headers. The README section "Behind Cloudflare, a proxy or a tunnel" gives the log format to use, or the `real_ip` / `mod_remoteip` setup instead.
- New commands: `ip-blocklist proxy list` shows the trusted ranges, and `ip-blocklist proxy update-cloudflare` downloads Cloudflare's current ranges. The daily upload refreshes them once a week; a built-in copy is used until the first download.
- Nothing changes until you set `[proxy]`. Your existing `/etc/ip-blocklist/config.ini` is kept on update, so add the section by hand (see `config.example.ini` in the repo).
- The firewall agent (`ip-blocklist-firewall`) is unchanged apart from the version number.

Update with `sudo ip-blocklist-update`.

**Attach:** `ip-blocklist_1.5.0_all.deb`, `ip-blocklist_1.5.0_all.deb.sha256`, `ip-blocklist-firewall_1.5.0_all.deb`, `ip-blocklist-firewall_1.5.0_all.deb.sha256`.

## v1.4.0: Firewall agent: block the list on any server

- New package, `ip-blocklist-firewall`, for any Debian/Ubuntu server that wants to block the IPs on the list. Install it with `sudo apt install ./ip-blocklist-firewall_1.4.0_all.deb`. It doesn't need the scanner.
- Downloads the list every hour (skipped when it hasn't changed) and makes the firewall match it: newly listed IPs are blocked, IPs taken off the list are unblocked.
- Choose what listed IPs are blocked from with `block = all | ssh | web | both` in `/etc/ip-blocklist-firewall/config.ini`. The default is `all`. Ports are set with `ssh_ports` (default 22) and `web_ports` (default 80 443).
- Uses nftables if installed, otherwise ipset with iptables, otherwise plain iptables. It works in its own table, sets or chain and leaves your rules alone.
- The list is loaded again at boot from the last copy on disk, before the network comes up.
- Never blocks the allowlist (`/etc/ip-blocklist-firewall/allowlist.txt`, plus the scanner's allowlist if it's on the same machine), or private and loopback addresses. If a download fails or looks broken, the last good list stays in place.
- Commands: `ip-blocklist-firewall sync | status | check IP | remove | update`.
- The scanner package (`ip-blocklist`) is unchanged apart from the version number.

**Attach:** `ip-blocklist_1.4.0_all.deb`, `ip-blocklist_1.4.0_all.deb.sha256`, `ip-blocklist-firewall_1.4.0_all.deb`, `ip-blocklist-firewall_1.4.0_all.deb.sha256`.

## v1.3.0: Reason each IP is listed

- Each IP now records why it was counted: `SSH failed login`, `SSH watched user (root, ...)`, and `HTTP 404` (or any other status you count).
- The reason is stored in the database, shown in a new REASON column in `ip-blocklist list --all`, and shown by `ip-blocklist show IP`, along with counts per kind.
- `blocklist.txt` now has a reason after each IP, for example `45.10.0.1 # SSH failed login`. **If you use the list, strip everything from `#` to the end of each line.** The firewall examples in the README now do this. Use `[export] reasons = no` or `export --no-reasons` for IPs only.
- Reasons leave out counts, so the file only changes when an IP is added or gets a new kind of reason.
- Existing databases are upgraded automatically. Their reasons are filled in from the counts they already had.

Update with `sudo ip-blocklist-update`.

## v1.2.0: Watched SSH usernames

- New watch list of SSH usernames (for example `root` or `admin`). An attempt to log in as one of them counts as a failure toward the threshold of 3, even when sshd logs no "Failed ..." line for it. This catches bots on key-only servers, which otherwise leave only `Connection closed by authenticating user root ... [preauth]`.
- Manage the list with `sudo ip-blocklist users add NAME...`, `users remove NAME...` and `users list`.
- Each connection counts once: a watched attempt isn't counted again if the same sshd process already logged a failure.
- The list starts empty, in `/etc/ip-blocklist/watch-users.txt`.

Update with `sudo ip-blocklist-update`.

## v1.1.0: List all IPs seen; manage the allowlist from the command line

- `ip-blocklist list --all` shows every IP seen, not just listed ones. For each IP it gives the SSH and HTTP failure counts, the total, whether it is listed and when, and when it was last seen.
- `sudo ip-blocklist allow add IP-or-CIDR [-m "note"]` adds an entry to the allowlist. If the address is already listed, it is removed from the database straight away and drops off the public list at the next upload.
- `sudo ip-blocklist allow remove IP-or-CIDR` removes an entry.
- `ip-blocklist allow list` shows the entries.
- Invalid addresses are rejected, and an address already covered by a range is reported rather than added twice. Comments and hand edits in the allowlist file are kept.

Update with `sudo ip-blocklist-update`.

## v1.0.1: Fix: database error when run without sudo

- Running `ip-blocklist` as a normal user now gives a clear message saying to use `sudo`, instead of a Python traceback.
- `sudo ip-blocklist ...` now switches to the `ip-blocklist` user. In 1.0.0, running it as root could create a root-owned database that the timers could then not write to.
- Upgrading repairs the ownership of `/var/lib/ip-blocklist` if 1.0.0 was run as root.

Update with `sudo ip-blocklist-update`, or install the `.deb` from this release.

## v1.0.0: First full version: .deb installer and update command

The first full version. Install it with the `.deb` attached to this release:

```sh
sudo apt install ./ip-blocklist_1.0.0_all.deb
```

- The package installs the scanner, systemd timers and config, and creates an unprivileged `ip-blocklist` user that can read the logs.
- It creates a GitHub deploy key and starts the hourly scan straight away.
- `sudo ip-blocklist-setup-repo` clones the repo, checks the key can push, and turns on the daily upload.
- `sudo ip-blocklist-update` installs the newest release from GitHub. It checks the `.sha256` file and keeps your config and data.
- `apt remove` stops the timers. `apt purge` also deletes the data and the deploy key.
- `packaging/build-deb.sh VERSION` builds the package for future releases.

## v0.4.0: Step 4: run as a service (survives reboot)

Adds systemd units in `systemd/` (setup steps in `systemd/README.md`).

- `ip-blocklist-scan.timer`: scans 5 minutes after boot, then every hour.
- `ip-blocklist-publish.timer`: uploads to GitHub once a day, and retries if the network is down.
- Both catch up after a reboot if a run was missed while the machine was off.
- Runs as an unprivileged `ip-blocklist` user (in the `adm` group) with systemd hardening and low CPU/IO priority.
- The daily upload waits for an hourly scan to finish instead of being skipped.
- A log the service can't read gives a clear warning instead of a crash.

## v0.3.0: Step 3: publish (daily upload to this repo)

Adds the `publish` command: scan, export, commit `blocklist/blocklist.txt` only when it changed, and push.

- Works on a brand-new empty repo.
- Pulls in changes made on GitHub before pushing.
- If a push fails, the commit is pushed on the next run.
- New `[git]` config section, including `ssh_key` for a deploy key.

Scheduling (a systemd timer that also runs after a reboot) comes in step 4.

## v0.2.0: Step 2: export to blocklist/blocklist.txt

Adds the `export` command, which writes the listed IPs to `blocklist/blocklist.txt`.

- One IP per line, sorted (IPv4 first), with no duplicates.
- Allowlisted IPs are left out.
- Short `#` header with the title, count and last change time (`--no-header` for IPs only).
- Written atomically and only rewritten when the list changes.

## v0.1.0: Step 1: log scanner and SQLite database

Scans SSH login failures (`/var/log/auth.log`, or journald when that file is missing) and Apache/nginx access logs, and counts failures per IP in SQLite.

- An IP is listed after 3 failures (failed SSH logins and HTTP 404s combined). Listed IPs never expire.
- Each IP is stored once; different spellings of the same address are merged.
- IPs and ranges in the allowlist are never counted or listed.
- Remembers its place in each log, so reruns don't double-count, and handles log rotation.
- Commands: `scan`, `list`, `show IP`, `stats`. Python 3 standard library only.
