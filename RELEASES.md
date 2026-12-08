# Releases

Each step of the build is a release. The tag must point at the commit listed.

| Version | Step | Commit |
|---------|------|--------|
| v0.3.0 | Step 3: publish (daily upload to this repo) | `0f092d4` |
| v0.2.0 | Step 2: export to blocklist/blocklist.txt | `46953cc` |
| v0.1.0 | Step 1: log scanner and SQLite database | `0e35d8f` |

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
