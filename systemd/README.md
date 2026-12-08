# Running as a service

Two timers, both enabled at boot:

| Timer | When | Does |
|-------|------|------|
| `ip-blocklist-scan.timer` | 5 min after boot, then hourly | `ipblocklist.py scan` |
| `ip-blocklist-publish.timer` | daily (around midnight) | `ipblocklist.py publish` (scan, export, commit, push) |

Both use `Persistent=true`, so a run missed while the machine was off happens
as soon as it is back up. The services run as the `ip-blocklist` user, which
needs the `adm` group to read the logs.

## Manual setup

The `.deb` package does all of this for you (see the main README). These steps
are for installing without it.

```sh
# User and code
sudo useradd --system --home-dir /var/lib/ip-blocklist --shell /usr/sbin/nologin \
     --groups adm,systemd-journal ip-blocklist
sudo git clone https://github.com/chezokid44/ip-block-list.git /tmp/ip-blocklist
sudo install -D -m 755 /tmp/ip-blocklist/ipblocklist.py /usr/lib/ip-blocklist/ipblocklist.py

# Config
sudo mkdir -p /etc/ip-blocklist
sudo cp /tmp/ip-blocklist/config.example.ini /etc/ip-blocklist/config.ini
sudo cp /tmp/ip-blocklist/allowlist.example.txt /etc/ip-blocklist/allowlist.txt

# Deploy key: add the .pub to GitHub (repo Settings > Deploy keys, allow write)
sudo ssh-keygen -t ed25519 -N '' -C ip-blocklist -f /etc/ip-blocklist/deploy_key
sudo chown ip-blocklist: /etc/ip-blocklist/deploy_key
# then set: ssh_key = /etc/ip-blocklist/deploy_key   in config.ini [git]

# The clone that publish pushes from (must be owned by ip-blocklist)
sudo install -d -o ip-blocklist -g ip-blocklist -m 750 /var/lib/ip-blocklist
sudo -u ip-blocklist env GIT_SSH_COMMAND="ssh -i /etc/ip-blocklist/deploy_key -o StrictHostKeyChecking=accept-new" \
     git clone git@github.com:chezokid44/ip-block-list.git /var/lib/ip-blocklist/repo

# Services
sudo cp /tmp/ip-blocklist/systemd/ip-blocklist-* /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now ip-blocklist-scan.timer ip-blocklist-publish.timer
```

## Checking it

```sh
systemctl list-timers 'ip-blocklist-*'      # next and last run times
systemctl status ip-blocklist-scan.service   # result of the last scan
journalctl -u ip-blocklist-publish.service   # output of past uploads
sudo systemctl start ip-blocklist-publish.service   # upload now
```
