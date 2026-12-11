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
never lock yourself out: `/etc/ip-blocklist-firewall/allowlist.txt`, one IP or
CIDR per line. Private addresses (192.168.x.x, 10.x.x.x and so on) are never
blocked.

## Block SSH, websites, or everything

Set `block` in `/etc/ip-blocklist-firewall/config.ini`:

| `block =` | Listed IPs are blocked from |
|-----------|-----------------------------|
| `all` (default) | every port, including containers (Docker) |
| `ssh`  | SSH only (`ssh_ports`, default `22`) |
| `web`  | websites only (`web_ports`, default `80 443`) |
| `both` | SSH and websites (`ssh_ports` + `web_ports`) |

If SSH or your sites run on other ports, change `ssh_ports` or `web_ports`
(space-separated). Then apply the change with `sudo ip-blocklist-firewall sync`.

## Commands

| Command | What it does |
|---------|--------------|
| `sudo ip-blocklist-firewall sync` | download the list and update the firewall (the hourly timer runs this) |
| `sudo ip-blocklist-firewall status` | backend, what is blocked, how many IPs, last download |
| `ip-blocklist-firewall check IP` | whether an IP is blocked, allowed or not listed |
| `sudo ip-blocklist-firewall remove` | take the blocklist out of the firewall (stop the timer too, or it comes back) |
| `sudo ip-blocklist-firewall update` | install the newest release from GitHub |

## How it works

- **Firewall**: uses nftables if it is installed (its own table,
  `inet ip_blocklist`), otherwise ipset with iptables (sets `ip-blocklist4`/`6`),
  otherwise plain iptables (chain `IP-BLOCKLIST`). Your own rules are not
  touched. Set `backend` in the config to choose one.
- **Updates**: the firewall is made to match the list, so new IPs are blocked
  and IPs taken off the list are unblocked. The list is loaded in one step, so
  there's never a moment with nothing blocked.
- **Safety**: if a download fails, or has far fewer IPs than last time, the
  last good list stays in place. Ranges larger than /8 (IPv4) or /32 (IPv6)
  are ignored.
- **Reboot**: the last list is kept in `/var/lib/ip-blocklist-firewall` and
  loaded at boot before the network comes up, then refreshed 2 minutes later.
  If something reloads your firewall (for example `systemctl reload
  nftables`), the next hourly sync puts the blocklist back.
- **Uninstall**: `sudo apt remove ip-blocklist-firewall` takes the blocklist
  out of the firewall.
