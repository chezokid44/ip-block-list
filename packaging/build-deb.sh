#!/bin/sh
# Build the two .debs. Usage: packaging/build-deb.sh VERSION
# Writes to dist/, each with a .sha256 next to it:
#   ip-blocklist_VERSION_all.deb           the log scanner (for the server
#                                          that makes the list)
#   ip-blocklist-firewall_VERSION_all.deb  the firewall agent (for any server
#                                          that wants to block the list)
# Attach all four files to the GitHub release so the update commands find them.
set -e
VERSION=${1:?usage: $0 VERSION   (for example 0.5.0)}
VERSION=${VERSION#v}
TOP=$(cd "$(dirname "$0")/.." && pwd)
OUT=$TOP/dist
ROOT=$(mktemp -d)
trap 'rm -rf "$ROOT"' EXIT
chmod 0755 "$ROOT"

install -D -m 0755 "$TOP/ipblocklist.py"                  "$ROOT/usr/lib/ip-blocklist/ipblocklist.py"
install -d "$ROOT/usr/sbin"
ln -s ../lib/ip-blocklist/ipblocklist.py                  "$ROOT/usr/sbin/ip-blocklist"
install -m 0755 "$TOP/packaging/ip-blocklist-setup-repo"  "$ROOT/usr/sbin/ip-blocklist-setup-repo"
install -m 0755 "$TOP/packaging/ip-blocklist-update"      "$ROOT/usr/sbin/ip-blocklist-update"
for u in "$TOP"/systemd/*.service "$TOP"/systemd/*.timer; do
    install -D -m 0644 "$u" "$ROOT/usr/lib/systemd/system/$(basename "$u")"
done

# Packaged config: the example, with the deploy key the package creates.
install -d -m 0755 "$ROOT/etc/ip-blocklist"
sed 's#^ssh_key =.*#ssh_key = /etc/ip-blocklist/deploy_key#' \
    "$TOP/config.example.ini" > "$ROOT/etc/ip-blocklist/config.ini"
grep -q '^ssh_key = /etc/ip-blocklist/deploy_key$' "$ROOT/etc/ip-blocklist/config.ini"
install -m 0644 "$TOP/allowlist.example.txt" "$ROOT/etc/ip-blocklist/allowlist.txt"
install -m 0644 "$TOP/watch-users.example.txt" "$ROOT/etc/ip-blocklist/watch-users.txt"
install -m 0644 "$TOP/usernames-allow.example.txt" "$ROOT/etc/ip-blocklist/usernames-allow.txt"
chmod 0644 "$ROOT/etc/ip-blocklist/config.ini"

DOC=$ROOT/usr/share/doc/ip-blocklist
install -D -m 0644 "$TOP/README.md"   "$DOC/README.md"
install -m 0644 "$TOP/RELEASES.md"    "$DOC/RELEASES.md"
install -m 0644 "$TOP/LICENSE"        "$DOC/copyright"

install -d "$ROOT/DEBIAN"
sed "s/@VERSION@/$VERSION/" "$TOP/packaging/debian/control" > "$ROOT/DEBIAN/control"
echo "Installed-Size: $(du -sk --exclude=DEBIAN "$ROOT" | cut -f1)" >> "$ROOT/DEBIAN/control"
install -m 0644 "$TOP/packaging/debian/conffiles" "$ROOT/DEBIAN/conffiles"
for s in postinst prerm postrm; do
    install -m 0755 "$TOP/packaging/debian/$s" "$ROOT/DEBIAN/$s"
done

mkdir -p "$OUT"
DEB=$OUT/ip-blocklist_${VERSION}_all.deb
dpkg-deb --root-owner-group --build "$ROOT" "$DEB" >/dev/null
(cd "$OUT" && sha256sum "$(basename "$DEB")" > "$(basename "$DEB").sha256")
echo "Built $DEB"

# ---- ip-blocklist-firewall
FW=$TOP/firewall
rm -rf "$ROOT"
ROOT=$(mktemp -d)
trap 'rm -rf "$ROOT"' EXIT
chmod 0755 "$ROOT"
install -d "$ROOT/usr/lib/ip-blocklist-firewall"
sed "s/@VERSION@/$VERSION/" "$FW/ipblocklist_firewall.py" \
    > "$ROOT/usr/lib/ip-blocklist-firewall/ipblocklist_firewall.py"
chmod 0755 "$ROOT/usr/lib/ip-blocklist-firewall/ipblocklist_firewall.py"
install -d "$ROOT/usr/sbin"
ln -s ../lib/ip-blocklist-firewall/ipblocklist_firewall.py "$ROOT/usr/sbin/ip-blocklist-firewall"
for u in "$FW"/systemd/*.service "$FW"/systemd/*.timer; do
    install -D -m 0644 "$u" "$ROOT/usr/lib/systemd/system/$(basename "$u")"
done
install -d -m 0755 "$ROOT/etc/ip-blocklist-firewall"
install -m 0644 "$FW/config.example.ini"    "$ROOT/etc/ip-blocklist-firewall/config.ini"
install -m 0644 "$FW/allowlist.example.txt" "$ROOT/etc/ip-blocklist-firewall/allowlist.txt"
install -m 0644 "$FW/usernames-allow.example.txt" "$ROOT/etc/ip-blocklist-firewall/usernames-allow.txt"
install -D -m 0644 "$FW/logrotate" "$ROOT/etc/logrotate.d/ip-blocklist-firewall"
DOC=$ROOT/usr/share/doc/ip-blocklist-firewall
install -D -m 0644 "$FW/README.md" "$DOC/README.md"
install -m 0644 "$TOP/LICENSE"     "$DOC/copyright"
install -d "$ROOT/DEBIAN"
sed "s/@VERSION@/$VERSION/" "$FW/debian/control" > "$ROOT/DEBIAN/control"
echo "Installed-Size: $(du -sk --exclude=DEBIAN "$ROOT" | cut -f1)" >> "$ROOT/DEBIAN/control"
install -m 0644 "$FW/debian/conffiles" "$ROOT/DEBIAN/conffiles"
for s in postinst prerm postrm; do
    install -m 0755 "$FW/debian/$s" "$ROOT/DEBIAN/$s"
done
DEB=$OUT/ip-blocklist-firewall_${VERSION}_all.deb
dpkg-deb --root-owner-group --build "$ROOT" "$DEB" >/dev/null
(cd "$OUT" && sha256sum "$(basename "$DEB")" > "$(basename "$DEB").sha256")
echo "Built $DEB"
