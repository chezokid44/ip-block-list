#!/bin/sh
# Build the ip-blocklist .deb. Usage: packaging/build-deb.sh VERSION
# Writes dist/ip-blocklist_VERSION_all.deb and a .sha256 next to it.
# Attach both files to the GitHub release so ip-blocklist-update can find them.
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
