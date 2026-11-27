#!/bin/sh
# Builds dist/slimkvm_<version>_all.deb with dpkg-deb only (no debhelper, no build dependencies): the same
# on a laptop, a Forgejo runner or GitHub Actions. Files: MANIFEST (packaging/stage.sh), version:
# packaging/version.sh. Maintainer: $DEB_MAINTAINER, else the git author name with a placeholder address.
set -eu
cd "$(dirname "$0")/.."
version=$(packaging/version.sh)
maintainer=${DEB_MAINTAINER:-"$(git log -1 --format=%an 2>/dev/null || echo slimkvm) <noreply@invalid>"}
case $maintainer in *[\|\&\\]*) echo "DEB_MAINTAINER must not contain | & or backslash" >&2; exit 1 ;; esac

root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
chmod 0755 "$root"   # mktemp makes it 0700: it becomes "/" in the package
packaging/stage.sh "$root"
for f in README.md ADVANCED.md TROUBLESHOOTING.md SECURITY.md THIRD-PARTY-NOTICES.md; do
    install -D -m 0644 "$f" "$root/usr/share/doc/slimkvm/$f"
done
cat LICENSE THIRD-PARTY-NOTICES.md > "$root/usr/share/doc/slimkvm/copyright"
chmod 0644 "$root/usr/share/doc/slimkvm/copyright"

install -d "$root/DEBIAN"
# md5sums: dpkg --verify / debsums can tell changed files under /opt/slimkvm
(cd "$root" && find . -path ./DEBIAN -prune -o -type f -print | sed 's|^\./||' | sort | xargs md5sum) > "$root/DEBIAN/md5sums"
size=$(du -sk --exclude=DEBIAN "$root" | cut -f1)
sed -e "s|@VERSION@|$version|" -e "s|@MAINTAINER@|$maintainer|" -e "s|@SIZE@|$size|" \
    packaging/debian/control > "$root/DEBIAN/control"
for f in postinst prerm postrm; do install -m 0755 "packaging/debian/$f" "$root/DEBIAN/$f"; done
chmod 0644 "$root/DEBIAN/md5sums"

mkdir -p dist
out="dist/slimkvm_${version}_all.deb"
dpkg-deb --root-owner-group -Zxz --build "$root" "$out" >/dev/null
echo "$out"
