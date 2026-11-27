#!/bin/sh
# Puts the files from MANIFEST under <root> (/ for install.sh, a build directory for the package) and
# writes the version: one place for what an installation consists of.
set -eu
root=${1:?usage: packaging/stage.sh <root>}
cd "$(dirname "$0")/.."
grep -v '^#' MANIFEST | while read -r src dest mode; do
    [ -n "$src" ] || continue
    install -D -m "$mode" "$src" "$root$dest"
done
packaging/version.sh > "$root/opt/slimkvm/VERSION"
chmod 0644 "$root/opt/slimkvm/VERSION"
