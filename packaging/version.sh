#!/bin/sh
# The version of this checkout, the same for install.sh, the Debian package and the Ansible role:
# tag v1.2 -> 1.2, three commits later -> 1.2+3.gabc1234, no tag yet -> 0.0+<commits>.g<hash>,
# uncommitted changes -> ".dirty" appended. A tag like v1.2-rc1 becomes 1.2~rc1 (sorts before 1.2).
set -eu
cd "$(dirname "$0")/.."
if ! git rev-parse --git-dir >/dev/null 2>&1; then
    echo "0.0+unknown"   # not a git checkout (e.g. a tarball)
    exit 0
fi
desc=$(git describe --tags --long --match 'v[0-9]*' 2>/dev/null || true)
if [ -n "$desc" ]; then
    hash=${desc##*-}; rest=${desc%-*}; count=${rest##*-}; base=${rest%-*}; base=${base#v}
    base=$(printf '%s' "$base" | tr '-' '~')
    version=$base; [ "$count" = 0 ] || version="$base+$count.$hash"
else
    version="0.0+$(git rev-list --count HEAD).g$(git rev-parse --short HEAD)"
fi
git diff --quiet HEAD 2>/dev/null || version="$version.dirty"
echo "$version"
