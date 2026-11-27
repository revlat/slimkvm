#!/bin/sh
# Tests and style checks: what the CI runs, also fine locally (skips what is not installed). In CI (as root
# in a Debian container) it installs what it needs first: python3, openssl (throwaway certificates), flake8.
set -eu
cd "$(dirname "$0")/.."
export DEBIAN_FRONTEND=noninteractive   # apt in CI: no questions, no debconf noise
if [ -n "${CI:-}" ] && [ "$(id -u)" = 0 ]; then
    apt-get update -qq
    apt-get install -y -qq --no-install-recommends python3 openssl flake8 >/dev/null
fi
python3 --version
python3 -m unittest discover -s tests
if command -v flake8 >/dev/null 2>&1; then flake8 && echo "flake8: ok"; else echo "flake8 not installed, skipped"; fi
# The page's JavaScript: syntax only (no build step, no framework); node is in the CI image
if command -v node >/dev/null 2>&1; then
    for f in web/*.js; do node --check "$f"; done && echo "node --check: ok"
else
    echo "node not installed, JavaScript syntax not checked"
fi
for f in install.sh slimkvm-setup slimkvm-events packaging/*.sh packaging/debian/postinst packaging/debian/prerm \
         packaging/debian/postrm ci/*.sh; do
    sh -n "$f"
done && echo "sh -n: ok"
