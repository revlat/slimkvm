#!/bin/sh
# Builds the Debian package and tries its life cycle in this (throwaway, root) Debian container: install
# (the previous version first, if it had a package), upgrade, a disabled and a masked service staying so,
# dpkg --verify, purge. systemd does not run here: a small stand-in records what the package asks of it
# and starts the server like the unit would. CI only: it installs and removes a system package.
set -eu
cd "$(dirname "$0")/.."
export DEBIAN_FRONTEND=noninteractive
[ -n "${CI:-}" ] && [ "$(id -u)" = 0 ] || { echo "ci/deb.sh installs a package: CI containers only (CI=1, root)"; exit 1; }
git config --global --add safe.directory "$PWD"   # checkout owned by another uid in some runners
fail() { echo "FAILED: $*"; [ -f /tmp/slimkvm.log ] && tail -20 /tmp/slimkvm.log; exit 1; }

deb=$(packaging/build-deb.sh)
(cd dist && sha256sum "$(basename "$deb")" > SHA256SUMS)
echo "built $deb"
dpkg-deb --info "$deb"

# The previous commit's package, for the upgrade (skipped while there is none, or when the previous commit
# does not build one: then this commit repairs the build, and only its own package can be tried)
old=""
if git cat-file -e HEAD~1:packaging/build-deb.sh 2>/dev/null; then
    git worktree add -q /tmp/prev HEAD~1
    if prev=$(cd /tmp/prev && packaging/build-deb.sh); then
        old="/tmp/prev/$prev"
        echo "previous version for the upgrade test: $old"
    else
        echo "WARNING: the previous commit builds no package, upgrade test skipped"
    fi
fi

# The dependencies first, while systemd is known not to run: their own scripts must not meet the stand-in
apt-get update -qq
deps=$(dpkg-deb -f "$deb" Depends Recommends | sed 's/^[A-Za-z-]*: //; s/([^)]*)//g' | tr ',\n' '  ' | tr -s ' ')
apt-get install -y -qq --no-install-recommends $deps >/tmp/apt.log 2>&1 || { tail -30 /tmp/apt.log; fail "dependencies"; }

# --- a stand-in for systemctl: unit states in /tmp/units, slimkvm.service really started (as the unit would);
# options are skipped, commands it does not know are logged and succeed (other packages' scripts may call it)
# It replaces systemctl itself (dpkg-divert), not just comes first in PATH: maintainer scripts may run with
# a PATH of their own.
mkdir -p /run/systemd/system /tmp/units
dpkg-divert --quiet --local --rename --divert /usr/bin/systemctl.real --add /usr/bin/systemctl
cat > /usr/bin/systemctl <<'STUB'
#!/bin/sh
echo "systemctl $*" >> /tmp/units/calls
state() { cat "/tmp/units/$1.$2" 2>/dev/null || echo "$3"; }
start() {
    echo active > "/tmp/units/$1.active"
    [ "$1" = slimkvm.service ] || return 0
    stop "$1"
    echo active > "/tmp/units/$1.active"
    sed -i 's/^port = 443$/port = 8443/' /etc/slimkvm/slimkvm.conf   # no CAP_NET_BIND_SERVICE here
    install -d -o slimkvm -g slimkvm /var/lib/slimkvm
    su -s /bin/sh slimkvm -c "exec python3 -BEs /opt/slimkvm/slimkvm.py --config /etc/slimkvm/slimkvm.conf" \
        >> /tmp/slimkvm.log 2>&1 &
    echo $! > /tmp/units/pid
}
stop() {
    echo inactive > "/tmp/units/$1.active"
    if [ "$1" = slimkvm.service ] && [ -f /tmp/units/pid ]; then
        kill "$(cat /tmp/units/pid)" 2>/dev/null || true
        sleep 0.5
        rm -f /tmp/units/pid
    fi
}
now=""
while [ $# -gt 0 ] && [ "${1#-}" != "$1" ]; do [ "$1" = --now ] && now=1; shift; done
cmd=${1:-}; [ $# -gt 0 ] && shift
while [ $# -gt 0 ] && [ "${1#-}" != "$1" ]; do [ "$1" = --now ] && now=1; shift; done
case $cmd in
    daemon-reload) ;;
    is-enabled) state "$1" enabled disabled ;;
    is-active) [ "$(state "$1" active inactive)" = active ] ;;
    enable) for u; do [ "$(state "$u" enabled disabled)" = masked ] && exit 1; echo enabled > "/tmp/units/$u.enabled"; done ;;
    disable) for u; do echo disabled > "/tmp/units/$u.enabled"; [ -z "$now" ] || stop "$u"; done ;;
    restart) start "$1" ;;
    try-restart) for u; do if [ "$(state "$u" active inactive)" = active ]; then start "$u"; fi; done ;;
    stop) for u; do stop "$u"; done ;;
    *) echo "systemctl stand-in: '$cmd' ignored" >> /tmp/units/calls ;;
esac
STUB
chmod 0755 /usr/bin/systemctl
answers() { python3 -BEs /opt/slimkvm/slimkvm.py check --wait 15 >/dev/null; }
install_deb() { apt-get install -y -qq --no-install-recommends "$@" >/tmp/apt.log 2>&1 || { tail -40 /tmp/apt.log; fail "apt-get install $*"; }; }

# --- 1. first installation (the previous version if there is one): enabled, started, answers
install_deb "$(realpath "${old:-$deb}")"
id slimkvm >/dev/null || fail "user slimkvm"
[ -r /etc/slimkvm/slimkvm.conf ] || fail "config"
[ -r /etc/slimkvm/tls.crt ] && [ "$(stat -c %a /etc/slimkvm/tls.key)" = 640 ] || fail "certificate"
[ -e /usr/lib/systemd/system/slimkvm.service ] || fail "unit"
[ "$(cat /tmp/units/slimkvm.service.enabled)" = enabled ] || fail "not enabled on the first installation"
answers || fail "server does not answer after the installation"
[ -s /var/lib/slimkvm/setup-code ] || fail "setup code"
echo "1. installed ${old:+(previous version) }: enabled, answers, setup code"

# --- 2. upgrade to this version: config kept, restarted, answers, files verified
echo "# kept over the upgrade" >> /etc/slimkvm/slimkvm.conf
install_deb "$(realpath "$deb")"
[ -e /usr/lib/udev/rules.d/90-slimkvm-relay.rules ] || fail "udev rule"
grep -q "kept over the upgrade" /etc/slimkvm/slimkvm.conf || fail "config lost in the upgrade"
answers || fail "server does not answer after the upgrade"
dpkg --verify slimkvm || fail "dpkg --verify (md5sums)"
echo "2. upgraded to $(dpkg-query -W -f '${Version}' slimkvm): config kept, answers, dpkg --verify ok"

# --- 3. disabled stays disabled, masked stays masked (an upgrade must not switch the KVM back on)
systemctl disable --now slimkvm.service
install_deb --reinstall "$(realpath "$deb")"
[ "$(cat /tmp/units/slimkvm.service.enabled)" = disabled ] || fail "upgrade enabled a disabled service"
[ "$(cat /tmp/units/slimkvm.service.active)" = inactive ] || fail "upgrade started a disabled service"
echo masked > /tmp/units/slimkvm.service.enabled
install_deb --reinstall "$(realpath "$deb")"
[ "$(cat /tmp/units/slimkvm.service.enabled)" = masked ] || fail "masked unit touched"
echo "3. disabled and masked services stay so on upgrades"

# --- 4. purge: config, data and files gone, the server stopped, the system user stays (Debian's habit)
echo enabled > /tmp/units/slimkvm.service.enabled
systemctl restart slimkvm.service
answers || fail "server does not answer before the purge"
apt-get purge -y -qq slimkvm >/dev/null
[ ! -e /etc/slimkvm ] && [ ! -e /var/lib/slimkvm ] && [ ! -e /opt/slimkvm ] || fail "purge left: $(ls -A /opt/slimkvm /etc/slimkvm 2>/dev/null)"
[ ! -f /tmp/units/pid ] || fail "purge did not stop the server"
echo "4. purge removed config, data and files and stopped the server"
