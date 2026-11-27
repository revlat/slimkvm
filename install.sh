#!/bin/sh
# Install or update slimkvm on Debian 13, as root, from the repository: sudo ./install.sh
# Same files as the Debian package and the Ansible role (all take them from MANIFEST, packaging/stage.sh),
# the host is set up by slimkvm-setup like from the package. Safe to run again: config, certificate and
# login data are kept.
set -eu
cd "$(dirname "$0")"

# Not over the Debian package: dpkg would no longer know its files (update the package instead)
if dpkg-query -W -f '${Status}' slimkvm 2>/dev/null | grep -q "ok installed"; then
    echo "The slimkvm package is installed: update it with a new package (see README), or remove it first." >&2
    exit 1
fi

# python3-qrcode: QR code for the authenticator app. The OCR model for console fonts comes with slimkvm
# (the recognition runs in the browser). vainfo: to check the GPU driver, which depends on the GPU (README).
apt-get install -y --no-install-recommends ffmpeg python3 python3-qrcode openssl vainfo
packaging/stage.sh /

# Earlier versions put the units into /etc/systemd/system (they would hide the ones in /usr/lib) and the
# udev rule into /etc/udev/rules.d: remove them where they are ours, unchanged
for u in slimkvm.service slimkvm-events.service; do
    if [ -e "/etc/systemd/system/$u" ] && grep -q "slimkvm" "/etc/systemd/system/$u"; then
        rm -f "/etc/systemd/system/$u"
    fi
done
if cmp -s systemd/90-slimkvm-relay.rules /etc/udev/rules.d/90-slimkvm-relay.rules; then
    rm -f /etc/udev/rules.d/90-slimkvm-relay.rules
fi

# User, config, certificate, systemd, health check, addresses and setup code (shared with the package)
exec /opt/slimkvm/slimkvm-setup
