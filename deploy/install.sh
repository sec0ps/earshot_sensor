#!/usr/bin/env bash
# =============================================================================
# Location: deploy/install.sh
#
# Author: Keith Pachulski
# Company: Red Cell Security, LLC
# Email: keith@redcellsecurity.org
# Website: www.redcellsecurity.org
#
# Copyright (c) 2026 Keith Pachulski. All rights reserved.
#
# License: This software is licensed under the MIT License.
#
# Purpose: Installs the Earshot sensor as a service on Ubuntu or Debian. Run
#          as root from a checkout or an extracted release. Safe to run again,
#          which installs the checkout as a new release and switches to it.
#
#          sudo ./deploy/install.sh
#          sudo /opt/earshot/venv/bin/python /opt/earshot/current/earshot_sensor.py \
#              --data-dir /var/lib/earshot --enroll <token>
#          sudo systemctl restart earshot-sensor
# =============================================================================

set -euo pipefail

if [[ $EUID -ne 0 ]]; then
    echo "run as root" >&2
    exit 1
fi

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ROOT=/opt/earshot
DATA=/var/lib/earshot
# The version is the commit the code was built from. A checkout asks git. An
# extracted release carries the COMMIT file stamped when it was packaged.
if [[ -d "$SRC/.git" ]]; then
    COMMIT="$(git -C "$SRC" rev-parse HEAD)"
    if [[ -n "$(git -C "$SRC" status --porcelain --untracked-files=no)" ]]; then
        echo "[install] the checkout has uncommitted changes, commit or stash them first" >&2
        exit 1
    fi
elif [[ -f "$SRC/COMMIT" ]]; then
    COMMIT="$(tr -d '[:space:]' < "$SRC/COMMIT")"
else
    echo "[install] cannot determine the commit, install from a git checkout or a release" >&2
    exit 1
fi
VERSION="${COMMIT:0:7}"

echo "[install] Earshot sensor $VERSION from $SRC"

apt-get update -qq
apt-get install -y -qq hackrf python3 python3-venv chrony git >/dev/null

id earshot >/dev/null 2>&1 || useradd --system --home "$DATA" --shell /usr/sbin/nologin earshot
for group in plugdev dialout; do
    getent group "$group" >/dev/null && usermod -aG "$group" earshot
done

install -d -o earshot -g earshot -m 0750 "$DATA"
install -d -o earshot -g earshot -m 0755 "$ROOT" "$ROOT/releases"

RELEASE="$ROOT/releases/$VERSION"
if [[ -d "$RELEASE" ]]; then
    echo "[install] release $VERSION already present, replacing it"
    rm -rf "$RELEASE"
fi
mkdir -p "$RELEASE"
tar -C "$SRC" --exclude=.git --exclude=.venv --exclude=data --exclude=dist -cf - . | tar -C "$RELEASE" -xf -
echo "$COMMIT" > "$RELEASE/COMMIT"
chown -R earshot:earshot "$RELEASE"
ln -sfn "releases/$VERSION" "$ROOT/.current.new"
mv -Tf "$ROOT/.current.new" "$ROOT/current"

if [[ ! -x "$ROOT/venv/bin/python" ]]; then
    python3 -m venv "$ROOT/venv"
fi
"$ROOT/venv/bin/python" -m pip install -q --upgrade pip
if [[ -d "$SRC/wheels" ]]; then
    "$ROOT/venv/bin/python" -m pip install -q --no-index --find-links "$SRC/wheels" -r "$SRC/requirements.txt"
else
    "$ROOT/venv/bin/python" -m pip install -q -r "$SRC/requirements.txt"
fi
chown -R earshot:earshot "$ROOT/venv"

cat >/etc/udev/rules.d/53-earshot-hackrf.rules <<'RULES'
# HackRF family, reached through libusb by the Earshot sensor.
SUBSYSTEM=="usb", ATTRS{idVendor}=="1d50", ATTRS{idProduct}=="6089", MODE="0660", GROUP="plugdev"
SUBSYSTEM=="usb", ATTRS{idVendor}=="1d50", ATTRS{idProduct}=="cc15", MODE="0660", GROUP="plugdev"
RULES
udevadm control --reload-rules && udevadm trigger --subsystem-match=usb || true

install -m 0644 "$SRC/deploy/earshot-sensor.service" /etc/systemd/system/earshot-sensor.service
systemctl daemon-reload
systemctl enable earshot-sensor >/dev/null
systemctl restart earshot-sensor

echo "[install] running. Logs with: journalctl -u earshot-sensor -f"
echo "[install] configuration in $DATA/earshot_sensor.json"
if [[ ! -f "$SRC/earshot/release_key.pub" ]]; then
    echo "[install] no release_key.pub in this build, console pushed updates are disabled"
fi
