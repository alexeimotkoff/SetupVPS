#!/bin/sh
# Build on Debian 12 amd64 to keep one package compatible with all supported desktops.
set -eu
umask 022
if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then
    echo 'Usage: packaging/build-deb.sh VERSION [OUTPUT_DIRECTORY]' >&2
    exit 2
fi
version=$1
dpkg --validate-version "$version"
if [ "$(dpkg --print-architecture)" != amd64 ] || [ "$(uname -m)" != x86_64 ]; then
    echo 'Build the amd64 package on an x86-64 Linux system.' >&2
    exit 1
fi
root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
output=${2:-"$root/dist"}
mkdir -p "$output"
output=$(CDPATH='' cd -- "$output" && pwd)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cd "$root"
# Debian's interpreter is statically linked. Prefer its matching shared library
# without changing the lookup order for Qt or other system libraries.
mkdir "$work/python-lib"
python - "$work/python-lib" <<'PY'
import sys
import sysconfig
from pathlib import Path

name = sysconfig.get_config_var('INSTSONAME')
library = Path(sysconfig.get_config_var('LIBDIR')) / name
(Path(sys.argv[1]) / name).symlink_to(library.resolve(strict=True))
PY
LD_LIBRARY_PATH="$work/python-lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" \
    python -m PyInstaller --noconfirm --distpath "$work/dist" --workpath "$work/build" SetupVPS.spec
XDG_CONFIG_HOME="$work/config" QT_QPA_PLATFORM=offscreen "$work/dist/SetupVPS/SetupVPS" --self-test
stage=$work/package
mkdir -p "$stage/opt" "$stage/usr/bin" "$stage/DEBIAN"
mv "$work/dist/SetupVPS" "$stage/opt/setupvps"
ln -s /opt/setupvps/SetupVPS "$stage/usr/bin/setupvps"
install -Dm644 packaging/setupvps.desktop "$stage/usr/share/applications/setupvps.desktop"
icons=$stage/usr/share/icons/hicolor/256x256/apps
mkdir -p "$icons"
QT_QPA_PLATFORM=offscreen python - "$icons/setupvps.png" <<'PY'
import sys
from PySide6.QtGui import QGuiApplication, QIcon

app = QGuiApplication([])
pixmap = QIcon('setupvps/desktop/setupvps.ico').pixmap(256, 256)
if pixmap.isNull() or not pixmap.save(sys.argv[1], 'PNG'):
    raise SystemExit('Cannot export the desktop icon')
PY
cat > "$stage/DEBIAN/control" <<CONTROL
Package: setupvps
Version: $version
Architecture: amd64
Maintainer: SetupVPS contributors <noreply@github.com>
Section: net
Priority: optional
Installed-Size: $(du -sk "$stage" | cut -f1)
Depends: libc6 (>= 2.36), openssh-client, python3, libsecret-tools, gnome-keyring | org.freedesktop.secrets, default-dbus-session-bus | dbus-session-bus, xdg-utils, x-terminal-emulator | xterm, libgl1, libegl1, libfontconfig1, libdbus-1-3, libx11-xcb1, libxkbcommon-x11-0, libxcb-cursor0, libxcb-icccm4, libxcb-image0, libxcb-keysyms1, libxcb-randr0, libxcb-render-util0, libxcb-shape0, libsm6, libxi6, libxrender1, libwayland-client0, libwayland-cursor0, libwayland-egl1
Homepage: https://github.com/alexeimotkoff/SetupVPS
Description: Desktop wizard for setting up and managing a VPS over SSH
 SetupVPS configures a Debian or Ubuntu VPS from the user's desktop and
 keeps SSH identities and encrypted installation profiles on the workstation.
CONTROL
file=setupvps_${version#*:}_amd64.deb
dpkg-deb --root-owner-group -Zxz -z4 --threads-max=2 --build "$stage" "$work/$file"
mv -- "$work/$file" "$output/$file"
