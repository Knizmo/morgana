#!/bin/sh
# Installs Morgana from the unpacked .tar.gz to /opt/morgana and adds it to the applications menu.
#
#   sudo ./Morgana/install.sh              install, or replace the installed version
#   sudo ./Morgana/install.sh --uninstall  remove the app; the vaults in ~/.morgana are kept
set -eu
umask 022

app=/opt/morgana
menu=/usr/share/applications/morgana.desktop

if [ "$(id -u)" -ne 0 ]; then
    echo "Please run it with sudo." >&2
    exit 1
fi
if command -v dpkg >/dev/null && dpkg -s morgana >/dev/null 2>&1; then
    echo "Morgana is already installed from the .deb. Remove it first: sudo apt remove morgana" >&2
    exit 1
fi

if [ "${1:-}" = "--uninstall" ]; then
    rm -rf "$app" "$menu"
    echo "Morgana is removed. Your vault in ~/.morgana is still there."
    exit 0
fi

source=$(cd "$(dirname "$0")" && pwd)
if [ "$source" = "$app" ]; then
    echo "To install, run the install.sh of the unpacked .tar.gz." >&2
    exit 1
fi

# The files belong to root, so other programs of the user cannot change them.
rm -rf "$app"
mkdir -p "$app" "$(dirname "$menu")"
cp -R "$source/bin" "$source/lib" "$source/install.sh" "$app/"

cat > "$menu" <<END
[Desktop Entry]
Type=Application
Name=Morgana
Comment=Morgana password manager
Exec=$app/bin/Morgana
Icon=$app/lib/Morgana.png
Terminal=false
Categories=Utility;
StartupWMClass=com.morgana.MorganaApp
END
echo "Morgana is installed. Open it from the applications menu."
