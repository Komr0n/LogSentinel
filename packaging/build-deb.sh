#!/usr/bin/env bash
set -euo pipefail

version="${1:-0.1.0}"
architecture="$(dpkg --print-architecture)"
root="dist/deb-root"
rm -rf "$root"
mkdir -p "$root/DEBIAN" "$root/opt/logsentinel/cli" "$root/usr/bin" "$root/usr/share/applications"
cp -a dist/gui/LogSentinel/. "$root/opt/logsentinel/"
cp -a dist/cli/logsentinel/. "$root/opt/logsentinel/cli/"
mkdir -p "$root/opt/logsentinel/config"
cp config/config.toml "$root/opt/logsentinel/config/config.toml"
cat > "$root/DEBIAN/control" <<EOF
Package: logsentinel
Version: $version
Section: utils
Priority: optional
Architecture: $architecture
Maintainer: Komr0n
Description: Local security log analyzer
 Analyze local Windows and Linux security logs and inspect findings in a desktop UI.
EOF
cat > "$root/usr/bin/logsentinel-gui" <<'EOF'
#!/bin/sh
exec /opt/logsentinel/LogSentinel "$@"
EOF
cat > "$root/usr/bin/logsentinel" <<'EOF'
#!/bin/sh
exec /opt/logsentinel/cli/logsentinel "$@"
EOF
chmod 0755 "$root/usr/bin/logsentinel" "$root/usr/bin/logsentinel-gui"
cat > "$root/usr/share/applications/logsentinel.desktop" <<'EOF'
[Desktop Entry]
Type=Application
Name=LogSentinel
Comment=Local security log analyzer
Exec=/opt/logsentinel/LogSentinel
Terminal=false
Categories=System;Security;
EOF
dpkg-deb --root-owner-group --build "$root" "dist/LogSentinel-${version}-linux-${architecture}.deb"
