#!/usr/bin/env bash
# Prepares a GitHub Ubuntu runner: Flatpak and the KDE SDK that every check runs in.
set -euo pipefail
sudo apt-get update
# ostree and python3-gi: scripts/check-bundle.py reads the finished package with them. dbus-daemon and python3-gi:
# scripts/test-keyring.sh has its own bus and keyring.
# elfutils and librsvg2-common: flatpak-builder needs them for debug symbols and SVG icons but does not pull them in.
sudo apt-get install -y --no-install-recommends flatpak flatpak-builder ostree elfutils librsvg2-common \
  python3-gi dbus-daemon
flatpak remote-add --user --if-not-exists flathub https://flathub.org/repo/flathub.flatpakrepo
flatpak install --user --noninteractive flathub org.kde.Sdk//6.11 org.kde.Platform//6.11 \
  org.freedesktop.Sdk.Extension.rust-stable//25.08
