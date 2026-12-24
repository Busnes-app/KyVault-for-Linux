#!/usr/bin/env bash
# Prepares a GitHub Ubuntu runner: Flatpak and the KDE SDK that every check runs in.
set -euo pipefail
sudo apt-get update
# elfutils and librsvg2-common: flatpak-builder needs them for debug symbols and SVG icons but does not pull them in.
sudo apt-get install -y --no-install-recommends flatpak flatpak-builder elfutils librsvg2-common
flatpak remote-add --user --if-not-exists flathub https://flathub.org/repo/flathub.flatpakrepo
flatpak install --user --noninteractive flathub org.kde.Sdk//6.11 org.kde.Platform//6.11 \
  org.freedesktop.Sdk.Extension.rust-stable//25.08
