#!/usr/bin/env bash
# Runs a command inside org.kde.Sdk//6.11 with its Rust extension, in this repository.
#   scripts/sdk.sh scripts/check.sh core
# KY_CACHE (default ~/.cache/kyvault-dev) keeps cargo's downloads and build folders between runs.
set -euo pipefail
repo="$(cd "$(dirname "$0")/.." && pwd)"
cache="${KY_CACHE:-$HOME/.cache/kyvault-dev}"
mkdir -p "$cache/tmp"
exec flatpak run --devel --share=network --die-with-parent --filesystem="$repo" --filesystem="$cache" \
  --env=TMPDIR="$cache/tmp" --env=CARGO_HOME="$cache/cargo-home" --env=CARGO_TARGET_DIR="$cache/target" \
  --env=KY_CACHE="$cache" --env=PATH=/usr/lib/sdk/rust-stable/bin:/usr/bin --cwd="$repo" \
  --command=env org.kde.Sdk//6.11 "$@"
