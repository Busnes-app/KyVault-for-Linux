#!/usr/bin/env python3
"""Prints one app's Flatpak manifest, from packaging/flatpak/app.yaml.in and packaging/app-id.json.

    manifest.py krotri|ky

flatpak-builder has no variables, so packaging/flatpak/build.sh writes the result beside the template."""

import json
import sys
from pathlib import Path

packaging = Path(__file__).resolve().parents[1] / "packaging"
apps = json.loads((packaging / "app-id.json").read_text())
if len(sys.argv) != 2 or sys.argv[1] not in apps:
    sys.exit(__doc__)
app = apps[sys.argv[1]]
text = (packaging / "flatpak/app.yaml.in").read_text()
for name, value in {"KY_APP_ID": app["id"], "KY_EXECUTABLE": app["executable"], "KY_BRAND": sys.argv[1]}.items():
    text = text.replace(f"@{name}@", value)
print(text, end="")
