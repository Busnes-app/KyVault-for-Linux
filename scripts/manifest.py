#!/usr/bin/env python3
"""Prints one of the files that make a package, for one app.

    manifest.py krotri|ky [yaml|desktop|service|metainfo.xml]

It fills packaging/flatpak/app.<kind>.in from packaging/app-id.json and the brand file. Without a kind it is the
manifest: flatpak-builder has no variables, so packaging/flatpak/build.sh writes the result beside the template. The other
three come into the package through packaging/brand/brand.cmake; scripts/check-bundle.py compares them with this output,
and ctest BrandIdentity keeps the two ways the same."""

import json
import sys
from pathlib import Path

packaging = Path(__file__).resolve().parents[1] / "packaging"
apps = json.loads((packaging / "app-id.json").read_text())
kinds = ("yaml", "desktop", "service", "metainfo.xml")
if len(sys.argv) not in (2, 3) or sys.argv[1] not in apps or sys.argv[2:] and sys.argv[2] not in kinds:
    sys.exit(__doc__)
brand, kind = sys.argv[1], (sys.argv[2:] or ["yaml"])[0]
app = apps[brand]
info = json.loads((packaging / "brand" / {"krotri": "brand-krotri.json", "ky": "brand.json"}[brand]).read_text())
text = (packaging / f"flatpak/app.{kind}.in").read_text()
for name, value in {
    "KY_APP_ID": app["id"], "KY_EXECUTABLE": app["executable"], "KY_BRAND": brand, "KY_BRAND_SIGN_IN": app["signIn"],
    "KY_BRAND_NAME": info["products"]["kyvault"]["name"], "KY_DEVELOPER_ID": app["id"].rpartition(".")[0],
    "KY_BRAND_OPERATOR": info["operator"] or info["technology"],
}.items():
    text = text.replace(f"@{name}@", value)
print(text, end="")
