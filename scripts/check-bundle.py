#!/usr/bin/env python3
"""Fails unless a finished bundle is the app it is meant to be, by its ID, its name and its program.

    check-bundle.py krotri|ky <flatpak-builder's build folder> <bundle.flatpak>

A package with the other app's ID would replace that app and get at its vault. build.sh runs this on
every bundle, in CI too, and deletes a bundle that fails."""

import configparser
import json
import re
import sys
from pathlib import Path

root = Path(__file__).resolve().parents[1]


def ini(path):
    parser = configparser.RawConfigParser(strict=False)
    parser.optionxform = str
    parser.read_string(path.read_text())
    return parser


def main(brand, build, bundle):
    apps = json.loads((root / "packaging/app-id.json").read_text())
    app, other = apps[brand], apps["ky" if brand == "krotri" else "krotri"]
    data = json.loads((root / "packaging/brand" / {"krotri": "brand-krotri.json", "ky": "brand.json"}[brand]).read_text())
    refs = set(re.findall(rb"app/([\w.-]+)/\w+/stable", bundle.read_bytes()))  # what the bundle installs as
    exported = sorted(p.name for p in (build / "export").rglob("*") if p.is_file())
    names = [ini(p)["Desktop Entry"]["Name"] for p in (build / "export/share/applications").glob("*.desktop")]
    metadata = ini(build / "metadata")["Application"]
    found = {
        "ID": sorted(r.decode() for r in refs),
        "metadata": metadata["name"],
        "program": metadata["command"],
        "name": names,
        "files of the other app": [n for n in exported if other["id"] in n],
    }
    want = {"ID": [app["id"]], "metadata": app["id"], "program": app["executable"],
            "name": [data["products"]["kyvault"]["name"]], "files of the other app": []}
    if found != want:
        sys.exit(f"{bundle}: holds {found}, not {want}")
    print(f"{bundle.name}: {want['name'][0]}, {app['id']}")


if __name__ == "__main__":
    if len(sys.argv) != 4 or sys.argv[1] not in ("krotri", "ky"):
        sys.exit(__doc__)
    main(sys.argv[1], Path(sys.argv[2]), Path(sys.argv[3]))
