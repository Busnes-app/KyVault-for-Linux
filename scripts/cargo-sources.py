#!/usr/bin/env python3
"""Writes packaging/flatpak/cargo-sources.json from core/Cargo.lock, for the offline Flatpak build.

Run it after every Cargo.lock change; `--check` fails when the file is out of date.

Registry crates are unpacked into cargo/vendor. The Bitwarden SDK is one pinned git checkout, used as a
cargo directory source as it is: its crates inherit from the workspace file one level up.
"""
import json
import pathlib
import sys
import tomllib

root = pathlib.Path(__file__).resolve().parent.parent
out = root / "packaging/flatpak/cargo-sources.json"
sources, git = [], set()
for p in tomllib.loads((root / "core/Cargo.lock").read_text())["package"]:
    source = p.get("source", "")
    if source.startswith("registry+"):
        name, dest = f"{p['name']}-{p['version']}", f"cargo/vendor/{p['name']}-{p['version']}"
        sources += [
            {"type": "archive", "archive-type": "tar-gzip", "dest": dest, "sha256": p["checksum"],
             "url": f"https://static.crates.io/crates/{p['name']}/{name}.crate"},
            {"type": "inline", "dest": dest, "dest-filename": ".cargo-checksum.json",
             "contents": json.dumps({"package": p["checksum"], "files": {}})},
        ]
    elif source:
        git.add(source)
if len(git) != 1:
    sys.exit(f"expected exactly one git source, found {sorted(git)}")
url, rev = git.pop().removeprefix("git+").split("#")
url = url.split("?")[0]
sources += [
    {"type": "git", "url": url, "commit": rev, "dest": "cargo/sdk-internal"},
    # Bitwarden-Licensed code is never part of the build, not even as a source file.
    {"type": "shell", "dest": "cargo/sdk-internal", "commands": [
        "rm -rf bitwarden_license",
        "for d in crates/*/; do echo '{\"package\":null,\"files\":{}}' > \"$d/.cargo-checksum.json\"; done",
    ]},
    {"type": "inline", "dest": "cargo", "dest-filename": "config.toml", "contents": f"""\
[net]
offline = true
[source.crates-io]
replace-with = "vendored"
[source.vendored]
# Relative to the folder that holds cargo/.
directory = "cargo/vendor"
[source."git+{url}?rev={rev}"]
git = "{url}"
rev = "{rev}"
replace-with = "sdk"
[source.sdk]
directory = "cargo/sdk-internal/crates"
"""},
]
text = json.dumps(sources, indent=1) + "\n"
if "--check" in sys.argv:
    if not out.exists() or out.read_text() != text:
        sys.exit("packaging/flatpak/cargo-sources.json is out of date: run scripts/cargo-sources.py")
else:
    out.write_text(text)
