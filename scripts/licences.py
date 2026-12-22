#!/usr/bin/env python3
"""Lists every Rust crate in the app with its licence, and refuses one that does not fit GPL-3.0-only.

  scripts/licences.py            writes docs/RUST-CRATES.md
  scripts/licences.py --check    fails when that list is out of date
  scripts/licences.py --texts F  writes the crates' own licence and notice files into F (the Flatpak ships it)

Needs cargo and the downloaded crates; run it through scripts/sdk.sh. Covers x86_64 and aarch64, build tools included.
"""
import json
import pathlib
import re
import subprocess
import sys

# Licences that may be combined into a GPL-3.0-only program.
COMPATIBLE = {"MIT", "MIT-0", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC", "Zlib", "0BSD", "Unlicense", "CC0-1.0",
              "BSL-1.0", "Unicode-3.0", "MPL-2.0", "GPL-3.0-only"}
root = pathlib.Path(__file__).resolve().parent.parent
out = root / "docs/RUST-CRATES.md"


def fits(expression):
    terms = re.findall(r"[()]|[^\s()]+", expression.replace("/", " OR "))
    words = {"AND": "and", "OR": "or", "(": "(", ")": ")"}
    return bool(terms) and eval(" ".join(words.get(t, str(t in COMPATIBLE)) for t in terms))


crates = {}
for arch in ("x86_64", "aarch64"):
    meta = json.loads(subprocess.run(
        ["cargo", "metadata", "--locked", "--format-version", "1", "--filter-platform", f"{arch}-unknown-linux-gnu"],
        cwd=root / "core", check=True, stdout=subprocess.PIPE).stdout)
    packages = {p["id"]: p for p in meta["packages"]}
    nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
    todo, seen = [meta["resolve"]["root"]], set()
    while todo:
        if (i := todo.pop()) not in seen:
            seen.add(i)
            todo += [d["pkg"] for d in nodes[i]["deps"] if any(k["kind"] != "dev" for k in d["dep_kinds"])]
    seen.remove(meta["resolve"]["root"])
    crates |= {(packages[i]["name"], packages[i]["version"]): packages[i] for i in seen}
crates = [crates[k] for k in sorted(crates)]
bad = [f"{p['name']} {p['version']}: {p['license']}" for p in crates if not fits(p["license"] or "")]
if bad:
    sys.exit("not known to fit GPL-3.0-only:\n  " + "\n  ".join(bad))

text = "# Rust crates in the app\n\nWritten by `scripts/licences.py`. Where a crate offers a choice, this app uses a licence that fits\n" \
    "GPL-3.0-only; for the Bitwarden SDK that is GPL-3.0-only.\n\n| Crate | Version | Licence |\n| --- | --- | --- |\n"
text += "".join(f"| {p['name']} | {p['version']} | {p['license']} |\n" for p in crates)
if "--texts" in sys.argv:
    with open(sys.argv[sys.argv.index("--texts") + 1], "w", encoding="utf-8") as f:
        for p in crates:
            f.write(f"{'=' * 78}\n{p['name']} {p['version']}\nLicence: {p['license']}\nAuthors: {', '.join(p['authors']) or 'not stated'}\n"
                    f"Source: {p['repository'] or 'https://crates.io/crates/' + p['name']}\n\n")
            folder = pathlib.Path(p["manifest_path"]).parent
            notices = [n for n in sorted(folder.iterdir()) if n.is_file() and re.match(r"(?i)(un)?licen[cs]e|copying|copyright|notice", n.name)]
            if not notices:
                f.write("No licence file in this crate; the licence named above applies.\n\n")
            for n in notices:
                f.write(f"--- {n.name}\n{n.read_text(encoding='utf-8', errors='replace').strip()}\n\n")
elif "--check" in sys.argv:
    if not out.exists() or out.read_text() != text:
        sys.exit("docs/RUST-CRATES.md is out of date: run scripts/licences.py")
else:
    out.write_text(text)
    print(f"{len(crates)} crates")
