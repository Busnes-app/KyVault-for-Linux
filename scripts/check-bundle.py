#!/usr/bin/env python3
"""Fails unless a finished bundle is the app it is meant to be: by its ID and names, by what the program in it was
built as, and by what it may reach.

    check-bundle.py krotri|ky <bundle.flatpak> [more bundles]

A package with the other app's ID would replace that app, and a program built as the other app would use that one's
keyring entry and folders. Everything is read from the finished file. packaging/flatpak/build.sh runs this on every
bundle, in CI too, and deletes one that fails. Needs flatpak, and ostree or org.flatpak.Builder."""

import configparser
import gzip
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
# What org.kde.Platform gives every app that runs on it.
RUNTIME = {
    ("Context", "filesystems"): {"xdg-config/kdeglobals:ro"},
    ("Session Bus Policy", "com.canonical.AppMenu.Registrar"): {"talk"},
    ("Session Bus Policy", "org.kde.kconfig.notify"): {"talk"},
    ("Session Bus Policy", "org.kde.KGlobalSettings"): {"talk"},
}
CONTEXT = {"socket": "sockets", "share": "shared", "device": "devices", "filesystem": "filesystems"}
BUS = {"talk-name": "Session Bus Policy", "system-talk-name": "System Bus Policy"}


def ini(text):
    parser = configparser.RawConfigParser(strict=True)  # nothing twice: flatpak could read the other one
    parser.optionxform = str
    parser.read_string(text)
    return {s: dict(parser[s]) for s in parser.sections()}


def permissions(manifest):
    """What finish-args in the manifest and the runtime allow, as flatpak writes it into the package."""
    want = {k: set(v) for k, v in RUNTIME.items()}
    block = re.search(r"^finish-args:\n((?:[ \t].*\n|\n)+)", manifest, re.M).group(1)
    for line in block.splitlines():
        if not line.strip() or line.strip().startswith("#"):
            continue
        m = re.fullmatch(r" *- --([a-z-]+)=(\S+)", line)
        if m and m[1] in CONTEXT:
            want.setdefault(("Context", CONTEXT[m[1]]), set()).add(m[2])
        elif m and m[1] in BUS:
            want[BUS[m[1]], m[2]] = {"talk"}
        else:
            sys.exit(f"check-bundle.py does not know this permission yet: {line.strip()}")
    return want


def wrong(brand, refs, files):
    """Everything about a package that is not this app. `files` has every path in it with its content."""
    apps = json.loads((ROOT / "packaging/app-id.json").read_text())
    app, others = apps[brand], [a for b, a in apps.items() if b != brand]
    app_id, program = app["id"], app["executable"]
    info = json.loads((ROOT / "packaging/brand" / {"krotri": "brand-krotri.json", "ky": "brand.json"}[brand]).read_text())
    product = info["products"]["kyvault"]["name"]
    manifest = subprocess.run([sys.executable, ROOT / "scripts/manifest.py", brand], check=True, capture_output=True, text=True).stdout
    line = lambda key: re.search(rf'^{key}: "?([^"\n]+)"?$', manifest, re.M).group(1)  # noqa: E731
    out = []

    def same(what, found, want):
        if found != want:
            out.append(f"{what}: {found}, not {want}")

    def text(path):
        return files.get(path, b"").decode("utf-8", "replace")

    def entry(path, section):
        try:
            return ini(text(path)).get(section, {})
        except configparser.Error as e:
            return {"unreadable": type(e).__name__}

    parts = [r.split("/") for r in refs]
    arch = parts[0][2] if len(parts) == 1 and len(parts[0]) == 4 else "?"
    same("it installs", refs, [f"app/{app_id}/{arch}/{line('default-branch')}"])
    exported = [Path(p).name for p in files if p.startswith("export/")]
    same("files of another app", [n for n in exported if not n.startswith(app_id + ".")], [])
    desktop = f"export/share/applications/{app_id}.desktop"
    service = f"export/share/dbus-1/services/{app_id}.service"
    found = entry(desktop, "Desktop Entry")
    same("its launcher", {k: found.get(k) for k in ("Name", "Exec", "Icon")}, {"Name": product, "Exec": program, "Icon": app_id})
    same("its D-Bus service", entry(service, "D-BUS Service"), {"Name": app_id, "Exec": program})
    meta = text(f"export/share/metainfo/{app_id}.metainfo.xml")
    same("its store entry", re.findall(r"^  <(?:id|name)>(.*)</", meta, re.M), [app_id, product])

    # The program itself: what it was built as, and the names it really uses.
    same("its programs", sorted(p for p in files if p.startswith("files/bin/")), [f"files/bin/{program}"])
    code = files.get(f"files/bin/{program}", b"")
    _, vendor, short = app_id.split(".")
    said = [json.loads(m) for m in sorted(set(re.findall(rb"KY-APP-IDENTITY(\{[^{}]*\})", code)))]
    same("the program was built as", said, [{
        "id": app_id, "domain": f"{vendor}.{app_id.split('.')[0]}", "name": short, "program": program,
        "product": product, "keyring": app_id, "folder": app_id}])
    same("its core was built as", sorted({m.decode() for m in re.findall(rb"KY-CORE-BUILD\{([^{}]*)\}", code)}), [brand])
    same("the program uses its own ID", app_id.encode("utf-16-le") in code, True)
    # Nothing in the package needs the other app's ID: not the program, a library, a notice or a file's name.
    for other in (a["id"] for a in others):
        names = [p for p, b in files.items() if other in p or other.encode() in b or other.encode("utf-16-le") in b]
        same(f"names {other}", sorted(names), [])

    # What it may reach, all of it.
    try:
        found = ini(text("metadata"))
    except configparser.Error as e:
        return [*out, f"its metadata cannot be read: {type(e).__name__}"]
    runtime = f"{arch}/{line('runtime-version')}"
    same("the package is for", found.pop("Application", {}),
         {"name": app_id, "command": program, "runtime": f"{line('runtime')}/{runtime}", "sdk": f"{line('sdk')}/{runtime}"})
    debug = {"directory": "lib/debug", "autodelete": "true", "no-autodownload": "true"}
    for section, want in {f"Extension {app_id}.Debug": debug, "Build": {"built-extensions": f"{app_id}.Debug;"}}.items():
        same(f"[{section}]", found.pop(section, want), want)
    reach = {(s, k): set(filter(None, v.split(";"))) for s, keys in found.items() for k, v in keys.items()}
    want = permissions(manifest)
    for k in sorted(reach.keys() | want.keys()):
        same(f"it may reach {' '.join(k)}", sorted(reach.get(k, ())), sorted(want.get(k, ())))
    return out


def ostree(work, *args):
    tool = ["ostree"]
    if not shutil.which("ostree"):
        tool = ["flatpak", "run", f"--filesystem={work}", "--command=ostree", "org.flatpak.Builder"]
    subprocess.run([*tool, f"--repo={work}/repo", *args], check=True)


def unpack(bundle, work):
    """What wrong() looks at, out of the finished file."""
    repo, tree = work / "repo", work / "tree"
    # An empty repository, made by hand so that ostree is needed for reading only.
    for part in ("objects", "tmp", "refs/heads", "refs/remotes", "extensions", "state"):
        (repo / part).mkdir(parents=True)
    (repo / "config").write_text("[core]\nrepo_version=1\nmode=archive-z2\n")
    subprocess.run(["flatpak", "build-import-bundle", "--no-update-summary", repo, bundle], check=True, stdout=subprocess.DEVNULL)
    heads = repo / "refs/heads"
    refs = sorted(str(f.relative_to(heads)) for f in heads.rglob("*") if f.is_file())
    if len(refs) != 1:
        sys.exit(f"{bundle}: holds {refs}, not one app")
    ostree(work, "checkout", "--user-mode", refs[0], tree)
    files = {}
    for folder, dirs, names in os.walk(tree):
        for path in (Path(folder, n) for n in dirs + names):
            if path.is_symlink():  # where it leads, never what is there
                files[str(path.relative_to(tree))] = os.fsencode(os.readlink(path))
            elif path.is_file():
                content = path.read_bytes()
                files[str(path.relative_to(tree))] = gzip.decompress(content) if path.suffix == ".gz" else content
    return {"refs": refs, "files": files}


def main(brand, bundles):
    place = ROOT / "build-flatpak"
    place.mkdir(exist_ok=True)
    for bundle in bundles:
        with tempfile.TemporaryDirectory(dir=place, prefix="check-") as work:
            faults = wrong(brand, **unpack(bundle, Path(work)))
        if faults:
            sys.exit("\n".join(f"{bundle}: {f}" for f in faults))
        print(f"{Path(bundle).name}: {brand}, by its names, its program and its permissions")


if __name__ == "__main__":
    if len(sys.argv) < 3 or sys.argv[1] not in ("krotri", "ky"):
        sys.exit(__doc__)
    main(sys.argv[1], sys.argv[2:])
