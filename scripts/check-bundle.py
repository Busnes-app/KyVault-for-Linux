#!/usr/bin/env python3
"""Fails unless a finished bundle is the app it is meant to be. It has exactly the files and links that we make. The
contents of launcher, bus service, store entry, icons and licences are ours, and so are selected values in the head of the
file. The program says that it was built as this app, and it may reach only what the manifest allows. The contents of the
other files are searched for the other app's ID and nothing else.

    check-bundle.py krotri|ky <bundle.flatpak> [more bundles]

A package with the other app's ID would replace that app, and a program built as the other app would use that one's
keyring entry and folders. Everything is read from the finished file. packaging/flatpak/build.sh runs this on every
bundle, in CI too, and hands out only one that passed.

It is a guard against mistakes. It reads what the file says about itself; it does not run the program, so it does not
prove how that behaves, and a name that is split or compressed inside the program is not found.

Needs flatpak, python3-gi, and ostree or org.flatpak.Builder."""

import configparser
import functools
import gzip
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import zlib
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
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
# The tools scale the icons for shops themselves, each version in its own way. Measured with far(): appstream 1.0.2 and 1.2
# are at most 4 away from our icon, and the two brands 197 from each other. tests/shop-icons has the pictures.
ICON_LIMIT = 16
# Where a computer without the runtime gets it, as packaging/flatpak/build.sh writes it into the bundle.
RUNTIME_REPO = "https://flathub.org/repo/flathub.flatpakrepo"
BUS = {"talk-name": "Session Bus Policy", "system-talk-name": "System Bus Policy"}


def ini(text):
    # As flatpak reads it, and nothing twice: it could take the other one.
    parser = configparser.RawConfigParser(strict=True, delimiters="=", comment_prefixes="#", default_section="")
    parser.optionxform = str
    parser.read_string(text)
    return {s: dict(parser[s]) for s in parser.sections()}


@functools.cache
def ours(brand, kind):
    made = subprocess.run([sys.executable, ROOT / "scripts/manifest.py", brand, kind], check=True, capture_output=True)
    return made.stdout.decode()


def shape(element):
    """An element with everything in it. Only line breaks and indentation do not count."""
    words = [" ".join((t or "").split()) for t in (element.text, element.tail)]
    return (element.tag, sorted(element.attrib.items()), *words, [shape(e) for e in element])


def store(entry):
    """What an app shop shows, in any order."""
    return sorted(shape(e) for e in entry)


def composed(meta, desktop, app_id):
    """What flatpak-builder makes for the shops out of the metainfo file and the launcher."""
    entry = ET.fromstring(meta.encode())
    entry.remove(entry.find("metadata_license"))
    entry.find("requires/display_length").attrib.clear()  # "ge" is what it means without
    for release in entry.iter("release"):
        day = datetime.strptime(release.attrib.pop("date"), "%Y-%m-%d").replace(tzinfo=timezone.utc)
        release.attrib.update(type="stable", timestamp=str(int(day.timestamp())))
    for size in ("64", "128"):
        for scale in ({}, {"scale": "2"}):
            ET.SubElement(entry, "icon", type="cached", width=size, height=size, **scale).text = f"{app_id}.png"
    ET.SubElement(entry, "icon", type="stock").text = app_id
    words = ET.SubElement(entry, "keywords")
    for word in filter(None, ini(desktop)["Desktop Entry"]["Keywords"].split(";")):
        ET.SubElement(words, "keyword").text = word
    return entry


@functools.cache
def squares(png, size, n=16):
    """A square PNG of this size as n times n mean colours, each times its opacity. None when it is no such picture."""
    try:
        parts, at, kind = {}, 8, b""
        while kind != b"IEND":
            length, kind = int.from_bytes(png[at:at + 4], "big"), png[at + 4:at + 8]
            data, check = png[at + 8:at + 8 + length], png[at + 8 + length:at + 12 + length]
            if len(kind) != 4 or check != zlib.crc32(kind + data).to_bytes(4, "big"):
                return None
            parts[kind] = parts.get(kind, b"") + data
            at += length + 12
        if at != len(png):
            return None
        colour = parts[b"IHDR"][9]
        # Eight bits without interlace, as RGB, with a palette or as RGBA: what the tools write.
        if png[:8] != b"\x89PNG\r\n\x1a\n" or parts[b"IHDR"] != size.to_bytes(4, "big") * 2 + bytes([8, colour, 0, 0, 0]):
            return None
        step = {2: 3, 3: 1, 6: 4}[colour]
        palette, clear, width = parts.get(b"PLTE", b""), parts.get(b"tRNS", b""), size * step
        stream, whole = zlib.decompressobj(), size * (width + 1)
        raw, line, out = stream.decompress(parts[b"IDAT"], whole + 1), bytes(width), [0] * (n * n * 4)
        if len(raw) != whole or not stream.eof:
            return None
        for y in range(size):
            kind, *new = raw[y * (width + 1):(y + 1) * (width + 1)]
            for x in range(width):
                a, b, c = new[x - step] if x >= step else 0, line[x], line[x - step] if x >= step else 0
                paeth = min((abs(b - c), 0, a), (abs(a - c), 1, b), (abs(a + b - 2 * c), 2, c))[2]
                new[x] = new[x] + (0, a, b, (a + b) // 2, paeth)[kind] & 255
            line = new
            for x in range(size):
                dot = line[x * step:x * step + step]
                if colour == 3:
                    dot = [*palette[dot[0] * 3:dot[0] * 3 + 3], *(clear[dot[0]:dot[0] + 1] or b"\xff")]
                red, green, blue, opaque = dot if len(dot) == 4 else (*dot, 255)
                k = (y * n // size * n + x * n // size) * 4
                for j, v in enumerate((red * opaque / 255, green * opaque / 255, blue * opaque / 255, opaque)):
                    out[k + j] += v * n * n / size / size
        return out
    except (KeyError, IndexError, ValueError, zlib.error):
        return None


def far(a, b):
    """How far the most different square of two pictures is, from 0 to 255."""
    return max(abs(x - y) for x, y in zip(a, b, strict=True))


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


def wrong(brand, refs, files, header, commit):
    """Everything about a package that is not this app. `files` has every path in it with its content, a link as a str
    with where it leads. `header` and `commit` are what flatpak reads before it unpacks anything, as lists of pairs."""
    apps = json.loads((ROOT / "packaging/app-id.json").read_text())
    app, others = apps[brand], [a for b, a in apps.items() if b != brand]
    app_id, program = app["id"], app["executable"]
    info = json.loads((ROOT / "packaging/brand" / {"krotri": "brand-krotri.json", "ky": "brand.json"}[brand]).read_text())
    product = info["products"]["kyvault"]["name"]
    manifest = ours(brand, "yaml")
    line = lambda key: re.search(rf'^{key}: "?([^"\n]+)"?$', manifest, re.M).group(1)  # noqa: E731
    out = []

    def same(what, found, want):
        if found != want:
            out.append(f"{what}: {found}, not {want}")

    def whole(what, path, want):
        """Byte for byte. Says the first line that is different."""
        found = files.get(path)
        if found == want or not isinstance(found, bytes):  # missing or a link: said already
            return
        pairs = zip([*found.split(b"\n"), None], [*want.split(b"\n"), None])
        a, b = next((p for p in pairs if p[0] != p[1]), (None, None))
        out.append(f"{what}: {path} is not the one we make: {str(a)[:200]}, not {str(b)[:200]}")

    def text(path):
        content = files.get(path)
        return content.decode("utf-8", "replace") if isinstance(content, bytes) else ""

    parts = [r.split("/") for r in refs]
    arch = parts[0][2] if len(parts) == 1 and len(parts[0]) == 4 else "?"
    same("it installs", refs, [f"app/{app_id}/{arch}/{line('default-branch')}"])

    # Every file, and no other. `export` is what flatpak puts in front of the desktop: launchers, bus services, search
    # providers, file types, units. The same files are in `files/share` as well.
    icons = ROOT / "packaging/flatpak" / {"krotri": "icons-krotri", "ky": "icons"}[brand]
    public = {
        f"applications/{app_id}.desktop": ("its launcher", ours(brand, "desktop").encode()),
        f"dbus-1/services/{app_id}.service": ("its D-Bus service", ours(brand, "service").encode()),
        f"metainfo/{app_id}.metainfo.xml": ("its store entry", ours(brand, "metainfo.xml").encode()),
        f"icons/hicolor/scalable/apps/{app_id}.svg": ("its icon", (icons / "app.svg").read_bytes()),
        **{f"icons/hicolor/{n}x{n}/apps/{app_id}.png": ("its icon", (icons / f"{n}.png").read_bytes()) for n in (128, 256, 512)}}
    composed_entry = f"files/share/app-info/xmls/{app_id}.xml.gz"
    small = {n: f"files/share/app-info/icons/flatpak/{n}/{app_id}.png" for n in ("64x64", "64x64@2", "128x128", "128x128@2")}
    library = "files/lib/libqt6keychain.so"
    links = {library: "libqt6keychain.so.1", f"{library}.1": "libqt6keychain.so.0.18.0"}
    expected = {
        "metadata", "files/manifest.json", f"files/bin/{program}", f"{library}.0.18.0", *links, composed_entry, *small.values(),
        *(f"{top}/share/{p}" for top in ("export", "files") for p in public),
        *(f"files/share/licenses/{app_id}/{p}" for p in (
            "LICENSE", "third-party/rust-crates.txt", *(f"third-party/{p.name}" for p in (ROOT / "LICENSES").iterdir())))}
    # flatpak-builder collects these two since 1.4.5; the one on GitHub's runners does not. Both or none.
    collected = {f"files/share/licenses/{app_id}/{p}" for p in ("kyvault/LICENSE", "qtkeychain/COPYING")}
    if collected & files.keys():
        expected |= collected
    same("files that do not belong in it", sorted(files.keys() - expected), [])
    same("files that are missing", sorted(expected - files.keys()), [])
    same("its links", {p: c for p, c in files.items() if isinstance(c, str)}, links)
    for path, (what, content) in public.items():
        whole(what, f"export/share/{path}", content)
        whole(what, f"files/share/{path}", content)
    for name in ("LICENSE", *(p.name for p in (ROOT / "LICENSES").iterdir())):
        place, source = ("LICENSE", ROOT) if name == "LICENSE" else (f"third-party/{name}", ROOT / "LICENSES")
        whole("its licences", f"files/share/licenses/{app_id}/{place}", (source / name).read_bytes())
    for size, path in small.items():
        want = 64 if size == "64x64" else 128 if size != "128x128@2" else 256
        found = squares(content, want) if isinstance(content := files.get(path), bytes) else None
        if found is None:
            out.append(f"its shop icon {size}: no picture of {want} by {want}")
        elif (distance := far(found, squares((icons / "256.png").read_bytes(), 256))) > ICON_LIMIT:
            out.append(f"its shop icon {size}: not our icon, {distance:.0f} away and not at most {ICON_LIMIT}")
    platform = {k: f"{line(k)}/{arch}/{line('runtime-version')}" for k in ("runtime", "sdk")}
    entry = composed(ours(brand, "metainfo.xml"), ours(brand, "desktop"), app_id)
    head = dict(header)
    for what, content in ("its entry for shops", files.get(composed_entry)), ("the entry in the head of the file", head.get("appdata", b"")):
        if content is head.get("appdata"):  # flatpak adds where to get it
            ET.SubElement(entry, "bundle", type="flatpak", **platform).text = refs[0] if refs else ""
        try:
            catalog = ET.fromstring(content)
        except (ET.ParseError, LookupError, TypeError, ValueError) as e:  # also no text at all, or in an unknown alphabet
            out.append(f"{what} cannot be read: {e}")
            continue
        same(f"{what} is about", [(catalog.tag, e.tag, e.attrib) for e in catalog], [("components", entry.tag, entry.attrib)])
        found, want = [part for e in catalog for part in store(e)], store(entry)
        same(what, [p for p in found if p not in want or found.count(p) > 1], [p for p in want if p not in found])

    # What flatpak and the shops read from the file before they unpack it. Of a number only its name is compared.
    meta, ref = text("metadata"), refs[0] if refs else ""
    for what, found, numbers, want in (
        ("the head of the file", header, {"flatpak", "ostree.endianness"}, {
            "ref": ref, "metadata": meta, "appdata": head.get("appdata"), "collection-id": "", "runtime-repo": RUNTIME_REPO,
            "icon-64": files.get(small["64x64"]), "icon-128": files.get(small["128x128"])}),
        ("the head of the version", commit, {"xa.download-size", "xa.installed-size"}, {
            "xa.ref": ref, "ostree.ref-binding": [ref], "ostree.collection-binding": "", "xa.metadata": meta})):
        same(f"{what} has", sorted(k for k, _ in found), sorted(numbers | want.keys()))
        for k, v in found:
            if v != want.get(k) and k in want or isinstance(v, int) != (k in numbers):
                out.append(f"{what}: {k} is {str(v)[:200]}, not {str(want.get(k, 'a number'))[:200]}")

    # The program itself: what it was built as, and the names it really uses.
    code = files.get(f"files/bin/{program}")
    code = code if isinstance(code, bytes) else b""
    _, vendor, short = app_id.split(".")
    said = sorted({m.decode("utf-8", "replace") for m in re.findall(rb"KY-APP-IDENTITY(\{[^{}]*\})", code)})
    try:
        said = [json.loads(m) for m in said]
    except ValueError:
        pass  # shown as it is, and refused
    same("the program was built as", said, [{
        "id": app_id, "domain": f"{vendor}.{app_id.split('.')[0]}", "name": short, "program": program,
        "product": product, "keyring": app_id, "folder": app_id}])
    same("its core was built as", sorted({m.decode("utf-8", "replace") for m in re.findall(rb"KY-CORE-BUILD\{([^{}]*)\}", code)}), [brand])
    same("the program uses its own ID", app_id.encode("utf-16-le") in code, True)
    # Nothing in the package needs the other app's ID: not the program, a library, a notice or a file's name.
    for other in (a["id"] for a in others):
        plain = {p: c if isinstance(c, bytes) else os.fsencode(c) for p, c in files.items()}
        names = [p for p, b in plain.items() if other in p or other.encode() in b or other.encode("utf-16-le") in b]
        same(f"names {other}", sorted(names), [])

    # What it may reach, all of it.
    try:
        found = ini(meta)
    except configparser.Error as e:
        return [*out, f"its metadata cannot be read: {type(e).__name__}"]
    same("the package is for", found.pop("Application", {}), {"name": app_id, "command": program, **platform})
    debug = {"directory": "lib/debug", "autodelete": "true", "no-autodownload": "true"}
    for section, want in {f"Extension {app_id}.Debug": debug, "Build": {"built-extensions": f"{app_id}.Debug;"}}.items():
        same(f"[{section}]", found.pop(section, None), want)
    want = permissions(manifest)
    same("its metadata has the sections", sorted(found), sorted({s for s, _ in want}))
    reach = {(s, k): set(filter(None, v.split(";"))) for s, keys in found.items() for k, v in keys.items()}
    # Flatpak before 1.17 writes "x11" next to "fallback-x11". Every version reads the two together as the fallback alone:
    # X11 only where there is no Wayland.
    sockets = reach.get(("Context", "sockets"), set())
    if "fallback-x11" in sockets:
        sockets.discard("x11")
    for k in sorted(reach.keys() | want.keys()):
        same(f"it may reach {' '.join(k)}", sorted(reach.get(k, ())), sorted(want.get(k, ())))
    return out


def ostree(work, *args):
    tool = ["ostree"]
    if not shutil.which("ostree"):
        tool = ["flatpak", "run", f"--filesystem={work}", "--command=ostree", "org.flatpak.Builder"]
    subprocess.run([*tool, f"--repo={work}/repo", *args], check=True)


def front(bundle):
    """The two lists at the front of the file. The packed content itself (deltas/) is what unpack() reads."""
    from gi.repository import GLib  # here, because the tests of wrong() run where it is not installed
    form = GLib.VariantType("(a{sv}tayay(a{sv}aya(say)sstayay)aya(uayttay)a(yaytt))")
    whole = GLib.Variant.new_from_bytes(form, GLib.Bytes.new(Path(bundle).read_bytes()), False)
    if not whole.is_normal_form():
        sys.exit(f"{bundle}: is not a well-formed bundle")

    def pairs(found):
        for n in range(found.n_children()):
            key, value = (found.get_child_value(n).get_child_value(i) for i in (0, 1))
            key, value = key.get_string(), value.get_variant()
            if not key.startswith("deltas/"):
                yield key, value.get_data_as_bytes().get_data() if value.get_type_string() == "ay" else value.unpack()
    header = [(k, gzip.decompress(v) if k == "appdata" else v) for k, v in pairs(whole.get_child_value(0))]
    return header, list(pairs(whole.get_child_value(4).get_child_value(0)))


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
                files[str(path.relative_to(tree))] = os.readlink(path)
            elif path.is_file():
                content = path.read_bytes()
                files[str(path.relative_to(tree))] = gzip.decompress(content) if path.suffix == ".gz" else content
    header, commit = front(bundle)
    return {"refs": refs, "files": files, "header": header, "commit": commit}


def main(brand, bundles):
    place = ROOT / "build-flatpak"
    place.mkdir(exist_ok=True)
    for bundle in bundles:
        try:
            with tempfile.TemporaryDirectory(dir=place, prefix="check-") as work:
                faults = wrong(brand, **unpack(bundle, Path(work)))
        except Exception as e:  # whatever cannot be read is refused, and so is everything when a tool is missing
            faults = [f"could not be checked: {type(e).__name__}: {e}"]
        if faults:
            sys.exit("\n".join(f"{bundle}: {f}" for f in faults))
        print(f"{Path(bundle).name}: {brand}, by its files, its names, what its program says and its permissions")


if __name__ == "__main__":
    if len(sys.argv) < 3 or sys.argv[1] not in ("krotri", "ky"):
        sys.exit(__doc__)
    main(sys.argv[1], sys.argv[2:])
