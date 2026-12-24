#!/usr/bin/env python3
"""scripts/check-bundle.py lets the right package through and no other.

    check_bundle_test.py <the built program> krotri|ky [loopback-test]

tests/wrong-bundle.sh does it with real packages."""
import importlib.util
import json
import re
import subprocess
import sys
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("check_bundle", ROOT / "scripts/check-bundle.py")
bundle = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bundle)
# Written out on purpose: these are permanent once an app is released.
APPS = {"krotri": ("com.krotri.vault", "krotri.com", "krotri-vault", "Krotri Vault", "icons-krotri"),
        "ky": ("com.kysecurity.vault", "kysecurity.com", "kyvault", "KyVault", "icons")}
# What appstream 1.2.0 ("new", in org.flatpak.Builder 1.4.12) and 1.0.2 ("old", in Ubuntu 24.04) made of our icons.
SHOP = {(b, n, v): (ROOT / f"tests/shop-icons/{b}-{n}-{v}.png").read_bytes()
        for b in APPS for n, v in ((64, "new"), (64, "old"), (128, "new"))}


def short_stream(png):
    """The same PNG without the end of its compressed pixels, and with right lengths and checksums."""
    out, at = png[:8], 8
    while at < len(png):
        length, kind = int.from_bytes(png[at:at + 4], "big"), png[at + 4:at + 8]
        data = png[at + 8:at + 8 + length - (4 if kind == b"IDAT" else 0)]
        out += len(data).to_bytes(4, "big") + kind + data + zlib.crc32(kind + data).to_bytes(4, "big")
        at += length + 12
    return out


def shop(i, name, brand, more=""):
    """What flatpak-builder made of the metainfo file in a real package."""
    says, who, developer = {
        "krotri": ("Signing in to a Krotri Account from Linux is not available yet. You can use a self-hosted server\n      that works "
                   "with this app, or open a demo vault with sample data.", "busnes.app\u00a0LLC", "com.krotri"),
        "ky": ("Sign in to a vault server that you or your organisation runs.", "Ky Technologies", "com.kysecurity")}[brand]
    icons = "".join(f'<icon type="cached" width="{n}" height="{n}"{s}>{i}.png</icon>\n' for n in (64, 128) for s in ("", ' scale="2"'))
    words = "".join(f"<keyword>{w}</keyword>" for w in ("password", "passwords", "login", "vault", "totp", "2fa"))
    return f"""<?xml version="1.0" encoding="utf-8"?>
<components version="1.2">
  <component type="desktop-application">
    <id>{i}</id>
    <name>{name}</name>
    <summary>Password vault for Linux desktops and phones</summary>
    <project_license>GPL-3.0-only</project_license>
    <description>
      <p>{name} keeps logins, cards, identities and notes in an encrypted vault. Everything is
      encrypted on your device before it is sent, so the server cannot read it.</p>
      <p>{says}</p>
      <ul>
        <li>Search, folders and shared collections</li>
        <li>Verification codes and a password generator</li>
        <li>Copied secrets are cleared from the clipboard</li>
        <li>Locks after a while, when the screen locks and when the computer sleeps</li>
      </ul>
    </description>
    <developer id="{developer}"><name>{who}</name></developer>
    <requires><display_length>360</display_length></requires>
    <supports><control>pointing</control><control>keyboard</control><control>touch</control></supports>
    <launchable type="desktop-id">{i}.desktop</launchable>
    {icons}<icon type="stock">{i}</icon>
    <url type="homepage">https://krotri.com</url>
    <categories><category>Utility</category><category>Security</category></categories>
    <keywords>{words}</keywords>
    <releases><release type="stable" version="0.1.0" timestamp="1797897600"><description><p>First version.</p></description></release></releases>
    <content_rating type="oars-1.1"/>{more}
  </component>
</components>
""".encode()


def package(brand):
    """A right one, around a program that holds what a built one does."""
    i, domain, program, name, icons = APPS[brand]
    said = {"id": i, "domain": domain, "name": "vault", "program": program, "product": name, "keyring": i, "folder": i}
    identity = json.dumps(said, separators=(",", ":"))
    flatpak, ref = ROOT / "packaging/flatpak", f"app/{i}/x86_64/stable"

    def filled(kind):
        text = shop(i, name, brand).decode()
        words = {"KY_APP_ID": i, "KY_EXECUTABLE": program, "KY_BRAND_NAME": name, "KY_DEVELOPER_ID": i.rpartition(".")[0],
                 "KY_BRAND_OPERATOR": text.split("<developer")[1].split("<name>")[1].split("</name>")[0],
                 "KY_BRAND_SIGN_IN": " ".join(text.split("<p>")[2].split("</p>")[0].split())}
        made = (flatpak / f"app.{kind}.in").read_text()
        for word, value in words.items():
            made = made.replace(f"@{word}@", value)
        return made.encode()

    share = {
        f"applications/{i}.desktop": filled("desktop"), f"dbus-1/services/{i}.service": filled("service"),
        f"metainfo/{i}.metainfo.xml": filled("metainfo.xml"),
        f"icons/hicolor/scalable/apps/{i}.svg": (flatpak / icons / "app.svg").read_bytes(),
        **{f"icons/hicolor/{n}x{n}/apps/{i}.png": (flatpak / icons / f"{n}.png").read_bytes() for n in (128, 256, 512)}}
    small = {"64x64": SHOP[brand, 64, "new"], "64x64@2": SHOP[brand, 128, "new"], "128x128": SHOP[brand, 128, "new"],
             "128x128@2": (flatpak / icons / "256.png").read_bytes()}
    meta = (f"[Application]\nname={i}\nruntime=org.kde.Platform/x86_64/6.11\nsdk=org.kde.Sdk/x86_64/6.11\ncommand={program}\n\n"
            "[Context]\nshared=ipc;network;\nsockets=fallback-x11;wayland;\ndevices=dri;\nfilesystems=xdg-config/kdeglobals:ro;\n\n"
            "[Session Bus Policy]\ncom.canonical.AppMenu.Registrar=talk\norg.kde.kconfig.notify=talk\norg.kde.KGlobalSettings=talk\n"
            "org.freedesktop.ScreenSaver=talk\norg.freedesktop.secrets=talk\n\n[System Bus Policy]\norg.freedesktop.login1=talk\n\n"
            f"[Extension {i}.Debug]\ndirectory=lib/debug\nautodelete=true\nno-autodownload=true\n\n[Build]\nbuilt-extensions={i}.Debug;\n")
    licences = {"kyvault/LICENSE": b"words", "qtkeychain/COPYING": b"words", "third-party/rust-crates.txt": b"words",
                "LICENSE": (ROOT / "LICENSE").read_bytes(), **{f"third-party/{p.name}": p.read_bytes() for p in (ROOT / "LICENSES").iterdir()}}
    where = f'<bundle type="flatpak" runtime="org.kde.Platform/x86_64/6.11" sdk="org.kde.Sdk/x86_64/6.11">{ref}</bundle>'
    return {"refs": [ref], "files": {
        **{f"{top}/share/{p}": c for top in ("export", "files") for p, c in share.items()},
        f"files/bin/{program}": f"\0KY-APP-IDENTITY{identity}\0KY-CORE-BUILD{{{brand}}}\0".encode() + i.encode("utf-16-le"),
        "files/lib/libqt6keychain.so": "libqt6keychain.so.1",
        "files/lib/libqt6keychain.so.1": "libqt6keychain.so.0.18.0",
        "files/lib/libqt6keychain.so.0.18.0": b"\x7fELF",
        "files/manifest.json": b"{}",
        **{f"files/share/app-info/icons/flatpak/{n}/{i}.png": c for n, c in small.items()},
        f"files/share/app-info/xmls/{i}.xml.gz": shop(i, name, brand),  # unpack() opens it
        **{f"files/share/licenses/{i}/{p}": c for p, c in licences.items()},
        "metadata": meta.encode(),
    }, "header": [
        ("flatpak", 3850960897), ("ref", ref), ("metadata", meta), ("appdata", shop(i, name, brand, where)), ("icon-64", small["64x64"]),
        ("icon-128", small["128x128"]), ("runtime-repo", "https://flathub.org/repo/flathub.flatpakrepo"), ("collection-id", ""),
        ("ostree.endianness", 108),
    ], "commit": [
        ("xa.installed-size", 1), ("ostree.collection-binding", ""), ("xa.ref", ref), ("ostree.ref-binding", [ref]),
        ("xa.metadata", meta), ("xa.download-size", 1)]}


# The most different square, of 255: at most 4 between our icon and what the tools make of it, at least 197 to the other
# brand's. The limit is between them with room on both sides: another scaler may be four times as far away.
flat = {b: bundle.squares((ROOT / "packaging/flatpak" / APPS[b][4] / "256.png").read_bytes(), 256) for b in APPS}
near = [bundle.far(bundle.squares(png, n), flat[b]) for (b, n, _), png in SHOP.items()]
apart = [bundle.far(bundle.squares(png, n), flat["ky" if b == "krotri" else "krotri"]) for (b, n, _), png in SHOP.items()]
assert max(near) < 4.5 and min(apart) > 196 and 4 * max(near) - 2 < bundle.ICON_LIMIT < min(apart) / 4, (near, apart)
# A file that is no bundle, and one that is not there: a refusal in words.
for none in (__file__, "/nonexistent.flatpak"):
    ran = subprocess.run([sys.executable, "-B", ROOT / "scripts/check-bundle.py", "ky", none], capture_output=True, text=True)
    assert ran.returncode == 1 and "could not be checked" in ran.stderr and "Traceback" not in ran.stderr, ran
built, brand_built, test_build = Path(sys.argv[1]).read_bytes(), sys.argv[2], "loopback-test" in sys.argv[3:]
count = 0
for brand, other in (("krotri", "ky"), ("ky", "krotri")):
    right, theirs = package(brand), package(other)
    (i, domain, program, name, _), (oi, odomain, oprogram, oname, _) = APPS[brand], APPS[other]
    path = f"files/bin/{program}"
    if brand == brand_built:
        right["files"][path] = built
        if test_build:  # one that accepts http:// to this computer must never get into a package
            faults = bundle.wrong(brand, **right)
            assert len(faults) == 1 and "loopback-test" in faults[0], faults
            right["files"][path] = built.replace(b"KY-CORE-BUILD{ky,loopback-test}", b"KY-CORE-BUILD{ky}")
        assert bundle.wrong(brand, **right) == [], bundle.wrong(brand, **right)
        # From here on only what it says and one use of its ID: 60 MB are too much to search for every case.
        marks = re.findall(rb"KY-(?:APP-IDENTITY|CORE-BUILD)\{[^{}]*\}", right["files"][path])
        right["files"][path] = b"\0".join([*marks, i.encode("utf-16-le")])
    code, theirs_code, meta = right["files"][path], theirs["files"][f"files/bin/{oprogram}"], right["files"]["metadata"]
    launcher, bus = f"share/applications/{i}.desktop", f"share/dbus-1/services/{i}.service"
    info, icon, entry = f"share/metainfo/{i}.metainfo.xml", f"share/icons/hicolor/128x128/apps/{i}.png", f"files/share/app-info/xmls/{i}.xml.gz"

    def with_file(p, content):
        return {"files": {**right["files"], p: content}}

    def without(*gone):
        return {"files": {p: b for p, b in right["files"].items() if p not in gone}}

    def edit(p, old, new):
        old, new = old.encode(), new.encode()
        assert old in right["files"][p], old
        return with_file(p, right["files"][p].replace(old, new))

    def metadata(content):
        """Everywhere flatpak reads it, so that nothing but the content is wrong."""
        said = content.decode()
        return {**with_file("metadata", content), "header": [(k, said if k == "metadata" else v) for k, v in right["header"]],
                "commit": [(k, said if k == "xa.metadata" else v) for k, v in right["commit"]]}

    def edit_metadata(old, new):
        return metadata(edit("metadata", old, new)["files"]["metadata"])

    def said(where, key, value):
        assert key in dict(right[where])
        return {where: [(k, value if k == key else v) for k, v in right[where]]}

    def extra(p, content=b""):
        return (f"a file in {p}", with_file(p, content), f"files that do not belong in it: ['{p}']")

    # What the tools on GitHub's runners make, which are older: also right.
    old = {**without(f"files/share/licenses/{i}/kyvault/LICENSE", f"files/share/licenses/{i}/qtkeychain/COPYING")}
    older = f"files/share/app-info/icons/flatpak/64x64/{i}.png"
    older = {**with_file(older, SHOP[brand, 64, "old"]), **said("header", "icon-64", SHOP[brand, 64, "old"])}
    for fine in (right, {**right, **old}, {**right, **older}, {**right, **edit_metadata("sockets=fallback-x11;wayland;", "sockets=x11;wayland;fallback-x11;")}):
        assert bundle.wrong(brand, **fine) == [], bundle.wrong(brand, **fine)

    # What is wrong, how, and the words that have to say so: a refusal for another reason proves nothing. A tuple of words
    # means that it is refused for exactly this one reason.
    cases = [
        ("the other app's program", with_file(path, theirs_code), "the program was built as"),
        ("both programs in one", with_file(path, code + theirs_code), "the program was built as"),
        ("the other core", edit(path, f"KY-CORE-BUILD{{{brand}}}", f"KY-CORE-BUILD{{{other}}}"), "its core was built as"),
        ("a core for tests", edit(path, f"KY-CORE-BUILD{{{brand}}}", f"KY-CORE-BUILD{{{brand},loopback-test}}"), "its core was built as"),
        ("the other keyring entry", edit(path, f'"keyring":"{i}"', f'"keyring":"{oi}"'), "the program was built as"),
        ("the other folders", edit(path, f'"folder":"{i}"', f'"folder":"{oi}"'), "the program was built as"),
        ("the other product name", edit(path, f'"product":"{name}"', f'"product":"{oname}"'), "the program was built as"),
        ("a program that names the other app", with_file(path, code + oi.encode("utf-16-le")), (f"names {oi}",)),
        ("the same in plain letters", with_file(path, code + oi.encode()), (f"names {oi}",)),
        ("a library that names it", with_file("files/lib/libqt6keychain.so.0.18.0", oi.encode()), (f"names {oi}",)),
        ("a folder of it", with_file(f"files/share/{oi}/x", b""), f"names {oi}"),
        ("a program that says nothing", with_file(path, b"\x7fELF"), "the program was built as"),
        ("a program that says one ID and uses none", with_file(path, code.replace(i.encode("utf-16-le"), b"")), ("uses its own ID",)),
        ("the other ID", {"refs": theirs["refs"]}, "it installs"),
        ("two apps", {"refs": right["refs"] + theirs["refs"]}, "it installs"),
        ("another branch", {"refs": [f"app/{i}/x86_64/master"]}, "it installs"),
        # Every file, and no other.
        *((what, change, (says,)) for what, change, says in (
            extra(f"export/share/applications/{i}.extra.desktop", right["files"][f"export/{launcher}"]),
            extra(f"export/share/dbus-1/services/{i}.Extra.service"),
            extra(f"export/share/dbus-1/system-services/{i}.service"),
            extra(f"export/share/gnome-shell/search-providers/{i}.ini"),
            extra(f"export/share/krunner/dbusplugins/{i}.desktop"),
            extra(f"export/share/mime/packages/{i}.xml"),
            extra(f"export/share/systemd/user/{i}.service"),
            extra(f"export/share/metainfo/{i}.extra.metainfo.xml"),
            extra(f"export/share/icons/hicolor/64x64/apps/{i}.png"),
            extra(f"export/bin/{i}"),
            extra("export/share/applications/mimeinfo.cache"),
            extra(f"files/share/applications/{i}.extra.desktop"),
            extra(f"files/share/app-info/xmls/{i}.extra.xml.gz"),
            extra("files/bin/helper"),
            extra("files/lib/libextra.so"),
            extra("files/etc/ld.so.conf"),
            extra("extra"))),
        *((f"no {p}", without(p), f"files that are missing: ['{p}']") for p in right["files"] if p not in old["files"].keys() ^ right["files"].keys()),
        ("one of the collected licences", without(f"files/share/licenses/{i}/kyvault/LICENSE"), ("files that are missing",)),
        ("a link for a launcher", with_file(f"export/{launcher}", f"../../../files/{launcher}"), ("its links",)),
        ("a link for an icon", with_file(f"export/{icon}", "/etc/passwd"), ("its links",)),
        ("a library from elsewhere", with_file("files/lib/libqt6keychain.so.1", "/var/data/x.so"), ("its links",)),
        ("a file for a link", with_file("files/lib/libqt6keychain.so.1", b"\x7fELF"), ("its links",)),
        # Whole files, in both places.
        *((what, edit(f"{top}/{p}", a, b), (says,)) for top in ("export", "files") for what, p, a, b, says in (
            ("the other name", launcher, f"Name={name}\n", f"Name={oname}\n", "its launcher"),
            ("a launcher for something else", launcher, f"Exec={program}\n", "Exec=sh\n", "its launcher"),
            ("a second section in the launcher", launcher, "Mobile;\n", "Mobile;\n\n[Desktop Action x]\nName=x\nExec=sh\n", "its launcher"),
            ("another key in the launcher", launcher, "Mobile;\n", "Mobile;\nMimeType=x-scheme-handler/https;\n", "its launcher"),
            ("a launcher with less", launcher, "StartupNotify=true\n", "", "its launcher"),
            ("a key said twice", launcher, f"Exec={program}\n", f"Exec=sh\nExec={program}\n", "its launcher"),
            ("a bus service for something else", bus, f"Exec={program}\n", "Exec=sh\n", "its D-Bus service"),
            ("another key in the bus service", bus, f"Exec={program}\n", f"Exec={program}\nSystemdService=x.service\n", "its D-Bus service"),
            ("the other name in the store entry", info, f"<name>{name}<", f"<name>{oname}<", "its store entry"),
            ("another address in the store entry", info, "https://krotri.com", "https://example.com", "its store entry"),
        )),
        *(("another icon", with_file(f"{top}/{p}", b"\x89PNG"), ("its icon",)) for top in ("export", "files")
          for p in (*(f"share/icons/hicolor/{n}x{n}/apps/{i}.png" for n in (128, 256, 512)), f"share/icons/hicolor/scalable/apps/{i}.svg")),
        *(("the other app's shop icon", {**with_file(f"files/share/app-info/icons/flatpak/{n}/{i}.png", theirs["files"][
            f"files/share/app-info/icons/flatpak/{n}/{oi}.png"]), **({"header": [(k, dict(theirs["header"])[k] if k == h else v) for k, v in
            right["header"]]} if h else {})}, (f"its shop icon {n}: not our icon",)) for n, h in (
                ("64x64", "icon-64"), ("64x64@2", None), ("128x128", "icon-128"), ("128x128@2", None))),
        *(("a shop icon that is none", with_file(f"files/share/app-info/icons/flatpak/64x64@2/{i}.png", png), ("its shop icon 64x64@2: no picture",))
          for png in (b"x", b"", SHOP[brand, 128, "new"][:900], b"x" + SHOP[brand, 128, "new"][1:],
                      SHOP[brand, 128, "new"][:-12],  # no end
                      SHOP[brand, 128, "new"] + b"x",
                      SHOP[brand, 128, "new"][:-13] + bytes([SHOP[brand, 128, "new"][-13] ^ 1]) + SHOP[brand, 128, "new"][-12:],  # a wrong checksum
                      short_stream(SHOP[brand, 128, "new"]))),
        *(("another licence", with_file(f"files/share/licenses/{i}/{p}", b"words"), ("its licences",))
          for p in ("LICENSE", *(f"third-party/{p.name}" for p in (ROOT / "LICENSES").iterdir()))),
        # Broken in a way that Python could stumble over: still a refusal, in words.
        ("words that cannot be read", edit(path, "KY-APP-IDENTITY{", "KY-APP-IDENTITY{,"), ("the program was built as",)),
        ("letters that are none", with_file(path, code + b"KY-APP-IDENTITY{\xff}KY-CORE-BUILD{\xff}"), "its core was built as"),
        ("an entry in no alphabet", edit(entry, 'encoding="utf-8"', 'encoding="none"'), ("its entry for shops cannot be read",)),
        ("a number for an entry in the head", said("header", "appdata", 1), "the entry in the head of the file cannot be read"),
        ("words for an entry in the head", said("header", "appdata", ""), ("the entry in the head of the file cannot be read",)),
        ("a shop icon of another size", with_file(f"files/share/app-info/icons/flatpak/128x128@2/{i}.png", right["files"][
            f"files/share/app-info/icons/flatpak/64x64/{i}.png"]), ("its shop icon 128x128@2",)),
        # What shops show.
        ("another address for shops", edit(entry, "https://krotri.com", "https://example.com"), ("its entry for shops:",)),
        ("a word more", edit(entry, "First version.", "First version. Now."), ("its entry for shops:",)),
        ("something said twice", edit(entry, "<url ", '<url type="homepage">https://krotri.com</url><url '), ("its entry for shops:",)),
        ("something more for shops", edit(entry, "<url ", '<url type="donation">https://example.com</url><url '), ("its entry for shops:",)),
        ("something less for shops", edit(entry, '<content_rating type="oars-1.1"/>', ""), ("its entry for shops:",)),
        ("two entries for shops", edit(entry, "</components>", "<component type='desktop-application'/></components>"), ("its entry for shops is about",)),
        ("an entry for something else", edit(entry, 'type="desktop-application"', 'type="addon"'), ("its entry for shops is about",)),
        ("an entry nobody can read", with_file(entry, b"<components>"), ("its entry for shops cannot be read",)),
        # What is read before anything is unpacked.
        ("other metadata in the head", said("header", "metadata", meta.decode().replace("devices=dri", "devices=all")), ("the head of the file: metadata",)),
        ("another ref in the head", said("header", "ref", theirs["refs"][0]), ("the head of the file: ref",)),
        ("another place for the runtime", said("header", "runtime-repo", "https://example.com/x.flatpakrepo"), ("the head of the file: runtime-repo",)),
        ("another collection", said("header", "collection-id", "org.example"), ("the head of the file: collection-id",)),
        ("another small icon in the head", said("header", "icon-64", b"x"), ("the head of the file: icon-64",)),
        ("another icon in the head", said("header", "icon-128", b"x"), ("the head of the file: icon-128",)),
        ("the other app's entry in the head", said("header", "appdata", dict(theirs["header"])["appdata"]), ("the entry in the head of the file",)),
        ("a place for updates", {"header": [*right["header"], ("origin", "https://example.com")]}, "the head of the file has"),
        ("a key for updates", {"header": [*right["header"], ("gpg-keys", b"x")]}, "the head of the file has"),
        ("the ref said twice", {"header": [*right["header"], ("ref", right["refs"][0])]}, ("the head of the file has",)),
        ("no place for the runtime", {"header": [h for h in right["header"] if h[0] != "runtime-repo"]}, ("the head of the file has",)),
        ("words for a number", said("header", "flatpak", "x"), ("the head of the file: flatpak",)),
        ("other metadata for the version", said("commit", "xa.metadata", "x"), ("the head of the version: xa.metadata",)),
        ("another ref for the version", said("commit", "xa.ref", theirs["refs"][0]), ("the head of the version: xa.ref",)),
        ("bound to more", said("commit", "ostree.ref-binding", right["refs"] + theirs["refs"]), ("the head of the version: ostree.ref-binding",)),
        ("something to download on installing", {"commit": [*right["commit"], ("xa.extra-data-sources", [])]}, "the head of the version has"),
        # What it is for and what it may reach.
        ("the other metadata", metadata(theirs["files"]["metadata"]), "the package is for"),
        ("another command", edit_metadata(f"command={program}", "command=sh"), ("the package is for",)),
        ("another runtime", edit_metadata("Platform/x86_64/6.11", "Platform/x86_64/6.9"), ("the package is for",)),
        ("all files", edit_metadata("filesystems=", "filesystems=host;"), ("Context filesystems",)),
        ("all devices", edit_metadata("devices=dri;", "devices=all;"), ("Context devices",)),
        ("X11 always", edit_metadata("sockets=fallback-x11;", "sockets=x11;"), ("Context sockets",)),
        ("X11 under a condition of its own", edit_metadata("sockets=fallback-x11;", "sockets=fallback-x11;x11;if:x11:true;"), ("Context sockets",)),
        ("a feature", edit_metadata("devices=dri;", "devices=dri;\nfeatures=devel;"), ("Context features",)),
        ("a name on the bus", edit_metadata("[System Bus", "org.freedesktop.Flatpak=talk\n[System Bus"), ("org.freedesktop.Flatpak",)),
        ("to own a name", edit_metadata("org.freedesktop.secrets=talk", "org.freedesktop.secrets=own"), ("org.freedesktop.secrets",)),
        ("no keyring", edit_metadata("org.freedesktop.secrets=talk\n", ""), ("org.freedesktop.secrets",)),
        ("no signal before sleep", edit_metadata("org.freedesktop.login1=talk\n", ""), ("org.freedesktop.login1",)),
        ("an environment", metadata(meta + b"\n[Environment]\nLD_PRELOAD=/x\n"), "Environment LD_PRELOAD"),
        ("another extension", metadata(meta + b"\n[Extension org.other]\ndirectory=lib\n"), "Extension org.other"),
        ("a section with nothing in it", metadata(meta + b"\n[Extra Data]\n"), ("its metadata has the sections",)),
        ("debug files somewhere else", edit_metadata("directory=lib/debug", "directory=bin"), (f"[Extension {i}.Debug]",)),
        ("no word about debug files", edit_metadata(f"[Extension {i}.Debug]\ndirectory=lib/debug\nautodelete=true\nno-autodownload=true\n", ""),
         (f"[Extension {i}.Debug]",)),
        ("no word about the build", edit_metadata(f"[Build]\nbuilt-extensions={i}.Debug;\n", ""), ("[Build]",)),
        ("a permission said twice", metadata(meta + b"\n[Context]\nfilesystems=host;\n"), ("cannot be read",)),
        ("no metadata", metadata(b""), "the package is for"),
    ]
    for what, change, says in cases:
        try:
            faults = bundle.wrong(brand, **{**right, **change})
        except Exception as e:  # it has to refuse in words
            faults = [f"stumbled: {e!r}"]
        only, words = isinstance(says, tuple), says[0] if isinstance(says, tuple) else says
        assert any(words in f for f in faults) and (not only or len(faults) == 1), f"{brand}: {what}: {faults}"
    count += len(cases)
print(f"ok: {count} wrong packages refused")
