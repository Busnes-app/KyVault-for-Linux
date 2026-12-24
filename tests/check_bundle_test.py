#!/usr/bin/env python3
"""scripts/check-bundle.py lets the right package through and no other.

    check_bundle_test.py <the built program> krotri|ky [loopback-test]

tests/wrong-bundle.sh does it with real packages."""
import importlib.util
import json
import sys
from pathlib import Path

spec = importlib.util.spec_from_file_location("check_bundle", Path(__file__).resolve().parents[1] / "scripts/check-bundle.py")
bundle = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bundle)
# Written out on purpose: these are permanent once an app is released.
APPS = {"krotri": ("com.krotri.vault", "krotri.com", "krotri-vault", "Krotri Vault"),
        "ky": ("com.kysecurity.vault", "kysecurity.com", "kyvault", "KyVault")}


def package(brand):
    """A right one, around a program that holds what a built one does."""
    i, domain, program, name = APPS[brand]
    said = {"id": i, "domain": domain, "name": "vault", "program": program, "product": name, "keyring": i, "folder": i}
    identity = json.dumps(said, separators=(",", ":"))
    return {"refs": [f"app/{i}/x86_64/stable"], "files": {
        f"export/share/applications/{i}.desktop": f"[Desktop Entry]\nName={name}\nExec={program}\nIcon={i}\n".encode(),
        f"export/share/dbus-1/services/{i}.service": f"[D-BUS Service]\nName={i}\nExec={program}\n".encode(),
        f"export/share/metainfo/{i}.metainfo.xml": f"<component>\n  <id>{i}</id>\n  <name>{name}</name>\n</component>\n".encode(),
        f"files/bin/{program}": f"\0KY-APP-IDENTITY{identity}\0KY-CORE-BUILD{{{brand}}}\0".encode() + i.encode("utf-16-le"),
        "files/lib/libqt6keychain.so.1": b"\x7fELF",
        "metadata": f"[Application]\nname={i}\nruntime=org.kde.Platform/x86_64/6.11\nsdk=org.kde.Sdk/x86_64/6.11\ncommand={program}\n\n"
                    "[Context]\nshared=ipc;network;\nsockets=fallback-x11;wayland;\ndevices=dri;\nfilesystems=xdg-config/kdeglobals:ro;\n\n"
                    "[Session Bus Policy]\ncom.canonical.AppMenu.Registrar=talk\norg.kde.kconfig.notify=talk\norg.kde.KGlobalSettings=talk\n"
                    "org.freedesktop.ScreenSaver=talk\norg.freedesktop.secrets=talk\n\n[System Bus Policy]\norg.freedesktop.login1=talk\n\n"
                    f"[Extension {i}.Debug]\ndirectory=lib/debug\nautodelete=true\nno-autodownload=true\n\n[Build]\nbuilt-extensions={i}.Debug;\n".encode(),
    }}


built, brand_built, test_build = Path(sys.argv[1]).read_bytes(), sys.argv[2], "loopback-test" in sys.argv[3:]
for brand, other in (("krotri", "ky"), ("ky", "krotri")):
    right, theirs = package(brand), package(other)
    (i, domain, program, name), (oi, odomain, oprogram, oname) = APPS[brand], APPS[other]
    path = f"files/bin/{program}"
    if brand == brand_built:
        right["files"][path] = built
        if test_build:  # one that accepts http:// to this computer must never get into a package
            faults = bundle.wrong(brand, **right)
            assert len(faults) == 1 and "loopback-test" in faults[0], faults
            right["files"][path] = built.replace(b"KY-CORE-BUILD{ky,loopback-test}", b"KY-CORE-BUILD{ky}")
    assert bundle.wrong(brand, **right) == [], bundle.wrong(brand, **right)
    code, theirs_code, meta = right["files"][path], theirs["files"][f"files/bin/{oprogram}"], right["files"]["metadata"]
    launcher, bus = f"export/share/applications/{i}.desktop", f"export/share/dbus-1/services/{i}.service"

    def with_file(p, content):
        return {"files": {**right["files"], p: content}}

    def edit(p, old, new):
        old, new = old.encode(), new.encode()
        assert old in right["files"][p], old
        return with_file(p, right["files"][p].replace(old, new))

    # What is wrong, how, and the words that have to say so: a refusal for another reason proves nothing.
    for what, change, says in [
        ("the other app's program", with_file(path, theirs_code), "the program was built as"),
        ("both programs in one", with_file(path, code + theirs_code), "the program was built as"),
        ("the other core", edit(path, f"KY-CORE-BUILD{{{brand}}}", f"KY-CORE-BUILD{{{other}}}"), "its core was built as"),
        ("a core for tests", edit(path, f"KY-CORE-BUILD{{{brand}}}", f"KY-CORE-BUILD{{{brand},loopback-test}}"), "its core was built as"),
        ("the other keyring entry", edit(path, f'"keyring":"{i}"', f'"keyring":"{oi}"'), "the program was built as"),
        ("the other folders", edit(path, f'"folder":"{i}"', f'"folder":"{oi}"'), "the program was built as"),
        ("the other product name", edit(path, f'"product":"{name}"', f'"product":"{oname}"'), "the program was built as"),
        ("a program that names the other app", with_file(path, code + oi.encode("utf-16-le")), f"names {oi}"),
        ("the same in plain letters", with_file(path, code + oi.encode()), f"names {oi}"),
        ("a library that names it", with_file("files/lib/libother.so", oi.encode()), f"names {oi}"),
        ("a folder of it", with_file(f"files/share/{oi}/x", b""), f"names {oi}"),
        ("a program that says nothing", with_file(path, b"\x7fELF"), "the program was built as"),
        ("a program that says one ID and uses none", with_file(path, code.replace(i.encode("utf-16-le"), b"")), "uses its own ID"),
        ("another program next to it", with_file("files/bin/helper", b""), "its programs"),
        ("no program", {"files": {p: b for p, b in right["files"].items() if p != path}}, "its programs"),
        ("the other ID", {"refs": theirs["refs"]}, "it installs"),
        ("two apps", {"refs": right["refs"] + theirs["refs"]}, "it installs"),
        ("another branch", {"refs": [f"app/{i}/x86_64/master"]}, "it installs"),
        ("the other name", edit(launcher, f"Name={name}\n", f"Name={oname}\n"), "its launcher"),
        ("a launcher for something else", edit(launcher, f"Exec={program}\n", "Exec=sh\n"), "its launcher"),
        ("a bus service for something else", edit(bus, f"Exec={program}\n", "Exec=sh\n"), "its D-Bus service"),
        ("the other name in the shop", edit(f"export/share/metainfo/{i}.metainfo.xml", f"<name>{name}<", f"<name>{oname}<"), "its store entry"),
        ("the other app's files", {"files": {**theirs["files"], **right["files"]}}, "files of another app"),
        ("the other metadata", with_file("metadata", theirs["files"]["metadata"]), "the package is for"),
        ("another command", edit("metadata", f"command={program}", "command=sh"), "the package is for"),
        ("another runtime", edit("metadata", "Platform/x86_64/6.11", "Platform/x86_64/6.9"), "the package is for"),
        ("all files", edit("metadata", "filesystems=", "filesystems=host;"), "Context filesystems"),
        ("all devices", edit("metadata", "devices=dri;", "devices=all;"), "Context devices"),
        ("a feature", edit("metadata", "devices=dri;", "devices=dri;\nfeatures=devel;"), "Context features"),
        ("a name on the bus", edit("metadata", "[System Bus", "org.freedesktop.Flatpak=talk\n[System Bus"), "org.freedesktop.Flatpak"),
        ("to own a name", edit("metadata", "org.freedesktop.secrets=talk", "org.freedesktop.secrets=own"), "org.freedesktop.secrets"),
        ("no keyring", edit("metadata", "org.freedesktop.secrets=talk\n", ""), "org.freedesktop.secrets"),
        ("no signal before sleep", edit("metadata", "org.freedesktop.login1=talk\n", ""), "org.freedesktop.login1"),
        ("an environment", with_file("metadata", meta + b"\n[Environment]\nLD_PRELOAD=/x\n"), "Environment LD_PRELOAD"),
        ("another extension", with_file("metadata", meta + b"\n[Extension org.other]\ndirectory=lib\n"), "Extension org.other"),
        ("debug files somewhere else", edit("metadata", "directory=lib/debug", "directory=bin"), f"[Extension {i}.Debug]"),
        ("a permission said twice", with_file("metadata", meta + b"\n[Context]\nfilesystems=host;\n"), "cannot be read"),
        ("no metadata", with_file("metadata", b""), "the package is for"),
    ]:
        faults = bundle.wrong(brand, **{**right, **change})
        assert any(says in f for f in faults), f"{brand}: {what}: {faults}"
print("ok")
