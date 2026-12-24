#!/usr/bin/env python3
"""Krotri Vault and KyVault in one home, on one bus and with one keyring. Run by scripts/test-keyring.sh.

    two-apps.py <work folder> <build folder> <build folder> -- <command that runs a program in the SDK>

Each finished program starts with an entry and an offline copy it cannot open, so it deletes both. Its own must
go and the other app's must stay. The kernel reports every file that is opened (inotify), so a look counts too. strace
would see nothing: the programs switch off debugger access."""
import ctypes
import os
import signal
import struct
import subprocess
import sys
import time
from pathlib import Path

from gi.repository import Gio, GLib

if os.environ.get("KY_PRIVATE_BUS") != "1":
    raise SystemExit("only for the private bus of scripts/test-keyring.sh")
split = sys.argv.index("--")
work, builds, inside = Path(sys.argv[1]), sys.argv[2:split], sys.argv[split + 1:]
# Written out on purpose: these are permanent once an app is released.
PROGRAMS = {"com.krotri.vault": "krotri-vault", "com.kysecurity.vault": "kyvault"}
bus = Gio.bus_get_sync(Gio.BusType.SESSION)
home, S = work / "home", "org.freedesktop.Secret."
KINDS = ("config", "data", "cache")


def call(name, path, interface, method, args):
    return bus.call_sync(name, path, interface, method, args, None, 0, 10000, None).unpack()


def secrets(method, args, path="/org/freedesktop/secrets", interface="Service"):
    return call("org.freedesktop.secrets", path, S + interface, method, args)


def account(app):
    return f"session {home / 'data' / app}"  # one entry per data folder


def owner(app):
    try:
        return call("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "GetNameOwner", GLib.Variant("(s)", (app,)))[0]
    except GLib.Error:
        return None


def entry(app):
    found = secrets("SearchItems", GLib.Variant("(a{ss})", ({"server": app, "user": account(app)},)))[0]
    return {p: bytes(s[2]) for p, s in secrets("GetSecrets", GLib.Variant("(aoo)", (found, "/")))[0].items()}


def files(app):
    return {p: (p.read_bytes(), p.stat().st_mtime_ns) for k in KINDS for p in (home / k / app).rglob("*") if p.is_file()}


class Watch:
    """What happens in one app's folders from now on: every open, read, change and deletion."""

    def __init__(self, app):
        libc = ctypes.CDLL(None, use_errno=True)
        self.fd = libc.inotify_init1(os.O_NONBLOCK)
        self.dirs = {}
        for top in [home / k / app for k in KINDS]:
            for path in [top, *(p for p in top.rglob("*") if p.is_dir())]:
                self.dirs[libc.inotify_add_watch(self.fd, bytes(path), 0xFFF)] = path  # IN_ALL_EVENTS
        if self.fd < 0 or -1 in self.dirs:
            raise SystemExit("FAILED: inotify does not work here")

    def seen(self):
        paths, at = set(), 0
        try:
            events = os.read(self.fd, 1 << 20)
        except BlockingIOError:
            events = b""
        os.close(self.fd)
        while at < len(events):
            number, _mask, _cookie, size = struct.unpack_from("iIII", events, at)
            paths.add(str(self.dirs[number] / events[at + 16:at + 16 + size].rstrip(b"\0").decode()))
            at += 16 + size
        return sorted(paths)


SEEDS = (("data", "vault.cache", "x"), ("data", "vault.offline", "x"), ("config", "vault.ini", "[General]\n"), ("cache", "vault/kept", "x"))


def seed(app):
    for kind, name, text in SEEDS:
        path = home / kind / app / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    (home / "data" / app).chmod(0o700)  # the core refuses a folder that others may open
    attributes = {"server": app, "user": account(app), "type": "plaintext", "xdg:schema": "org.qt.keychain"}
    secrets("CreateItem", GLib.Variant("(a{sv}(oayays)b)", ({S + "Item.Attributes": GLib.Variant("a{ss}", attributes)}, ("/", b"", b"{}", "text/plain"), True)),
            "/org/freedesktop/secrets/collection/test", "Collection")


def until(what, true, seconds=30):
    end = time.monotonic() + seconds
    while not true():
        if time.monotonic() > end:
            raise SystemExit(f"FAILED: {what}")
        time.sleep(0.1)


def check(what, true):
    if not true:
        raise SystemExit(f"FAILED: {what}")
    print("ok:", what)


def start(app, *more):
    brand = "krotri" if "krotri" in app else "ky"
    build = next(b for b in builds if f"KY_BRAND:STRING={brand}\n" in Path(b, "CMakeCache.txt").read_text())
    env = [f"XDG_{k.upper()}_HOME={home / k}" for k in KINDS]
    return subprocess.Popen([*inside, *env, *more, f"{build}/app/{PROGRAMS[app]}"], start_new_session=True)


def stop(app, process, how=signal.SIGTERM):
    os.killpg(process.pid, how)
    process.wait(20)
    until(f"{app} ended", lambda: owner(app) is None)


apps = list(PROGRAMS)
for app, other in (apps, apps[::-1]):
    seed(app)
    seed(other)
    before = (files(other), entry(other))
    # An app that ran before also left its lock file, which is never deleted.
    there = set(before[0]) - {home / "data" / other / "vault.lock"}
    check(f"{other} has files to lose", there == {home / kind / other / name for kind, name, _ in SEEDS})
    check(f"{other} has an entry to lose", list(before[1].values()) == [b"{}"])
    asked = len((work / "asked").read_text())
    own, foreign = Watch(app), Watch(other)
    process = start(app)
    until(f"{app} deletes the copy it cannot open", lambda: not (home / "data" / app / "vault.cache").exists())
    until(f"{app} is on the bus under its own ID", lambda: owner(app))
    time.sleep(2)
    own, foreign = own.seen(), foreign.seen()
    lines = {x.split()[1] for x in (work / "asked").read_text()[asked:].splitlines()}
    check(f"{app} asks the keyring only for its own entry", lines == {app})
    check(f"{app} opened its own settings and copy", {str(home / "config" / app / "vault.ini"), str(home / "data" / app / "vault.cache")} <= set(own))
    print(*foreign, sep="\n", end="\n" if foreign else "")
    check(f"{app} opened nothing of {other}", not foreign)
    check(f"{app} deleted its own entry", entry(app) == {})
    check(f"{app} left files and entry of {other} alone", (files(other), entry(other)) == before)
    check(f"{app} does not take the name of {other}", owner(other) is None)
    stop(app, process)
running = {app: start(app) for app in apps}
for app in apps:
    until(f"{app} is on the bus", lambda: owner(app))
owners = {app: owner(app) for app in apps}
check("both run at the same time", len(set(owners.values())) == 2)
for app in apps:
    check(f"a second start of {app} hands over and ends", start(app).wait(30) == 0)
    check("both first ones still run", {a: owner(a) for a in apps} == owners and all(p.poll() is None for p in running.values()))
for app in apps:
    # Without a common bus nobody can say that the app is open already. The lock on the folder still does.
    seed(app)
    before, own = (files(app), entry(app)), Watch(app)
    second = start(app, "DBUS_SESSION_BUS_ADDRESS=unix:path=/nonexistent")
    try:
        second.wait(6)
        check(f"a second {app} without a bus shows why it does not go on", False)
    except subprocess.TimeoutExpired:
        pass
    looked = {Path(p).name for p in own.seen()} - {app, "vault.ini"}
    check(f"a second {app} without a bus tried the lock and opened no copy: {sorted(looked)}", looked == {"vault.lock"})
    check(f"it changed neither files nor entry of {app}", (files(app), entry(app)) == before)
    os.killpg(second.pid, signal.SIGTERM)
    second.wait(20)
    check(f"the first {app} still runs", owner(app) == owners[app])
    # Killed, the first one cannot let go of anything. The kernel does.
    stop(app, running[app], signal.SIGKILL)
    running[app] = start(app)
    until(f"{app} starts again after it was killed", lambda: owner(app))
    until(f"{app} has the folder again", lambda: not (home / "data" / app / "vault.cache").exists())
    owners[app] = owner(app)
stop(apps[0], running[apps[0]])
check(f"{apps[1]} runs on without {apps[0]}", owner(apps[1]) == owners[apps[1]] and running[apps[1]].poll() is None)
stop(apps[1], running[apps[1]])
for kind in ("config", "data"):
    check(f"nothing else in the {kind} folder", sorted(p.name for p in (home / kind).iterdir()) == sorted(apps))
print("cache folder:", sorted(p.name for p in (home / "cache").iterdir()))
