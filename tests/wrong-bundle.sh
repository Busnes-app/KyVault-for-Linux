#!/usr/bin/env bash
# Puts the other app's program, a second launcher and a longer launcher into a real bundle, one at a time, and expects
# scripts/check-bundle.py to refuse each:
#   tests/wrong-bundle.sh krotri|ky <this app's bundle> <the other app's bundle>
# Packed again with its own program it must pass, so that each refusal is about the change. Nothing is installed.
set -euo pipefail
repo="$(cd "$(dirname "$0")/.." && pwd)"
[[ $# == 3 && "$1" =~ ^(krotri|ky)$ ]] || { sed -n 2,5p "$0"; exit 1; }
mkdir -p "$repo/build-flatpak"
work="$(mktemp -d -p "$repo/build-flatpak" wrong-XXXXXX)"
trap 'rm -rf "$work"' EXIT
python3 -B - "$repo" "$work" "$@" <<'X'
import importlib.util
import subprocess
import sys
from pathlib import Path

repo, work, brand, own, theirs = Path(sys.argv[1]), Path(sys.argv[2]), *sys.argv[3:]
spec = importlib.util.spec_from_file_location("check_bundle", repo / "scripts/check-bundle.py")
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)
found = {}
for name, bundle in (("own", own), ("theirs", theirs)):
    (work / name).mkdir()
    found[name] = check.unpack(Path(bundle).resolve(), work / name)["refs"][0]
app_id, branch = found["own"].split("/")[1], found["own"].split("/")[3]
program, other = (next((work / n / "tree/files/bin").iterdir()) for n in ("own", "theirs"))


def pack(name):
    bundle = work / f"{name}.flatpak"
    for args in (["build-export", work / f"{name}-repo", work / "own/tree", branch], ["build-bundle", f"--runtime-repo={check.RUNTIME_REPO}", work / f"{name}-repo", bundle, app_id, branch]):
        subprocess.run(["flatpak", *args], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return subprocess.run([sys.executable, "-B", repo / "scripts/check-bundle.py", brand, bundle], capture_output=True, text=True)


again = pack("again")
if again.returncode:
    sys.exit(f"FAILED: its own program was refused\n{again.stderr}")


def refused(name, says):
    result = pack(name)
    if result.returncode == 0 or says not in result.stderr:
        sys.exit(f"FAILED: {name} got through\n{result.stdout}{result.stderr}")
    print(f"ok: {brand}, {name}, is refused:\n{result.stderr.strip()}")


def put(path, content, mode=0o644):
    path.unlink(missing_ok=True)  # the file may be linked into the repository
    path.write_bytes(content)
    path.chmod(mode)


for name, content in (("half-a-file", Path(own).read_bytes()[:100000]), ("no-bundle", b"words")):
    broken = work / f"{name}.flatpak"
    broken.write_bytes(content)
    result = subprocess.run([sys.executable, "-B", repo / "scripts/check-bundle.py", brand, broken], capture_output=True, text=True)
    if result.returncode != 1 or "could not be checked" not in result.stderr or "Traceback" in result.stderr:
        sys.exit(f"FAILED: {name}\n{result.stdout}{result.stderr}")
    print(f"ok: {brand}, {name}, is refused")
launcher = work / f"own/tree/export/share/applications/{app_id}.desktop"
right, second = launcher.read_bytes(), launcher.with_name(f"{app_id}.extra.desktop")
put(second, right)
refused("a-second-launcher", "files that do not belong in it")
second.unlink()
put(launcher, right + b"\n[Desktop Action x]\nName=x\nExec=sh\n")
refused("a-longer-launcher", "its launcher")
put(launcher, right)
put(program, other.read_bytes(), 0o755)
refused("the-other-program", "the program was built as")
X
