#!/usr/bin/env bash
# Puts the other app's program into a real bundle and expects scripts/check-bundle.py to refuse it:
#   tests/wrong-bundle.sh krotri|ky <this app's bundle> <the other app's bundle>
# Packed again with its own program it must pass, so that the refusal is about the program. Nothing is installed.
set -euo pipefail
repo="$(cd "$(dirname "$0")/.." && pwd)"
[[ $# == 3 && "$1" =~ ^(krotri|ky)$ ]] || { sed -n 2,4p "$0"; exit 1; }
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
    for args in (["build-export", work / f"{name}-repo", work / "own/tree", branch], ["build-bundle", work / f"{name}-repo", bundle, app_id, branch]):
        subprocess.run(["flatpak", *args], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return subprocess.run([sys.executable, "-B", repo / "scripts/check-bundle.py", brand, bundle], capture_output=True, text=True)


again = pack("again")
if again.returncode:
    sys.exit(f"FAILED: its own program was refused\n{again.stderr}")
code = other.read_bytes()
program.unlink()  # the file may be linked into the repository
program.write_bytes(code)
program.chmod(0o755)
swapped = pack("swapped")
if swapped.returncode == 0 or "the program was built as" not in swapped.stderr:
    sys.exit(f"FAILED: the other app's program got through\n{swapped.stdout}{swapped.stderr}")
print(f"ok: {brand} with the other app's program is refused:\n{swapped.stderr.strip()}")
X
