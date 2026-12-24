#!/usr/bin/env python3
"""packaging/flatpak/build.sh leaves a bundle at the output path only after the check passed, whatever goes wrong.

    build_script_test.py <work folder>

The real script runs in a folder of its own, with small stand-ins for flatpak-builder, flatpak and our own scripts. Each
one can fail, or wait until the whole group gets a signal, which is what Ctrl-C in a terminal does."""
import os
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

work = Path(sys.argv[1]).resolve()
script = Path(__file__).resolve().parents[1] / "packaging/flatpak/build.sh"
# $1 is the step. AFTER is a command that runs when the check has passed and before the script goes on. The bundle step leaves half a file behind, and the check sees whether the final name is still free.
STEP = """
if [[ "$1" == bundle ]]; then for file in "$@"; do [[ "$file" == /*.flatpak* ]] && echo "${CONTENT:-new}" >"$file"; done; fi
if [[ "$1" == check ]]; then [[ -f "${@: -1}" && ! -e "$OUT" ]] || { echo "the unchecked file has the final name"; touch "$SEEN.bad"; }; fi
touch "$SEEN.$1"
if [[ "$1" == check && -n "${AFTER:-}" ]]; then after="$AFTER"; unset AFTER; eval "$after"; fi
if [[ "$FAIL" == "$1" ]]; then exit 3; fi
if [[ "$WAIT" == "$1" ]]; then
  if [[ "$SWALLOW" == 1 ]]; then trap 'exit 0' INT; fi
  : >"$SEEN.waits" # no program: bash goes on after a Ctrl-C when the one it waits for ends well just then
  if [[ "$SWALLOW" == 1 ]]; then while :; do sleep 0.1; done; fi
  sleep 30
fi
"""


def tree(name):
    top = work / name
    for folder in ("packaging/flatpak", "scripts", "bin", "out"):
        (top / folder).mkdir(parents=True)
    shutil.copy(script, top / "packaging/flatpak/build.sh")
    (top / "bin/step").write_text("#!/usr/bin/env bash" + STEP)
    (top / "bin/flatpak-builder").write_text('#!/usr/bin/env bash\nexec step builder "$@"\n')
    (top / "bin/flatpak").write_text('#!/usr/bin/env bash\n[[ "$1" == build-bundle ]] || exit 4\nexec step bundle "$@"\n')
    for tool in (top / "bin").iterdir():
        tool.chmod(0o755)
    for file, step in (("manifest.py", "manifest"), ("cargo-sources.py", "sources"), ("check-bundle.py", "check")):
        says = 'print("app-id: com.example.app", flush=True)\n' if step == "manifest" else ""
        (top / "scripts" / file).write_text(f"import os, sys\n{says}os.execvp('step', ['step', '{step}', *sys.argv[1:]])\n")
    return top


def run(name, fail="", wait="", how=None, swallow=False, without="", brand="krotri"):
    top = tree(name)
    out = top / "out/app.flatpak"
    out.write_text("old\n")
    (top / "out/other.flatpak").write_text("other\n")
    if without:
        (top / without).unlink()
    env = {**os.environ, "PATH": f"{top / 'bin'}:{os.environ['PATH']}", "KY_BRAND": brand, "OUT": str(out), "SEEN": str(top / "seen"),
           "FAIL": fail, "WAIT": wait, "SWALLOW": str(int(swallow))}
    process = subprocess.Popen(["bash", top / "packaging/flatpak/build.sh", out], env=env, start_new_session=True, stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_DFL))
    if wait:
        end = time.monotonic() + 20
        while not (top / "seen.waits").exists():
            assert process.poll() is None and time.monotonic() < end, f"{name}: never came to the step {wait}"
            time.sleep(0.02)
        os.killpg(process.pid, how)
    said = process.communicate(timeout=25)[0].decode()
    left = {str(p.relative_to(top)) for p in [*(top / "out").iterdir(), *(top / "packaging/flatpak").iterdir()]}
    reached = {p.name.removeprefix("seen.") for p in top.glob("seen.*")}
    assert "bad" not in reached, f"{name}: {said}"
    return process.returncode, out.read_text() if out.exists() else None, left, reached, said


shutil.rmtree(work, ignore_errors=True)
work.mkdir(parents=True)
clean = {"out/other.flatpak", "packaging/flatpak/build.sh"}
steps = ["manifest", "sources", "builder", "bundle", "check"]
code, content, left, reached, said = run("good")
assert (code, content, left, reached) == (0, "new\n", clean | {"out/app.flatpak"}, set(steps)), (code, content, left, reached, said)
cases = [(f"{step}-fails", step, {"fail": step}) for step in steps]
cases += [(f"{step}-ctrl-c", step, {"wait": step, "how": signal.SIGINT}) for step in steps]
cases += [(f"{step}-ctrl-c-taken", step, {"wait": step, "how": signal.SIGINT, "swallow": True}) for step in ("builder", "bundle", "check")]
cases += [(f"{step}-ended", step, {"wait": step, "how": how}) for step, how in (("bundle", signal.SIGTERM), ("check", signal.SIGHUP))]
cases += [("check-cannot-start", "bundle", {"without": "scripts/check-bundle.py"}), ("no-flatpak-builder", "sources", {"without": "bin/flatpak-builder"}),
          ("no-such-brand", None, {"brand": "x"})]
for name, last, how in cases:
    code, content, left, reached, said = run(name, **how)
    if name == "no-flatpak-builder":  # one that is installed would do: only the result counts
        reached = set(steps[:2])
    assert code != 0 and content is None and left == clean, f"{name}: {code}, {content!r}, {left}\n{said}"
    assert reached - {"waits"} == set(steps[:steps.index(last) + 1] if last else []), f"{name}: it went as far as {reached}\n{said}"


def second(name, checkout, output, brand="ky"):
    """Build A stops between its check and its renaming. Then B runs from start to end, and after that A goes on."""
    a, b = tree(f"{name}-a"), None
    b = a if checkout == "same" else tree(f"{name}-b")
    out = a / "out/app.flatpak"
    other = {"same": out, "neighbour": a / "out/b.flatpak", "through a link": a / "way/app.flatpak",
             "elsewhere": a / "elsewhere/app.flatpak"}[output]
    (a / "way").symlink_to("out")
    out.write_text("old\n")
    env = {**os.environ, "PATH": f"{a / 'bin'}:{os.environ['PATH']}", "KY_BRAND": "krotri", "OUT": str(out), "SEEN": str(a / "seen"), "FAIL": "",
           "WAIT": "", "CONTENT": "A", "AFTER": f"KY_BRAND={brand} CONTENT=B SEEN='{b}/seenb' bash '{b}/packaging/flatpak/build.sh' '{other}' >'{a}/b.txt' 2>&1; "
           f"echo $? >'{a}/b.code'; ls -A '{a}/out' '{a}/packaging/flatpak' >'{a}/b.left'"}
    ran = subprocess.run(["bash", a / "packaging/flatpak/build.sh", out], env=env, capture_output=True, text=True, timeout=25)
    said, code, left = ((a / f).read_text() for f in ("b.txt", "b.code", "b.left"))
    assert ran.returncode == 0 and out.read_text() == "A\n", f"{name}: {ran} {out.read_text() if out.exists() else None!r}\n{said}"
    assert code == "1\n" and "Another build is using" in said and not list(b.glob("seenb.*")), f"{name}: B went on: {code} {said}"
    assert ".krotri.yaml" in left and ".app.flatpak.unchecked-" in left and "app.flatpak\n" not in left.replace(".app.flatpak", ""), left
    assert {p.name for p in (a / "out").iterdir()} == {"app.flatpak"}, f"{name}: {list((a / 'out').iterdir())}"


pairs = [("same", "same"), ("same", "elsewhere"), ("same", "neighbour"), ("same", "through a link"), ("another", "same"), ("another", "through a link")]
for n, (checkout, output) in enumerate(pairs):
    second(f"two-{n}", checkout, output)

# What is not an ordinary file at the name stays, with all that it leads to.
for name in ("link", "link-to-nothing", "link-to-folder", "folder", "pipe"):
    top = tree(name)
    out, target = top / "out/app.flatpak", top / "target"
    if name in ("link", "link-to-nothing"):
        out.symlink_to(target)
        if name == "link":
            target.write_text("theirs\n")
    elif name == "link-to-folder":
        target.mkdir()
        out.symlink_to(target)
    elif name == "folder":
        out.mkdir()
    else:
        os.mkfifo(out)
    before = (os.lstat(out), target.exists())
    env = {**os.environ, "PATH": f"{top / 'bin'}:{os.environ['PATH']}", "KY_BRAND": "ky", "OUT": str(out), "SEEN": str(top / "seen"), "FAIL": "", "WAIT": ""}
    ran = subprocess.run(["bash", top / "packaging/flatpak/build.sh", out], env=env, capture_output=True, text=True, timeout=25)
    assert ran.returncode == 1 and "is not an ordinary file" in ran.stderr and not list(top.glob("seen.*")), f"{name}: {ran}"
    assert (os.lstat(out), target.exists()) == before and (name != "link" or target.read_text() == "theirs\n"), name

# A build deletes no folder that it did not make, whatever its name.
top = tree("folders-of-others")
kept = top / "out/.app.flatpak.unchecked-backup"
kept.mkdir()
(kept / "notes").write_text("theirs\n")
env = {**os.environ, "PATH": f"{top / 'bin'}:{os.environ['PATH']}", "KY_BRAND": "ky", "OUT": str(top / "out/app.flatpak"), "SEEN": str(top / "seen"), "FAIL": "", "WAIT": ""}
subprocess.run(["bash", top / "packaging/flatpak/build.sh", top / "out/app.flatpak"], env=env, check=True, capture_output=True)
assert {p.name for p in (top / "out").iterdir()} == {"app.flatpak", kept.name} and (kept / "notes").read_text() == "theirs\n"
shutil.rmtree(work)
print(f"ok: nothing is left after {len(cases)} kinds of failure, {len(pairs)} second builds and 5 odd files change nothing")
