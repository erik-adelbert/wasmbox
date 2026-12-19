#!/usr/bin/env python3
"""Grants over WasmBox's own state (#134, threat model G3, ADR 0009 decision 4): the CLI refuses a
:rw grant that is, holds or lies in WasmBox's code, the work directory (the kernels), the
kernel's or the initrd's directory, or a pool's directory, and any grant over a pool's directory.
Otherwise a module, interpreted and with no bug, could rewrite the kernel every later run boots,
or the CLI itself.

- Each kind of overlap: equal, holding, inside; through a symlinked parent on the grant's side
  and a symlinked work directory on the state's side; the work directory moved by WASMBOX_WORK
  and by XDG_CACHE_HOME; a state directory that doesn't exist yet.
- Each refusal is a usage error before anything runs, and the state is unchanged.
- Controls: a :rw grant beside the state, and a :ro grant over the work directory, are not
  refused (they reach the run, which fails here on a fake kernel).

No kernel needed: the refusals happen while the CLI parses its arguments.
Usage: tests/security/wasi/test_state.py
"""
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
WASMBOX = os.path.join(ROOT, "unikernel", "host", "wasmbox")

SCRATCH = tempfile.mkdtemp(prefix="wasmbox-sec.")
failures, count = [], 0


def check(name, cond, detail=""):
    global count
    count += 1
    print(("  ok    " if cond else "  FAIL  ") + name + ("" if cond else " %s" % (detail,)))
    if not cond:
        failures.append(name)


def path(*parts):
    p = os.path.join(SCRATCH, *parts)
    os.makedirs(p, exist_ok=True)
    return p


def snapshot(d):
    out = {}
    for base, dirs, files in os.walk(d):
        for f in dirs + files:
            p = os.path.join(base, f)
            st = os.lstat(p)
            out[os.path.relpath(p, d)] = (st.st_mode, st.st_size, st.st_mtime_ns)
    return out


KDIR = path("kernels")
KERNEL = os.path.join(KDIR, "kernel")
MODULE = os.path.join(SCRATCH, "m.wasm")
for f in (KERNEL, MODULE):
    with open(f, "wb") as fh:
        fh.write(b"\0asm\1\0\0\0")
WORK = path("work", "wasmbox", "unikernel")
with open(os.path.join(WORK, "planted-here"), "w") as fh:
    fh.write("state")


def run(grant, env=None, extra=()):
    e = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", WASMBOX_ACCEL="tcg",
             WASMBOX_WORK=WORK)
    e.pop("XDG_CACHE_HOME", None)
    e.update(env or {})
    return subprocess.run([sys.executable, WASMBOX, "run", "--kernel", KERNEL, "--timeout", "1",
                           *extra, "--dir", grant, MODULE], capture_output=True, env=e,
                          timeout=120)


def refused(name, grant, what, **kw):
    before = snapshot(WORK)
    p = run(grant, **kw)
    check(name, p.returncode == 2 and b"overlaps " + what.encode() in p.stderr
          and b"refused" in p.stderr, (p.returncode, p.stderr[-300:]))
    check("... and the state is unchanged", snapshot(WORK) == before)


def allowed(name, grant, **kw):
    p = run(grant, **kw)
    check(name, p.returncode != 2 and b"overlaps" not in p.stderr,
          (p.returncode, p.stderr[-300:]))


try:
    work_root = os.path.join(SCRATCH, "work")
    refused("a :rw grant equal to the work directory is refused", WORK + ":/g:rw",
            "the work directory")
    refused("a :rw grant holding the work directory is refused", work_root + ":/g:rw",
            "the work directory")
    refused("a :rw grant inside the work directory is refused", path(WORK, "out") + ":/g:rw",
            "the work directory")

    link = os.path.join(SCRATCH, "link")
    os.symlink(work_root, link)
    refused("a :rw grant reaching the work directory through a symlinked parent is refused",
            os.path.join(link, "wasmbox") + ":/g:rw", "the work directory")
    wlink = os.path.join(SCRATCH, "worklink")
    os.symlink(WORK, wlink)
    refused("a symlinked WASMBOX_WORK still counts as the work directory",
            work_root + ":/g:rw", "the work directory", env={"WASMBOX_WORK": wlink})

    cache = path("xdg")
    refused("with XDG_CACHE_HOME, a :rw grant over the cache holding the work directory is "
            "refused", cache + ":/g:rw", "the work directory",
            env={"WASMBOX_WORK": "", "XDG_CACHE_HOME": cache})
    future = os.path.join(path("empty"), "not", "yet")
    refused("a :rw grant that could create the work directory is refused",
            os.path.join(SCRATCH, "empty") + ":/g:rw", "the work directory",
            env={"WASMBOX_WORK": future})

    refused("a :rw grant over the kernel's directory is refused", KDIR + ":/g:rw",
            "the kernel's directory")
    rdir = path("initrd")
    with open(os.path.join(rdir, "r.cpio"), "wb") as fh:
        fh.write(b"")
    refused("a :rw grant over the initrd's directory is refused", rdir + ":/g:rw",
            "the initrd's directory", extra=("--rootfs", os.path.join(rdir, "r.cpio")))
    refused("a :rw grant inside WasmBox's code is refused",
            os.path.join(ROOT, "unikernel", "host") + ":/g:rw", "WasmBox's code")

    pool = path("pool")
    sock = os.path.join(pool, "pool.sock")
    refused("a :rw grant over the pool's directory is refused", pool + ":/g:rw",
            "the pool's directory", extra=("--pool", sock))
    refused("a :ro grant over the pool's directory is refused too (other runs' disks)",
            pool + ":/g:ro", "the pool's directory", extra=("--pool", sock))

    allowed("control: a :rw grant beside the state isn't refused", path("other") + ":/g:rw")
    allowed("control: a :ro grant over the work directory isn't refused", WORK + ":/g:ro")
finally:
    shutil.rmtree(SCRATCH, ignore_errors=True)

print("test_state: %d/%d passed" % (count - len(failures), count))
sys.exit(1 if failures else 0)
