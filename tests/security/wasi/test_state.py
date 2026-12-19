#!/usr/bin/env python3
"""Grants over WasmBox's own state (#134, threat model G3, ADR 0009 decision 4): the CLI refuses a
:rw grant that is, holds or lies in WasmBox's code, the work directory (the kernels), the
kernel's or the initrd's directory, or a pool's directory, and any grant over a pool's directory.
Otherwise a module, interpreted and with no bug, could rewrite the kernel every later run boots,
or the CLI itself.

- Each kind of overlap: equal, holding, inside; through a symlinked parent on the grant's side,
  and on the state's side a symlinked work directory, kernel or pool socket; the work directory
  moved by WASMBOX_WORK (the default one stays protected) and by XDG_CACHE_HOME; a state
  directory that doesn't exist yet; the CLI's bytecode cache moved by PYTHONPYCACHEPREFIX.
- Each refusal is a usage error before anything runs, so nothing is copied back.
- Controls, not refused: a :rw grant beside the state, a :ro grant over the work directory, a
  :rw grant inside the kernel's directory (it can't reach the kernel file). They end at the
  missing kernel, before any QEMU.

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


KDIR = path("kernels")
KERNEL = os.path.join(KDIR, "kernel")
MODULE = os.path.join(SCRATCH, "m.wasm")
for f in (KERNEL, MODULE):
    with open(f, "wb") as fh:
        fh.write(b"\0asm\1\0\0\0")
WORK = path("work", "wasmbox", "unikernel")
with open(os.path.join(WORK, "planted-here"), "w") as fh:
    fh.write("state")


def run(grant, env=None, extra=(), kernel=KERNEL):
    e = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", WASMBOX_ACCEL="tcg",
             WASMBOX_WORK=WORK)
    for k in ("XDG_CACHE_HOME", "PYTHONPYCACHEPREFIX"):
        e.pop(k, None)
    e.update(env or {})
    return subprocess.run([sys.executable, WASMBOX, "run", "--kernel", kernel, "--timeout", "1",
                           *extra, "--dir", grant, MODULE], capture_output=True, env=e,
                          timeout=120)


def refused(name, grant, what, **kw):
    p = run(grant, **kw)
    check(name, p.returncode == 2 and b"overlaps " + what.encode() in p.stderr
          and b"refused" in p.stderr, (p.returncode, p.stderr[-300:]))


def allowed(name, grant, **kw):
    # The kernel is missing: past the grants, the run ends as a host error, before any QEMU.
    p = run(grant, kernel=os.path.join(KDIR, "missing"), **kw)
    check(name, p.returncode != 2 and b"overlaps" not in p.stderr and b"missing" in p.stderr,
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
    real = path("realk")
    with open(os.path.join(real, "kernel"), "wb") as fh:
        fh.write(b"")
    klink = os.path.join(path("klink"), "kernel")
    os.symlink(os.path.join(real, "kernel"), klink)
    refused("a :rw grant over a symlinked kernel's real directory is refused", real + ":/g:rw",
            "the kernel's directory", extra=("--kernel", klink))
    other_cache = path("defaultcache")
    refused("with WASMBOX_WORK set, the default work directory is still protected",
            other_cache + ":/g:rw", "the default work directory",
            env={"XDG_CACHE_HOME": other_cache})
    pyc = path("pyc")
    refused("a :rw grant over the CLI's bytecode cache (PYTHONPYCACHEPREFIX) is refused",
            pyc + ":/g:rw", "the CLI's bytecode cache", env={"PYTHONPYCACHEPREFIX": pyc})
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
    refused("a :ro grant holding the pool's directory is refused", SCRATCH + ":/g:ro",
            "the pool's directory", extra=("--pool", sock))
    plink = os.path.join(path("plink"), "pool.sock")
    os.symlink(sock, plink)
    refused("a grant over the pool's real directory, its socket given by a symlink, is refused",
            pool + ":/g:ro", "the pool's directory", extra=("--pool", plink))

    allowed("control: a :rw grant beside the state isn't refused", path("other") + ":/g:rw")
    allowed("control: a :ro grant over the work directory isn't refused", WORK + ":/g:ro")
    allowed("control: a :rw grant inside the kernel's directory isn't refused (it can't reach "
            "the kernel)", path("kernels", "sub") + ":/g:rw")
finally:
    shutil.rmtree(SCRATCH, ignore_errors=True)

print("test_state: %d/%d passed" % (count - len(failures), count))
sys.exit(1 if failures else 0)
