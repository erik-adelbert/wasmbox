#!/usr/bin/env python3
"""Blessed runtimes run AOT by default (#151, ADR 0009 decisions 1, 4, 10 and 11).

Through `wasmbox run`, as a user runs it, with QuickJS (unikernel/blessed.json) and a work
directory of the test's own ($WASMBOX_WORK: the kernels and the blessed .aot copied in, so the
test can damage them), each run with an AOT cache of its own:
- QuickJS, byte for byte the blessed wasm, runs its pinned .aot on the aot kernel, cold, and
  reports mode aot-blessed, the runtime and the .aot's sha256; nothing is compiled (the AOT
  cache stays empty). Its output, its arguments included, is what it prints interpreted.
- The same wasm with one byte flipped (in a custom section: valid, the same size) runs interpreted
  on the product kernel; with --kernel, the kernel named runs it, interpreted.
- --interp and --fuel run it interpreted (product, fuel kernel); --aot takes the blessed .aot,
  still compiling nothing. A wasm that isn't blessed never boots the aot kernel without --aot.
- A pool running beside it serves the other runs, never a blessed one: it runs cold, saying so
  (where the host has qemu-system-aarch64, as a pool needs: the Pi's job in CI).
- The blessed .aot is checked before every boot, by the bytes read: one flipped byte with its
  size and times restored, a truncated copy, a symlink to the good one, a directory or a FIFO
  in its place each refuse the run (host error, no boot), never a fallback. Only when nothing
  is there is the run interpreted, saying why (a dangling symlink is refused); with --aot, it is
  compiled like any module, to the same pinned bytes.
- :rw grants over the blessed .aot files (their directory, one below it, or a symlink to it) or
  over the code tree holding the list are refused before anything runs; a read-only one isn't.
- An --aot run of a module that prints its argv gets it intact (the version 3 header bug, #166).
"""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
sys.path.insert(0, os.path.dirname(HERE))  # tests/security, for wbmon
import wbmon  # noqa: E402
K = wbmon.kernel  # the kernel a result names, for the monitor that ran it
sys.path.insert(0, os.path.join(ROOT, "unikernel", "host"))
sys.dont_write_bytecode = True
import wbblessed  # noqa: E402
import wbcli  # noqa: E402
import wbio  # noqa: E402
import wbpool  # noqa: E402

WORK = wbcli.work_dir()
OUT = os.path.join(WORK, "out")
WASMBOX = os.path.join(ROOT, "unikernel", "host", "wasmbox")
KERNELS = ("product", "fuel", "aot")
SCRIPT = "console.log(6*7, JSON.stringify(scriptArgs))"
ARGS = ["-e", SCRIPT, "a b", "", "c"]

failures, count = [], 0


def check(name, cond, detail=""):
    global count
    count += 1
    print(("  ok    " if cond else "  FAIL  ") + name + ("" if cond else " %s" % (detail,)))
    if not cond:
        failures.append(name)


def wasmbox(work, cache, *args, env=None):
    """(exit code, JSON result or None, stdout, stderr) of a `wasmbox run`."""
    e = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", WASMBOX_AOT_CACHE=cache, **(env or {}))
    if work:
        e["WASMBOX_WORK"] = work
    with tempfile.NamedTemporaryFile(suffix=".json") as j:
        p = subprocess.run([sys.executable, WASMBOX, "run", "--json", j.name] + list(args),
                           capture_output=True, env=e, timeout=1200)
        try:
            with open(j.name) as f:
                result = wbmon.note(json.load(f), pinned="--monitor" in args)
        except (OSError, ValueError):
            result = None
    return p.returncode, result or {}, p.stdout, p.stderr


def sha(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def main():
    blessed = wbblessed.load()
    qjs = [r for r in blessed["runtimes"] if r["name"] == "quickjs"][0]
    good = wbblessed.aot_file(WORK, qjs)
    for f, how in ((good, "unikernel/build-blessed.sh"),
                   (os.path.join(OUT, "hello.wasm"), "unikernel/build.sh"),
                   (os.path.join(OUT, "tests", "tests.cpio"), "unikernel/build.sh tests")) + \
            tuple((os.path.join(OUT, k, "wasmbox_qemu-arm64"), "unikernel/build.sh " + k)
                  for k in KERNELS):
        if not os.path.isfile(f):
            print("test_blessed_run: missing %s (%s)" % (f, how))
            return 1
    if sha(good) != qjs["aot_sha256"]:
        print("test_blessed_run: %s is not the pinned .aot" % good)
        return 1
    modules = os.path.join(OUT, "bench", "modules")
    wbblessed.fetch(qjs, modules)  # the pinned download, reused if there
    scratch = tempfile.mkdtemp(prefix="wasmbox-blessed-run-test.")
    os.chmod(scratch, 0o700)
    try:
        return run(scratch, qjs, os.path.join(modules, os.path.basename(qjs["url"])))
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


def run(scratch, qjs, wasm):
    n = [0]

    def work_dir(aot=True):
        """A work directory of the test's: the kernels, hello.wasm, the blessed .aot."""
        n[0] += 1
        w = os.path.join(scratch, "work%d" % n[0])
        for k in KERNELS:
            os.makedirs(os.path.join(w, "out", k))
            shutil.copy(os.path.join(OUT, k, "wasmbox_qemu-arm64"), os.path.join(w, "out", k))
        shutil.copy(os.path.join(OUT, "hello.wasm"), os.path.join(w, "out"))
        if os.path.isdir(os.path.join(OUT, "shim")):  # QEMU's allowlist library (ADR 0010)
            shutil.copytree(os.path.join(OUT, "shim"), os.path.join(w, "out", "shim"))
        if wbmon.ASKED != "qemu":  # Firecracker and its kernels, where the build made them
            for d in ("firecracker",) + tuple(wbmon.FC_VARIANT.values()):
                if os.path.isdir(os.path.join(OUT, d)):
                    shutil.copytree(os.path.join(OUT, d), os.path.join(w, "out", d))
        os.makedirs(os.path.join(w, "out", "blessed"))
        if aot:
            shutil.copy(wbblessed.aot_file(WORK, qjs), wbblessed.aot_file(w, qjs))
        return w

    def cache():
        n[0] += 1
        return os.path.join(scratch, "cache%d" % n[0])  # missing: created on a compile

    def empty(c):
        return not os.path.isdir(c) or not os.listdir(c)

    w = work_dir()

    # The modes. What QuickJS prints interpreted is what every mode must print.
    rc, r, expect, err = wasmbox(w, cache(), "--interp", wasm, *ARGS)
    check("--interp: interpreted on the product kernel, printing 42 and its arguments",
          rc == 0 and r.get("mode") == "interp" and r.get("kernel") == K(r, "product") and
          expect.startswith(b"42 ") and b"a b" in expect and "blessed" not in r,
          (rc, r, expect, err[-300:]))
    c = cache()
    rc, r, out, err = wasmbox(w, c, wasm, *ARGS)
    check("blessed QuickJS: mode aot-blessed on the aot kernel, cold, its output as interpreted",
          rc == 0 and r.get("mode") == "aot-blessed" and r.get("kernel") == K(r, "aot") and
          r.get("path") == "cold" and out == expect, (rc, r, out, err[-300:]))
    check("  it reports the runtime, the wasm's and the pinned .aot's sha256",
          r.get("blessed") == "quickjs" and r.get("module_sha256") == qjs["wasm_sha256"] and
          r.get("aot_sha256") == qjs["aot_sha256"], r)
    check("  nothing compiled: the AOT cache stays empty", empty(c), c)

    rc, r, out, err = wasmbox(w, cache(), "--fuel", str((1 << 31) - 1), wasm, *ARGS)
    check("--fuel: interpreted on the fuel kernel",
          rc == 0 and r.get("mode") == "interp" and r.get("kernel") == K(r, "fuel") and
          out == expect, (rc, r, out, err[-300:]))
    c = cache()
    rc, r, out, err = wasmbox(w, c, "--aot", wasm, *ARGS)
    check("--aot: the blessed .aot, nothing compiled",
          rc == 0 and r.get("mode") == "aot-blessed" and out == expect and empty(c),
          (rc, r, out, err[-300:]))

    off = os.path.join(scratch, "qjs-one-byte-off.wasm")
    with open(wasm, "rb") as f:
        data = bytearray(f.read())
    data[custom_payload(data)] ^= 1  # one byte of a custom section: still valid, same size
    with open(off, "wb") as f:
        f.write(data)
    rc, r, out, err = wasmbox(w, cache(), off, *ARGS)
    check("a wasm one byte off the blessed one, same size: interpreted on the product kernel",
          len(data) == qjs["wasm_size"] and rc == 0 and r.get("mode") == "interp" and
          r.get("kernel") == K(r, "product") and out == expect and "blessed" not in r,
          (rc, r, out, err[-300:]))
    rc, r, out, err = wasmbox(w, cache(), "--kernel",
                              os.path.join(w, "out", "product", "wasmbox_qemu-arm64"), wasm, *ARGS)
    check("--kernel: the kernel named runs the blessed wasm, interpreted",
          rc == 0 and r.get("mode") == "interp" and out == expect and "blessed" not in r,
          (rc, r, err[-300:]))
    rc, r, out, err = wasmbox(w, cache(), os.path.join(w, "out", "hello.wasm"))
    check("a wasm that isn't blessed never boots the aot kernel without --aot",
          rc == 0 and r.get("mode") == "interp" and r.get("kernel") == K(r, "product"),
          (rc, r, err[-300:]))

    # The argv regression (#166), through a compile: io_args prints what it gets.
    io_args = os.path.join(scratch, "io_args.wasm")
    with open(io_args, "wb") as f:
        f.write(dict(wbio.read_cpio(os.path.join(OUT, "tests", "tests.cpio")))["io_args.wasm"])
    rc, r, out, err = wasmbox(None, cache(), "--aot", io_args, "one", "", "t w o")
    check("--aot: a module's argv arrives intact",
          rc == 0 and r.get("mode") == "aot" and
          out.startswith(b"argc=4\nargv[0]=io_args.wasm\nargv[1]=one\nargv[2]=\n"
                         b"argv[3]=t w o\n"), (rc, out[:200], err[-300:]))

    # The pool: it serves other runs, never a blessed one. A pool needs the host's QEMU; CI's
    # TCG runner has only the build container's, so there these run in the Pi's job.
    if shutil.which("qemu-system-aarch64"):
        pool_checks(scratch, w, wasm, expect, cache)
    else:
        print("  (no host qemu-system-aarch64: the pool checks run where there is one)")

    # The .aot checked before every boot, by its bytes.
    def damaged(name, damage):
        dw = work_dir()
        target = wbblessed.aot_file(dw, qjs)
        damage(target)
        rc, r, out, err = wasmbox(dw, cache(), wasm, *ARGS)
        check("a blessed .aot %s: the run refused, nothing booted" % name,
              rc != 0 and r.get("status") == "host-error" and "kernel" not in r and
              r.get("mode") == "aot-blessed" and out == b"", (rc, r, err[-300:]))

    def flip(p):
        st = os.stat(p)
        with open(p, "r+b") as f:
            f.seek(st.st_size // 2)
            b = f.read(1)
            f.seek(st.st_size // 2)
            f.write(bytes([b[0] ^ 1]))
        os.utime(p, ns=(st.st_atime_ns, st.st_mtime_ns))

    def truncate(p):
        os.truncate(p, os.path.getsize(p) - 1)

    def symlink(p):
        real = p + ".real"
        os.rename(p, real)
        os.symlink(real, p)

    def directory(p):
        os.unlink(p)
        os.mkdir(p)

    def fifo(p):
        os.unlink(p)
        os.mkfifo(p)

    damaged("with one byte flipped (size and times kept)", flip)
    damaged("one byte short", truncate)
    damaged("that is a symlink to the good one", symlink)
    damaged("that is a directory", directory)
    damaged("that is a FIFO", fifo)

    rc, r, out, err = wasmbox(work_dir(aot=False), cache(), wasm, *ARGS)
    check("no blessed .aot built: interpreted, the JSON saying why",
          rc == 0 and r.get("mode") == "interp" and out == expect and
          "build-blessed" in (r.get("blessed_note") or ""), (rc, r, err[-300:]))
    dw = work_dir(aot=False)
    os.symlink(os.path.join(scratch, "nowhere.aot"), wbblessed.aot_file(dw, qjs))
    rc, r, out, err = wasmbox(dw, cache(), wasm, *ARGS)
    check("a dangling symlink in the .aot's place: refused, not a fallback",
          rc != 0 and r.get("status") == "host-error" and "kernel" not in r, (rc, r, err[-300:]))
    # --aot with no blessed .aot: compiled like any --aot module (the bundle linked in).
    dw = work_dir(aot=False)
    os.symlink(os.path.join(OUT, "wamrc"), os.path.join(dw, "out", "wamrc"))
    c = cache()
    rc, r, out, err = wasmbox(dw, c, "--aot", wasm, *ARGS)
    check("--aot, the blessed .aot not built: compiled (mode aot), the same output",
          rc == 0 and r.get("mode") == "aot" and out == expect and not empty(c) and
          r.get("aot_sha256") == qjs["aot_sha256"], (rc, r, err[-300:]))

    # Grants (decision 4): never :rw over what decides the native code.
    bdir = os.path.join(w, "out", "blessed")
    below = os.path.join(bdir, "below")
    os.makedirs(below, exist_ok=True)
    link = os.path.join(scratch, "link-to-blessed")
    os.symlink(bdir, link)
    code_link = os.path.join(scratch, "link-to-code")
    os.symlink(os.path.join(ROOT, "unikernel"), code_link)
    for what, d in (("the blessed .aot files' directory", bdir), ("a directory below it", below),
                    ("a symlink to it", link),
                    ("the code tree holding blessed.json", os.path.join(ROOT, "unikernel")),
                    ("a symlink to that tree", code_link)):
        rc, r, out, err = wasmbox(w, cache(), "--dir", d + ":/d:rw", wasm, *ARGS)
        check("a :rw grant over %s: refused before anything runs" % what,
              rc != 0 and "kernel" not in r and b"--dir" in err, (rc, r, err[-300:]))
    rc, r, out, err = wasmbox(w, cache(), "--dir", bdir + ":/d:ro", wasm, *ARGS)
    check("a read-only grant over it: the run goes ahead",
          rc == 0 and r.get("mode") == "aot-blessed" and out == expect, (rc, r, err[-300:]))

    wbmon.report(check)
    print("test_blessed_run: %d/%d passed" % (count - len(failures), count))
    return 1 if failures else 0


def pool_checks(scratch, w, wasm, expect, cache):
    sock = os.path.join(scratch, "pool", "pool.sock")
    logf = os.path.join(scratch, "pool.log")
    with open(logf, "wb") as log:
        pool = subprocess.Popen(
            [sys.executable, WASMBOX, "pool", "--dir", os.path.dirname(sock), "--size", "1",
             "--cgroup", os.environ.get("WASMBOX_POOL_CGROUP") or "none"],
            stdout=subprocess.DEVNULL, stderr=log,
            env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1", WASMBOX_WORK=w))
        try:
            ready = wait_paused(pool, sock)
            with open(logf, "rb") as f:
                check("(control: the pool has a paused slot)", ready, f.read()[-500:])
            # The pool is QEMU's (ADR 0015): its cases name QEMU, whatever the suite's monitor.
            rc, r, out, err = wasmbox(w, cache(), "--monitor", "qemu", "--pool", sock, wasm, *ARGS)
            check("with a pool running, a blessed run goes cold, saying why",
                  rc == 0 and r.get("mode") == "aot-blessed" and r.get("path") == "cold" and
                  "blessed" in (r.get("pool_fallback") or "") and out == expect,
                  (rc, r, err[-300:]))
            rc, r, out, err = wasmbox(w, cache(), "--monitor", "qemu", "--pool", sock,
                                      "--interp", wasm, *ARGS)
            check("(control: the same wasm with --interp is pooled)",
                  rc == 0 and r.get("path") == "pooled" and out == expect, (rc, r, err[-300:]))
            if wbmon.ASKED == "auto":
                wait_paused(pool, sock)  # the control took the only slot
                # auto prefers a cold Firecracker run to the pool and says so; where
                # Firecracker can't run, the pool is used as above.
                rc, r, out, err = wasmbox(w, cache(), "--pool", sock, "--interp", wasm, *ARGS)
                fc = r.get("monitor") == "firecracker"
                check("auto with a pool running: cold under Firecracker, the pool unused and "
                      "said so; or QEMU, pooled",
                      rc == 0 and out == expect and (
                          r.get("path") == "cold" and "ADR 0015" in (r.get("pool_skipped") or "")
                          if fc else r.get("path") == "pooled" and "pool_skipped" not in r),
                      (rc, r, err[-300:]))
        finally:
            pool.terminate()
            try:
                pool.wait(60)
            except subprocess.TimeoutExpired:
                pool.kill()


def custom_payload(wasm):
    """An offset inside the first custom section's payload (opaque bytes: no loader checks them),
    past its name."""
    i = 8
    while i < len(wasm):
        sid, (n, j) = wasm[i], leb(wasm, i + 1)
        if sid == 0:
            ln, k = leb(wasm, j)
            if j + n - (k + ln) > 1:
                return k + ln + (j + n - (k + ln)) // 2
        i = j + n
    raise SystemExit("test_blessed_run: no custom section in the blessed wasm")


def leb(b, i):
    r = s = 0
    while True:
        r |= (b[i] & 127) << s
        s += 7
        i += 1
        if b[i - 1] < 128:
            return r, i


def wait_paused(proc, sock, timeout=300):
    end = time.monotonic() + timeout
    while time.monotonic() < end and proc.poll() is None:
        try:
            c = wbpool.PoolClient(sock)
            try:
                if c.status().get("paused", 0) >= 1:
                    return True
            finally:
                c.close()
        except OSError:
            pass
        time.sleep(0.2)
    return False


if __name__ == "__main__":
    sys.exit(main())
