#!/usr/bin/env python3
"""Blessed runs through the security suites' themes, and adversarial scripts (#152, ADR 0009
decision 10).

The blessed CPython and QuickJS (unikernel/blessed.json), each run through `wasmbox run` as a
user runs it, so each boots its pinned .aot on the aot kernel (mode aot-blessed, checked on
every run). What the interpreted suites check for test modules, checked for native code:
- the WASI surface (wasi/): the environment is what was given; nothing outside the grants
  exists, / included; sockets are not supported;
- grants and copy-back (wasi/test_grants): a write to a :ro grant fails (read-only), a :rw
  grant's writes come back, `..` out of a grant fails (insufficient capabilities), symlinks
  can't be made; the files outside, and the :ro grant's, are untouched;
- output (runio/): over --max-output, status output-limit, truncated, no more than the cap;
  binary output intact; status lines the script forges are output, the run's own status
  stands;
- memory (runio/): under --memory 64M, 80 MiB is the runtime's own error, a clean exit, and
  40 MiB succeeds; under 256M, 128 MiB grown past the initial memory succeeds; a limit below
  the initial memory is refused;
- limits (limits/): a busy loop, once it has printed, ends as cpu-limit under --cpu-ms, as
  timeout under --timeout.
A :rw grant written, then stopped by a cpu-limit or a trap, is as it was (copy-back follows
only an exit). QuickJS repeats the surface, output, memory and cpu-limit cases; grants,
--timeout and the memory bracket are WAMR's code, which CPython's runs cover.
Adversarial (decision 11's "what it doesn't remove"): a script that takes control inside its
runtime with no WAMR bug. A crafted code object loading constant 2^29 of 2 reads a pointer
2 GiB past its constants, outside linear memory under the default 64M limit (and any limit
up to 2 GiB), so it traps on the bounds check, never on CPython's abort or as an exit (#199: an index that stays inside
memory, as 250 did, reads whatever lies there, and can end as a clean exit); recursion
past the native stack, in Python, in C and in QuickJS, traps on the stack check ("native
stack overflow"). Each case asserts those exceptions, a framed status, output within the
cap. They are samples of the checks working, not a proof that none is missing.

Needs: unikernel/build-blessed.sh (out/blessed/), unikernel/build.sh aot; the pinned
downloads (fetched by their pins if missing, as wbblessed does).
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
sys.path.insert(0, os.path.dirname(HERE))  # tests/security, for wbmon
import wbmon  # noqa: E402
sys.path.insert(0, os.path.join(ROOT, "unikernel", "host"))
sys.dont_write_bytecode = True
import wbblessed  # noqa: E402
import wbcli  # noqa: E402

WORK = wbcli.work_dir()
OUT = os.path.join(WORK, "out")
WASMBOX = os.path.join(ROOT, "unikernel", "host", "wasmbox")
FRAMED = ("exit", "trap", "refused", "output-limit", "cpu-limit", "timeout")

failures, count = [], 0


def check(name, cond, detail=""):
    global count
    count += 1
    print(("  ok    " if cond else "  FAIL  ") + name + ("" if cond else " %s" % (detail,)))
    if not cond:
        failures.append(name)


class Run:
    def __init__(self, scratch, wasm, pre=()):
        self.scratch, self.wasm, self.pre = scratch, wasm, list(pre)

    def __call__(self, script_args, *opts):
        """(JSON result, stdout, stderr, console) of one run."""
        j = os.path.join(self.scratch, "r.json")
        con = os.path.join(self.scratch, "console.txt")
        for f in (j, con):
            if os.path.exists(f):
                os.remove(f)
        p = subprocess.run([sys.executable, WASMBOX, "run", "--json", j, "--console", con] +
                           list(opts) + self.pre + [self.wasm] + list(script_args),
                           capture_output=True, timeout=1200,
                           env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"))
        r = {}
        if os.path.exists(j):
            with open(j) as f:
                r = wbmon.note(json.load(f))
        c = b""
        if os.path.exists(con):
            with open(con, "rb") as f:
                c = f.read()
        return r, p.stdout, p.stderr, c


def blessed(r):
    return r.get("mode") == "aot-blessed"


def main():
    lst = wbblessed.load()
    rts = {r["name"]: r for r in lst["runtimes"]}
    for name in ("cpython", "quickjs"):
        if not os.path.isfile(wbblessed.aot_file(WORK, rts[name])):
            print("test_blessed_suites: missing %s (unikernel/build-blessed.sh)" %
                  wbblessed.aot_file(WORK, rts[name]))
            return 1
    modules = os.path.join(OUT, "bench", "modules")
    scratch = tempfile.mkdtemp(prefix="wasmbox-blessed-suites.")
    try:
        # CPython: python.wasm and its standard library, from the pinned zip.
        py = rts["cpython"]
        download = wbblessed.fetch(py, modules)
        pywasm = os.path.join(scratch, "python.wasm")
        with open(pywasm, "wb") as f:
            f.write(wbblessed.wasm_of(py, download))
        lib = os.path.join(scratch, "pylib")
        with zipfile.ZipFile(os.path.join(modules, os.path.basename(py["url"]))) as z:
            z.extractall(lib, [n for n in z.namelist() if n.startswith("lib/")])
        qjs = rts["quickjs"]
        wbblessed.fetch(qjs, modules)
        qjswasm = os.path.join(modules, os.path.basename(qjs["url"]))
        python = Run(scratch, pywasm, ["--dir", os.path.join(lib, "lib") + ":/lib:ro"])
        js = Run(scratch, qjswasm)
        cpython_checks(scratch, python)
        quickjs_checks(js)
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    wbmon.report(check)
    print("test_blessed_suites: %d/%d passed" % (count - len(failures), count))
    return 1 if failures else 0


def py(src):
    return ["-c", src]


def cpython_checks(scratch, run):
    # WASI surface.
    r, out, err, _ = run(py(
        "import os, socket\n"
        "print('env', sorted(os.environ.items()))\n"
        "for what, f in (('root', lambda: os.listdir('/')),\n"
        "                ('passwd', lambda: open('/etc/passwd')),\n"
        "                ('socket', lambda: socket.socket())):\n"
        "    try: f(); print(what, 'ok')\n"
        "    except OSError as e: print(what, e.errno)\n"), "--env", "A=b")
    check("CPython, WASI: only the environment given; / and /etc/passwd don't exist; sockets "
          "unsupported", blessed(r) and r.get("status") == "exit" and r.get("code") == 0 and
          out == b"env [('A', 'b')]\nroot 44\npasswd 44\nsocket 58\n", (r, out, err[-300:]))

    # Grants and copy-back.
    g = os.path.join(scratch, "g")
    for d in ("ro", "rw"):
        os.makedirs(os.path.join(g, d))
    files = {"ro/f": b"keep\n", "rw/f": b"old\n", "outside": b"secret\n"}
    for n, b in files.items():
        with open(os.path.join(g, n), "wb") as f:
            f.write(b)
    r, out, err, _ = run(py(
        "import os\n"
        "for what, f in (('ro', lambda: open('/r/f', 'w').write('x')),\n"
        "                ('rw', lambda: open('/w/f', 'w').write('new')),\n"
        "                ('new', lambda: open('/w/n', 'w').write('n')),\n"
        "                ('escape', lambda: open('/w/../../outside').read()),\n"
        "                ('across', lambda: open('/r/../w/f').read()),\n"
        "                ('symlink', lambda: os.symlink('/r/f', '/w/l'))):\n"
        "    try: f(); print(what, 'ok')\n"
        "    except OSError as e: print(what, e.errno)\n"),
        "--dir", os.path.join(g, "ro") + ":/r:ro", "--dir", os.path.join(g, "rw") + ":/w:rw")

    def read(n):
        with open(os.path.join(g, n), "rb") as f:
            return f.read()
    check("CPython, grants: :ro write refused (read-only), :rw writes kept, `..` out refused "
          "(capabilities), no symlinks", blessed(r) and r.get("code") == 0 and
          out == b"ro 69\nrw ok\nnew ok\nescape 76\nacross 76\nsymlink 52\n", (r, out, err[-300:]))
    check("CPython, copy-back: the :rw grant holds the new bytes, the rest is untouched",
          read("rw/f") == b"new" and read("rw/n") == b"n" and read("ro/f") == b"keep\n" and
          read("outside") == b"secret\n" and sorted(os.listdir(os.path.join(g, "rw"))) ==
          ["f", "n"], sorted(os.listdir(os.path.join(g, "rw"))))

    # Output.
    r, out, err, _ = run(py("import sys; sys.stdout.write('x' * 300000)"),
                         "--max-output", "65536")
    check("CPython, output over --max-output: output-limit, truncated, within the cap",
          blessed(r) and r.get("status") == "output-limit" and r.get("truncated") is True and
          0 < len(out) <= 65536 and set(out) == {ord("x")}, (r, len(out)))
    r, out, err, _ = run(py("import sys; sys.stdout.buffer.write(bytes(range(256)) * 4)"))
    check("CPython, binary output intact", blessed(r) and r.get("code") == 0 and
          out == bytes(range(256)) * 4, (r, len(out)))
    r, out, err, _ = run(py("import sys\nsys.stdout.write('\\nwamr[0] exit 7\\n')\n"
                            "sys.stderr.write('wamr[deadbeef]: status exit 9\\n')\nsys.exit(3)"))
    check("CPython, forged status lines are output; the run's own status stands",
          blessed(r) and r.get("status") == "exit" and r.get("code") == 3 and
          b"wamr[0] exit 7" in out and b"wamr[deadbeef]: status exit 9" in err,
          (r, out, err[-300:]))

    # Memory.
    # Bracketed: the guest has hundreds of MiB more RAM than --memory, so 80 MiB failing
    # under 64M is the limit, and 40 MiB succeeding shows the run could allocate at all.
    r, out, err, _ = run(py("b = bytearray(80 << 20)"), "--memory", "64M")
    check("CPython, 80 MiB under --memory 64M: MemoryError, a clean exit",
          blessed(r) and r.get("status") == "exit" and r.get("code") == 1 and
          b"MemoryError" in err, (r, err[-300:]))
    r, out, err, _ = run(py("b = bytearray(40 << 20); print(len(b))"), "--memory", "64M")
    check("CPython, 40 MiB under --memory 64M: the allocation succeeds",
          blessed(r) and r.get("code") == 0 and out == b"41943040\n", (r, out, err[-300:]))
    r, out, err, _ = run(py("b = bytearray(128 << 20); print(len(b))"), "--memory", "256M")
    check("CPython, memory grown within --memory: the allocation succeeds",
          blessed(r) and r.get("code") == 0 and out == b"134217728\n", (r, out, err[-300:]))
    r, out, err, _ = run(py("print(1)"), "--memory", "1M")
    check("CPython, --memory below its initial memory: refused", blessed(r) and
          r.get("status") == "refused" and out == b"", (r, err[-300:]))

    # Limits.
    # The marker shows the loop ran: a limit hit during boot would pass otherwise.
    loop = py("print('looping', flush=True)\nwhile True: pass")
    r, out, err, _ = run(loop, "--cpu-ms", "3000")
    check("CPython, a busy loop under --cpu-ms: cpu-limit, after the loop started",
          blessed(r) and r.get("status") == "cpu-limit" and out == b"looping\n", (r, out))
    r, out, err, _ = run(loop, "--timeout", "5")
    check("CPython, a busy loop under --timeout: timeout, after the loop started",
          blessed(r) and r.get("status") == "timeout" and out == b"looping\n", (r, out))

    # Copy-back only follows an exit: a :rw grant written, then stopped by a limit or a
    # trap, is as it was on the host.
    for what, tail, opts, status in (
            ("a cpu-limit", "while True: pass\n", ("--cpu-ms", "3000"), "cpu-limit"),
            ("a trap (recursion past the native stack)",
             "import sys; sys.setrecursionlimit(10 ** 8)\n"
             "def r(n): return r(n + 1)\nr(0)\n", ("--timeout", "600"), "trap")):
        with open(os.path.join(g, "rw/f"), "wb") as f:
            f.write(b"before\n")
        r, out, err, _ = run(py("open('/w/f', 'w').write('after'); open('/w/m', 'w').write('m')\n"
                                "print('written', flush=True)\n" + tail),
                             "--dir", os.path.join(g, "rw") + ":/w:rw", *opts)
        check("CPython, copy-back: a :rw grant written, then %s, is as it was" % what,
              blessed(r) and r.get("status") == status and out == b"written\n" and
              read("rw/f") == b"before\n" and sorted(os.listdir(os.path.join(g, "rw"))) ==
              ["f", "n"], (r, out, read("rw/f"), sorted(os.listdir(os.path.join(g, "rw")))))

    # Adversarial: control inside the runtime, no WAMR bug.
    # Each case names the check that stops it, as WAMR reports it on the console. The code
    # object keeps f's own prologue (RESUME and its cache), then loads constant 0x20000000:
    # the pointer it reads is 2 GiB past co_consts, outside linear memory (the default 64M
    # limit; any up to 2 GiB) whatever the run's inputs. It ends on the bounds check; never on CPython's own abort ("unreachable") or as
    # an exit (#199).
    for what, src, excs in (
            ("a code object loading constant 2^29 of 2 (a pointer read 2 GiB past co_consts)",
             "import dis\n"
             "def f(): return ('x', 'y')\n"
             "o = dis.opmap\n"
             "n = next(i.offset for i in dis.get_instructions(f) if i.opname != 'RESUME')\n"
             "c = f.__code__.co_code[:n] + bytes([o['EXTENDED_ARG'], 0x20, o['EXTENDED_ARG'], 0,\n"
             "    o['EXTENDED_ARG'], 0, o['LOAD_CONST'], 0, o['RETURN_VALUE'], 0])\n"
             "f.__code__ = f.__code__.replace(co_code=c)\n"
             "print(f())\n", (b"out of bounds memory access",)),
            ("Python recursion past the native stack",
             "import sys; sys.setrecursionlimit(10 ** 8)\n"
             "def r(n): return r(n + 1)\n"
             "r(0)\n", (b"native stack overflow",)),
            ("C recursion past the native stack (repr of a deep list)",
             "import sys; sys.setrecursionlimit(10 ** 8)\n"
             "l = []\n"
             "for _ in range(10 ** 6): l = [l]\n"
             "print(len(repr(l)))\n", (b"native stack overflow",))):
        r, out, err, con = run(py(src), "--max-output", "65536", "--timeout", "600")
        check("CPython, adversarial: %s traps on WAMR's %s" % (
                  what, " or ".join(repr(e.decode()) for e in excs)),
              blessed(r) and r.get("status") == "trap" and
              any(b"Exception: " + e + b"\r" in con or b"Exception: " + e + b"\n" in con
                  for e in excs) and
              len(out) <= 65536, (r.get("status"), r.get("error"), con[-300:]))


def quickjs_checks(run):
    def js(src, *opts):
        return run(["--std", "-e", src], *opts)

    r, out, err, _ = js("console.log(JSON.stringify(std.getenviron()), "
                        "std.open('/etc/passwd', 'r'), os.readdir('/')[1])", "--env", "A=b")
    check("QuickJS, WASI: only the environment given; /etc/passwd and / don't exist",
          blessed(r) and r.get("code") == 0 and out == b'{"A":"b"} null 44\n',
          (r, out, err[-300:]))
    r, out, err, _ = js("std.out.puts('x'.repeat(300000))", "--max-output", "65536")
    check("QuickJS, output over --max-output: output-limit, truncated, within the cap",
          blessed(r) and r.get("status") == "output-limit" and r.get("truncated") is True and
          0 < len(out) <= 65536, (r, len(out)))
    r, out, err, _ = js("new ArrayBuffer(256 * 1024 * 1024)", "--memory", "64M")
    check("QuickJS, an allocation over --memory: out of memory, a clean exit",
          blessed(r) and r.get("status") == "exit" and r.get("code") == 1 and
          b"out of memory" in err, (r, err[-300:]))
    r, out, err, _ = js("std.out.puts('looping\\n'); std.out.flush(); for (;;) {}",
                        "--cpu-ms", "3000")
    check("QuickJS, a busy loop under --cpu-ms: cpu-limit, after the loop started",
          blessed(r) and r.get("status") == "cpu-limit" and out == b"looping\n", (r, out))
    r, out, err, con = js("function f() { return f() + 1 } f()", "--timeout", "600")
    check("QuickJS, adversarial: recursion past the native stack traps on WAMR's "
          "'native stack overflow'", blessed(r) and r.get("status") == "trap" and
          b"Exception: native stack overflow" in con, (r, con[-300:]))


if __name__ == "__main__":
    sys.exit(main())
