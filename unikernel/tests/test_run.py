#!/usr/bin/env python3
"""End-to-end tests for `wasmbox run` (#38): each test boots a fresh guest from run disks.

Usage: unikernel/tests/test_run.py MODULE_DIR [TESTS_CPIO]
MODULE_DIR holds the test modules (run-tests.sh builds them); if it doesn't, they are extracted
from TESTS_CPIO (the CI artifact on the Pi carries only the cpio).
Accel as for wasmbox (kvm when /dev/kvm is usable, else tcg). Standard library only.
"""
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
WASMBOX = os.path.join(os.path.dirname(HERE), "host", "wasmbox")
MODS = sys.argv[1] if len(sys.argv) > 1 else ""
if not os.path.isfile(os.path.join(MODS, "io_args.wasm")) and len(sys.argv) > 2:
    sys.path.insert(0, os.path.join(os.path.dirname(HERE), "host"))
    sys.dont_write_bytecode = True
    import wbio  # noqa: E402
    MODS = tempfile.mkdtemp(prefix="wasmbox-mods.")
    for name, data in wbio.read_cpio(sys.argv[2]).items():
        with open(os.path.join(MODS, os.path.basename(name)), "wb") as f:
            f.write(data)
failures = []
count = 0


def run(module, *args, stdin=b"", flags=()):
    with tempfile.TemporaryDirectory() as d:
        j = os.path.join(d, "r.json")
        p = subprocess.run([sys.executable, WASMBOX, "run", "--json", j, *flags,
                            os.path.join(MODS, module), *args],
                           input=stdin, capture_output=True, timeout=900)
        with open(j) as f:
            res = json.load(f)
    return p, res


def check(name, cond, detail=""):
    global count
    count += 1
    if cond:
        print("  ok    %s" % name)
    else:
        print("  FAIL  %s %s" % (name, detail))
        failures.append(name)


def stdin_flag(data):
    f = tempfile.NamedTemporaryFile(delete=False)
    f.write(data)
    f.close()
    return ["--stdin", f.name]


p, r = run("io_args.wasm", "a b", "", "é", flags=["--env", "A=1", "--env", "EMPTY="])
check("argv and env round trip", p.stdout == "argc=4\nargv[0]=io_args.wasm\nargv[1]=a b\n"
      "argv[2]=\nargv[3]=é\nenv=A=1\nenv=EMPTY=\n".encode() and r["status"] == "exit"
      and p.returncode == 0, (p.stdout, r))

p, r = run("io_args.wasm")
check("no env by default", b"env=" not in p.stdout and b"argc=1" in p.stdout, p.stdout)

for label, data in (("empty", b""), ("1 byte", b"x"), ("1 MiB binary", bytes(range(256)) * 4096)):
    p, r = run("io_echo.wasm", flags=stdin_flag(data) + ["--max-output", str(2 << 20)])
    check("stdin echo, %s" % label, p.stdout == data and
          p.stderr == b"echo: %d bytes\n" % len(data) and p.returncode == 0,
          (len(p.stdout), p.stderr[-200:], r))

p, r = run("io_echo.wasm")
check("stdin empty by default", p.stdout == b"" and p.stderr == b"echo: 0 bytes\n", p.stderr)

p, r = run("io_binary.wasm")
check("binary output unmangled", p.stdout == bytes(range(256)) * 4 and
      p.stderr == b"\xff\x00", (p.stdout[:16], p.stderr))

p, r = run("io_interleave.wasm")
check("stdout and stderr separate, exit 7", p.stdout == b"out1\nout2\n" and
      p.stderr == b"err1\nerr2\n" and p.returncode == 7 and r["code"] == 7, (p.stdout, p.stderr, r))

p, r = run("exit3.wasm")
check("exit 3", p.returncode == 3 and r["status"] == "exit" and r["code"] == 3, r)

p, r = run("exit256.wasm")
check("exit 256: json 256, status 255", p.returncode == 255 and r["code"] == 256, r)

p, r = run("oob.wasm")
check("trap: 125, status trap", p.returncode == 125 and r["status"] == "trap", r)

with tempfile.NamedTemporaryFile(suffix=".wasm", delete=False) as bad:
    bad.write(b"\0asm\1\0\0\0\xff\xff garbage")
p = subprocess.run([sys.executable, WASMBOX, "run", "--json", "-", bad.name], capture_output=True)
check("refused: 126, status refused", p.returncode == 126 and b'"refused"' in p.stderr, p.stderr[-300:])

p, r = run("loop.wasm", flags=["--timeout", "8"])
check("timeout: 124, status timeout", p.returncode == 124 and r["status"] == "timeout", r)

p, r = run("io_flood.wasm", "100000", flags=["--max-output", "1000"])
check("output cap: stdout trimmed, truncated", len(p.stdout) <= 1000 and r["truncated"] and
      r["status"] == "exit" and set(p.stdout) <= {ord("A")}, (len(p.stdout), r))

p, r = run("io_flood.wasm", "3000", "both", flags=["--max-output", "4096"])
check("output cap: shared by stdout and stderr", len(p.stdout) + len(p.stderr) <= 4096 and
      r["truncated"] and len(p.stdout) > 0, (len(p.stdout), len(p.stderr), r))

p, r = run("io_flood.wasm", "1000", flags=["--max-output", "1008"])
check("output just under the cap: not truncated", len(p.stdout) == 1000 and
      not r["truncated"], (len(p.stdout), r))

print("test_run: %d/%d passed" % (count - len(failures), count))
sys.exit(1 if failures else 0)
