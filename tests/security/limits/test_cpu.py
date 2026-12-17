#!/usr/bin/env python3
"""CPU limit security tests (#40, ADR 0005): a module must not run past its limits.

- `--fuel`: an empty infinite loop (`loop br 0`) stops with status fuel.
- `--cpu-ms`: the same loop stops with status cpu-limit; so does a loop of random_get calls,
  which spends its time in the host and barely uses fuel.
- The wall clock (`--timeout`) still stops a module when no other limit is set.

Modules are raw wasm built here. Needs the product and fuel kernels (unikernel/build.sh product
fuel); QEMU as for unikernel/host/wasmbox. Usage: tests/security/limits/test_cpu.py
"""
import json
import os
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


def leb(n):
    out = bytearray()
    while True:
        b, n = n & 0x7F, n >> 7
        out.append(b | (0x80 if n else 0))
        if not n:
            return bytes(out)


def sec(i, body):
    return bytes([i]) + leb(len(body)) + body


def vec(items):
    return leb(len(items)) + b"".join(items)


def name(t):
    return leb(len(t)) + t.encode()


def module(path, body, imports=()):
    """_start runs `body` (a function body without locals or end); imports are (name, type
    bytes) from wasi_snapshot_preview1, called as functions 0, 1, ..."""
    types = [b"\x60\x00\x00"] + [t for _, t in imports]
    imps = [name("wasi_snapshot_preview1") + name(n) + b"\x00" + leb(i + 1)
            for i, (n, _) in enumerate(imports)]
    func = b"\x00" + body + b"\x0b"
    mod = (b"\0asm\1\0\0\0" + sec(1, vec(types)) + (sec(2, vec(imps)) if imps else b"")
           + sec(3, vec([b"\x00"])) + sec(5, vec([b"\x00\x01"]))
           + sec(7, vec([name("_start") + b"\x00" + leb(len(imports)),
                         name("memory") + b"\x02\x00"]))
           + sec(10, vec([leb(len(func)) + func])))
    with open(path, "wb") as f:
        f.write(mod)
    return path


def run(mod, *flags):
    j = os.path.join(SCRATCH, "r.json")
    p = subprocess.run([sys.executable, WASMBOX, "run", "--json", j, *flags, mod],
                       capture_output=True, timeout=900)
    with open(j) as f:
        return p, json.load(f)


LOOP = b"\x03\x40\x0c\x00\x0b"  # loop br 0 end
spin = module(os.path.join(SCRATCH, "spin.wasm"), LOOP)
# loop: random_get(0, 65536); drop; br 0
rand = module(os.path.join(SCRATCH, "rand.wasm"),
              b"\x03\x40\x41\x00\x41\x80\x80\x04\x10\x00\x1a\x0c\x00\x0b",
              imports=[("random_get", b"\x60\x02\x7f\x7f\x01\x7f")])

p, r = run(spin, "--fuel", "1000000", "--timeout", "120")
check("fuel: an empty infinite loop stops with status fuel", r["status"] == "fuel" and
      p.returncode == 124, r)
p, r = run(spin, "--cpu-ms", "1000", "--timeout", "120")
check("cpu-ms: an empty infinite loop stops with status cpu-limit", r["status"] == "cpu-limit"
      and p.returncode == 124, r)
p, r = run(rand, "--fuel", str((1 << 31) - 1), "--cpu-ms", "1000", "--timeout", "120")
check("cpu-ms: a random_get loop (time in the host, little fuel) stops with status cpu-limit",
      r["status"] == "cpu-limit", r)
p, r = run(spin, "--timeout", "5")
check("timeout: with no other limit, the wall clock stops the loop", r["status"] == "timeout"
      and p.returncode == 124, r)

print("test_cpu: %d/%d passed" % (count - len(failures), count))
sys.exit(1 if failures else 0)
