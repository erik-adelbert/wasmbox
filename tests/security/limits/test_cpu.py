#!/usr/bin/env python3
"""CPU limit security tests (#40, ADR 0005): a module must not run past its limits.

- `--fuel`: an empty infinite loop (`loop br 0`) stops with status fuel.
- `--cpu-ms`: the same loop stops with status cpu-limit; so does a loop of random_get calls,
  which spends its time in the host and barely uses fuel.
- `--cpu-ms` also stops a `memory.fill` loop, which does 64 KiB of work per fuel unit.
- The wall clock (`--timeout`) still stops a module when no other limit is set.
- Under KVM, how far past a limit the loop gets is bounded (#181): at most 100 ms of wall
  clock past `--timeout`, and at most 100 ms of QEMU's CPU time past `--cpu-ms`. The Pi's
  first measurement was 17 ms and 48 ms at worst (bench/m3_limits.py, 20 runs each); the
  host enforces both the same way for `--aot`, which that bench measures beside this. Under
  TCG the times mean nothing and the two bounds are skipped, by name.
- With `--fuel`, a module that runs code at instantiation (a start section) is refused, and a
  module can't pass for running out of fuel through an import named like the fuel exception
  (refused at load since ADR 0007).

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
sys.path.insert(0, os.path.dirname(HERE))  # tests/security, for wbmon
import wbmon  # noqa: E402
WASMBOX = os.path.join(ROOT, "unikernel", "host", "wasmbox")
SCRATCH = tempfile.mkdtemp(prefix="wasmbox-sec.")
failures, count = [], 0
PAST_MS = 100  # the most a module may run past --timeout (wall clock) or --cpu-ms (QEMU's CPU)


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


# Imports, as functions 0..2: fd_write, random_get, proc_exit. fake.wasm adds a fourth: an env
# function whose name is the fuel exception's text (a module must not be able to fake that
# status). Since ADR 0007 the guest refuses that import at load.
IMPORTS = [("wasi_snapshot_preview1", "fd_write", b"\x60\x04\x7f\x7f\x7f\x7f\x01\x7f"),
           ("wasi_snapshot_preview1", "random_get", b"\x60\x02\x7f\x7f\x01\x7f"),
           ("wasi_snapshot_preview1", "proc_exit", b"\x60\x01\x7f\x00"),
           ("env", "instruction limit exceeded", b"\x60\x00\x00")]
# fd_write(1, iov at 0 -> "go\n" at 16, 1 iovec, nwritten at 8); drop
GO = b"\x41\x01\x41\x00\x41\x01\x41\x08\x10\x00\x1a"


def module(path, body, start=False, fake=False):
    """_start writes "go\n", then runs `body` (no locals, no end). With start=True the same
    code is also the module's start function (it runs at instantiation)."""
    imports = IMPORTS if fake else IMPORTS[:3]
    types = [b"\x60\x00\x00"] + [t for _, _, t in imports]
    imps = [name(m) + name(n) + b"\x00" + leb(i + 1) for i, (m, n, _) in enumerate(imports)]
    func = b"\x00" + GO + body + b"\x0b"
    fidx = len(imports)
    data = b"\x00\x41\x00\x0b" + leb(19) + bytes([16, 0, 0, 0, 3, 0, 0, 0]) + bytes(8) + b"go\n"
    mod = (b"\0asm\1\0\0\0" + sec(1, vec(types)) + sec(2, vec(imps)) + sec(3, vec([b"\x00"]))
           + sec(5, vec([b"\x00\x01"]))
           + sec(7, vec([name("_start") + b"\x00" + leb(fidx), name("memory") + b"\x02\x00"]))
           + (sec(8, leb(fidx)) if start else b"")
           + sec(10, vec([leb(len(func)) + func])) + sec(11, vec([data])))
    with open(path, "wb") as f:
        f.write(mod)
    return path


def bound(what, r, past_ms):
    """Under KVM, the run stopped within PAST_MS of its limit; past_ms None: not reported."""
    label = "%s: the loop stops within %d ms of the limit (KVM)" % (what, PAST_MS)
    if r.get("accel") != "kvm":
        print("  skip  %s: accel %s" % (label, r.get("accel")))
        return
    check(label, past_ms is not None and past_ms <= PAST_MS, (past_ms, r))


def run(mod, *flags):
    j = os.path.join(SCRATCH, "r.json")
    if os.path.exists(j):  # a run that writes no result must not be read as the last one
        os.remove(j)
    p = subprocess.run([sys.executable, WASMBOX, "run", "--json", j, *flags, mod],
                       capture_output=True, timeout=900)
    with open(j) as f:
        return p, wbmon.note(json.load(f))


LOOP = b"\x03\x40\x0c\x00\x0b"  # loop br 0 end
spin = module(os.path.join(SCRATCH, "spin.wasm"), LOOP)
# loop: random_get(0, 65536); drop; br 0
rand = module(os.path.join(SCRATCH, "rand.wasm"),
              b"\x03\x40\x41\x00\x41\x80\x80\x04\x10\x01\x1a\x0c\x00\x0b")
# loop: memory.fill(0, 0, 65536); br 0: one dispatch, 64 KiB of work
fill = module(os.path.join(SCRATCH, "fill.wasm"),
              b"\x03\x40\x41\x00\x41\x00\x41\x80\x80\x04\xfc\x0b\x00\x0c\x00\x0b")
fake = module(os.path.join(SCRATCH, "fake.wasm"), b"\x10\x03", fake=True)  # call it
early = module(os.path.join(SCRATCH, "early.wasm"), LOOP, start=True)
GO_OUT = b"go\n"

p, r = run(spin, "--fuel", "1000000", "--timeout", "120")
check("fuel: an empty infinite loop stops with status fuel", r["status"] == "fuel" and
      p.returncode == 124 and p.stdout == GO_OUT, (p.stdout, r))
p, r = run(spin, "--cpu-ms", "1500", "--timeout", "120")
check("cpu-ms: an empty infinite loop stops with status cpu-limit", r["status"] == "cpu-limit"
      and p.returncode == 124 and p.stdout == GO_OUT, (p.stdout, r))
bound("cpu-ms", r, None if r.get("qemu_cpu_ms") is None else r["qemu_cpu_ms"] - 1500)
p, r = run(rand, "--fuel", str((1 << 31) - 1), "--cpu-ms", "1500", "--timeout", "120")
check("cpu-ms: a random_get loop (time in the host, little fuel) stops with status cpu-limit",
      r["status"] == "cpu-limit" and p.stdout == GO_OUT, (p.stdout, r))
p, r = run(fill, "--fuel", str((1 << 31) - 1), "--cpu-ms", "1500", "--timeout", "120")
check("cpu-ms: a memory.fill loop (64 KiB per dispatch) stops with status cpu-limit",
      r["status"] == "cpu-limit" and p.stdout == GO_OUT, (p.stdout, r))
p, r = run(spin, "--timeout", "5")
check("timeout: with no other limit, the wall clock stops the loop", r["status"] == "timeout"
      and p.returncode == 124 and p.stdout == GO_OUT, (p.stdout, r))
bound("timeout", r, None if r.get("seconds") is None else (r["seconds"] - 5) * 1000)
p, r = run(early, "--fuel", "1000000", "--timeout", "120")
check("fuel: a module with a start section (runs before fuel applies) is refused",
      r["status"] == "refused" and p.stdout == b"", (p.stdout, r))
p, r = run(fake, "--fuel", "1000000", "--timeout", "120")
# Before ADR 0007 this module ran and trapped, and the guest's exact match on the exception
# text kept the trap from reading as fuel. Now its import is refused at load: never fuel.
check("fuel: a module importing a function named like the fuel exception is refused, never "
      "reported as fuel", r["status"] == "refused" and p.returncode == 126 and
      "import not allowed" in r.get("console_tail", ""), r)

# The guest's exact match on the fuel text, still exercised: an allowed import with the wrong
# signature stays unlinked, and calling it traps (WAMR's text, not the module's): not fuel.
wrong = (b"\0asm\1\0\0\0" + sec(1, vec([b"\x60\x00\x00"]))
         + sec(2, vec([name("wasi_snapshot_preview1") + name("fd_write") + b"\x00\x00"]))
         + sec(3, vec([b"\x00"])) + sec(5, vec([b"\x00\x01"]))
         + sec(7, vec([name("_start") + b"\x00\x01", name("memory") + b"\x02\x00"]))
         + sec(10, vec([b"\x04\x00\x10\x00\x0b"])))
with open(os.path.join(SCRATCH, "wrongsig.wasm"), "wb") as f:
    f.write(wrong)
p, r = run(os.path.join(SCRATCH, "wrongsig.wasm"), "--fuel", "1000000", "--timeout", "120")
check("fuel: calling an import left unlinked (wrong signature) is a trap, not fuel",
      r["status"] == "trap" and p.returncode == 125, r)

wbmon.report(check)
print("test_cpu: %d/%d passed" % (count - len(failures), count))
sys.exit(1 if failures else 0)
