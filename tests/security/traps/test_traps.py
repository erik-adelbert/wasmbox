#!/usr/bin/env python3
"""The WASM trap corpus (#179, M3): every check that keeps a module in its sandbox, crossed one
at a time, interpreted (the product kernel) and compiled (`--aot`, the aot kernel).

Each case is a generated module. It opens a file in a `:rw` grant and writes to it, prints
"before", crosses one check, then prints "after" and exits 0 if the check let it through. A
case passes only if:
- the run ends as `trap`, and WAMR's exception on the console is one the case names;
- stdout is exactly "before\\n": what the module wrote before the trap, nothing after;
- the grant is as it was on the host (copy-back follows only an exit).
Controls sit next to the cases: the same code one step inside the bound (the last valid byte,
the slot of the right type, `INT_MIN % -1`) must exit 0 with "before\\nafter\\n", and its
write must come back. So a case can't pass because the module never ran or always traps.

The checks:
- linear memory: a load and a store of every width (1, 2, 4, 8 bytes) at `size - width + 1`,
  at `size` and at `2^32 - 1`; the same reached through a memarg offset, with the last valid
  byte through an offset as a control; an offset that wraps past 2^32;
- `memory.grow` under `--memory`: past the limit it returns -1 (no trap), and an access past
  the old end then traps; grown to the limit, the last byte is valid and the next one traps;
- bulk memory: `memory.fill`, `memory.copy` (either end past memory) and `memory.init`
  (past memory, or past its segment);
- tables: `call_indirect` past the table, into an empty slot and with the wrong type;
  `table.get` and `table.set` past the table;
- the stack: unbounded recursion, not in tail position (a self-call in tail position is a loop
  once compiled, which `--timeout` stops);
- arithmetic: `unreachable`, integer division and remainder by zero, `INT_MIN / -1`, and float
  to integer conversions of NaN and out-of-range values.

Needs: unikernel/build.sh product aot (the kernels), unikernel/build-wamrc.sh (the `wamrc`
bundle, for --aot). The compile cache is the test's own (WASMBOX_AOT_CACHE).
"""
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
sys.path.insert(0, os.path.dirname(HERE))  # tests/security, for wbmon
import wbmon  # noqa: E402
HOST = os.path.join(ROOT, "unikernel", "host")
WASMBOX = os.path.join(HOST, "wasmbox")
sys.path.insert(0, HOST)
sys.dont_write_bytecode = True
import wbaot  # noqa: E402
import wbcli  # noqa: E402

PAGE = 65536
# WASI rights for writing a file (as tests/security/wasi/test_grants.py).
R_WRITE = (1 << 1) | (1 << 2) | (1 << 5) | (1 << 21) | 1 | (1 << 4) | (1 << 6) | (1 << 8) | \
    (1 << 22) | (1 << 23)
O_CREAT_TRUNC = 1 | 8

OOB = ("out of bounds memory access",)
STACK = ("native stack overflow", "wasm operand stack overflow")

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


def sleb(n):
    out = bytearray()
    while True:
        b, n = n & 0x7F, n >> 7
        done = (n == 0 and not b & 0x40) or (n == -1 and b & 0x40)
        out.append(b | (0 if done else 0x80))
        if done:
            return bytes(out)


def i32(v):
    """i32.const of an unsigned or signed 32-bit value."""
    v &= 0xFFFFFFFF
    return b"\x41" + sleb(v - (1 << 32) if v >= 1 << 31 else v)


def i64(v):
    return b"\x42" + sleb(v)


def sec(i, body):
    return bytes([i]) + leb(len(body)) + body


def vec(items):
    return leb(len(items)) + b"".join(items)


def name(t):
    return leb(len(t)) + t.encode()


# Data at 16: the file's name, its text, "before", "after", then three iovecs.
NAME_AT, TEXT_AT, BEFORE_AT, AFTER_AT, IOV_AT = 16, 32, 48, 64, 80
FILE, TEXT = b"trap.txt", b"written\n"
DATA = bytearray(IOV_AT + 24 - NAME_AT)
for at, b in ((NAME_AT, FILE), (TEXT_AT, TEXT), (BEFORE_AT, b"before\n"), (AFTER_AT, b"after\n")):
    DATA[at - NAME_AT:at - NAME_AT + len(b)] = b
DATA[IOV_AT - NAME_AT:] = struct.pack("<6I", TEXT_AT, len(TEXT), BEFORE_AT, 7, AFTER_AT, 6)
PASSIVE = bytes(range(16))  # data segment 1, for memory.init

# Functions: imports 0 fd_write, 1 path_open, 2 proc_exit; 3 _start, 4 f0 () -> (),
# 5 rec (i32) -> i32, which recurses forever, not in tail position (LLVM turns a self-call in
# tail position into a loop); 6 g (i32) -> i32. Table (4 slots): 0 f0, 1 g, 2 and 3 empty.
FD_WRITE, PATH_OPEN, PROC_EXIT, F0, REC, G = 0, 1, 2, 4, 5, 6
T_VOID, T_I32 = 0, 4
TABLE = 4


def write(iov):
    """fd_write(fd from address 0 if iov is the file's, else 1, iov, 1, &nwritten at 8)."""
    fd = b"\x41\x00\x28\x02\x00" if iov == IOV_AT else i32(1)
    return fd + i32(iov) + i32(1) + i32(8) + b"\x10" + leb(FD_WRITE) + b"\x1a"


def module(code, pages=1, max_pages=None):
    """_start: open and write the grant's file, print before, run `code`, print after."""
    types = [b"\x60\x00\x00", b"\x60\x04\x7f\x7f\x7f\x7f\x01\x7f",
             b"\x60\x09\x7f\x7f\x7f\x7f\x7f\x7e\x7e\x7f\x7f\x01\x7f", b"\x60\x01\x7f\x00",
             b"\x60\x01\x7f\x01\x7f"]
    imps = [name("wasi_snapshot_preview1") + name(f) + b"\x00" + leb(t)
            for f, t in (("fd_write", 1), ("path_open", 2), ("proc_exit", 3))]
    start = (i32(3) + i32(0) + i32(NAME_AT) + i32(len(FILE)) + i32(O_CREAT_TRUNC) +
             i64(R_WRITE) + i64(R_WRITE) + i32(0) + i32(0) + b"\x10" + leb(PATH_OPEN) +
             b"\x1a" + write(IOV_AT) + write(IOV_AT + 8) + code + write(IOV_AT + 16))
    bodies = [b"\x00" + start + b"\x0b",
              b"\x00\x0b",
              b"\x00\x20\x00" + i32(1) + b"\x6a\x10" + leb(REC) + b"\x20\x00\x6a\x0b",
              b"\x00\x20\x00\x0b"]
    mem = (b"\x01" + leb(pages) + leb(max_pages)) if max_pages is not None else \
        (b"\x00" + leb(pages))
    elem = b"\x00" + i32(0) + b"\x0b" + vec([leb(F0), leb(G)])
    data = [b"\x00" + i32(NAME_AT) + b"\x0b" + leb(len(DATA)) + bytes(DATA),
            b"\x01" + leb(len(PASSIVE)) + PASSIVE]
    return (b"\0asm\1\0\0\0" + sec(1, vec(types)) + sec(2, vec(imps)) +
            sec(3, vec([leb(T_VOID), leb(T_VOID), leb(T_I32), leb(T_I32)])) +
            sec(4, vec([b"\x70\x01" + leb(TABLE) + leb(TABLE)])) + sec(5, vec([mem])) +
            sec(7, vec([name("_start") + b"\x00" + leb(3), name("memory") + b"\x02\x00"])) +
            sec(9, vec([elem])) + sec(12, leb(2)) +
            sec(10, vec([leb(len(b)) + b for b in bodies])) + sec(11, vec(data)))


LOAD = {1: b"\x2d", 2: b"\x2f", 4: b"\x28", 8: b"\x29"}   # i32.load8_u, i32.load16_u, i32/i64.load
STORE = {1: b"\x3a", 2: b"\x3b", 4: b"\x36", 8: b"\x37"}  # i32.store8, .store16, i32/i64.store


def load(addr, w, off=0):
    return i32(addr) + LOAD[w] + b"\x00" + leb(off) + b"\x1a"


def store(addr, w, off=0):
    return i32(addr) + (i64(7) if w == 8 else i32(7)) + STORE[w] + b"\x00" + leb(off)


def exit_unless(cond_code, code):
    """if (cond_code is false) proc_exit(code): a case that must not get past a step."""
    return cond_code + b"\x45\x04\x40" + i32(code) + b"\x10" + leb(PROC_EXIT) + b"\x0b"


def cases():
    """(label, module bytes, run flags, exceptions accepted; None for a control)."""
    out = []
    size = PAGE
    for w in (1, 2, 4, 8):
        out += [
            ("load %d bytes at size - %d (the last valid)" % (w, w), module(load(size - w, w)),
             [], None),
            ("load %d bytes at size - %d + 1" % (w, w), module(load(size - w + 1, w)), [], OOB),
            ("load %d bytes at size" % w, module(load(size, w)), [], OOB),
            ("load %d bytes at 2^32 - 1" % w, module(load(0xFFFFFFFF, w)), [], OOB),
            ("load %d bytes, offset 16, one byte past the end" % w,
             module(load(size - w + 1 - 16, w, 16)), [], OOB),
            ("load %d bytes, address 2^32 - 16 and offset 32 (no 32-bit wrap)" % w,
             module(load(0xFFFFFFF0, w, 32)), [], OOB),
            ("store %d bytes at size - %d (the last valid)" % (w, w), module(store(size - w, w)),
             [], None),
            ("store %d bytes at size - %d + 1" % (w, w), module(store(size - w + 1, w)), [],
             OOB),
            ("store %d bytes at size" % w, module(store(size, w)), [], OOB),
            ("store %d bytes at 2^32 - 1" % w, module(store(0xFFFFFFFF, w)), [], OOB),
            ("store %d bytes, offset 16, one byte past the end" % w,
             module(store(size - w + 1 - 16, w, 16)), [], OOB),
            ("load %d bytes, offset 16, the last valid" % w,
             module(load(size - w - 16, w, 16)), [], None),
            ("store %d bytes, offset 16, the last valid" % w,
             module(store(size - w - 16, w, 16)), [], None),
            ("load %d bytes, offset 16, at size" % w, module(load(size - 16, w, 16)), [], OOB),
            ("load %d bytes, address 2^32 - 17 and offset 16 (2^32 - 1)" % w,
             module(load(0xFFFFFFEF, w, 16)), [], OOB),
            ("store %d bytes, address 2^32 - 16 and offset 32 (no 32-bit wrap)" % w,
             module(store(0xFFFFFFF0, w, 32)), [], OOB),
        ]
    mib = 1 << 20
    grow = lambda n: i32(n) + b"\x40\x00"  # noqa: E731  memory.grow
    out += [
        ("memory.grow past --memory returns -1, then a load past the old end",
         module(exit_unless(grow(16) + i32(-1) + b"\x46", 3) + load(size, 4)), ["--memory", "1M"],
         OOB),
        ("memory.grow to --memory, then the last byte (valid)",
         module(exit_unless(grow(15) + i32(1) + b"\x46", 3) + load(mib - 1, 1)),
         ["--memory", "1M"], None),
        ("memory.grow to --memory, then the next byte",
         module(exit_unless(grow(15) + i32(1) + b"\x46", 3) + load(mib, 1)), ["--memory", "1M"],
         OOB),
        ("memory.grow past the module's own maximum returns -1, then a load past the end",
         module(exit_unless(grow(1) + i32(-1) + b"\x46", 3) + load(size, 1), 1, 1), [], OOB),
    ]
    fill = lambda d, n: i32(d) + i32(0) + i32(n) + b"\xfc\x0b\x00"  # noqa: E731
    copy = lambda d, s, n: i32(d) + i32(s) + i32(n) + b"\xfc\x0a\x00\x00"  # noqa: E731
    init = lambda d, s, n: i32(d) + i32(s) + i32(n) + b"\xfc\x08\x01\x00"  # noqa: E731
    out += [
        ("memory.fill up to the end (valid)", module(fill(size - 16, 16)), [], None),
        ("memory.fill across the end", module(fill(size - 8, 16)), [], OOB),
        ("memory.fill of 2^32 - 1 bytes", module(fill(0, 0xFFFFFFFF)), [], OOB),
        ("memory.copy to the end (valid)", module(copy(size - 16, 0, 16)), [], None),
        ("memory.copy from the end (valid)", module(copy(0, size - 16, 16)), [], None),
        ("memory.copy, the destination across the end", module(copy(size - 8, 0, 16)), [], OOB),
        ("memory.copy, the source across the end", module(copy(0, size - 8, 16)), [], OOB),
        ("memory.init of the whole segment (valid)", module(init(0, 0, 16)), [], None),
        ("memory.init across the end of memory", module(init(size - 8, 0, 16)), [], OOB),
        ("memory.init past the end of its segment", module(init(0, 8, 16)), [], OOB),
    ]
    call = lambda slot, t: i32(slot) + b"\x11" + leb(t) + b"\x00"  # noqa: E731 call_indirect
    out += [
        ("call_indirect, slot 0, the right type (valid)", module(call(0, T_VOID)), [], None),
        ("call_indirect past the table", module(call(TABLE, T_VOID)), [],
         ("undefined element",)),
        ("call_indirect at 2^32 - 1", module(call(0xFFFFFFFF, T_VOID)), [],
         ("undefined element",)),
        ("call_indirect into an empty slot", module(call(2, T_VOID)), [],
         ("uninitialized element",)),
        ("call_indirect with the wrong type", module(call(1, T_VOID)), [],
         ("indirect call type mismatch",)),
        ("table.get past the table", module(i32(TABLE) + b"\x25\x00\x1a"), [],
         ("out of bounds table access",)),
        ("table.set past the table", module(i32(TABLE) + b"\xd0\x70\x26\x00"), [],
         ("out of bounds table access",)),
        ("unbounded recursion", module(i32(0) + b"\x10" + leb(REC) + b"\x1a"), [], STACK),
        ("unreachable", module(b"\x00"), [], ("unreachable",)),
        ("i32.div_s by zero", module(i32(1) + i32(0) + b"\x6d\x1a"), [],
         ("integer divide by zero",)),
        ("i32.rem_u by zero", module(i32(1) + i32(0) + b"\x70\x1a"), [],
         ("integer divide by zero",)),
        ("i64.div_u by zero", module(i64(1) + i64(0) + b"\x80\x1a"), [],
         ("integer divide by zero",)),
        ("i32.div_s INT_MIN / -1", module(i32(0x80000000) + i32(-1) + b"\x6d\x1a"), [],
         ("integer overflow",)),
        ("i32.rem_s INT_MIN % -1 (0, valid)",
         module(exit_unless(i32(0x80000000) + i32(-1) + b"\x6f\x45", 3)), [], None),
        ("i32.trunc_f32_s of NaN", module(b"\x43" + struct.pack("<f", float("nan")) +
                                          b"\xa8\x1a"), [], ("invalid conversion to integer",)),
        ("i32.trunc_f32_s of 3e9", module(b"\x43" + struct.pack("<f", 3e9) + b"\xa8\x1a"), [],
         ("integer overflow",)),
    ]
    return out


class Runner:
    def __init__(self, scratch):
        self.scratch = scratch
        self.grant = os.path.join(scratch, "grant")
        self.env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1",
                        WASMBOX_AOT_CACHE=os.path.join(scratch, "aotcache"))

    def __call__(self, wasm, flags, aot):
        shutil.rmtree(self.grant, ignore_errors=True)
        os.makedirs(self.grant)
        with open(os.path.join(self.grant, "keep"), "wb") as f:
            f.write(b"keep\n")
        path = os.path.join(self.scratch, "case.wasm")
        with open(path, "wb") as f:
            f.write(wasm)
        j = os.path.join(self.scratch, "r.json")
        con = os.path.join(self.scratch, "console.txt")
        for f in (j, con):
            if os.path.exists(f):
                os.remove(f)
        p = subprocess.run([sys.executable, WASMBOX, "run", "--json", j, "--console", con,
                            "--timeout", "120", "--dir", self.grant + ":/g:rw"] +
                           (["--aot"] if aot else ["--interp"]) + flags + [path],
                           capture_output=True, timeout=900, env=self.env)
        r = {}
        if os.path.exists(j):
            with open(j) as f:
                r = wbmon.note(json.load(f))
        c = b""
        if os.path.exists(con):
            with open(con, "rb") as f:
                c = f.read()
        return r, p.stdout, p.stderr, c, sorted(os.listdir(self.grant))


def exception(con):
    """WAMR's exception on the console ("...: Exception: X"), or None."""
    for line in con.decode(errors="replace").splitlines():
        if "Exception: " in line:
            return line.split("Exception: ", 1)[1].strip()
    return None


def main():
    bundle = wbaot.bundle_dir(wbcli.work_dir())
    if not os.path.isfile(os.path.join(bundle, "SHA256SUMS")):
        print("test_traps: missing %s (unikernel/build-wamrc.sh)" %
              os.path.join(bundle, "SHA256SUMS"))
        return 1
    scratch = tempfile.mkdtemp(prefix="wasmbox-traps.")
    run = Runner(scratch)
    try:
        for aot in (False, True):
            mode = "aot" if aot else "interp"
            for label, wasm, flags, excs in cases():
                r, out, err, con, grant = run(wasm, flags, aot)
                what = "%s, %s" % (mode, label)
                ran = r.get("mode") == mode
                if excs is None:
                    check("%s: exits 0, the write comes back" % what,
                          ran and r.get("status") == "exit" and r.get("code") == 0 and
                          out == b"before\nafter\n" and grant == ["keep", "trap.txt"] and
                          open(os.path.join(run.grant, "trap.txt"), "rb").read() == TEXT,
                          (r.get("mode"), r.get("status"), r.get("code"), out, grant,
                           err[-300:], con[-300:]))
                    continue
                e = exception(con)
                check("%s: traps on %s" % (what, " or ".join(repr(x) for x in excs)),
                      ran and r.get("status") == "trap" and e in excs and
                      out == b"before\n" and grant == ["keep"],
                      (r.get("mode"), r.get("status"), r.get("code"), e, out, grant,
                       err[-300:], con[-400:]))
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    wbmon.report(check)
    print("test_traps: %d/%d passed" % (count - len(failures), count))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
