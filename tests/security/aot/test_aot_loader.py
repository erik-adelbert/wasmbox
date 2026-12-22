#!/usr/bin/env python3
"""The AOT loader's bounds checks (#192, #197; unikernel/patches/wamr-aot-bounds.patch): fields
of an .aot that WAMR 2.4.6 used unchecked, found by fuzzing the loader (fuzz/, #182).

WasmBox never loads an .aot the attacker supplies (ADR 0009: only the jailed wamrc's output,
the user's own cache and the blessed list), so these checks are defence in depth. Each case
boots the `aottest` kernel (the aot kernel's exact code, tests/security/aot/test_aot_kernel.py)
on a marked disk with a crafted .aot; the load must be refused with the check's own message, and
nothing run:

- the text section's literal size, larger than the section (by one byte, and 2^32 - 1): without
  the check the code pointer lands in the PLT table the loader appends, or leaves the mapping;
  its size then wraps and relocations are applied out of bounds;
- a relocation against `aot_func#N` with N the function count (one past the last): without the
  check (`>` for `>=`, fixed upstream in 6db91d7e) the function pointer array is read one
  element past its end;
- the auxiliary global indexes (`__heap_base`, `__data_end`, the stack top), at the global count
  (one past) and at 2^32 - 2: without the check, WAMR's instantiation indexes the globals with
  the heap base's and writes the global it finds, when an app heap is configured (WasmBox's
  is 0, so the product never reached that write; the check holds whatever the heap).
  Not covered: a module with imported globals (it couldn't be instantiated for the control);
- an active element segment's table index, at the table count (one past) and at 2^32 - 1:
  without the check, instantiation indexes the instance's tables with it (an assertion is the
  only check there) and writes the segment's values through what it finds;
- a table's initial size over its maximum, with the table marked growable and not, and as
  an imported table: without the check a growable table's storage is the maximum's slots
  while its element segments are bounded by the initial size, so instantiation writes the
  segment's values past the storage (a heap write whose offset and values come from the file);
- the symbol table's length in the relocation section, one byte over what the section holds
  and 2^32 - 1: without the check the loader validates the symbol strings past the section's
  end, and past the file's when the section is the last;
- the imported-memory count, 1 and 2^32 - 1 (wamrc always writes 0: it turns an imported
  memory into a defined one): without the check the count stands with no array behind it,
  and walking the module's imports reads through a null pointer.

The .aot is a small module generated here (two functions, three globals, `__data_end` and
`__heap_base` exported, one table with one element segment) and compiled by the product's wamrc in its jail, as `wasmbox run --aot`
compiles. Controls: it runs to its exit as compiled, with each auxiliary index moved to
the last global (the largest index the check accepts), with the element segment made passive
and its table index out of range (only an active segment's is used), and with the table's
maximum over its initial size; with the table moved to the imported list it gets past the
loader, to the guest's import policy.

Needs: unikernel/build.sh aottest, unikernel/build-wamrc.sh.
Usage: tests/security/aot/test_aot_loader.py
"""
import io
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
HOST = os.path.join(ROOT, "unikernel", "host")
WASMBOX_TEST = os.path.join(ROOT, "unikernel", "tests", "wasmbox-test")
sys.path.insert(0, HOST)
sys.dont_write_bytecode = True
import wbaot  # noqa: E402
import wbcli  # noqa: E402
import wbio  # noqa: E402

OUT = os.path.join(wbcli.work_dir(), "out")
KERNEL = os.path.join(OUT, "aottest", "wasmbox_qemu-arm64")
BUNDLE = wbaot.bundle_dir(wbcli.work_dir())
MiB = 1 << 20
PARAMS = dict(tag="a08", memory=64 * MiB, out_cap=MiB, tree_cap=0, fuel=0)
SECTION_INIT_DATA, SECTION_TEXT, SECTION_RELOCATION = 1, 2, 5
STACK_TOP, DATA_END, HEAP_BASE = 0x8000, 0x9000, 0xA5C0  # the globals' values, each distinct
FUNCS, GLOBALS, TABLES = 2, 3, 1
TABLE_SIZE, ELEM_AT = 8, 5  # the table's size, and where its one segment (function f) goes
FUNCREF, I32_CONST = 0x70, 0x41
EXIT = 7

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


def sec(i, body):
    return bytes([i]) + leb(len(body)) + body


def vec(items):
    return leb(len(items)) + b"".join(items)


def name(t):
    return leb(len(t)) + t.encode()


def wasm():
    """_start: call f; proc_exit(EXIT). f: memory.grow(0). Globals: a mutable stack top,
    __data_end, __heap_base (exported, so WAMR records them as the auxiliary globals). One
    funcref table, with f at ELEM_AT from an active segment."""
    types = [b"\x60\x00\x00", b"\x60\x01\x7f\x00"]
    imps = [name("wasi_snapshot_preview1") + name("proc_exit") + b"\x00\x01"]
    glob = [b"\x7f\x01\x41" + sleb(STACK_TOP) + b"\x0b", b"\x7f\x00\x41" + sleb(DATA_END) + b"\x0b",
            b"\x7f\x00\x41" + sleb(HEAP_BASE) + b"\x0b"]
    exps = [name("_start") + b"\x00\x01", name("memory") + b"\x02\x00",
            name("__data_end") + b"\x03\x01", name("__heap_base") + b"\x03\x02"]
    start = b"\x00\x10\x02\x41" + sleb(EXIT) + b"\x10\x00\x0b"
    f = b"\x00\x41\x00\x40\x00\x1a\x0b"
    table = bytes([FUNCREF, 1, TABLE_SIZE, TABLE_SIZE])
    elem = b"\x00" + bytes([I32_CONST]) + sleb(ELEM_AT) + b"\x0b" + vec([leb(2)])
    return (b"\0asm\1\0\0\0" + sec(1, vec(types)) + sec(2, vec(imps)) +
            sec(3, vec([b"\x00", b"\x00"])) + sec(4, vec([table])) + sec(5, vec([b"\x00\x01"])) +
            sec(6, vec(glob)) + sec(7, vec(exps)) + sec(9, vec([elem])) + sec(10, vec([leb(len(start)) + start, leb(len(f)) + f])))


def sections(data):
    """An .aot's sections: {type: (offset of the body, its length)}; headers are 4-byte
    aligned."""
    out, off = {}, 8
    while off < len(data):
        off = (off + 3) & ~3
        t, n = struct.unpack_from("<II", data, off)
        out[t] = (off + 8, n)
        off += 8 + n
    return out


def aux_index_at(aot, body, n, index, value):
    """The offset of an auxiliary global's index: the u32 just before its u64 value. None
    unless there is exactly one."""
    found = []
    v = aot.find(struct.pack("<Q", value), body, body + n)
    while v != -1:
        if v - 4 >= body and struct.unpack_from("<I", aot, v - 4)[0] == index:
            found.append(v - 4)
        v = aot.find(struct.pack("<Q", value), v + 1, body + n)
    return found[0] if len(found) == 1 else None


def main():
    if not os.path.isfile(KERNEL):  # CI's kvm job: the bench artifact's aottest build
        src = os.path.join(OUT, "bench", "aot", "wasmbox_qemu-arm64")
        if os.path.isfile(src):
            os.makedirs(os.path.dirname(KERNEL), exist_ok=True)
            shutil.copyfile(src, KERNEL)
    for f, how in ((KERNEL, "unikernel/build.sh aottest"),
                   (os.path.join(BUNDLE, "SHA256SUMS"), "unikernel/build-wamrc.sh")):
        if not os.path.isfile(f):
            print("test_aot_loader: missing %s (%s)" % (f, how))
            return 1
    scratch = tempfile.mkdtemp(prefix="wasmbox-aotloader.")
    try:
        return run_cases(scratch)
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


def run_cases(scratch):
    src = os.path.join(scratch, "m.wasm")
    with open(src, "wb") as f:
        f.write(wasm())
    aot = wbaot.compile_to(wbaot.read_module(src), BUNDLE)  # the jail; LSE checked
    secs = sections(aot)
    made = []

    def run(data):
        made.append(1)
        mod = os.path.join(scratch, "m-%d.aot" % len(made))
        with open(mod, "wb") as f:
            f.write(data)
        d = os.path.join(scratch, "in-%d.img" % len(made))
        wbio.build_input(d, mod, ["m.wasm"], stdin=io.BytesIO(b""),
                         params=wbio.pack_params(**PARAMS, aot=True))
        j, c = os.path.join(scratch, "r.json"), os.path.join(scratch, "console.txt")
        for f in (j, c):
            if os.path.exists(f):
                os.remove(f)
        p = subprocess.run([sys.executable, WASMBOX_TEST, "run", "--json", j, "--console", c,
                            "--kernel", KERNEL, "--input-disk", d, src],
                           capture_output=True, timeout=900)
        r = {"status": "usage", "stderr": p.stderr[-300:]}
        if os.path.exists(j):
            with open(j) as f:
                r = json.load(f)
        con = b""
        if os.path.exists(c):
            with open(c, "rb") as f:
                con = f.read()
        return r, con

    def put(at, fmt, v):
        b = bytearray(aot)
        struct.pack_into(fmt, b, at, v)
        return bytes(b)

    def runs(label, data):
        r, con = run(data)
        check("control: %s runs to its exit" % label,
              r.get("status") == "exit" and r.get("code") == EXIT, (r, con[-300:]))

    def refused(label, data, why):
        r, con = run(data)
        check("refused: %s (%s), nothing run" % (label, why.decode()),
              r.get("status") == "refused" and why in con, (r, con[-400:]))

    runs("the .aot as compiled", aot)

    # 1. The literal size: the first u32 of the text section's body.
    body, n = secs[SECTION_TEXT]
    lit = struct.unpack_from("<I", aot, body)[0]
    # n is 4-byte aligned, so the mapping has no padding and one byte over is out of it.
    check("the text section holds its literals (%d bytes of %d), 4-byte aligned" % (lit, n - 4),
          lit <= n - 4 and n % 4 == 0)
    why = b"invalid literal size"
    refused("a literal size one byte over the section", put(body, "<I", n - 4 + 1), why)
    refused("a literal size of 2^32 - 1", put(body, "<I", 0xFFFFFFFF), why)

    # 2. A relocation against a function: aot_func#<index>, index < the function count.
    sym = b"aot_func#%d\0" % (FUNCS - 1)
    at = aot.find(sym)
    check("the .aot has one relocation symbol %s" % sym[:-1].decode(),
          at != -1 and aot.count(sym) == 1, aot.count(sym))
    if at != -1:
        over = b"aot_func#%d\0" % FUNCS
        refused("a relocation against aot_func#%d, one past the last function" % FUNCS,
                aot[:at] + over + aot[at + len(over):], b"invalid import symbol " + over[:-1])

    # 3. The auxiliary globals' indexes, in the init data section.
    body, n = secs[SECTION_INIT_DATA]
    why = b"invalid auxiliary global index"
    for label, index, value in (("__heap_base", 2, HEAP_BASE), ("__data_end", 1, DATA_END),
                                ("the stack top", 0, STACK_TOP)):
        at = aux_index_at(aot, body, n, index, value)
        check("the .aot records %s as global %d" % (label, index), at is not None)
        if at is None:
            continue
        runs("%s's index at the last global" % label, put(at, "<I", GLOBALS - 1))
        refused("%s's index at the global count (one past)" % label, put(at, "<I", GLOBALS), why)
        refused("%s's index at 2^32 - 2" % label, put(at, "<I", 0xFFFFFFFE), why)

    # 4. The element segment's table index: the u32 before the offset expression (an i32
    # constant, ELEM_AT).
    pat = struct.pack("<III", 0, I32_CONST, ELEM_AT)
    at = aot.find(pat, body, body + n)
    check("the .aot has one element segment, in table 0 at %d" % ELEM_AT,
          at != -1 and aot.count(pat) == 1, aot.count(pat))
    if at != -1:
        why = b"invalid table index in a table segment"
        refused("the segment's table index at the table count (one past)",
                put(at, "<I", TABLES), why)
        refused("the segment's table index at 2^32 - 1", put(at, "<I", 0xFFFFFFFF), why)
        passive = bytearray(put(at, "<I", 0xFFFFFFFF))
        struct.pack_into("<I", passive, at - 8, 1)  # the segment's mode: bit 0, not active
        runs("a passive segment, its table index at 2^32 - 1", bytes(passive))

    # 6. The table's sizes: element type, flags (1: it has a maximum), growable, a pad byte,
    # then the initial and maximum sizes.
    pat = struct.pack("<BBBBII", FUNCREF, 1, 0, 0, TABLE_SIZE, TABLE_SIZE)
    at = aot.find(pat, body, body + n)
    check("the .aot has one table of %d, not growable" % TABLE_SIZE,
          at != -1 and aot.count(pat) == 1, aot.count(pat))
    if at != -1:
        why = b"size minimum must not be greater than maximum"
        grow = bytearray(put(at + 8, "<I", ELEM_AT))  # storage: ELEM_AT slots; the segment's
        grow[at + 2] = 1                               # one value lands just past them
        runs("the table's maximum over its initial size", put(at + 8, "<I", TABLE_SIZE + 1))
        refused("a growable table whose maximum is under its initial size", bytes(grow), why)
        refused("a table's maximum one under its initial size",
                put(at + 8, "<I", TABLE_SIZE - 1), why)
        # The same table as the module's one imported table: the two counts before it (0
        # imported, 1 defined) become 1 imported, the table, 0 defined.
        check("the table follows the two table counts",
              struct.unpack_from("<II", aot, at - 8) == (0, TABLES))

        def imported(table):
            return (aot[:at - 8] + struct.pack("<I", 1) + table + struct.pack("<I", 0)
                    + aot[at + 12:])
        refused("an imported table gets past the loader, to the import policy",
                imported(aot[at:at + 12]), b"import not allowed")
        refused("an imported table whose maximum is under its initial size",
                imported(aot[at:at + 8] + struct.pack("<I", TABLE_SIZE - 1)), why)

    # 5. The imported-memory count: the first u32 of the init data section.
    check("the .aot has no imported memory", struct.unpack_from("<I", aot, body)[0] == 0)
    why = b"imported memories are not supported"
    refused("an imported-memory count of 1", put(body, "<I", 1), why)
    refused("an imported-memory count of 2^32 - 1", put(body, "<I", 0xFFFFFFFF), why)

    # 7. The symbol table's length, in the relocation section: after the symbol count and
    # one offset per symbol.
    body, n = secs[SECTION_RELOCATION]
    symbols = struct.unpack_from("<I", aot, body)[0]
    at = body + 4 + 4 * symbols
    room = n - (at + 4 - body)  # what the section holds after the length
    length = struct.unpack_from("<I", aot, at)[0]
    check("the relocation section holds its %d symbols' strings (%d bytes of %d)"
          % (symbols, length, room), symbols >= 1 and 0 < length <= room)
    why = b"unexpected end"
    refused("a symbol table one byte longer than the section", put(at, "<I", room + 1), why)
    refused("a symbol table of 2^32 - 1 bytes", put(at, "<I", 0xFFFFFFFF), why)
    print("test_aot_loader: %d/%d passed" % (count - len(failures), count))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
