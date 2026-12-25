#!/usr/bin/env python3
"""Run I/O and memory-limit security tests (#38, #39; ADR 0004).

The guest is the enforcement point for the input disk: each crafted disk below breaks one rule
of unikernel/io-format.md, and the guest must refuse the run (status `refused`) without running
the module, and without writing the input disk. A module must not be able to forge its result
through its own output. The memory limit must hold for a hostile module.

Crafted disks go through the test launcher (unikernel/tests/wasmbox-test): the product CLI
refuses --input-disk (ADR 0009 decision 4), which this file checks first.

Modules are raw wasm built here (no compiler needed on the Pi). Needs the product kernel from
unikernel/build.sh; QEMU as for unikernel/host/wasmbox (kvm when /dev/kvm is usable, else tcg).
Usage: tests/security/runio/test_runio.py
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
sys.path.insert(0, os.path.dirname(HERE))  # tests/security, for wbmon
import wbmon  # noqa: E402
HOST = os.path.join(ROOT, "unikernel", "host")
WASMBOX = os.path.join(HOST, "wasmbox")
WASMBOX_TEST = os.path.join(os.path.dirname(HOST), "tests", "wasmbox-test")  # --input-disk
sys.path.insert(0, HOST)
sys.dont_write_bytecode = True
import wbcli  # noqa: E402
import wbio  # noqa: E402

SCRATCH = tempfile.mkdtemp(prefix="wasmbox-sec.")
MiB = 1 << 20
failures, count = [], 0


def check(name, cond, detail=""):
    global count
    count += 1
    print(("  ok    " if cond else "  FAIL  ") + name + ("" if cond else " %s" % (detail,)))
    if not cond:
        failures.append(name)


# --- raw wasm -------------------------------------------------------------------------------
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


def module(path, writes=(), code=0, pages=1, max_pages=None, grow=False, start=False):
    """A WASI module: memory.grow(0) if grow, each (fd, bytes) in writes is one fd_write, then
    proc_exit(code). Without memory.grow, WAMR folds the initial pages into one big page.
    With start=True the same function is also the start section (it runs at instantiation)."""
    segs, body, at = [], bytearray(b"\x41\x00\x40\x00\x1a" if grow else b""), 64
    for fd, payload in writes:  # an iovec at `at`, its bytes right after; nwritten at 0
        buf = at + 8
        segs.append((at, struct.pack("<II", buf, len(payload)) + payload))
        body += b"\x41" + sleb(fd) + b"\x41" + sleb(at) + b"\x41\x01\x41\x00\x10\x00\x1a"
        at = (buf + len(payload) + 15) & ~7
    body += b"\x41" + sleb(code) + b"\x10\x01\x0b"
    types = [b"\x60\x04\x7f\x7f\x7f\x7f\x01\x7f", b"\x60\x01\x7f\x00", b"\x60\x00\x00"]
    imports = [name("wasi_snapshot_preview1") + name("fd_write") + b"\x00\x00",
               name("wasi_snapshot_preview1") + name("proc_exit") + b"\x00\x01"]
    limits = (b"\x01" + leb(pages) + leb(max_pages)) if max_pages is not None else \
        (b"\x00" + leb(pages))
    func = b"\x00" + bytes(body)
    mod = (b"\0asm\1\0\0\0" + sec(1, vec(types)) + sec(2, vec(imports)) + sec(3, vec([b"\x02"]))
           + sec(5, vec([limits]))
           + sec(7, vec([name("_start") + b"\x00\x02", name("memory") + b"\x02\x00"]))
           + (sec(8, leb(2)) if start else b"")
           + sec(10, vec([leb(len(func)) + func]))
           + sec(11, vec([b"\x00\x41" + sleb(a) + b"\x0b" + leb(len(s)) + s for a, s in segs])))
    with open(path, "wb") as f:
        f.write(mod)
    return path


def run(mod, *flags):
    j = os.path.join(SCRATCH, "r.json")
    if os.path.exists(j):  # a run that writes no result must not be read as the last one
        os.remove(j)
    cli = WASMBOX_TEST if "--input-disk" in flags else WASMBOX
    p = subprocess.run([sys.executable, cli, "run", "--json", j, *flags, mod],
                       capture_output=True, timeout=900)
    with open(j) as f:
        return p, wbmon.note(json.load(f))


# --- a valid run first: the crafted disks start from it ----------------------------------------
RAN = b"module ran\n"
mod = module(os.path.join(SCRATCH, "ran.wasm"), [(1, RAN)], code=3)
p, r = run(mod)
check("control: the module runs (stdout, exit 3)", p.stdout == RAN and r["status"] == "exit"
      and r["code"] == 3, (p.stdout, r))

good = os.path.join(SCRATCH, "good.img")
wbio.build_input(good, mod, ["ran.wasm", "x"], ["A=1"], stdin=io.BytesIO(b"stdin"))
with open(good, "rb") as f:
    GOOD = f.read()
wbio.check_input(GOOD)
# The product CLI never boots a disk as is: it refuses --input-disk before touching the disk,
# however the option is spelled. A FIFO as the disk: reading it would block (the timeout fails
# the check).
fifo = os.path.join(SCRATCH, "disk.fifo")
os.mkfifo(fifo)
for spelling in (["--input-disk", good], ["--input-disk=" + fifo], ["--input-d", fifo],
                 ["--inp=" + good]):
    pj = os.path.join(SCRATCH, "product.json")
    try:
        p = subprocess.run([sys.executable, WASMBOX, "run", "--json", pj, *spelling, mod],
                           capture_output=True, timeout=60)
        refused = p.returncode == 2 and b"wasmbox-test" in p.stderr and p.stdout == b"" and \
            not os.path.exists(pj)
        detail = (p.returncode, p.stderr[-300:])
    except subprocess.TimeoutExpired:
        refused, detail = False, "blocked reading the disk"
    check("the product CLI refuses %s (ADR 0009 decision 4) before reading the disk, naming "
          "the test launcher" % (spelling[0].split("=")[0] + ("=..." if "=" in spelling[0] else " ...")),
          refused, detail)
p, r = run(mod, "--input-disk", good)
check("control: the crafted-disk path runs a valid disk", r["status"] == "exit" and
      r["code"] == 3 and r.get("input_disk_unchanged") is True, r)

HDR, REG = wbio.IN_HEADER, wbio.IN_REGION
_, _, n, size = HDR.unpack_from(GOOD)
regions = [list(REG.unpack_from(GOOD, HDR.size + i * REG.size)) for i in range(n)]
by_type = {t: i for i, (t, _, _, _) in enumerate(regions)}


def disk(header=None, table=None, patch=(), extra=0):
    """GOOD with a new header (magic, version, count, disk_size), table, byte patches, and
    `extra` zero bytes appended (the disk_size field unchanged unless given)."""
    d = bytearray(GOOD) + bytes(extra)
    h = list(HDR.unpack_from(GOOD))
    if header:
        for k, v in header.items():
            h[k] = v
    HDR.pack_into(d, 0, *h)
    t = table if table is not None else regions
    end = HDR.size + len(t) * REG.size
    if end > wbio.SECTOR:
        raise ValueError("table past the header sector")
    d[HDR.size:wbio.SECTOR] = bytes(wbio.SECTOR - HDR.size)
    for i, e in enumerate(t):
        REG.pack_into(d, HDR.size + i * REG.size, *e)
    for off, b in patch:
        d[off:off + len(b)] = b
    return bytes(d)


def table(**changes):
    """The good table with region fields changed: type -> {field index: value}."""
    t = [list(e) for e in regions]
    for typ, fields in changes.items():
        for k, v in fields.items():
            t[by_type[int(typ[1:])]][k] = v
    return t


argv_i, env_i, mod_i = by_type[wbio.ARGV], by_type[wbio.ENV], by_type[wbio.MODULE]
argv_off, argv_len = regions[argv_i][2], regions[argv_i][3]
env_off, env_len = regions[env_i][2], regions[env_i][3]
dup = [list(e) for e in regions]
dup[env_i][0] = wbio.ARGV

CASES = {
    "bad magic": disk(header={0: b"WBXIN\0\0\2"}),
    "unsupported version": disk(header={1: 3}),
    "region count 0": disk(header={2: 0}),
    "region count 9": disk(header={2: 9}),
    "disk_size not the device size": disk(header={3: size + wbio.SECTOR}),
    "reserved header bytes": disk(patch=[(40, b"\1")]),
    "unknown region type": disk(table=table(t3={0: 7})),
    "repeated region type": disk(table=dup),
    "region flags not zero": disk(table=table(t2={1: 1})),
    "misaligned region offset": disk(table=table(t3={2: regions[by_type[3]][2] + 1})),
    "region offset 0 (the header)": disk(table=table(t1={2: 0})),
    "regions out of order": disk(table=[regions[1], regions[0]] + regions[2:]),
    "overlapping regions": disk(table=table(t2={2: argv_off})),
    "region past the end": disk(table=table(t4={3: size})),
    "region length wraps": disk(table=table(t4={3: (1 << 64) - 1})),
    "no module region": disk(header={2: n - 1}, table=[e for e in regions if e[0] != 4]),
    "no argv region": disk(header={2: n - 1}, table=[e for e in regions if e[0] != 1]),
    "argv empty": disk(table=table(t1={3: 0})),
    "argv not NUL-terminated": disk(patch=[(argv_off + argv_len - 1, b"x")]),
    "env not NUL-terminated": disk(patch=[(env_off + env_len - 1, b"x")]),
    "env entry without =": disk(patch=[(env_off, b"AX1")]),
    "env entry with empty name": disk(patch=[(env_off, b"=")]),
}
for label, data in CASES.items():
    try:
        wbio.check_input(data)
        sane = False
    except ValueError:
        sane = True
    path = os.path.join(SCRATCH, "bad.img")
    with open(path, "wb") as f:
        f.write(data)
    p, r = run(mod, "--input-disk", path)
    check("input disk, %s: the host's validator and the guest both refuse it" % label,
          sane and r["status"] == "refused" and RAN not in p.stdout and
          r.get("input_disk_unchanged") is True, (sane, p.stdout[:80], r.get("status")))

# --- version 2: the run's parameters on the disk, the kernel's as ceilings (ADR 0006) --------
# wasmbox's command line gives the ceilings: --memory (64 MiB by default), --max-output (1 MiB),
# the tree cap (0 without a :rw grant), --fuel (none). The header's values must not exceed them.
V2 = dict(tag="c0ffee", memory=64 * MiB, out_cap=MiB, tree_cap=0, fuel=0)


def v2disk(mod_=None, patch=(), tree=None, **changes):
    d = os.path.join(SCRATCH, "v2.img")
    wbio.build_input(d, mod_ or mod, ["ran.wasm", "x"], ["A=1"], stdin=io.BytesIO(b"stdin"),
                     tree=tree, params=wbio.pack_params(**dict(V2, **changes)))
    if patch:  # past pack_params' own checks
        with open(d, "r+b") as f:
            for off, b in patch:
                f.seek(off)
                f.write(b)
    return d


def v2run(d, *flags):
    """(host validator accepts, process, result, the guest's console)."""
    with open(d, "rb") as f:
        data = f.read()
    try:
        wbio.check_input(data)
        sane = True
    except ValueError:
        sane = False
    c = os.path.join(SCRATCH, "v2-console.txt")
    p, r = run(mod, "--input-disk", d, "--console", c, *flags)
    with open(c, "rb") as f:
        return sane, p, r, f.read()


sane, p, r, console = v2run(v2disk())
check("v2: parameters at the kernel's ceilings run; the header's tag is the run's",
      sane and r["status"] == "exit" and r["code"] == 3 and p.stdout == RAN and
      b"wamr[c0ffee]:" in console, (sane, r, console[-300:]))
sane, p, r, _ = v2run(v2disk(out_cap=4))
check("v2: a lower output cap in the header applies (output-limit)",
      sane and r["status"] == "output-limit" and RAN not in p.stdout, (sane, r))
two = module(os.path.join(SCRATCH, "two-pages.wasm"), [(1, RAN)], pages=2, grow=True)
sane, p, r, c = v2run(v2disk(two, memory=65536))
check("v2: a lower memory limit in the header applies (2 pages over 64 KiB: refused)",
      sane and r["status"] == "refused" and RAN not in p.stdout and
      b"wamr[c0ffee]: memory: 128 KiB initial, 128 KiB maximum, limit 64 KiB" in c,
      (sane, r, c[-200:]))
sane, p, r, _ = v2run(v2disk(fuel=1000), "--fuel", "1000")
check("v2: fuel at the kernel's ceiling runs (fuel kernel)",
      sane and r["status"] == "exit" and p.stdout == RAN, (sane, r))
sane, p, r, _ = v2run(v2disk(fuel=1), "--fuel", "1000")
# The same module exits under the ceiling's 1000 (above), so status fuel is the header's limit.
# WAMR's metering doesn't stop at exactly one instruction: the write may still happen.
check("v2: a lower fuel in the header applies (1 instruction: status fuel, not exit)",
      sane and r["status"] == "fuel", (sane, r))
sane, p, r, c = v2run(v2disk(fuel=1000))
check("v2: header fuel on the product kernel (no metering): refused",
      sane and r["status"] == "refused" and RAN not in p.stdout and b"no metering" in c,
      (sane, r, c[-200:]))

# The tree cap reaches copy-out: a :rw grant's budget is the header's, under the kernel's -T
# (wasmbox's --dir-out-max). A 100-byte file: written back at the ceiling, skipped under a
# 1-byte cap, refused above the ceiling.
rwdir = os.path.join(SCRATCH, "rw")
os.mkdir(rwdir)
with open(os.path.join(rwdir, "f"), "wb") as f:
    f.write(b"y" * 100)
rwtree = wbio.build_tree([(rwdir, "/w", True)], 64 * MiB)
for cap, flags, want in ((64 * MiB, (), "written back"), (1, (), "skipped"),
                         (2 * MiB, ("--dir-out-max", "1M"), "refused")):
    sane, p, r, c = v2run(v2disk(tree=rwtree, tree_cap=cap), "--dir", rwdir + ":/w:rw", *flags)
    got = r["status"] if r["status"] != "exit" else (
        "written back" if r["grants"][0]["written_back"] else "skipped")
    check("v2, :rw grant, header tree cap %d: %s" % (cap, want),
          sane and got == want and (want != "refused" or b"tree cap above" in c) and
          (want == "refused" or p.stdout == RAN), (sane, r, c[-200:]))

OVER = {  # label: (wasmbox flags, header values, the guest's reason)
    "memory above the kernel's": ((), dict(memory=128 * MiB), b"memory above"),
    "output cap above the kernel's": ((), dict(out_cap=2 * MiB), b"output cap above"),
    "a tree cap without the kernel's": ((), dict(tree_cap=1), b"tree cap above"),
    "no fuel under the kernel's fuel": (("--fuel", "1000"), dict(fuel=0), b"fuel above"),
    "fuel above the kernel's": (("--fuel", "1000"), dict(fuel=1001), b"fuel above"),
}
for label, (flags, changes, why) in OVER.items():
    sane, p, r, c = v2run(v2disk(**changes), *flags)
    check("v2, %s: the guest refuses it, the module never runs" % label,
          sane and r["status"] == "refused" and RAN not in p.stdout and why in c and
          r.get("input_disk_unchanged") is True, (sane, p.stdout[:80], r.get("status"), c[-200:]))

at = wbio.IN_PARAMS_AT
BAD = {  # label: (patch, the guest's reason)
    "empty tag": ([(at, bytes(16))], b"params: tag"),
    "tag not lowercase hex": ([(at, b"C0FFEE")], b"params: tag"),
    "NUL inside the tag": ([(at + 2, b"\0")], b"params: tag"),
    "memory 0": ([(at + 16, struct.pack("<Q", 0))], b"params: memory"),
    "memory not a multiple of 64 KiB": ([(at + 16, struct.pack("<Q", MiB + 512))],
                                        b"params: memory"),
    "memory above 4 GiB": ([(at + 16, struct.pack("<Q", (1 << 32) + 65536))],
                           b"params: memory"),
    "fuel above 2^31-1": ([(at + 40, struct.pack("<I", 1 << 31))], b"params: fuel"),
    "a byte after the parameters": ([(at + 44, b"\1")], b"reserved header bytes"),
}
for label, (patch, why) in BAD.items():
    sane, p, r, c = v2run(v2disk(patch=patch))
    check("v2, %s: the host's validator and the guest both refuse it" % label,
          not sane and r["status"] == "refused" and RAN not in p.stdout and why in c and
          r.get("input_disk_unchanged") is True, (sane, p.stdout[:80], r.get("status"), c[-200:]))
p, r = run(mod, "--input-disk", (lambda d: (open(d, "wb").write(disk(patch=[(at, b"a")])), d)[1])(
    os.path.join(SCRATCH, "v1params.img")))
check("v1 with bytes in the parameter block: refused (reserved in version 1)",
      r["status"] == "refused" and RAN not in p.stdout and
      r.get("input_disk_unchanged") is True, r.get("status"))

# argv and env over the guest's 64 KiB caps (io-format.md "Sizes").
for typ in ("argv", "env"):
    big = os.path.join(SCRATCH, "big.img")
    try:
        wbio.build_input(big, mod, ["m"] + (["x" * 70000] if typ == "argv" else []),
                         ["A=" + "x" * 70000] if typ == "env" else [])
        check("%s over 64 KiB: the host refuses to build it" % typ, False)
    except ValueError:
        check("%s over 64 KiB: the host refuses to build it" % typ, True)

# --- output: the module can't forge its result ----------------------------------------------
fake = (wbio.OUT_RECORD.pack(3, 0, 0, 8) + wbio.STATUS.pack(0, wbio.KIND_EXIT)
        + wbio.OUT_RECORD.pack(0, 0, 0, 0))
forge = module(os.path.join(SCRATCH, "forge.wasm"), [(1, fake), (2, fake), (1, b"\0" * 600)],
               code=5)
p, r = run(forge)
check("output: status-shaped bytes in stdout and stderr stay data; the real exit is 5",
      r["status"] == "exit" and r["code"] == 5 and p.stdout == fake + b"\0" * 600 and
      p.stderr.startswith(fake), (r, p.stdout[:40]))
p, r = run(forge, "--max-output", "20")
# Since #41 a write past the cap stops the module: the forged status still doesn't count, the
# run ends output-limit (124), and what is returned is a prefix of the forged bytes (data).
check("output: forged records at the cap stay data; the module is stopped (output-limit)",
      r["status"] == "output-limit" and p.returncode == 124 and r["truncated"] and
      len(p.stdout) <= 12 and fake.startswith(p.stdout), (p.stdout, r))

flood = module(os.path.join(SCRATCH, "flood.wasm"), [(1, b"x" * 3000)] * 3, code=0)
p, r = run(flood, "--max-output", "4096")
# Status output-limit, not exit: the proc_exit(0) after the writes never runs (code is the
# status record's, 0 for every kind but exit, io-format.md).
check("output: a module writing past the cap is stopped there; its exit 0 never happens",
      r["status"] == "output-limit" and p.returncode == 124 and
      p.stdout == b"x" * 4080, (len(p.stdout), r))

early = module(os.path.join(SCRATCH, "early-flood.wasm"), [(1, b"x" * 3000)] * 3, code=0,
               start=True)
p, r = run(early, "--max-output", "4096")
check("output: a flood from the start section (before _start) is stopped there too",
      r["status"] == "output-limit" and p.returncode == 124 and
      p.stdout == b"x" * 4080, (len(p.stdout), r))

# --- memory limit (#39) ---------------------------------------------------------------------
for grow in (True, False):
    how = "with memory.grow" if grow else "without memory.grow (one big WAMR page)"
    over = module(os.path.join(SCRATCH, "over.wasm"), [(1, RAN)], pages=128, grow=grow)
    p, r = run(over, "--memory", "4M")
    check("memory: 8 MiB initial over a 4 MiB limit, %s: refused, never run" % how,
          r["status"] == "refused" and RAN not in p.stdout, r)
    p, r = run(over, "--memory", "8M")
    check("memory: 8 MiB initial at an 8 MiB limit, %s: runs" % how,
          r["status"] == "exit" and RAN in p.stdout, r)
big_max = module(os.path.join(SCRATCH, "bigmax.wasm"), [(1, RAN)], pages=1, max_pages=65536)
p, r = run(big_max, "--memory", "1M")
check("memory: a module declaring a 4 GiB maximum runs under a 1 MiB limit", r["status"] ==
      "exit" and RAN in p.stdout, r)

# --- version 3: the AOT mark (ADR 0009 decisions 3 and 4) -------------------------------------
# A well-formed AOT-marked disk (version 2's block, then aot = 1). The product and fuel kernels
# refuse it before running anything: only the aot kernel takes version 3.
v3 = os.path.join(SCRATCH, "v3.img")
wbio.build_input(v3, mod, ["ran.wasm", "x"], ["A=1"], stdin=io.BytesIO(b"stdin"),
                 params=wbio.pack_params(**V2, aot=True))
with open(v3, "rb") as f:
    V3 = f.read()
wbio.check_input(V3, aot=True)  # what the aot kernel would accept
for kernel_flags, which in (((), "product"), (("--fuel", "1000"), "fuel")):
    c = os.path.join(SCRATCH, "v3-console.txt")
    p, r = run(mod, "--input-disk", v3, "--console", c, *kernel_flags)
    with open(c, "rb") as f:
        con = f.read()
    check("v3: the %s kernel refuses an AOT-marked disk (unsupported version), never runs it"
          % which, r["status"] == "refused" and RAN not in p.stdout and
          b"unsupported version" in con and r.get("input_disk_unchanged") is True,
          (r.get("status"), con[-200:]))

# The test launcher boots an AOT-marked disk only on a kernel that refuses it or a test kernel:
# never on the product's aot kernel, nor on a kernel outside the build's out/ (exit 2, before
# any boot). The aot kernel need not exist: the refusal comes first. The aot kernel takes
# nothing but marked disks (#146, tests/security/aot/), so no crafted disk runs native code on it.
aot_kernel = os.path.join(wbcli.work_dir(), "out", "aot", "wasmbox_qemu-arm64")
product_kernel = os.path.join(wbcli.work_dir(), "out", "product", "wasmbox_qemu-arm64")
elsewhere = os.path.join(SCRATCH, "kernel-copy")
shutil.copyfile(product_kernel, elsewhere)
lookalike = os.path.join(SCRATCH, "out", "product", "wasmbox_qemu-arm64")  # not the build's out/
os.makedirs(os.path.dirname(lookalike))
shutil.copyfile(product_kernel, lookalike)
via_link = os.path.join(SCRATCH, "aot-link")
os.symlink(aot_kernel, via_link)
for kernel, which in ((aot_kernel, "the product's aot kernel"),
                      (via_link, "the aot kernel through a symlink"),
                      (elsewhere, "a kernel outside out/"),
                      (lookalike, "a kernel in a look-alike out/product/")):
    pj = os.path.join(SCRATCH, "v3.json")
    p = subprocess.run([sys.executable, WASMBOX_TEST, "run", "--json", pj, "--kernel", kernel,
                        "--input-disk", v3, mod], capture_output=True, timeout=60)
    check("the test launcher refuses an AOT-marked disk on %s, before booting" % which,
          p.returncode == 2 and b"AOT-marked" in p.stderr and not os.path.exists(pj),
          (p.returncode, p.stderr[-300:]))
# Control: the same kernel copy boots an unmarked disk (the refusal is the mark's).
p, r = run(mod, "--input-disk", good, "--kernel", elsewhere)
check("control: a kernel outside out/ boots an unmarked crafted disk", r["status"] == "exit"
      and r["code"] == 3, r)

wbmon.report(check)
print("test_runio: %d/%d passed" % (count - len(failures), count))
sys.exit(1 if failures else 0)
