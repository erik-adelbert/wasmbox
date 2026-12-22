#!/usr/bin/env python3
"""Seed corpora for the fuzz targets (M3, #182, #183).

  python3 -I fuzz/seeds.py WORK

Into WORK/fuzz/seeds/wasm: every module in the test cpio (unikernel/tests/), hello.wasm, and the
modules of the trap and host-call corpora (tests/security/traps/). Into WORK/fuzz/seeds/aot:
each of those compiled by the CLI's own wamrc bundle (unikernel/host/wbaot.py: its fixed flags,
in its jail), the .aot files the aot kernel would load. Names are their sha256, so reruns add
nothing twice. Modules over 1 MiB are left out: libFuzzer's inputs stay small.

Into WORK/fuzz/seeds/tree: tree regions from the host's own builder (wbio.build_tree) over a
few small directories, one to three grants, read-only and read-write. Into seeds/input and
seeds/input-aot: input disks from wbio.build_input around the smallest module (its .aot for
input-aot): header versions 1 and 2 (3 for input-aot), with and without env, stdin, a tree
region, and output caps from 0 to 1 MiB (the target writes a few kilobytes or past its disk,
by the input).
"""
import hashlib
import io
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "unikernel", "host"))
sys.path.insert(0, os.path.join(ROOT, "tests", "security", "traps"))
sys.dont_write_bytecode = True
import wbaot  # noqa: E402
import wbio  # noqa: E402

MAX = 1 << 20


def put(d, data):
    p = os.path.join(d, hashlib.sha256(data).hexdigest())
    if not os.path.exists(p):
        with open(p, "wb") as f:
            f.write(data)


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: seeds.py WORK")
    work = sys.argv[1]
    out = os.path.join(work, "out")
    wd, ad = (os.path.join(work, "fuzz", "seeds", k) for k in ("wasm", "aot"))
    os.makedirs(wd, exist_ok=True)
    os.makedirs(ad, exist_ok=True)
    mods = []
    try:
        files = wbio.read_cpio(os.path.join(out, "tests", "tests.cpio"))
    except (OSError, ValueError) as e:
        sys.exit("seeds: the test modules (unikernel/build.sh): %s" % e)
    mods += [b for n, b in sorted(files.items()) if n.endswith(".wasm")]
    with open(os.path.join(out, "hello.wasm"), "rb") as f:
        mods.append(f.read())
    try:  # the trap and host-call corpora (#179, #180), once they are in the tree
        import test_hostcalls  # noqa: E402
        import test_traps  # noqa: E402
    except ImportError:
        print("seeds: no trap corpora in this tree, left out", file=sys.stderr)
    else:
        mods += [wasm for _, wasm, _, _ in test_traps.cases()]
        for fn, sig in sorted(test_hostcalls.SIGS.items()):
            for _, args, data, _ in test_hostcalls.variants(fn, sig)[:2]:
                mods.append(test_hostcalls.module(fn, sig, args, data))
    mods = [m for m in mods if len(m) <= MAX]
    for m in mods:
        put(wd, m)
    bundle = wbaot.bundle_dir(work)
    n = 0
    for m in mods:
        try:
            aot = wbaot.compile_to(m, bundle)
        except wbaot.CompileError as e:
            print("seeds: a module didn't compile (%s), skipped" % e, file=sys.stderr)
            continue
        if len(aot) <= MAX:
            put(ad, aot)
            n += 1
    print("seeds: %d wasm, %d aot" % (len(os.listdir(wd)), len(os.listdir(ad))))
    small, aot = min(mods, key=len), None
    for m in sorted(mods, key=len):  # the smallest module wamrc takes
        try:
            small, aot = m, wbaot.compile_to(m, bundle)
            break
        except wbaot.CompileError:
            continue
    with tempfile.TemporaryDirectory(prefix="wasmbox-seeds.") as tmp:
        disks(work, tmp, small, aot)


def trees(tmp):
    """Tree regions: (name, bytes)."""
    def make(name, files):
        d = os.path.join(tmp, name)
        for rel, data in files.items():
            p = os.path.join(d, rel)
            if data is None:
                os.makedirs(p, exist_ok=True)
                continue
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "wb") as f:
                f.write(data)
            if rel.endswith(".sh"):
                os.chmod(p, 0o755)
        os.makedirs(d, exist_ok=True)
        return d

    empty = make("empty", {})
    flat = make("flat", {"a.txt": b"alpha\n", "b": b"", "run.sh": b"#!/bin/sh\n"})
    deep = make("deep", {"d/e/f/g.bin": bytes(range(256)) * 5, "d/e/h": b"h", "d/x": None,
                         "top": b"t" * 4097})
    mid = make("mid", {"m.bin": b"m" * 1500})
    lim = 1 << 20
    return [wbio.build_tree(g, lim) for g in (
        [(empty, "/data", False)], [(empty, "/data", True)], [(flat, "/in", False)],
        [(flat, "/work", True)], [(deep, "/a/b", True)], [(mid, "/mid", True)],
        [(flat, "/in", False), (deep, "/out", True)],
        [(deep, "/x", True), (empty, "/y", True), (flat, "/z/w", False)])]


def disks(work, tmp, wasm, aot):
    td, di, da = (os.path.join(work, "fuzz", "seeds", k) for k in ("tree", "input", "input-aot"))
    for d in (td, di, da):
        os.makedirs(d, exist_ok=True)
    tr = trees(tmp)
    for t in tr:
        put(td, t)
    mods = {}
    if aot is None:
        print("seeds: no module compiled, no input-aot seeds", file=sys.stderr)
    for k, data in (("wasm", wasm), ("aot", aot)):
        if data is None:
            continue
        mods[k] = os.path.join(tmp, "m." + k)
        with open(mods[k], "wb") as f:
            f.write(data)
    mib = 1 << 20

    def disk(d, mod, **kw):
        p = os.path.join(tmp, "disk.img")
        if os.path.exists(p):
            os.remove(p)
        if "stdin" in kw:
            kw["stdin"] = io.BytesIO(kw["stdin"])
        wbio.build_input(p, mod, **kw)
        with open(p, "rb") as f:
            put(d, f.read())

    for d, mod, aot_mark in ((di, mods["wasm"], False), (da, mods.get("aot"), True)):
        if mod is None:
            continue
        def params(out_cap, tree_cap=0, fuel=0):
            return wbio.pack_params("a1", 64 * mib, out_cap, tree_cap, fuel, aot=aot_mark)
        fuel = 0 if aot_mark else 1000
        if not aot_mark:  # version 1: the kernel command line gives the parameters
            disk(d, mod, argv=["m.wasm"])
            disk(d, mod, argv=["m.wasm", "x", ""], env=["A=1", "B="], stdin=b"in\n" * 2000,
                 tree=tr[6])
        disk(d, mod, argv=["m"], params=params(mib))
        disk(d, mod, argv=["m", "-v"], env=["HOME=/"], stdin=b"", params=params(100))
        disk(d, mod, argv=["m"], stdin=b"x" * 5000, params=params(50000, fuel=fuel))
        disk(d, mod, argv=["m", "arg"], tree=tr[3], params=params(8, tree_cap=mib))
        disk(d, mod, argv=["m"], env=["K=v"] * 3, stdin=b"s", tree=tr[7],
             params=params(0, tree_cap=mib))
    print("seeds: %d tree, %d input, %d input-aot" % tuple(len(os.listdir(d))
                                                          for d in (td, di, da)))


if __name__ == "__main__":
    main()
