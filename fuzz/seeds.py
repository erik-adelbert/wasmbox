#!/usr/bin/env python3
"""Seed corpora for the loader fuzz targets (M3, #182).

  python3 -I fuzz/seeds.py WORK

Into WORK/fuzz/seeds/wasm: every module in the test cpio (unikernel/tests/), hello.wasm, and the
modules of the trap and host-call corpora (tests/security/traps/). Into WORK/fuzz/seeds/aot:
each of those compiled by the CLI's own wamrc bundle (unikernel/host/wbaot.py: its fixed flags,
in its jail), the .aot files the aot kernel would load. Names are their sha256, so reruns add
nothing twice. Modules over 1 MiB are left out: libFuzzer's inputs stay small.
"""
import hashlib
import os
import sys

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


if __name__ == "__main__":
    main()
