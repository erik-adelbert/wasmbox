#!/usr/bin/env python3
"""The blessed list and the build of its .aot files (#150, ADR 0009 decision 11).

- unikernel/blessed.json parses: every pin a sha256, names plain and unique, https URLs; its
  wamrc pins are wbaot's flags.
- A list with a bad pin, URL, name, size or member, or two runtimes with one wasm (#151 picks
  by the wasm's sha256), is refused.
- The build (unikernel/host/wbblessed.py, through unikernel/build-blessed.sh) refuses, writing
  nothing and removing a stale file of the same name:
  - an .aot whose sha256 isn't the pinned one;
  - an .aot with an LSE atomic (wbaot's check), even one the list would pin;
  - a wasm whose sha256 isn't the pinned one (before any compile);
  - a wamrc bundle other than the pinned one, or flags other than the list's.
  These run the hostile stand-in (fakewamrc, as test_wamrc does) on lists made for the test;
  its .aot's sha256 comes from wbaot directly. An .aot the list doesn't name is removed.
- Where the build ran (CI's TCG job), out/blessed/ holds each runtime's .aot with exactly its
  pinned sha256 and size, and no LSE atomic.
"""
import copy
import hashlib
import json
import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
sys.path.insert(0, os.path.join(ROOT, "unikernel", "host"))
sys.path.insert(0, HERE)
sys.dont_write_bytecode = True
import wbaot  # noqa: E402
import wbblessed  # noqa: E402
import wbcli  # noqa: E402

WORK = wbcli.work_dir()
OUT = os.path.join(WORK, "out")
BUNDLE = wbaot.bundle_dir(WORK)
FAKE = os.path.join(OUT, "wamrc-fake", "fakewamrc")

failures, count = [], 0


def check(name, cond, detail=""):
    global count
    count += 1
    print(("  ok    " if cond else "  FAIL  ") + name + ("" if cond else " %s" % (detail,)))
    if not cond:
        failures.append(name)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def main():
    if not os.path.isfile(os.path.join(BUNDLE, "SHA256SUMS")):
        print("test_blessed: missing %s (unikernel/build-wamrc.sh)" % BUNDLE)
        return 1
    if not os.path.isfile(FAKE):
        import test_wamrc
        test_wamrc.build_fake()
    scratch = tempfile.mkdtemp(prefix="wasmbox-blessed-test.")
    try:
        return run(scratch)
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


def run(scratch):
    # The list.
    try:
        real = wbblessed.load()
        why = None
    except (wbblessed.BlessedError, ValueError, OSError) as e:
        real, why = None, str(e)
    check("blessed.json parses, every pin a sha256", real is not None, why)
    check("its runtimes: quickjs and cpython",
          real and [r["name"] for r in real["runtimes"]] == ["quickjs", "cpython"])
    check("its wamrc flags are wbaot's", real and
          real["wamrc"]["flags"] == list(wbaot.WAMRC_FLAGS), real and real["wamrc"])
    for field, value, says in (("aot_sha256", "00" * 31, "aot_sha256"),
                               ("url", "http://example.org/x.wasm", "https"),
                               ("name", "Py thon", "name"), ("name", "\u01c6\u00df", "name"),
                               ("aot_size", True, "aot_size"),
                               ("aot_size", wbaot.OUT_MAX + 1, "aot_size"),
                               ("member", ["x"], "member"), ("member", "../x", "member"),
                               ("wasm_sha256", real["runtimes"][1]["wasm_sha256"],
                                "another runtime")):
        bad = copy.deepcopy(real)
        bad["runtimes"][0][field] = value
        p = os.path.join(scratch, "bad.json")
        with open(p, "w") as f:
            json.dump(bad, f)
        try:
            wbblessed.load(p)
            why = None
        except wbblessed.BlessedError as e:
            why = str(e)
        check("a list with a bad %s (%r) refused, saying so" % (field, value),
              why is not None and says in why, why)

    # The build's refusals, with the stand-in for wamrc and a list made here.
    def a_list(act, aot_sha=None, aot_size=None, **over):
        module = (act + "\n").encode()
        r = {"name": "fake", "version": "test", "url": "https://example.invalid/fake.wasm",
             "url_sha256": sha(module), "member": None, "wasm_sha256": sha(module),
             "wasm_size": len(module), "aot_sha256": aot_sha or "11" * 32,
             "aot_size": aot_size or 1}
        r.update(over)
        b = copy.deepcopy(real)
        b["runtimes"] = [r]
        return b, module

    out = os.path.join(scratch, "out")
    os.makedirs(out)
    target = os.path.join(out, "fake.aot")

    def build(blessed, module, stale=True):
        if stale:
            with open(target, "wb") as f:
                f.write(b"a stale, once-good file")
        try:
            wbblessed.build(WORK, blessed=blessed, out=out, compile_kw={"wamrc": FAKE},
                            fetcher=lambda r, m: module, log=open(os.devnull, "w"))
            return None
        except (wbblessed.BlessedError, wbaot.CompileError) as e:
            return str(e)

    # What the stand-in's well-formed .aot is, from wbaot directly, to pin it.
    blessed, module = a_list("plain")
    fake_aot = wbaot.compile_to(module, BUNDLE, wamrc=FAKE)
    got_sha, got_size = sha(fake_aot), len(fake_aot)
    blessed, module = a_list("plain", got_sha, got_size)
    why = build(blessed, module)
    check("control: an .aot with the pinned sha256 is written, and listed in blessed.txt",
          why is None and os.path.isfile(target) and sha(open(target, "rb").read()) ==
          got_sha and got_sha in open(os.path.join(out, "blessed.txt")).read(), why)
    orphan = os.path.join(out, "gone.aot")
    with open(orphan, "wb") as f:
        f.write(b"a runtime the list no longer names")
    build(blessed, module, stale=False)
    check("an .aot the list doesn't name is removed by the next build",
          not os.path.exists(orphan) and os.path.isfile(target))

    blessed, module = a_list("plain", "22" * 32, got_size)
    why = build(blessed, module)
    check("an .aot whose sha256 isn't the pinned one: refused, the stale file removed",
          why is not None and "not the pinned bytes" in why and not os.path.exists(target), why)

    blessed, module = a_list("lse")
    why = build(blessed, module)
    check("an .aot with an LSE atomic: refused (wbaot), the stale file removed",
          why is not None and "LSE" in why and not os.path.exists(target), why)

    blessed, module = a_list("plain", got_sha, got_size, wasm_sha256="33" * 32)
    why = build(blessed, module)
    check("a wasm whose sha256 isn't the pinned one: refused, the stale file removed",
          why is not None and "wasm sha256" in why and not os.path.exists(target), why)

    blessed, module = a_list("plain", got_sha, got_size)
    blessed["wamrc"]["bundle_sha256sums"] = "44" * 32
    why = build(blessed, module)
    check("a wamrc bundle other than the pinned one: refused, the stale file removed",
          why is not None and "SHA256SUMS" in why and not os.path.exists(target), why)

    blessed, module = a_list("plain", got_sha, got_size)
    blessed["wamrc"]["flags"] = blessed["wamrc"]["flags"][:-1]
    why = build(blessed, module)
    check("flags other than the list's: refused, the stale file removed",
          why is not None and "flags" in why and not os.path.exists(target), why)

    # The real build's output, where it ran.
    built = os.path.join(OUT, "blessed")
    if os.path.isdir(built):
        for r in real["runtimes"]:
            p = os.path.join(built, r["name"] + ".aot")
            try:
                data = wbaot.read_output(p)
                ok = sha(data) == r["aot_sha256"] and len(data) == r["aot_size"]
                why = None
            except (OSError, wbaot.CompileError) as e:
                ok, why = False, str(e)
            check("built: %s.aot has the pinned sha256 and size, no LSE atomic" % r["name"],
                  ok, why)
    else:
        print("  (no %s: unikernel/build-blessed.sh not run here)" % built)

    print("test_blessed: %d/%d passed" % (count - len(failures), count))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
