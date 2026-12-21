#!/usr/bin/env python3
"""The aot kernel's input rules (#146; ADR 0009 decisions 2 and 3): it runs native code only from
an .aot on a marked input disk (version 3), with no fuel, and never from the M1 initrd path.

Each case boots the `aottest` kernel, the aot kernel's exact code built apart (only its build
timestamp differs): the test launcher boots crafted marked disks on it and never on `aot` itself
(ADR 0009 decision 4, tests/security/runio/). Every refusal must name its rule on the console,
leave the input disk unchanged, and run nothing.

- control: a marked disk with a real .aot runs it to its exit;
- refused: an unmarked .aot (versions 1 and 2), wasm under the mark, fuel in the header, a mark
  other than 1, fuel on the kernel command line (--fuel), an XIP .aot, an .aot without its
  relocation section, and a boot with no disks (the initrd path, through unikernel/run.sh);
- aotdeny (the aot kernel refusing every execute grant): the real .aot fails to load;
- assertions on (decision 9, M1 gap 1: an execute fault is stopped only by an assertion):
  Unikraft's CONFIG_LIBUKDEBUG_ENABLE_ASSERT in unikernel/defconfig, which every variant
  builds from (always checked), and in the effective config of each aot-family kernel built on
  this machine (CI's TCG job builds aottest and aotsep; the KVM job gets only images); WAMR's
  plain assert() stays on because nothing defines NDEBUG for its sources (WAMR's bh_assert is
  off, BH_DEBUG=0, as in its release builds: unikernel/README.md);
- aotsep (the loader never merging .text with .data, patches/wamr-test-no-merge.patch): the
  merge is compiled out (its warning string is in aottest's image, not in aotsep's); the
  separate-mapping path loads and runs the real .aot under the seal, and refuses an .aot
  without its relocation section (mapped, never made RX) and XIP (refused before any text);
- sealed exec (ADR 0009 decision 8): the sealprobe kernel (sealprobe.c) drives the mapping layer
  as a loader would; every check it prints must be ok (one grant, inside the load, then sealed).

The .aot is cpu_work.wasm compiled here by the product's wamrc (the pinned bundle, out/wamrc/,
in its jail: wbaot), as `wasmbox run --aot` compiles; the crafted ones are made from it.
Needs: unikernel/build.sh aottest aotdeny sealprobe aotsep (aottest: or the bench artifact's copy of
it, installed at out/aottest/), unikernel/tests/run-tests.sh (cpu_work.wasm; MODULES_ONLY=1 builds
just the modules), unikernel/build-wamrc.sh (the bundle).
Usage: tests/security/aot/test_aot_kernel.py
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
RUN_SH = os.path.join(ROOT, "unikernel", "run.sh")
sys.path.insert(0, HOST)
sys.dont_write_bytecode = True
import wbaot  # noqa: E402
import wbcli  # noqa: E402
import wbio  # noqa: E402

OUT = os.path.join(wbcli.work_dir(), "out")
KERNEL = os.path.join(OUT, "aottest", "wasmbox_qemu-arm64")
DENY_KERNEL = os.path.join(OUT, "aotdeny", "wasmbox_qemu-arm64")
SEP_KERNEL = os.path.join(OUT, "aotsep", "wasmbox_qemu-arm64")
SEAL_KERNEL = os.path.join(OUT, "sealprobe", "wasmbox_qemu-arm64")
HELLO_CPIO = os.path.join(OUT, "hello.cpio")
BUNDLE = wbaot.bundle_dir(wbcli.work_dir())
WASM = os.path.join(OUT, "tests", "rootfs", "cpu_work.wasm")
MiB = 1 << 20
PARAMS = dict(tag="a07", memory=64 * MiB, out_cap=MiB, tree_cap=0, fuel=0)
SECTION_RELOCATION = 5

failures, count = [], 0


def check(name, cond, detail=""):
    global count
    count += 1
    print(("  ok    " if cond else "  FAIL  ") + name + ("" if cond else " %s" % (detail,)))
    if not cond:
        failures.append(name)


def sections(data):
    """An .aot's sections: [(type, offset of the section header, end)]; each header is 4-byte
    aligned, and the end is the body's last byte + 1, before any padding."""
    out, off = [], 8
    while off < len(data):
        off = (off + 3) & ~3
        t, n = struct.unpack_from("<II", data, off)
        out.append((t, off, off + 8 + n))
        off += 8 + n
    return out


def main():
    if not os.path.isfile(KERNEL):  # CI's kvm job: the bench artifact's aottest build
        src = os.path.join(OUT, "bench", "aot", "wasmbox_qemu-arm64")
        if os.path.isfile(src):
            os.makedirs(os.path.dirname(KERNEL), exist_ok=True)
            shutil.copyfile(src, KERNEL)
    scratch = tempfile.mkdtemp(prefix="wasmbox-aot.")
    global WASM
    cpio = os.path.join(OUT, "tests", "tests.cpio")
    if not os.path.isfile(WASM) and os.path.isfile(cpio):  # CI's kvm job: only the cpio
        WASM = os.path.join(scratch, "cpu_work.wasm")
        with open(WASM, "wb") as f:
            f.write(wbio.read_cpio(cpio)["cpu_work.wasm"])
    for f, how in ((KERNEL, "unikernel/build.sh aottest"), (WASM, "unikernel/tests/run-tests.sh"),
                   (DENY_KERNEL, "unikernel/build.sh aotdeny"),
                   (SEP_KERNEL, "unikernel/build.sh aotsep"),
                   (SEAL_KERNEL, "unikernel/build.sh sealprobe"),
                   (HELLO_CPIO, "unikernel/build.sh"),
                   (os.path.join(BUNDLE, "SHA256SUMS"), "unikernel/build-wamrc.sh")):
        if not os.path.isfile(f):
            print("test_aot_kernel: missing %s (%s)" % (f, how))
            return 1
    aot = wbaot.compile_to(wbaot.read_module(WASM), BUNDLE)  # the jail; LSE checked
    secs = sections(aot)
    check("the .aot starts with its magic and ends with its relocation section",
          aot[:4] == b"\0aot" and secs and secs[0][0] == 0 and
          secs[-1][0] == SECTION_RELOCATION and secs[-1][2] == len(aot), secs)

    def module(name, data):
        p = os.path.join(scratch, name)
        with open(p, "wb") as f:
            f.write(data)
        return p

    # XIP: the target info section's e_type (4 bytes into its body), REL 1 -> XIP 4.
    xip = bytearray(aot)
    struct.pack_into("<H", xip, secs[0][1] + 8 + 4, 4)
    crafted = {"real": module("real.aot", aot), "xip": module("xip.aot", bytes(xip)),
               "norel": module("norel.aot", aot[:secs[-2][2]]), "wasm": WASM}
    made = []

    def disk(mod, version=3, patch=()):
        """A fresh disk file per call: a later case never overwrites an earlier one's."""
        made.append(mod)
        d = os.path.join(scratch, "in-%d.img" % len(made))
        params = None if version == 1 else wbio.pack_params(**PARAMS, aot=version == 3)
        wbio.build_input(d, mod, ["cpu_work.wasm", "10"], stdin=io.BytesIO(b""), params=params)
        if patch:  # past pack_params' own checks
            with open(d, "r+b") as f:
                for off, b in patch:
                    f.seek(off)
                    f.write(b)
        return d

    def run(d, *flags, kernel=KERNEL):
        j, c = os.path.join(scratch, "r.json"), os.path.join(scratch, "console.txt")
        for f in (j, c):
            if os.path.exists(f):
                os.remove(f)
        p = subprocess.run([sys.executable, WASMBOX_TEST, "run", "--json", j, "--console", c,
                            "--kernel", kernel, "--input-disk", d, *flags, WASM],
                           capture_output=True, timeout=900)
        r = {"status": "usage", "stderr": p.stderr[-300:]}
        if os.path.exists(j):
            with open(j) as f:
                r = json.load(f)
        con = b""
        if os.path.exists(c):
            with open(c, "rb") as f:
                con = f.read()
        return p, r, con

    p, r, con = run(disk(crafted["real"]))
    # Its output too: argv's "10" must arrive (a broken argv ran 0 rounds and still exited 0,
    # hiding #166).
    check("control: a marked disk with a real .aot runs it to its exit (aottest), its argv "
          "intact", r.get("status") == "exit" and r.get("code") == 0 and
          p.stdout.startswith(b"cpu_work: 10 rounds, checksum "), (r, p.stdout[:200],
                                                                     con[-300:]))

    at = wbio.IN_PARAMS_AT
    cases = [
        ("an unmarked .aot (version 2)", disk(crafted["real"], 2), (), b"unsupported version"),
        ("an unmarked .aot (version 1)", disk(crafted["real"], 1), (), b"unsupported version"),
        ("wasm under the mark", disk(crafted["wasm"]), (), b"not an AOT module"),
        ("fuel in a marked header", disk(crafted["real"], patch=[(at + 40, b"\1")]), (),
         b"params: fuel in an AOT run"),
        ("a mark other than 1", disk(crafted["real"], patch=[(at + 44, b"\2")]), (),
         b"params: aot"),
        ("fuel on the kernel command line", disk(crafted["real"]), ("--fuel", "1000"),
         b"runs only from marked disks, without fuel"),
        ("an XIP .aot", disk(crafted["xip"]), (), b"expected relocatable"),
        ("an .aot without its relocation section", disk(crafted["norel"]), (),
         b"section missing"),
    ]
    for label, d, flags, why in cases:
        with open(d, "rb") as f:
            before = f.read()
        p, r, con = run(d, *flags)
        check("refused: %s (%s), the disk unchanged, nothing run" % (label, why.decode()),
              r.get("status") == "refused" and why in con and
              r.get("input_disk_unchanged") is True and b"cpu_work" not in p.stdout,
              (r.get("status"), r.get("stderr"), con[-300:]))
        with open(d, "rb") as f:
            check("  %s: the host's copy of the disk is untouched" % label, f.read() == before)

    # No disks: the M1 initrd path, which carries no mark. Twice: the default hello (wasm), and
    # a real .aot in the initrd, the case the no-disks rule exists for (the module check alone
    # would pass it).
    initrd = os.path.join(scratch, "aot.cpio")
    with open(initrd, "wb") as f:
        f.write(wbio._cpio_entry("dev", 0o40755) + wbio._cpio_entry("tmp", 0o41777) +
                wbio._cpio_entry("cpu_work.aot", 0o100644, aot) +
                wbio._cpio_entry("TRAILER!!!", 0))  # the mount points, as write_rootfs
    for label, extra in (("hello.wasm", []), ("a real .aot", ["-i", initrd, "/cpu_work.aot"])):
        log = os.path.join(scratch, "initrd.log")
        p = subprocess.run([RUN_SH, "-k", KERNEL, "-l", log, *extra], capture_output=True,
                           timeout=900)
        with open(log, "rb") as f:
            con = f.read()
        check("refused: a boot with no disks (the initrd path, %s), nothing run" % label,
              p.returncode != 0 and b"runs only from marked disks" in con and
              b"load:" not in con and b"exited with" not in con, (p.returncode, con[-300:]))

    # aotsep: the loader's separate-mapping path, the merged one compiled out. The merge's only
    # caller logs this on failure: the string is in the image exactly when the merge is.
    merge_msg = b"merge .data and .text sections failed"
    with open(KERNEL, "rb") as f:
        in_test = merge_msg in f.read()
    with open(SEP_KERNEL, "rb") as f:
        in_sep = merge_msg in f.read()
    check("aotsep: the merge is compiled out (its message in aottest's image, not aotsep's)",
          in_test and not in_sep, (in_test, in_sep))
    p, r, con = run(disk(crafted["real"]), kernel=SEP_KERNEL)
    check("aotsep: the separate-mapping path runs a real .aot to its exit",
          r.get("status") == "exit" and r.get("code") == 0, (r, con[-300:]))
    for label, mod, why in (("an XIP .aot", "xip", b"expected relocatable"),
                            ("an .aot without its relocation section", "norel",
                             b"section missing")):
        p, r, con = run(disk(crafted[mod]), kernel=SEP_KERNEL)
        check("aotsep: refused: %s (%s), nothing run" % (label, why.decode()),
              r.get("status") == "refused" and why in con and b"exited with" not in con,
              (r.get("status"), con[-300:]))

    # aotdeny: the loader's one execute grant refused, the load must fail.
    p, r, con = run(disk(crafted["real"]), kernel=DENY_KERNEL)
    check("aotdeny: a real .aot fails to load when execute is refused",
          r.get("status") == "refused" and b"make AOT code read-execute failed" in con,
          (r.get("status"), con[-300:]))

    # Sealed exec: one boot, every check in order.
    p = subprocess.run([RUN_SH, "-k", SEAL_KERNEL, "-i", HELLO_CPIO, "/seal"],
                       capture_output=True, timeout=900)
    lines = [ln for ln in p.stdout.decode(errors="replace").splitlines()
             if ln.startswith("seal: ")]
    total = [ln for ln in p.stdout.decode(errors="replace").splitlines()
             if ln.startswith("seal-checks: ")]
    for ln in lines:
        check("sealed exec: " + ln[len("seal: "):].rsplit(": ", 1)[0], ln.endswith(": ok"), ln)
    check("sealed exec: the probe ran all its checks (%d) and exited 0" % len(lines),
          p.returncode == 0 and len(lines) >= 18 and total == ["seal-checks: %d" % len(lines)],
          (p.returncode, len(lines), total, p.stderr[-300:]))

    # Decision 9: Unikraft's assertions stay on in the aot kernel and its test builds: in the
    # defconfig they all build from, and in each effective config built here.
    with open(os.path.join(ROOT, "unikernel", "defconfig")) as f:
        defconfig = {ln.strip() for ln in f}
    check("unikernel/defconfig: Unikraft's assertions on (CONFIG_LIBUKDEBUG_ENABLE_ASSERT=y)",
          "CONFIG_LIBUKDEBUG_ENABLE_ASSERT=y" in defconfig)
    app = os.path.join(ROOT, "unikernel", "app")
    ndebug = [n for n in ("Makefile.uk", "wamr-sources-aot.uk")
              if "NDEBUG" in open(os.path.join(app, n)).read()]
    check("WAMR's assert() on in the aot kernel: no NDEBUG in its build files", not ndebug,
          ndebug)
    work = os.path.dirname(OUT)
    built = [v for v in ("aot", "aottest", "aotsep")
             if os.path.isfile(os.path.join(work, "app-" + v, ".config"))]
    for v in built:
        with open(os.path.join(work, "app-" + v, ".config")) as f:
            on = {ln.strip() for ln in f}
        check("%s: Unikraft's assertions on (CONFIG_LIBUKDEBUG_ENABLE_ASSERT=y)" % v,
              "CONFIG_LIBUKDEBUG_ENABLE_ASSERT=y" in on)
    if "aottest" not in built:
        print("  skip  the aot kernels' config: they weren't built on this machine")

    shutil.rmtree(scratch, ignore_errors=True)
    print("test_aot_kernel: %d/%d passed" % (count - len(failures), count))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
