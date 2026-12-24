#!/usr/bin/env python3
"""The Firecracker spike of ADR 0011, decision 3 (#213): does the product's code, built for
Firecracker (unikernel/build.sh fc), boot under Firecracker and finish a run, with the
product's two disks and a console?

Not a benchmark and not shipped: one question, answered yes or no, with the evidence.

  bench/fc_spike.py [--kernel out/fc/wasmbox_fc-arm64] [--cache DIR] [--out FILE] [--runs N]

It needs KVM (Firecracker has no emulation). Firecracker is the pinned release of
unikernel/pins.sh, downloaded into --cache and checked against its digest. A run is prepared
as `wasmbox run` prepares one (the same input disk, output disk and root archive, through
wbio) and started with `firecracker --no-api --config-file`, the input disk read-only.
Exit 0: every run printed hello's line through the output disk and the guest's status says
exit 0. Anything else: exit 1, with the console's tail.

What it records per run: Firecracker's exit code, the wall time from spawn to exit (KVM
only, so a real number, but hello alone and a handful of runs: an indication), its peak RSS,
whether the console showed the run's tag, the guest's status record, and stdout.
"""
import argparse
import datetime
import json
import os
import platform
import resource
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "unikernel", "host"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import m1  # noqa: E402
import m2_baselines as base  # noqa: E402  (pins, fetch, extract)
import wbio  # noqa: E402

MEMORY = 64 << 20      # the module's linear-memory limit, as a default `wasmbox run`
MAX_OUTPUT = 1 << 20
GUEST_MIB = 161        # what wasmbox gives hello at that limit (m2_coldstart's base)
TIMEOUT_S = 30
SERIAL = 0x40002000    # Firecracker v1.19, arch/aarch64/layout.rs: SERIAL_MEM_START
FSTAB = 'vfs.fstab=[ "none:/:ramfs" "initrd0:/:extract" "none:/dev:devfs" ]'


def work():
    return os.environ.get("WASMBOX_WORK") or os.path.join(
        os.environ.get("XDG_CACHE_HOME") or os.path.expanduser("~/.cache"), "wasmbox",
        "unikernel")


def firecracker(cache):
    p = base.pins()
    d = base.extract(base.fetch(p["FIRECRACKER_URL"], p["FIRECRACKER_SHA256"], "sha256", cache),
                     os.path.join(cache, "firecracker-" + p["FIRECRACKER_VERSION"]))
    want = "firecracker-%s-aarch64" % p["FIRECRACKER_VERSION"]
    for top, _, files in os.walk(d):
        if want in files:
            return os.path.join(top, want), p["FIRECRACKER_VERSION"]
    m1.die("no firecracker binary in the release archive")


def one(fc, kernel, hello, tmp, n):
    tag = os.urandom(8).hex()
    d = os.path.join(tmp, "run-%d" % n)
    os.mkdir(d, 0o700)
    in_path, out_path = os.path.join(d, "in.img"), os.path.join(d, "out.img")
    rootfs, cfg = os.path.join(d, "rootfs.cpio"), os.path.join(d, "fc.json")
    wbio.build_input(in_path, hello, ["hello.wasm"], (), None, None,
                     wbio.pack_params(tag, MEMORY, MAX_OUTPUT, 0, 0, aot=False))
    out_size = wbio.make_output(out_path, MAX_OUTPUT)
    wbio.write_rootfs(rootfs)
    # The product's command line, as wbcli.qemu_command writes it, plus two things for
    # Firecracker. console=: on arm64 it makes a serial device only when the command line
    # asks for one (at SERIAL, its layout's address). ns16550.base=: Unikraft's early
    # console, as Firecracker's device tree names no stdout-path. Firecracker then adds
    # earlycon= and pci=off before the "--"; Unikraft skips arguments without a dot.
    args = "wasmbox %s console=ttyS0 ns16550.base=%#x -- -t %s -m %d -o %d" % (
        FSTAB, SERIAL, tag, MEMORY, MAX_OUTPUT)
    with open(cfg, "w") as f:
        json.dump({"boot-source": {"kernel_image_path": kernel, "initrd_path": rootfs,
                                   "boot_args": args},
                   "drives": [{"drive_id": "in", "path_on_host": in_path,
                               "is_root_device": False, "is_read_only": True},
                              {"drive_id": "out", "path_on_host": out_path,
                               "is_root_device": False, "is_read_only": False}],
                   "machine-config": {"vcpu_count": 1, "mem_size_mib": GUEST_MIB}}, f)
    t0 = time.monotonic()
    p = subprocess.Popen([fc, "--no-api", "--config-file", cfg, "--level", "Warning"],
                         stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, cwd=d, start_new_session=True)
    timed_out = False
    try:
        console, _ = p.communicate(timeout=TIMEOUT_S)
    except subprocess.TimeoutExpired:
        timed_out = True
        os.killpg(p.pid, 9)
        console, _ = p.communicate()
    seconds = time.monotonic() - t0
    res = {"firecracker_exit": p.returncode, "timed_out": timed_out,
           "seconds": round(seconds, 3), "console_bytes": len(console),
           "console_has_tag": ("wamr[%s]:" % tag).encode() in console,
           "console_tail": m1.public(console[-1500:].decode("utf-8", "replace"))}
    try:
        out = wbio.parse_output(out_path, out_size, MAX_OUTPUT)
        res.update(status=out.status, output_error=out.error, stdout=bytes(out.stdout).decode("utf-8", "replace"),
                   stderr_bytes=len(out.stderr), truncated=out.truncated)
    except Exception as e:  # noqa: BLE001  (a spike: whatever the disk holds is a finding)
        res.update(status=None, output_error="%s: %s" % (type(e).__name__, e))
    with open(in_path, "rb") as f:
        res["input_bytes"] = len(f.read())
    # the question has three parts: it boots (the console shows the run's tag), the two
    # disks work (hello's line comes back through the output disk), and the run finishes
    # (the guest's status record says exit 0, and Firecracker ends by itself)
    res["ok"] = (not timed_out and res["console_has_tag"]
                 and res.get("stdout") == "hello from wasm\n"
                 and tuple(res.get("status") or ()) == ("exit", 0)
                 and not res.get("output_error"))
    return res


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--kernel", default=os.path.join(work(), "out", "fc", "wasmbox_fc-arm64"))
    ap.add_argument("--cache", default=os.path.join(work(), "bench", "cache"))
    ap.add_argument("--runs", type=int, default=5)
    ap.add_argument("--out")
    a = ap.parse_args()
    if not os.access("/dev/kvm", os.R_OK | os.W_OK):
        m1.die("Firecracker needs KVM: /dev/kvm isn't usable here")
    hello = os.path.join(work(), "out", "hello.wasm")
    for f in (a.kernel, hello):
        if not os.path.isfile(f):
            m1.die("missing %s (unikernel/build.sh fc)" % f)
    m1.scrub(work(), "$WASMBOX_WORK")
    m1.scrub(ROOT, "$REPO")
    if os.environ.get("RUNNER_TEMP"):
        m1.scrub(os.environ["RUNNER_TEMP"], "$RUNNER_TEMP")
    m1.scrub(a.cache, "$CACHE")
    m1.scrub(os.path.expanduser("~"), "~")
    fc, version = firecracker(a.cache)
    runs = []
    with tempfile.TemporaryDirectory(prefix="fc-spike.") as tmp:
        m1.scrub(tmp, "$TMP")
        for n in range(a.runs):
            r = one(fc, a.kernel, hello, tmp, n)
            runs.append(r)
            print("spike: run %d: %s, firecracker exit %s, %.0f ms, status %r, stdout %r" % (
                n, "ok" if r["ok"] else "FAILED", r["firecracker_exit"], r["seconds"] * 1000,
                r.get("status"), r.get("stdout")), file=sys.stderr)
            if n == 0 or not r["ok"]:  # the guest's console, once, and at a failure
                print("spike: console tail:\n%s" % r["console_tail"], file=sys.stderr)
            if not r["ok"]:
                break  # the first failure says what to fix
    ok = len(runs) == a.runs and all(r["ok"] for r in runs)
    commit = m1.sh(["git", "-C", ROOT, "rev-parse", "HEAD"]) or os.environ.get("GITHUB_SHA")
    result = m1.public({
        "spike": "firecracker (ADR 0011, #213)",
        "date": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "commit": commit, "machine": m1.machine(), "kernel": platform.release(),
        "gic": base.gic(),
        "firecracker": (m1.sh([fc, "--version"]) or version).split("\n")[0],
        "image_bytes": os.path.getsize(a.kernel),
        "guest_ram_mib": GUEST_MIB,
        "firecracker_peak_rss_kib": resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss,
        "ok": ok, "runs": runs})
    text = json.dumps(result, indent=1)
    if a.out:
        with open(a.out, "w") as f:
            f.write(text + "\n")
    print("spike: %s" % ("the product's code boots and finishes a run under Firecracker"
                         if ok else "FAILED (see above)"), file=sys.stderr)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
