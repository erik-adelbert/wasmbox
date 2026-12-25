#!/usr/bin/env python3
"""M2 CPU measurement (#40): the cost of WAMR's instruction metering (fast interpreter).

Runs unikernel/tests/cpu_work.c (from tests.cpio) through `wasmbox run` on two kernels: the
product (no metering) and `fuel` (unikernel/build.sh fuel: the same plus WAMR's instruction
metering, ADR 0005), the latter without and with a --fuel limit set. Each configuration runs with 0 rounds (boot
and exit only) and with --rounds rounds; the work time is the difference of the medians, so
boot cancels out. Runs alternate between configurations; cpu_work also runs natively under the
iwasm builds bench/build-iwasm.sh makes, in turn with the kernels (#94). Needs qemu-system-aarch64 on the
host, and KVM for numbers worth publishing (CLAUDE.md).

Usage: bench/m2_cpu.py [--rounds 2000] [--runs 5] [--out FILE]
"""
import argparse
import datetime
import json
import os
import platform
import shutil
import statistics
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(ROOT, "unikernel", "host"))
sys.dont_write_bytecode = True
import m1  # noqa: E402
import wbcli  # noqa: E402
import wbio  # noqa: E402

WASMBOX = os.path.join(ROOT, "unikernel", "host", "wasmbox")
WASMBOX_TEST = os.path.join(ROOT, "unikernel", "tests", "wasmbox-test")  # takes --input-disk
FUEL = (1 << 31) - 1
METHOD = {
    "module": "unikernel/tests/cpu_work.c: per round, a sieve, an insertion sort of 256 words "
              "and a 16x16 i32 matrix product (about 443k fast-interp instructions a round).",
    "time": "wasmbox run --json seconds (wall clock, QEMU start to exit) and qemu_cpu_ms; "
            "work = median(rounds) - median(0 rounds) for the same kernel and flags.",
    "overhead": "work(fuel kernel) / work(product) - 1, without and with --fuel (the check "
                "runs on every instruction either way); product_thp_off: the product kernel "
                "with wasmbox run --thp off (QEMU without transparent huge pages, #105), "
                "against the product kernel with the host's. aot_kernel_aot: also against the "
                "product kernel (the aot kernel interprets nothing since #146).",
    "aot": "#111, #146: the aot kernel (the product plus WAMR's AOT runtime; its aottest "
           "build, the same code) running cpu_work.aot (aot_kernel_aot), compiled by wamrc "
           "with the flags in aot_build, delivered on a marked input disk (version 3) built "
           "beforehand (wasmbox-test run --input-disk; the module still sizes guest RAM). Same "
           "rounds, same checksum, same timing as the rest.",
    "firecracker": "#241: fc_product is the product's code built for Firecracker (the fc kernel) "
                   "under `wasmbox run --monitor firecracker`, in turn with the rest; firecracker "
                   "says whether this host measured it, or why not. Its qemu_cpu_ms is "
                   "Firecracker's CPU time.",
    "native": "#94: cpu_work under iwasm on the host, no VM, in turn with the rest: iwasm "
              "(the unikernel's WAMR configuration at -O2, as Unikraft's CONFIG_OPTIMIZE_PERF "
              "compiles it), iwasm-Os (the same at CMake MinSizeRel's -Os, iwasm before #94), "
              "iwasm-O2-a72 (-O2 and "
              "-mcpu=cortex-a72, as the unikernel), iwasm-O2-a72-bare (also without the "
              "compiler's default FORTIFY, stack protector and stack-clash protection, which "
              "the unikernel lacks, and -fno-semantic-interposition for its -fPIC). Built by "
              "bench/build-iwasm.sh, all on the same host compiler (iwasm_builds: each one's "
              "real flags). Time: wall clock from spawn to exit; work as above. All subjects "
              "take turns, in an order rotated each run.",
}


def native(binary, mod, rounds):
    t0 = time.monotonic()
    p = subprocess.run([binary, mod, str(rounds)], capture_output=True)
    secs = time.monotonic() - t0
    if p.returncode or b"checksum" not in p.stdout:
        m1.die("%s rounds=%d: exit %d %s" % (os.path.basename(binary), rounds, p.returncode,
                                             m1.public(p.stderr.decode(errors="replace")[-400:])))
    return secs, p.stdout.decode().strip()


def once(kernel, mod, rounds, fuel, thp="host", disk=None):
    """kernel None: Firecracker as the monitor, on its own build of the product's code."""
    cmd = [sys.executable, WASMBOX_TEST if disk else WASMBOX, "run", "--json", "-", "--timeout",
           "600", "--thp", thp] + (
               ["--monitor", "qemu", "--kernel", kernel] if kernel else ["--monitor", "firecracker"])
    if disk:  # #111: AOT code on a prepared input disk (wasmbox run itself takes only wasm)
        cmd += ["--input-disk", disk]
    if fuel:
        cmd += ["--fuel", str(fuel)]
    p = subprocess.run(cmd + [mod, str(rounds)], capture_output=True)
    res = m1.note_filter(json.loads(p.stderr[p.stderr.index(b"{"):]))
    if res.get("status") != "exit" or res.get("code") != 0 or b"checksum" not in p.stdout or \
            res.get("thp") != thp or res.get("monitor") != ("qemu" if kernel else "firecracker"):
        m1.die("%s rounds=%d fuel=%s: %s" % (kernel, rounds, fuel, m1.public(json.dumps(res))))
    return res["seconds"], res.get("qemu_cpu_ms"), p.stdout.decode().strip()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rounds", type=int, default=2000)
    ap.add_argument("--runs", type=int, default=5)
    ap.add_argument("--out")
    a = ap.parse_args()
    work = os.environ.get("WASMBOX_WORK") or os.path.join(
        os.environ.get("XDG_CACHE_HOME") or os.path.expanduser("~/.cache"), "wasmbox", "unikernel")
    out = os.path.join(work, "out")
    m1.scrub(work, "$WASMBOX_WORK")
    m1.scrub(ROOT, "$REPO")
    if not shutil.which("qemu-system-aarch64"):
        m1.die("needs qemu-system-aarch64 on the host")
    product = os.path.join(out, "product", "wasmbox_qemu-arm64")
    fuel_kernel = os.path.join(out, "fuel", "wasmbox_qemu-arm64")
    if a.rounds * 443_000 * 1.1 > FUEL:
        m1.die("--rounds too large for a 2^31-1 fuel limit")
    configs = {"product": (product, None, "host"), "fuel_kernel": (fuel_kernel, None, "host"),
               "fuel_kernel_limit": (fuel_kernel, FUEL, "host"),
               "product_thp_off": (product, None, "off")}
    # #111, #146: the aot kernel (its aottest build) and cpu_work.aot, when the artifact has
    # them (design/research/aot-spike/build-bench.sh).
    aot_kernel = m1.aottest_kernel(out)
    aot_mod = os.path.join(out, "bench", "aot", "cpu_work.aot")
    if aot_kernel and os.path.isfile(aot_mod):
        configs["aot_kernel_aot"] = (aot_kernel, None, "host")
    else:
        aot_mod = None
        print("bench: no aot kernel or cpu_work.aot in this artifact: AOT not measured",
              file=sys.stderr)
    # #241: the product's code under Firecracker, where this host can (KVM, arm64, built).
    fc_why = m1.fc_ready(wbcli, "kvm" if os.access("/dev/kvm", os.R_OK | os.W_OK) else "tcg")
    if not fc_why:
        configs["fc_product"] = (None, None, "host")
    print("bench: Firecracker: %s" % (fc_why or "measured (fc_product)"), file=sys.stderr)
    files = wbio.read_cpio(os.path.join(out, "tests", "tests.cpio"))
    tmp = tempfile.mkdtemp(prefix="wasmbox-bench.")
    try:
        mod = os.path.join(tmp, "cpu_work.wasm")
        with open(mod, "wb") as f:
            f.write(files["cpu_work.wasm"])
        disks = {}
        if aot_mod:
            for r in (0, a.rounds):
                disks[r] = os.path.join(tmp, "aot-%d.img" % r)
                # A marked header (version 3) with wasmbox run's defaults, as the other arms get.
                wbio.build_input(disks[r], aot_mod, ["cpu_work.wasm", str(r)],
                                 params=wbio.pack_params("0", 64 << 20, 1 << 20, aot=True))
        samples = {c: {0: [], a.rounds: []} for c in configs}
        builds = {}
        for name in ("iwasm", "iwasm-Os", "iwasm-O2-a72", "iwasm-O2-a72-bare"):
            path = os.path.join(out, "bench", name)
            if not os.path.isfile(path):
                print("bench: no %s in this artifact: not measured" % name, file=sys.stderr)
            else:
                if not os.access(path, os.X_OK):
                    os.chmod(path, 0o755)  # a downloaded artifact loses its modes
                builds[name] = path
        nat = {n: {0: [], a.rounds: []} for n in builds}
        checksums = set()
        subjects = [("vm", c) for c in configs] + [("native", n) for n in builds]
        for i in range(a.runs):
            for rounds in (0, a.rounds):
                k = i % len(subjects)  # rotated: none always runs first, or last
                for kind, c in subjects[k:] + subjects[:k]:
                    if kind == "vm":
                        kernel, fuel, thp = configs[c]
                        secs, cpu, line = once(kernel, mod, rounds, fuel, thp,
                                               disks[rounds] if c == "aot_kernel_aot" else None)
                        samples[c][rounds].append({"seconds": secs, "qemu_cpu_ms": cpu})
                    else:
                        secs, line = native(builds[c], mod, rounds)
                        nat[c][rounds].append(secs)
                    if rounds:
                        checksums.add(line)
        if len(checksums) != 1:
            m1.die("checksums differ between kernels and iwasm builds: %s" % sorted(checksums))
        results = {}
        for c in configs:
            med = {r: statistics.median(s["seconds"] for s in samples[c][r]) for r in samples[c]}
            results[c] = {"kernel": configs[c][0] or wbcli.fc_kernel(), "fuel": configs[c][1], "thp": configs[c][2],
                          "module": "cpu_work.aot" if c == "aot_kernel_aot" else "cpu_work.wasm",
                          "samples": samples[c],
                          "boot_s_median": med[0], "total_s_median": med[a.rounds],
                          "work_s": round(med[a.rounds] - med[0], 4)}
        base = results["product"]["work_s"]
        native_res = {}
        for n in builds:
            med = {r: statistics.median(nat[n][r]) for r in nat[n]}
            native_res[n] = {"samples_s": nat[n], "start_s_median": round(med[0], 4),
                             "work_s": round(med[a.rounds] - med[0], 4),
                             "vs_product": round((med[a.rounds] - med[0]) / base - 1, 4),
                             "sha256": m1.sha256(builds[n])}
            print("bench: %-12s work %.3f s (%+.1f%% against the product kernel)"
                  % (n, native_res[n]["work_s"], 100 * native_res[n]["vs_product"]),
                  file=sys.stderr)
        overhead = {c: round(results[c]["work_s"] / base - 1, 4)
                    for c in ("fuel_kernel", "fuel_kernel_limit", "product_thp_off",
                              "aot_kernel_aot", "fc_product") if c in results}
        for c, v in results.items():
            print("bench: %-12s work %.3f s (boot %.3f s)" % (c, v["work_s"], v["boot_s_median"]),
                  file=sys.stderr)
        print("bench: overhead %s" % overhead, file=sys.stderr)
        module = {"path": "cpu_work.wasm", "size_bytes": os.path.getsize(mod),
                  "sha256": m1.sha256(mod), "rounds": a.rounds, "output": checksums.pop()}
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    commit = m1.sh(["git", "-C", ROOT, "rev-parse", "HEAD"]) or os.environ.get("GITHUB_SHA")
    now = datetime.datetime.now(datetime.timezone.utc)
    result = m1.public({
        "benchmark": "m2-cpu-metering",
        "date": now.isoformat(timespec="seconds"),
        "commit": commit,
        "kvm": os.access("/dev/kvm", os.R_OK | os.W_OK),
        "firecracker": fc_why or "measured",  # the fc_product subject (#241)
        "machine": m1.machine(),
        "kernel": platform.release(),
        # wasmbox run's QEMUs: under the allowlist (ADR 0010) or not; a bench's own aren't
        "qemu_filter_cli": m1.cli_filter(),
        "toolchain": {
            "qemu": ((m1.sh(["qemu-system-aarch64", "--version"]) or "") + "\n").splitlines()[0],
            "unikernel": m1.read(os.path.join(out, "versions.txt")),
            "python": platform.python_version(),
        },
        "cpufreq": m1.cpufreq(),
        "module": module,
        "method": METHOD,
        "results": results,
        "overhead": overhead,
        "native": native_res,
        "iwasm_builds": m1.read(os.path.join(out, "bench", "iwasm.txt")),
        "aot_build": m1.read(os.path.join(out, "bench", "aot", "aot.txt")),
        "aot_kernel_sha256": m1.sha256(aot_kernel) if aot_mod else None,
    })
    path = a.out or os.path.join(
        ROOT, "bench", "results", f"m2-cpu-{now:%Y%m%dT%H%M%SZ}-{(commit or 'nocommit')[:12]}.json")
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w") as f:
        json.dump(result, f, indent=2)
        f.write("\n")
    print(m1.public(f"bench: wrote {path}"), file=sys.stderr)


if __name__ == "__main__":
    main()
