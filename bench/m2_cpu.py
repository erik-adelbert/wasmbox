#!/usr/bin/env python3
"""M2 CPU measurement (#40): the cost of WAMR's instruction metering (fast interpreter).

Runs unikernel/tests/cpu_work.c (from tests.cpio) through `wasmbox run` on two kernels: the
product (metering compiled in) and `nometer` (unikernel/build.sh nometer: the same without
it), and on the product with a --fuel limit set. Each configuration runs with 0 rounds (boot
and exit only) and with --rounds rounds; the work time is the difference of the medians, so
boot cancels out. Runs alternate between configurations. Needs qemu-system-aarch64 on the
host, and KVM for numbers worth publishing (CLAUDE.md).

Usage: bench/m2_cpu.py --nometer KERNEL [--rounds 2000] [--runs 5] [--out FILE]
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

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(ROOT, "unikernel", "host"))
sys.dont_write_bytecode = True
import m1  # noqa: E402
import wbio  # noqa: E402

WASMBOX = os.path.join(ROOT, "unikernel", "host", "wasmbox")
FUEL = (1 << 31) - 1
METHOD = {
    "module": "unikernel/tests/cpu_work.c: per round, a sieve, an insertion sort of 256 words "
              "and a 16x16 i32 matrix product (about 443k fast-interp instructions a round).",
    "time": "wasmbox run --json seconds (wall clock, QEMU start to exit) and qemu_cpu_ms; "
            "work = median(rounds) - median(0 rounds) for the same kernel and flags.",
    "overhead": "work(metered) / work(nometer) - 1, for the product kernel without and with "
                "--fuel (the check runs on every instruction either way).",
}


def once(kernel, mod, rounds, fuel):
    cmd = [sys.executable, WASMBOX, "run", "--kernel", kernel, "--json", "-", "--timeout", "600"]
    if fuel:
        cmd += ["--fuel", str(fuel)]
    p = subprocess.run(cmd + [mod, str(rounds)], capture_output=True)
    res = json.loads(p.stderr[p.stderr.index(b"{"):])
    if res.get("status") != "exit" or res.get("code") != 0 or b"checksum" not in p.stdout:
        m1.die("%s rounds=%d fuel=%s: %s" % (kernel, rounds, fuel, m1.public(json.dumps(res))))
    return res["seconds"], res.get("qemu_cpu_ms"), p.stdout.decode().strip()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--nometer", required=True, help="kernel built by unikernel/build.sh nometer")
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
    if a.rounds * 443_000 * 1.1 > FUEL:
        m1.die("--rounds too large for a 2^31-1 fuel limit")
    configs = {"nometer": (a.nometer, None), "metered": (product, None),
               "metered_fuel": (product, FUEL)}
    files = wbio.read_cpio(os.path.join(out, "tests", "tests.cpio"))
    tmp = tempfile.mkdtemp(prefix="wasmbox-bench.")
    try:
        mod = os.path.join(tmp, "cpu_work.wasm")
        with open(mod, "wb") as f:
            f.write(files["cpu_work.wasm"])
        samples = {c: {0: [], a.rounds: []} for c in configs}
        checksums = set()
        for _ in range(a.runs):
            for rounds in (0, a.rounds):
                for c, (kernel, fuel) in configs.items():
                    secs, cpu, line = once(kernel, mod, rounds, fuel)
                    samples[c][rounds].append({"seconds": secs, "qemu_cpu_ms": cpu})
                    if rounds:
                        checksums.add(line)
        if len(checksums) != 1:
            m1.die("checksums differ between kernels: %s" % sorted(checksums))
        results = {}
        for c in configs:
            med = {r: statistics.median(s["seconds"] for s in samples[c][r]) for r in samples[c]}
            results[c] = {"kernel": configs[c][0], "fuel": configs[c][1], "samples": samples[c],
                          "boot_s_median": med[0], "total_s_median": med[a.rounds],
                          "work_s": round(med[a.rounds] - med[0], 4)}
        base = results["nometer"]["work_s"]
        overhead = {c: round(results[c]["work_s"] / base - 1, 4) for c in ("metered", "metered_fuel")}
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
        "machine": m1.machine(),
        "kernel": platform.release(),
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
