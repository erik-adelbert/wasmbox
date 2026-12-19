#!/usr/bin/env python3
"""M2 memory measurement (#39): QEMU's peak resident set per `wasmbox run --memory` limit, and
what 64 MiB in use costs with and without transparent huge pages (#95).

For each limit, tests/mem_limit.c (from the tests.cpio that unikernel/tests/run-tests.sh builds)
grows linear memory to exactly the limit, so the guest touches what the limit allows. QEMU's
peak RSS comes from `wasmbox run --json` (getrusage of its only child, the host QEMU). Needs
qemu-system-aarch64 on the host; KVM for numbers worth publishing (CLAUDE.md).

Usage: bench/m2_mem.py [--limits 16,64,256] [--runs 3] [--out FILE]
"""
import argparse
import ctypes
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
import m1  # noqa: E402  (machine(), public(), scrub(), sh(), read(), sha256())
import wbio  # noqa: E402

WASMBOX = os.path.join(ROOT, "unikernel", "host", "wasmbox")
MiB = 1 << 20
METHOD = {
    "module": "tests/mem_limit.c: grows linear memory to exactly the limit, checks one more page "
              "is refused, then makes WAMR attempt host allocations larger than guest RAM "
              "(they fail cleanly).",
    "rss": "QEMU's peak resident set (its own rusage from wait4, KiB), from wasmbox run --json "
           "qemu_peak_rss_kib: guest RAM the guest touched, plus QEMU itself.",
    "guest_ram": "wasmbox sizes guest RAM as 32 MiB + 2 x limit + 1.5 x module + 17 x code "
                 "section (unikernel/host/wbcli.py GUEST_RAM_*).",
    "touch": "#95: what TOUCH_MIB MiB in use cost: tests/mem_touch.c grows linear memory by "
             "TOUCH_MIB MiB at once and writes every page; extra = median QEMU peak RSS of "
             "mem_touch minus hello's, both at --memory TOUCH_MIB+16M (the same guest RAM). Once "
             "as the host runs QEMU (thp: the host's transparent huge pages, which QEMU asks "
             "for on guest RAM), once with prctl(PR_SET_THP_DISABLE) set on wasmbox, which its "
             "QEMU inherits. Runs take turns.",
}
TOUCH_MIB = 64
PR_SET_THP_DISABLE = 41


_PRCTL = ctypes.CDLL(None, use_errno=True).prctl


def no_thp():
    """In the child before exec: wasmbox, then its QEMU, inherit it."""
    if _PRCTL(PR_SET_THP_DISABLE, 1, 0, 0, 0) != 0:
        os._exit(126)


def thp_setting():
    out = {}
    for k in ("enabled", "defrag"):
        out[k] = m1.read("/sys/kernel/mm/transparent_hugepage/" + k)
    return out


def touch(files, tmp, runs):
    """hello and mem_touch TOUCH_MIB, with the host's THP and without (#95)."""
    mods = {}
    for name in ("hello.wasm", "mem_touch.wasm"):
        if name not in files:
            m1.die("%s missing from tests.cpio" % name)
        mods[name] = os.path.join(tmp, name)
        with open(mods[name], "wb") as f:
            f.write(files[name])
    mem = "%dM" % (TOUCH_MIB + 16)
    cases = [(thp, name) for thp in ("host", "disabled") for name in mods]
    rss = {c: [] for c in cases}
    for i in range(runs):
        k = i % len(cases)
        for thp, name in cases[k:] + cases[:k]:
            args = [str(TOUCH_MIB)] if name == "mem_touch.wasm" else []
            p = subprocess.run([sys.executable, WASMBOX, "run", "--memory", mem, "--json", "-",
                                mods[name]] + args, capture_output=True,
                               preexec_fn=no_thp if thp == "disabled" else None)
            res = json.loads(p.stderr[p.stderr.index(b"{"):])
            if res.get("status") != "exit" or res.get("code") != 0:
                m1.die("touch %s %s: %s" % (thp, name, m1.public(json.dumps(res))))
            rss[(thp, name)].append(res["qemu_peak_rss_kib"])
    out = {"touch_mib": TOUCH_MIB, "memory": mem, "thp_setting": thp_setting()}
    for thp in ("host", "disabled"):
        h = statistics.median(rss[(thp, "hello.wasm")])
        t = statistics.median(rss[(thp, "mem_touch.wasm")])
        out[thp] = {"hello_kib": rss[(thp, "hello.wasm")],
                    "mem_touch_kib": rss[(thp, "mem_touch.wasm")],
                    "hello_median_kib": h, "mem_touch_median_kib": t, "extra_kib": t - h}
        print("bench: touch %d MiB, THP %-8s hello %6.1f MiB, mem_touch %6.1f MiB, extra %5.1f MiB"
              % (TOUCH_MIB, thp, h / 1024, t / 1024, (t - h) / 1024), file=sys.stderr)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--limits", default="16,64,256", help="MiB, comma-separated")
    ap.add_argument("--runs", type=int, default=3)
    ap.add_argument("--touch-runs", type=int, default=5)
    ap.add_argument("--out")
    a = ap.parse_args()
    work = os.environ.get("WASMBOX_WORK") or os.path.join(
        os.environ.get("XDG_CACHE_HOME") or os.path.expanduser("~/.cache"), "wasmbox", "unikernel")
    out = os.path.join(work, "out")
    m1.scrub(work, "$WASMBOX_WORK")
    m1.scrub(ROOT, "$REPO")
    if not shutil.which("qemu-system-aarch64"):
        m1.die("needs qemu-system-aarch64 on the host (peak RSS is QEMU's)")
    kvm = os.access("/dev/kvm", os.R_OK | os.W_OK)
    files = wbio.read_cpio(os.path.join(out, "tests", "tests.cpio"))
    if "mem_limit.wasm" not in files:
        m1.die("mem_limit.wasm missing from tests.cpio (unikernel/tests/run-tests.sh builds it)")
    tmp = tempfile.mkdtemp(prefix="wasmbox-bench.")
    try:
        mod = os.path.join(tmp, "mem_limit.wasm")
        with open(mod, "wb") as f:
            f.write(files["mem_limit.wasm"])
        limits = {}
        for lim in (int(x) for x in a.limits.split(",")):
            rss, ram = [], None
            for _ in range(a.runs):
                p = subprocess.run([sys.executable, WASMBOX, "run", "--memory", "%dM" % lim,
                                    "--json", "-", mod, str(lim * MiB)], capture_output=True)
                res = json.loads(p.stderr[p.stderr.index(b"{"):])
                if res.get("status") != "exit" or res.get("code") != 0:
                    m1.die("limit %d MiB: %s" % (lim, m1.public(json.dumps(res))))
                rss.append(res["qemu_peak_rss_kib"])
                ram = res["guest_ram_mib"]
            limits[str(lim)] = {"limit_mib": lim, "guest_ram_mib": ram, "runs": a.runs,
                                "qemu_peak_rss_kib": rss,
                                "qemu_peak_rss_kib_median": statistics.median(rss)}
            print("bench: limit %4d MiB, guest RAM %4d MiB, QEMU peak RSS %s KiB" %
                  (lim, ram, rss), file=sys.stderr)
        module = {"path": "mem_limit.wasm", "size_bytes": os.path.getsize(mod),
                  "sha256": m1.sha256(mod)}
        touched = touch(files, tmp, a.touch_runs)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    commit = m1.sh(["git", "-C", ROOT, "rev-parse", "HEAD"]) or os.environ.get("GITHUB_SHA")
    now = datetime.datetime.now(datetime.timezone.utc)
    result = m1.public({
        "benchmark": "m2-memory",
        "date": now.isoformat(timespec="seconds"),
        "commit": commit,
        "kvm": kvm,
        "machine": m1.machine(),
        "kernel": platform.release(),
        "toolchain": {
            "qemu": ((m1.sh(["qemu-system-aarch64", "--version"]) or "") + "\n").splitlines()[0],
            "unikernel": m1.read(os.path.join(out, "versions.txt")),
            "python": platform.python_version(),
        },
        "module": module,
        "method": METHOD,
        "limits": limits,
        "touch": touched,
    })
    path = a.out or os.path.join(
        ROOT, "bench", "results", f"m2-mem-{now:%Y%m%dT%H%M%SZ}-{(commit or 'nocommit')[:12]}.json")
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w") as f:
        json.dump(result, f, indent=2)
        f.write("\n")
    print(m1.public(f"bench: wrote {path}"), file=sys.stderr)


if __name__ == "__main__":
    main()
