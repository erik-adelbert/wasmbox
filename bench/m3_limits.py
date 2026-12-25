#!/usr/bin/env python3
"""How long a module runs past its limits (#181, M3), on the host that runs WasmBox.

For each limit, a module that crosses it, run through `wasmbox run` cold, interpreted and
`--aot`, --runs times each, in an order rotated each round:
- --timeout T: a module that spins forever. Overshoot: the run's `seconds` minus T. Both count
  from the CLI's spawn of QEMU (the deadline's base); `seconds` ends when QEMU is killed and
  reaped, so the overshoot is the time past the deadline plus the kill.
- --cpu-ms N: the same module. Overshoot: `qemu_cpu_ms` (QEMU's user and system CPU, boot
  included) minus N, and the run's seconds. The CLI polls QEMU's CPU time every 20 ms, read
  from /proc in 10 ms ticks, so up to about 30 ms is the poll. RLIMIT_CPU, the backstop, is
  well above N; the bench stops if QEMU's CPU time reaches it.
- --max-output N: a module that writes 4 KiB to stdout forever. The guest enforces the cap at
  the write that crosses it. Recorded: the status, which says the guest stopped it; the bytes
  the caller gets (the host also trims to N, so this is not the guest's evidence); and the
  run's seconds against a module that writes N - 4 KiB and exits. Their difference is the cost
  of stopping, within the noise of whole cold runs (a few ms).
- --memory M: a module that grows memory one page at a time until memory.grow returns -1, then
  exits with the pages it reached. memory.grow fails synchronously: the check is that the
  module never holds more than M, so no latency applies.
Where the host can run Firecracker (ADR 0013), every subject runs under it as well, in the
same rounds (results_firecracker; its qemu_cpu_ms is Firecracker's CPU time).
Cold runs only: a pooled slot enforces the same limits in the same code (ADR 0006).
Benchmarks don't run per merge (bench/README.md). Needs qemu-system-aarch64 and KVM (or
--allow-tcg, whose numbers aren't to be published: CLAUDE.md), the product and aot kernels and
the wamrc bundle (unikernel/build.sh, unikernel/build-wamrc.sh).

Usage: bench/m3_limits.py [--runs 20] [--allow-tcg] [--out FILE]
"""
import argparse
import datetime
import json
import os
import platform
import shutil
import statistics
import struct
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(ROOT, "unikernel", "host"))
sys.dont_write_bytecode = True
import m1  # noqa: E402
import wbaot  # noqa: E402
import wbcli  # noqa: E402

WASMBOX = os.path.join(ROOT, "unikernel", "host", "wasmbox")
TIMEOUT_S = 2
CPU_MS = 1500
MAX_OUTPUT = 64 << 10
MEMORY_MIB = 4
BACKSTOP_S = -(-CPU_MS // 1000) + 1  # the CLI's RLIMIT_CPU for --cpu-ms (wbcli.spawn)
METHOD = {
    "runs": "Each subject --runs times, cold (wasmbox run, no pool), interpreted (--interp) and "
            "compiled (--aot, compiled once into a cache of this run's own before the first "
            "measured run), in an order rotated each round. --thp off.",
    "timeout": "A module spinning forever (loop br 0) under --timeout %d. overshoot_s = the "
               "JSON's seconds - %d." % (TIMEOUT_S, TIMEOUT_S),
    "cpu": "The same module under --cpu-ms %d. overshoot_ms = qemu_cpu_ms - %d (boot included "
           "in both). seconds as well. The CLI polls every 20 ms, /proc counts in 10 ms "
           "ticks; RLIMIT_CPU (%d s) never fired." % (CPU_MS, CPU_MS, BACKSTOP_S),
    "output": "A module writing 4 KiB to stdout forever, under --max-output %d: the bytes "
              "received and the status. Against a module that writes %d bytes, one 4 KiB "
              "chunk under the cap (which counts the output disk's framing too), and exits: "
              "stop_cost_s = median(flood seconds) - median(exact seconds): whole cold runs, "
              "so a few ms of it are noise. The status is the evidence that the guest stopped "
              "the module; the host trims stdout to the cap as well." %
              (MAX_OUTPUT, MAX_OUTPUT - 4096),
    "memory": "A module growing memory one page at a time until memory.grow returns -1, under "
              "--memory %dM: the pages reached (its exit code). It must be exactly %d." %
              (MEMORY_MIB, MEMORY_MIB * 16),
}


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


def module(code, locals_=0):
    """_start runs code; imports fd_write (0) and proc_exit (1); one page of memory; an iovec
    at 16 for 4 KiB at 4096."""
    types = [b"\x60\x00\x00", b"\x60\x04\x7f\x7f\x7f\x7f\x01\x7f", b"\x60\x01\x7f\x00"]
    imps = [name("wasi_snapshot_preview1") + name("fd_write") + b"\x00\x01",
            name("wasi_snapshot_preview1") + name("proc_exit") + b"\x00\x02"]
    body = (vec([b"\x01\x7f"]) if locals_ else b"\x00") + code + b"\x0b"
    data = b"\x00\x41\x10\x0b" + leb(8) + struct.pack("<II", 4096, 4096)
    return (b"\0asm\1\0\0\0" + sec(1, vec(types)) + sec(2, vec(imps)) + sec(3, vec([b"\x00"])) +
            sec(5, vec([b"\x00\x01"])) +
            sec(7, vec([name("_start") + b"\x00\x02", name("memory") + b"\x02\x00"])) +
            sec(10, vec([leb(len(body)) + body])) + sec(11, vec([data])))


WRITE = b"\x41\x01\x41\x10\x41\x01\x41\x08\x10\x00\x1a"  # fd_write(1, iov at 16, 1, &n at 8)
SPIN = module(b"\x03\x40\x0c\x00\x0b")
FLOOD = module(b"\x03\x40" + WRITE + b"\x0c\x00\x0b")
# One chunk under the cap: the cap counts the output disk's record framing too (65,408 bytes of
# stdout fit in 64 KiB).
EXACT = module(b"\x03\x40" + WRITE + b"\x20\x00\x41\x01\x6a\x22\x00\x41" +
               sleb(MAX_OUTPUT // 4096 - 1) +
               b"\x49\x0d\x00\x0b", locals_=1)
# loop: if memory.grow(1) == -1, proc_exit(memory.size); else continue
GROW = module(b"\x03\x40\x41\x01\x40\x00\x41\x7f\x46\x04\x40\x3f\x00\x10\x01\x0b\x0c\x00\x0b")


def run_once(scratch, wasm, mode, flags, env, monitor="qemu"):
    path = os.path.join(scratch, "m.wasm")
    with open(path, "wb") as f:
        f.write(wasm)
    j = os.path.join(scratch, "r.json")
    if os.path.exists(j):
        os.remove(j)
    p = subprocess.run([sys.executable, WASMBOX, "run", "--json", j, "--thp", "off",
                        "--monitor", monitor,
                        "--aot" if mode == "aot" else "--interp"] + flags + [path],
                       capture_output=True, timeout=600, env=env)
    try:
        with open(j) as f:
            r = m1.note_filter(json.load(f))
    except (OSError, ValueError):
        m1.die("no result: %s" % m1.public(p.stderr.decode(errors="replace")[-400:]))
    if r.get("mode") != mode or r.get("monitor") != monitor:
        m1.die("ran %s under %s, not %s under %s" % (r.get("mode"), r.get("monitor"), mode,
                                                     monitor))
    return {"status": r.get("status"), "code": r.get("code"), "seconds": r.get("seconds"),
            "qemu_cpu_ms": r.get("qemu_cpu_ms"), "stdout_bytes": len(p.stdout),
            "accel": r.get("accel")}


SUBJECTS = {
    "timeout": (SPIN, ["--timeout", str(TIMEOUT_S)], "timeout"),
    "cpu": (SPIN, ["--cpu-ms", str(CPU_MS), "--timeout", "60"], "cpu-limit"),
    "output_flood": (FLOOD, ["--max-output", str(MAX_OUTPUT), "--timeout", "60"], "output-limit"),
    "output_exact": (EXACT, ["--max-output", str(MAX_OUTPUT), "--timeout", "60"], "exit"),
    "memory": (GROW, ["--memory", "%dM" % MEMORY_MIB, "--timeout", "60"], "exit"),
}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", type=int, default=20)
    ap.add_argument("--allow-tcg", action="store_true")
    ap.add_argument("--out")
    a = ap.parse_args()
    if a.runs < 1:
        m1.die("--runs must be at least 1")
    work = wbcli.work_dir()
    m1.scrub(work, "$WASMBOX_WORK")
    m1.scrub(ROOT, "$REPO")
    for v, n in ((os.environ.get("RUNNER_TEMP"), "$RUNNER_TEMP"), (os.path.expanduser("~"), "~")):
        if v:
            m1.scrub(v, n)
    if not shutil.which("qemu-system-aarch64"):
        m1.die("needs qemu-system-aarch64 on the host")
    kvm = os.access("/dev/kvm", os.R_OK | os.W_OK)
    if not kvm and not a.allow_tcg:
        m1.die("no usable /dev/kvm: numbers worth publishing need KVM (--allow-tcg to try)")
    if not os.path.isfile(os.path.join(wbaot.bundle_dir(work), "SHA256SUMS")):
        m1.die("missing the wamrc bundle (unikernel/build-wamrc.sh)")
    scratch = tempfile.mkdtemp(prefix="wasmbox-limits.")
    m1.scrub(scratch, "$TMP")
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1",
               WASMBOX_AOT_CACHE=os.path.join(scratch, "aotcache"))
    cpufreq_before = m1.cpufreq()
    # #241: every subject again with Firecracker as the monitor, where this host can.
    fc_why = m1.fc_ready(wbcli, "kvm" if kvm else "tcg")
    if not fc_why:  # compiled runs need its aot kernel too
        fc_why = wbcli.fc_missing(argparse.Namespace(accel="kvm", kernel=None, pool=None,
                                                     fuel=None, aot=True, qemu_filter=None))
    print("bench: Firecracker: %s" % (fc_why or "measured beside QEMU"), file=sys.stderr)
    monitors = ("qemu",) if fc_why else ("qemu", "firecracker")
    keys = [(s, m, mon) for s in SUBJECTS for m in ("interp", "aot") for mon in monitors]
    samples = {k: [] for k in keys}
    try:
        for s, m, mon in keys:  # warm-up: compiles each module once into the cache
            run_once(scratch, SUBJECTS[s][0], m, SUBJECTS[s][1], env, mon)
        disk0 = m1.diskstats()
        for i in range(a.runs):
            k0 = i % len(keys)
            for s, m, mon in keys[k0:] + keys[:k0]:
                r = run_once(scratch, SUBJECTS[s][0], m, SUBJECTS[s][1], env, mon)
                if r["status"] != SUBJECTS[s][2]:
                    m1.die("%s %s %s: status %s, expected %s (%s)" % (
                        s, m, mon, r["status"], SUBJECTS[s][2], r))
                if s == "cpu" and (r["qemu_cpu_ms"] is None or
                                   r["qemu_cpu_ms"] >= BACKSTOP_S * 1000):
                    m1.die("cpu %s %s: the monitor's CPU time %s: the backstop, not the poll" %
                           (m, mon, r["qemu_cpu_ms"]))
                samples[(s, m, mon)].append(r)
        disk_io = m1.disk_delta(disk0, m1.diskstats())
    finally:
        shutil.rmtree(scratch, ignore_errors=True)

    by_monitor = {}
    for mon, m in ((mon, m) for mon in monitors for m in ("interp", "aot")):
        res = by_monitor.setdefault(mon, {})
        t = samples[("timeout", m, mon)]
        c = samples[("cpu", m, mon)]
        fl = samples[("output_flood", m, mon)]
        ex = samples[("output_exact", m, mon)]
        mem = samples[("memory", m, mon)]
        res[m] = {
            "timeout": {"overshoot_s": m1.stats([round(x["seconds"] - TIMEOUT_S, 3) for x in t])},
            "cpu": {"overshoot_ms": m1.stats([x["qemu_cpu_ms"] - CPU_MS for x in c
                                              if x["qemu_cpu_ms"] is not None]),
                    "seconds": m1.stats([x["seconds"] for x in c])},
            "output": {"bytes_received_max": max(x["stdout_bytes"] for x in fl),
                       "flood_seconds": m1.stats([x["seconds"] for x in fl]),
                       "exact_seconds": m1.stats([x["seconds"] for x in ex]),
                       "stop_cost_s": round(statistics.median(x["seconds"] for x in fl) -
                                            statistics.median(x["seconds"] for x in ex), 3)},
            "memory": {"pages_reached": sorted({x["code"] for x in mem}),
                       "expected_pages": MEMORY_MIB * 16},
        }
        print("bench: %-11s %-6s timeout +%.3f s, cpu +%d ms, output %d bytes (cap %d), stop %+.3f s, "
              "memory %s pages (limit %d)" % (
                  mon, m, res[m]["timeout"]["overshoot_s"]["median"],
                  res[m]["cpu"]["overshoot_ms"]["median"], res[m]["output"]["bytes_received_max"],
                  MAX_OUTPUT, res[m]["output"]["stop_cost_s"], res[m]["memory"]["pages_reached"],
                  MEMORY_MIB * 16), file=sys.stderr)
        if res[m]["output"]["bytes_received_max"] > MAX_OUTPUT or \
                res[m]["memory"]["pages_reached"] != [MEMORY_MIB * 16]:
            m1.die("%s %s: a limit didn't hold: %s" % (mon, m, res[m]))

    commit = m1.sh(["git", "-C", ROOT, "rev-parse", "HEAD"]) or os.environ.get("GITHUB_SHA")
    now = datetime.datetime.now(datetime.timezone.utc)
    result = m1.public({
        "benchmark": "m3-limits",
        "date": now.isoformat(timespec="seconds"),
        "commit": commit,
        "kvm": kvm,
        "accel": sorted({x["accel"] for v in samples.values() for x in v}),
        "machine": m1.machine(),
        "kernel": platform.release(),
        # wasmbox run's QEMUs: under the allowlist (ADR 0010) or not; a bench's own aren't
        "qemu_filter_cli": m1.cli_filter(),
        "toolchain": {
            "qemu": ((m1.sh(["qemu-system-aarch64", "--version"]) or "") + "\n").splitlines()[0],
            "unikernel": m1.read(os.path.join(work, "out", "versions.txt")),
            "wamrc_bundle": m1.read(os.path.join(wbaot.bundle_dir(work), "wamrc.txt")),
            "python": platform.python_version(),
        },
        "cpufreq_before": cpufreq_before,
        "cpufreq_after": m1.cpufreq(),
        "params": {"runs": a.runs, "timeout_s": TIMEOUT_S, "cpu_ms": CPU_MS,
                   "max_output": MAX_OUTPUT, "memory_mib": MEMORY_MIB},
        "method": METHOD,
        "results": by_monitor["qemu"],
        # The same under Firecracker (#241), or why this host didn't measure it
        "results_firecracker": by_monitor.get("firecracker") or fc_why,
        "samples": {"%s_%s" % k[:2] if k[2] == "qemu" else "fc_%s_%s" % k[:2]: v
                    for k, v in samples.items()},
        "disk_io": disk_io,
        "filesystems": {"tmp": m1.fs_of(tempfile.gettempdir()), "work": m1.fs_of(work)},
    })
    path = a.out or os.path.join(
        ROOT, "bench", "results", f"m3-limits-{now:%Y%m%dT%H%M%SZ}-{(commit or 'nocommit')[:12]}.json")
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w") as f:
        json.dump(result, f, indent=2)
        f.write("\n")
    print(m1.public(f"bench: wrote {path}"), file=sys.stderr)


if __name__ == "__main__":
    main()
