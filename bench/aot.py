#!/usr/bin/env python3
"""AOT on the host that runs WasmBox (#121, ADR 0009): what wamrc costs, and what AOT gives
for large, real modules.

1. compile: wamrc (bench/build-wamrc.sh, run as the product would, on this host) compiles each
   module --compiles times: wall time, CPU time and peak RSS (wait4), the .aot's size, and
   whether every compile gives the same bytes.
2. run: each module runs interpreted (`wasmbox run` on the product kernel) and as the .aot
   compiled in step 1 (the aot kernel, on an input disk built beforehand: wasmbox run takes only
   wasm), each with a start workload (the runtime's startup alone) and a work workload; the
   work time is median(work) - median(start). Runs interleave, in an order rotated each run.

Modules: cpu_work.wasm (tests.cpio), QuickJS and CPython (bench/fetch-modules.sh). Needs
qemu-system-aarch64, libllvm19 at the version bench/build-wamrc.sh names, and KVM for numbers
worth publishing (CLAUDE.md).

Usage: bench/aot.py [--runs 5] [--compiles 3] [--out FILE]
"""
import argparse
import datetime
import hashlib
import json
import os
import platform
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(ROOT, "unikernel", "host"))
sys.dont_write_bytecode = True
import m1  # noqa: E402
import wbio  # noqa: E402

WASMBOX = os.path.join(ROOT, "unikernel", "host", "wasmbox")
# The flags ADR 0009 decision 5 fixes.
WAMRC_FLAGS = ["--target=aarch64v8", "--cpu=cortex-a72", "--bounds-checks=1",
               "--stack-bounds-checks=1", "--disable-simd"]
PY_ENV = ["PYTHONHOME=/", "PYTHONDONTWRITEBYTECODE=1"]
JS_WORK = ("let s=0;for(let i=0;i<%d;i++)s=(s+i*i)%%1000003;console.log('r',s)")
PY_WORK = ("s=0\nfor i in range(%d): s=(s+i*i)%%1000003\nprint('r',s)")
METHOD = {
    "compile": "wamrc %s, from a fresh empty working directory, timed from spawn to exit "
               "(wall), with its rusage (user+system CPU, ru_maxrss as peak RSS)." %
               " ".join(WAMRC_FLAGS),
    "run": "wasmbox run --json seconds (QEMU start to exit) and qemu_cpu_ms; THP off (the "
           "default). Interpreted: the product kernel, the module given as wasm (CPython with "
           "its standard library as a read-only --dir grant at /lib). AOT: the aot kernel, the "
           ".aot compiled in the compile step, on an input disk built before the run (the "
           "same argv, environment and grant) and given with --input-disk; the CLI still sizes "
           "guest RAM from the wasm. work = median(work) - median(start).",
    "check": "every run's output line is the one Python computes for the same arithmetic.",
}


def expected(n):
    s = 0
    for i in range(n):
        s = (s + i * i) % 1000003
    return "r %d" % s


def compile_once(wamrc, wasm, out):
    with tempfile.TemporaryDirectory() as cwd:
        t0 = time.monotonic()
        p = subprocess.Popen([wamrc, *WAMRC_FLAGS, "-o", out, wasm], cwd=cwd,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        log = p.stdout.read()
        _, status, ru = os.wait4(p.pid, 0)
        wall = time.monotonic() - t0
    if os.waitstatus_to_exitcode(status) != 0:
        m1.die("wamrc %s: %s" % (os.path.basename(wasm), m1.public(log.decode()[-600:])))
    return {"wall_s": round(wall, 3), "cpu_s": round(ru.ru_utime + ru.ru_stime, 3),
            "peak_rss_kib": ru.ru_maxrss}


def run_once(cmd, want):
    p = subprocess.run(cmd, capture_output=True, timeout=1800)
    try:
        i = p.stderr.rfind(b"\n{\n")  # the JSON, after anything the CLI printed first
        res = json.loads(p.stderr[i + 1 if i >= 0 else p.stderr.index(b"{"):])
    except ValueError:
        m1.die("no JSON: %s" % m1.public(p.stderr.decode(errors="replace")[-600:]))
    out = p.stdout.decode(errors="replace").strip()
    if res.get("status") != "exit" or res.get("code") != 0 or want not in out:
        m1.die("expected %r: %s, output %r" % (want, m1.public(json.dumps(res)),
                                               m1.public(out[-200:])))
    return res["seconds"], res.get("qemu_cpu_ms"), res.get("qemu_peak_rss_kib")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", type=int, default=5)
    ap.add_argument("--compiles", type=int, default=3)
    ap.add_argument("--js-n", type=int, default=2_000_000, help="the JS work loop's length")
    ap.add_argument("--py-n", type=int, default=1_000_000, help="the Python work loop's length")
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
    aot_kernel = os.path.join(out, "bench", "aot", "wasmbox_qemu-arm64")
    wamrc = os.path.join(out, "bench", "wamrc", "wamrc")
    mods_dir = os.path.join(out, "bench", "modules")
    for f in (product, aot_kernel, wamrc, os.path.join(mods_dir, "qjs-wasi.wasm")):
        if not os.path.isfile(f):
            m1.die("missing %s (the CI artifact, or bench/build-wamrc.sh, "
                   "bench/fetch-modules.sh, design/research/aot-spike/build-bench.sh)" % f)
    os.chmod(wamrc, 0o755)  # artifacts drop the mode
    v = subprocess.run([wamrc, "--version"], capture_output=True, text=True)
    if v.returncode:
        m1.die("wamrc doesn't run here (%s): install libllvm19 at the version in "
               "bench/build-wamrc.sh" % m1.public(v.stderr.strip()[-300:]))

    tmp = tempfile.mkdtemp(prefix="wasmbox-aot.")
    try:
        files = wbio.read_cpio(os.path.join(out, "tests", "tests.cpio"))
        cpu = os.path.join(tmp, "cpu_work.wasm")
        with open(cpu, "wb") as f:
            f.write(files["cpu_work.wasm"])
        qjs = os.path.join(mods_dir, "qjs-wasi.wasm")
        with zipfile.ZipFile(os.path.join(mods_dir, "python-3.15.3-wasi_sdk-33.zip")) as z:
            z.extractall(os.path.join(tmp, "py"))
        py = os.path.join(tmp, "py", "python.wasm")
        pylib = os.path.join(tmp, "py", "lib")
        mods = {"cpu_work": cpu, "quickjs": qjs, "cpython": py}

        # 1. compile
        compile_res, aots = {}, {}
        for name, wasm in mods.items():
            samples, digests = [], set()
            for i in range(a.compiles):
                o = os.path.join(tmp, "%s-%d.aot" % (name, i))
                samples.append(compile_once(wamrc, wasm, o))
                with open(o, "rb") as f:
                    digests.add(hashlib.sha256(f.read()).hexdigest())
            aots[name] = o
            compile_res[name] = {
                "wasm_bytes": os.path.getsize(wasm), "wasm_sha256": m1.sha256(wasm),
                "aot_bytes": os.path.getsize(o), "aot_sha256": sorted(digests),
                "deterministic": len(digests) == 1, "samples": samples,
                "wall_s_median": statistics.median(s["wall_s"] for s in samples),
                "cpu_s_median": statistics.median(s["cpu_s"] for s in samples),
                "peak_rss_kib_max": max(s["peak_rss_kib"] for s in samples)}
            print("bench: wamrc %-8s %.1f s, peak %d MiB, %d -> %d bytes" % (
                name, compile_res[name]["wall_s_median"],
                compile_res[name]["peak_rss_kib_max"] // 1024, os.path.getsize(wasm),
                os.path.getsize(o)), file=sys.stderr)

        # 2. run: (module, workload) -> argv, env, grant, the line to expect, --memory
        loads = {
            ("cpu_work", "start"): (["cpu_work.wasm", "0"], [], None, "checksum", "64M"),
            ("cpu_work", "work"): (["cpu_work.wasm", "2000"], [], None, "checksum", "64M"),
            ("quickjs", "start"): (["qjs", "-e", "console.log('r',0)"], [], None, "r 0", "64M"),
            ("quickjs", "work"): (["qjs", "-e", JS_WORK % a.js_n], [], None,
                                  expected(a.js_n), "64M"),
            ("cpython", "start"): (["python", "-c", "print('r',0)"], PY_ENV, pylib, "r 0",
                                   "256M"),
            ("cpython", "work"): (["python", "-c", PY_WORK % a.py_n], PY_ENV, pylib,
                                  expected(a.py_n), "256M"),
        }
        cmds = {}
        for (name, wl), (argv, env, grant, want, mem) in loads.items():
            base = [sys.executable, WASMBOX, "run", "--json", "-", "--timeout", "1800",
                    "--memory", mem]
            extra = sum((["--env", e] for e in env), [])
            if grant:
                extra += ["--dir", grant + ":/lib:ro"]
            cmds[(name, wl, "interp")] = (base + ["--kernel", product] + extra +
                                          [mods[name]] + argv[1:], want)
            disk = os.path.join(tmp, "in-%s-%s.img" % (name, wl))
            tree = wbio.build_tree([(grant, "/lib", False)], 64 << 20) if grant else None
            wbio.build_input(disk, aots[name], argv, env=env, tree=tree,
                             params=wbio.pack_params("0", wbio_size(mem), 1 << 20, 0))
            cmds[(name, wl, "aot")] = (base + ["--kernel", aot_kernel, "--input-disk", disk] +
                                       [mods[name]] + argv[1:], want)
        keys = sorted(cmds)
        samples = {k: [] for k in keys}
        for i in range(a.runs):
            k0 = i % len(keys)
            for k in keys[k0:] + keys[:k0]:
                cmd, want = cmds[k]
                samples[k].append(run_once(cmd, want))
        runs = {}
        for name in mods:
            for mode in ("interp", "aot"):
                st = [s[0] for s in samples[(name, "start", mode)]]
                wk = [s[0] for s in samples[(name, "work", mode)]]
                runs["%s_%s" % (name, mode)] = {
                    "start_s_median": statistics.median(st),
                    "work_total_s_median": statistics.median(wk),
                    "work_s": round(statistics.median(wk) - statistics.median(st), 3),
                    "samples": {wl: [{"seconds": s[0], "qemu_cpu_ms": s[1],
                                      "qemu_peak_rss_kib": s[2]} for s in samples[(name, wl, mode)]]
                                for wl in ("start", "work")}}
            r_i, r_a = runs["%s_interp" % name], runs["%s_aot" % name]
            print("bench: %-8s start %.3f -> %.3f s, work %.3f -> %.3f s" % (
                name, r_i["start_s_median"], r_a["start_s_median"], r_i["work_s"],
                r_a["work_s"]), file=sys.stderr)
        workloads = {"%s_%s" % k: {"argv": v[0][:1] + ["..."] if "work" in k else v[0],
                                   "expect": v[3], "memory": v[4]} for k, v in loads.items()}
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    commit = m1.sh(["git", "-C", ROOT, "rev-parse", "HEAD"]) or os.environ.get("GITHUB_SHA")
    now = datetime.datetime.now(datetime.timezone.utc)
    result = m1.public({
        "benchmark": "aot",
        "date": now.isoformat(timespec="seconds"),
        "commit": commit,
        "kvm": os.access("/dev/kvm", os.R_OK | os.W_OK),
        "machine": m1.machine(),
        "kernel": platform.release(),
        "toolchain": {
            "qemu": ((m1.sh(["qemu-system-aarch64", "--version"]) or "") + "\n").splitlines()[0],
            "unikernel": m1.read(os.path.join(out, "versions.txt")),
            "wamrc_build": m1.read(os.path.join(out, "bench", "wamrc", "wamrc.txt")),
            "libllvm19": m1.sh(["dpkg-query", "-W", "-f=${Version}", "libllvm19"]),
            "aot_kernel": m1.read(os.path.join(out, "bench", "aot", "aot.txt")),
            "modules": m1.read(os.path.join(mods_dir, "modules.txt")),
            "python": platform.python_version(),
        },
        "cpufreq": m1.cpufreq(),
        "params": {"runs": a.runs, "compiles": a.compiles, "js_n": a.js_n, "py_n": a.py_n},
        "method": METHOD,
        "workloads": workloads,
        "compile": compile_res,
        "runs": runs,
    })
    path = a.out or os.path.join(
        ROOT, "bench", "results", f"aot-{now:%Y%m%dT%H%M%SZ}-{(commit or 'nocommit')[:12]}.json")
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w") as f:
        json.dump(result, f, indent=2)
        f.write("\n")
    print(m1.public(f"bench: wrote {path}"), file=sys.stderr)


def wbio_size(s):
    return int(s[:-1]) << {"K": 10, "M": 20, "G": 30}[s[-1]]


if __name__ == "__main__":
    main()
