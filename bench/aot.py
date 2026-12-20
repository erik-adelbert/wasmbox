#!/usr/bin/env python3
"""AOT on the host that runs WasmBox (#121, ADR 0009): what wamrc costs, and what AOT gives
for large, real modules.

1. compile: wamrc (bench/build-wamrc.sh), run on this host but not contained as ADR 0009 would
   run it, compiles each module --compiles times (default once): wall time, CPU time
   (all its processes), peak RSS (through bench/rusage, so not Python's), the .aot's size, and,
   with 2 or more, whether every compile gives the same bytes.
2. run: each module runs interpreted (`wasmbox run` on the product kernel) and as the .aot
   compiled in step 1 (the aot kernel, on an input disk built beforehand: wasmbox run takes only
   wasm), with the same argv, environment, grant and guest RAM, each with a start workload (the
   runtime's startup alone) and a work workload; work = median(work) - median(start). After a
   warm-up, runs interleave, in an order rotated each run.

Modules: cpu_work.wasm (tests.cpio) and QuickJS; CPython too with --cpython
(bench/fetch-modules.sh). Benchmarks don't run per merge (bench/README.md). Needs
qemu-system-aarch64, KVM (or --allow-tcg, whose numbers aren't to be published: CLAUDE.md), the
artifact's bench/rusage, and libllvm19 at the version bench/build-wamrc.sh names.

Usage: bench/aot.py [--runs 5] [--compiles 1] [--cpython] [--allow-tcg] [--out FILE]
"""
import argparse
import datetime
import json
import os
import platform
import resource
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
WASMBOX_TEST = os.path.join(ROOT, "unikernel", "tests", "wasmbox-test")  # takes --input-disk
# The flags ADR 0009 decision 5 fixes.
WAMRC_FLAGS = ["--target=aarch64v8", "--cpu=cortex-a72", "--bounds-checks=1",
               "--stack-bounds-checks=1", "--disable-simd"]
# Within CI's 90-minute job: 3 compiles of each module, then 5 runs of 12 subjects and a warm-up.
RUN_TIMEOUT_S = 600
COMPILE_TIMEOUT_S = 900
PY_ENV = ["PYTHONHOME=/", "PYTHONDONTWRITEBYTECODE=1"]
JS_START = "console.log('r',0)"
JS_WORK = "let s=0;for(let i=0;i<%d;i++)s=(s+i*i)%%1000003;console.log('r',s)"
PY_START = "print('r',0)"
PY_WORK = "s=0\nfor i in range(%d): s=(s+i*i)%%1000003\nprint('r',s)"
METHOD = {
    "compile": "wamrc %s, from a fresh empty working directory, under bench/rusage: wall time "
               "from spawn to exit, CPU (user+system, from this process's RUSAGE_CHILDREN), "
               "peak RSS (ru_maxrss: at least rusage_floor_kib, the helper's own). Not "
               "contained as ADR 0009 decision 6 would run it. deterministic: null when "
               "compiled once." % " ".join(WAMRC_FLAGS),
    "run": "wasmbox run --json seconds (QEMU start to exit) and qemu_cpu_ms, --thp off. "
           "Interpreted: the product kernel, the module given as wasm (CPython with its "
           "standard library as a read-only --dir grant at /lib). AOT: the aot kernel, the .aot "
           "from the compile step on an input disk built before the run (the same argv, "
           "environment and grant), given with --input-disk. Both modes get the guest RAM the "
           "CLI sizes for the interpreted run (--guest-ram). A warm-up runs each start workload "
           "once in each mode, unrecorded. work = median(work) - median(start).",
    "modules": "cpu_work and QuickJS; CPython only with --cpython (params.cpython).",
    "check": "QuickJS and CPython: the last output line is exactly the one this script computes "
             "for the same arithmetic. cpu_work: its checksum line. Every workload: every run, "
             "in both modes, prints the same last line.",
}


def expected(n):
    s = 0
    for i in range(n):
        s = (s + i * i) % 1000003
    return "r %d" % s


def children_cpu():
    r = resource.getrusage(resource.RUSAGE_CHILDREN)
    return r.ru_utime + r.ru_stime


def compile_once(wamrc, wasm, out):
    with tempfile.TemporaryDirectory() as cwd, tempfile.NamedTemporaryFile() as rss:
        cpu0, t0 = children_cpu(), time.monotonic()
        try:
            p = subprocess.run([m1.RUSAGE, rss.name, wamrc, *WAMRC_FLAGS, "-o", out, wasm],
                               cwd=cwd, capture_output=True, timeout=COMPILE_TIMEOUT_S)
        except subprocess.TimeoutExpired:
            m1.die("wamrc %s: over %d s" % (os.path.basename(wasm), COMPILE_TIMEOUT_S))
        wall, cpu = time.monotonic() - t0, children_cpu() - cpu0
        with open(rss.name) as f:
            peak = int(f.read() or 0)
    if p.returncode != 0:
        m1.die("wamrc %s: exit %d: %s" % (os.path.basename(wasm), p.returncode,
                                          m1.public((p.stdout + p.stderr).decode()[-600:])))
    return {"wall_s": round(wall, 3), "cpu_s": round(cpu, 3), "peak_rss_kib": peak}


def run_once(cmd):
    try:
        # The CLI's own --timeout stops QEMU first; this one only catches a stuck CLI.
        p = subprocess.run(cmd, capture_output=True, timeout=RUN_TIMEOUT_S + 120)
    except subprocess.TimeoutExpired:
        m1.die("wasmbox run: no result after %d s" % (RUN_TIMEOUT_S + 120))
    err = p.stderr
    try:
        i = err.rfind(b"\n{\n")  # the JSON, after anything the CLI printed first
        res = json.loads(err[i + 1 if i >= 0 else err.index(b"{"):])
    except ValueError:
        m1.die("no JSON: %s" % m1.public(err.decode(errors="replace")[-600:]))
    lines = [ln for ln in p.stdout.decode(errors="replace").splitlines() if ln.strip()]
    if res.get("status") != "exit" or res.get("code") != 0 or not lines or \
            res.get("thp") != "off":
        m1.die("%s: %s, output %r" % (" ".join(cmd[-3:]), m1.public(json.dumps(res)),
                                      m1.public(lines[-3:])))
    return {"seconds": res["seconds"], "qemu_cpu_ms": res.get("qemu_cpu_ms"),
            "qemu_peak_rss_kib": res.get("qemu_peak_rss_kib"),
            "guest_ram_mib": res.get("guest_ram_mib"), "accel": res.get("accel"),
            "last_line": lines[-1].strip()}


def mem_bytes(s):
    return int(s[:-1]) << {"K": 10, "M": 20, "G": 30}[s[-1]]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", type=int, default=5)
    ap.add_argument("--compiles", type=int, default=1,
                    help="wamrc runs per module (2 or more also checks it's deterministic)")
    ap.add_argument("--cpython", action="store_true",
                    help="also compile and run CPython (about an hour more on the Pi)")
    ap.add_argument("--js-n", type=int, default=2_000_000, help="the JS work loop's length")
    ap.add_argument("--py-n", type=int, default=1_000_000, help="the Python work loop's length")
    ap.add_argument("--allow-tcg", action="store_true")
    ap.add_argument("--out")
    a = ap.parse_args()
    if a.compiles < 1 or a.runs < 1:
        m1.die("--compiles and --runs must be at least 1")
    work = os.environ.get("WASMBOX_WORK") or os.path.join(
        os.environ.get("XDG_CACHE_HOME") or os.path.expanduser("~/.cache"), "wasmbox", "unikernel")
    out = os.path.join(work, "out")
    m1.scrub(work, "$WASMBOX_WORK")
    m1.scrub(ROOT, "$REPO")
    if not shutil.which("qemu-system-aarch64"):
        m1.die("needs qemu-system-aarch64 on the host")
    kvm = os.access("/dev/kvm", os.R_OK | os.W_OK)
    if not kvm and not a.allow_tcg:
        m1.die("no usable /dev/kvm: numbers worth publishing need KVM (--allow-tcg to try)")
    product = os.path.join(out, "product", "wasmbox_qemu-arm64")
    aot_kernel = m1.aottest_kernel(out) or os.path.join(out, "aottest", "wasmbox_qemu-arm64")
    wamrc = os.path.join(out, "bench", "wamrc", "wamrc")
    mods_dir = os.path.join(out, "bench", "modules")
    tests_cpio = os.path.join(out, "tests", "tests.cpio")
    qjs = os.path.join(mods_dir, "qjs-wasi.wasm")
    py_zip = os.path.join(mods_dir, "python-3.15.3-wasi_sdk-33.zip")
    m1.RUSAGE = os.path.join(out, "bench", "rusage")
    for f in (product, aot_kernel, wamrc, qjs, tests_cpio, m1.RUSAGE) + ((py_zip,) if a.cpython else ()):
        if not os.path.isfile(f):
            m1.die("missing %s (the CI artifact; or unikernel/build.sh, bench/build-iwasm.sh, "
                   "bench/build-wamrc.sh, bench/fetch-modules.sh, "
                   "design/research/aot-spike/build-bench.sh)" % m1.public(f))
    for f in (wamrc, m1.RUSAGE):
        os.chmod(f, 0o755)  # artifacts drop the mode
    v = subprocess.run([wamrc, "--version"], capture_output=True, text=True)
    if v.returncode:
        m1.die("wamrc doesn't run here (%s): install libllvm19 at the version in "
               "bench/build-wamrc.sh" % m1.public(v.stderr.strip()[-300:]))
    floor = m1.maxrss_of(["/bin/true"])
    cpufreq_before = m1.cpufreq()

    tmp = tempfile.mkdtemp(prefix="wasmbox-aot.")
    m1.scrub(tmp, "$TMP")
    try:
        try:
            files = wbio.read_cpio(tests_cpio)
            cpu = os.path.join(tmp, "cpu_work.wasm")
            with open(cpu, "wb") as f:
                f.write(files["cpu_work.wasm"])
            if a.cpython:
                with zipfile.ZipFile(py_zip) as z:
                    z.extractall(os.path.join(tmp, "py"))
        except (OSError, KeyError, ValueError, zipfile.BadZipFile) as e:
            m1.die("the modules: %s" % m1.public(str(e)))
        py = os.path.join(tmp, "py", "python.wasm")
        pylib = os.path.join(tmp, "py", "lib")
        mods = {"cpu_work": cpu, "quickjs": qjs}
        if a.cpython:
            mods["cpython"] = py

        # 1. compile
        compile_res, aots = {}, {}
        for name, wasm in mods.items():
            samples, digests = [], set()
            for i in range(a.compiles):
                o = os.path.join(tmp, "%s-%d.aot" % (name, i))
                samples.append(compile_once(wamrc, wasm, o))
                digests.add(m1.sha256(o))
            aots[name] = o
            compile_res[name] = {
                "wasm_bytes": os.path.getsize(wasm), "wasm_sha256": m1.sha256(wasm),
                "aot_bytes": os.path.getsize(o), "aot_sha256": sorted(digests),
                # null: compiled once, so not checked
                "deterministic": len(digests) == 1 if a.compiles > 1 else None,
                "samples": samples,
                "wall_s_median": statistics.median(s["wall_s"] for s in samples),
                "cpu_s_median": statistics.median(s["cpu_s"] for s in samples),
                "peak_rss_kib_max": max(s["peak_rss_kib"] for s in samples)}
            print("bench: wamrc %-8s %.1f s, peak %d MiB, %d -> %d bytes" % (
                name, compile_res[name]["wall_s_median"],
                compile_res[name]["peak_rss_kib_max"] // 1024, os.path.getsize(wasm),
                os.path.getsize(o)), file=sys.stderr)

        # 2. run: (module, workload) -> argv after argv[0], env, grant, the last line, --memory
        loads = {
            ("cpu_work", "start"): (["0"], [], None, None, "64M"),
            ("cpu_work", "work"): (["2000"], [], None, None, "64M"),
            ("quickjs", "start"): (["-e", JS_START], [], None, "r 0", "64M"),
            ("quickjs", "work"): (["-e", JS_WORK % a.js_n], [], None, expected(a.js_n), "64M"),
            ("cpython", "start"): (["-c", PY_START], PY_ENV, pylib, "r 0", "256M"),
            ("cpython", "work"): (["-c", PY_WORK % a.py_n], PY_ENV, pylib, expected(a.py_n),
                                  "256M"),
        }
        loads = {k: v for k, v in loads.items() if k[0] in mods}

        def cmd(name, wl, mode, ram=None):
            args, env, grant, _, mem = loads[(name, wl)]
            c = [sys.executable, WASMBOX if mode == "interp" else WASMBOX_TEST, "run", "--json",
                 "-", "--timeout", str(RUN_TIMEOUT_S),
                 "--thp", "off", "--memory", mem] + sum((["--env", e] for e in env), [])
            if ram:
                c += ["--guest-ram", str(ram)]
            if mode == "interp":
                c += ["--kernel", product] + (["--dir", grant + ":/lib:ro"] if grant else [])
            else:
                c += ["--kernel", aot_kernel, "--input-disk",
                      os.path.join(tmp, "in-%s-%s.img" % (name, wl))]
            return c + [mods[name]] + args

        try:
            for (name, wl), (args, env, grant, _, mem) in loads.items():
                tree = wbio.build_tree([(grant, "/lib", False)], 64 << 20) if grant else None
                # argv[0] as the CLI gives it for the wasm: the module file's name
                wbio.build_input(os.path.join(tmp, "in-%s-%s.img" % (name, wl)), aots[name],
                                 [os.path.basename(mods[name])] + args, env=env, tree=tree,
                                 params=wbio.pack_params("0", mem_bytes(mem), 1 << 20, 0,
                                                         aot=True))
        except (OSError, ValueError) as e:
            m1.die("the AOT input disks: %s" % m1.public(str(e)))
        # Warm-up, and the guest RAM the CLI sizes for each interpreted module.
        ram = {}
        for name in mods:
            ram[name] = run_once(cmd(name, "start", "interp"))["guest_ram_mib"]
            run_once(cmd(name, "start", "aot", ram[name]))
        keys = [(n, wl, m) for n in mods for wl in ("start", "work") for m in ("interp", "aot")]
        samples = {k: [] for k in keys}
        for i in range(a.runs):
            k0 = i % len(keys)
            for k in keys[k0:] + keys[:k0]:
                samples[k].append(run_once(cmd(*k, ram=ram[k[0]])))
        for (name, wl), (_, _, _, want, _) in loads.items():
            seen = {s["last_line"] for m in ("interp", "aot") for s in samples[(name, wl, m)]}
            if len(seen) != 1 or (want and seen != {want}) or \
                    (not want and "checksum" not in next(iter(seen))):
                m1.die("%s %s: outputs %r, expected %r" % (name, wl, sorted(seen), want))
        runs = {}
        for name in mods:
            for mode in ("interp", "aot"):
                st = [s["seconds"] for s in samples[(name, "start", mode)]]
                wk = [s["seconds"] for s in samples[(name, "work", mode)]]
                runs["%s_%s" % (name, mode)] = {
                    "guest_ram_mib": ram[name],
                    "start_s_median": statistics.median(st),
                    "work_total_s_median": statistics.median(wk),
                    "work_s": round(statistics.median(wk) - statistics.median(st), 3),
                    "samples": {wl: samples[(name, wl, mode)] for wl in ("start", "work")}}
            r_i, r_a = runs["%s_interp" % name], runs["%s_aot" % name]
            print("bench: %-8s start %.3f -> %.3f s, work %.3f -> %.3f s" % (
                name, r_i["start_s_median"], r_a["start_s_median"], r_i["work_s"],
                r_a["work_s"]), file=sys.stderr)
        accels = {s["accel"] for v in samples.values() for s in v}
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    workloads = {
        "cpu_work": {"argv": ["cpu_work.wasm", "0 | 2000"], "memory": "64M"},
        "quickjs": {"argv": ["qjs-wasi.wasm", "-e", "SCRIPT"], "start": JS_START,
                    "work": JS_WORK % a.js_n, "memory": "64M"},
        "cpython": {"argv": ["python.wasm", "-c", "SCRIPT"], "start": PY_START,
                    "work": PY_WORK % a.py_n, "env": PY_ENV,
                    "grant": "the zip's lib/ at /lib, read-only", "memory": "256M"},
    }
    workloads = {k: v for k, v in workloads.items() if k in mods}
    aot_txt = m1.read(os.path.join(out, "bench", "aot", "aot.txt")) or ""
    commit = m1.sh(["git", "-C", ROOT, "rev-parse", "HEAD"]) or os.environ.get("GITHUB_SHA")
    now = datetime.datetime.now(datetime.timezone.utc)
    result = m1.public({
        "benchmark": "aot",
        "date": now.isoformat(timespec="seconds"),
        "commit": commit,
        "kvm": kvm,
        "accel": sorted(accels),
        "machine": m1.machine(),
        "kernel": platform.release(),
        "toolchain": {
            "qemu": ((m1.sh(["qemu-system-aarch64", "--version"]) or "") + "\n").splitlines()[0],
            "unikernel": m1.read(os.path.join(out, "versions.txt")),
            "wamrc_build": m1.read(os.path.join(out, "bench", "wamrc", "wamrc.txt")),
            "libllvm19": m1.sh(["dpkg-query", "-W", "-f=${Version}", "libllvm19"]),
            # Only the kernel's line: aot.txt's wamrc is the CI spike's, not the one timed here.
            "aot_kernel_sha256": next((ln.split(": ", 1)[1] for ln in aot_txt.splitlines()
                                       if ln.startswith("kernel sha256: ")), None),
            "modules": m1.read(os.path.join(mods_dir, "modules.txt")),
            "python": platform.python_version(),
        },
        "cpufreq_before": cpufreq_before,
        "cpufreq_after": m1.cpufreq(),
        "rusage_floor_kib": floor,
        "params": {"runs": a.runs, "compiles": a.compiles, "cpython": a.cpython,
                   "js_n": a.js_n, "py_n": a.py_n if a.cpython else None},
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


if __name__ == "__main__":
    main()
