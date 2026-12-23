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
3. bounds checks (#153): each module also compiled with --bounds-checks=0, the rest of the
   flags as fixed, runs as a third mode (aot_nobounds) in step 2's rotation: what
   --bounds-checks=1 costs alone, start and work. Measurement only: WasmBox never runs such
   code (no guard pages, so it would be unconfined).
4. hashing (#153): what a blessed run's checks cost on this host, in the CLI's own code
   (unikernel/host/wbblessed.py): match() on each module (a stat, then, only on a size match,
   read and sha256), the same module read and hashed with no size check, and read_aot() of
   each blessed .aot (read, sha256; no shortcut). --hash-runs times each, page cache warm
   (one untimed pass first).

Modules: cpu_work.wasm (tests.cpio) and QuickJS; CPython too with --cpython
(bench/fetch-modules.sh). Hashing always covers all three and the blessed .aot files
(unikernel/build-blessed.sh). Benchmarks don't run per merge (bench/README.md). Needs
qemu-system-aarch64, KVM (or --allow-tcg, whose numbers aren't to be published: CLAUDE.md), the
artifact's bench/rusage, and libllvm19 at the version bench/build-wamrc.sh names.

Usage: bench/aot.py [--runs 5] [--compiles 1] [--hash-runs 20] [--cpython] [--allow-tcg]
                   [--out FILE]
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
import wbaot  # noqa: E402
import wbblessed  # noqa: E402
import wbio  # noqa: E402

WASMBOX = os.path.join(ROOT, "unikernel", "host", "wasmbox")
WASMBOX_TEST = os.path.join(ROOT, "unikernel", "tests", "wasmbox-test")  # takes --input-disk
# The flags ADR 0009 decision 5 fixes.
WAMRC_FLAGS = ["--target=aarch64v8", "--cpu=cortex-a72", "--bounds-checks=1",
               "--stack-bounds-checks=1", "--disable-simd"]
# Measurement only (#153): the same, but --bounds-checks=0.
WAMRC_NOBOUNDS = ["--bounds-checks=0" if f == "--bounds-checks=1" else f for f in WAMRC_FLAGS]
MODES = ("interp", "aot", "aot_nobounds")
# Within CI's 90-minute job: each module compiled twice (with and without bounds checks), then
# a warm-up and 5 runs of 18 subjects; about 40 minutes with CPython on the Pi.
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
           "environment and grant), given with --input-disk. All modes get the guest RAM the "
           "CLI sizes for the interpreted run (--guest-ram). A warm-up runs each start workload "
           "once in each mode, unrecorded. work = median(work) - median(start).",
    "modules": "cpu_work and QuickJS; CPython only with --cpython (params.cpython).",
    "bounds": "aot_nobounds: the module compiled once more, with %s, run as a third mode in "
              "the same rotation, guest RAM and input disks as aot. bounds_cost_s = aot work_s "
              "- aot_nobounds work_s (and start_s the same). Measurement only." %
              " ".join(WAMRC_NOBOUNDS),
    "hash": "The CLI's own functions, in this process, time.perf_counter around each call, "
            "params.hash_runs timed calls after one untimed (page cache warm: what a run "
            "after the first pays). match: wbblessed.match(module), a stat then, on a size "
            "match only, wbaot.read_module and sha256. no_size_check: wbaot.read_module and "
            "sha256 of the same module, what match would cost without its size check. "
            "read_aot: wbblessed.read_aot of each blessed .aot (out/blessed), read and "
            "sha256. Medians in ms, and MB/s (10^6 bytes) for the read-and-hash ones. QuickJS "
            "and CPython are blessed, so match reads and hashes them too: their match_ms equals "
            "no_size_check_ms by construction. What the size check saves is the hash of any "
            "module that isn't blessed: cpu_work's match_ms (a stat) against its "
            "no_size_check_ms, and, for a large module, cpython's no_size_check_ms.",
    "check": "QuickJS and CPython: the last output line is exactly the one this script computes "
             "for the same arithmetic. cpu_work: its checksum line. Every workload: every run, "
             "in every mode, prints the same last line.",
}


def expected(n):
    s = 0
    for i in range(n):
        s = (s + i * i) % 1000003
    return "r %d" % s


def children_cpu():
    r = resource.getrusage(resource.RUSAGE_CHILDREN)
    return r.ru_utime + r.ru_stime


def compile_once(wamrc, wasm, out, flags=WAMRC_FLAGS):
    with tempfile.TemporaryDirectory() as cwd, tempfile.NamedTemporaryFile() as rss:
        cpu0, t0 = children_cpu(), time.monotonic()
        try:
            p = subprocess.run([m1.RUSAGE, rss.name, wamrc, *flags, "-o", out, wasm],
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
        res = m1.note_filter(json.loads(err[i + 1 if i >= 0 else err.index(b"{"):]))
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


def timed(fn, n):
    """The median ms of n calls of fn, after one untimed call; fn's last result."""
    r = fn()
    ts = []
    for _ in range(n):
        t0 = time.perf_counter()
        r = fn()
        ts.append((time.perf_counter() - t0) * 1000)
    return round(statistics.median(ts), 3), r


def hash_costs(mods, out, n):
    """Step 4: what the blessed checks cost on this host, for each module and blessed .aot."""
    blessed = wbblessed.load()
    res = {"modules": {}, "aot": {}}
    for name, wasm in mods.items():
        size = os.path.getsize(wasm)
        ms_match, r = timed(lambda: wbblessed.match(wasm, blessed), n)
        if (r["name"] if r else None) != (name if name != "cpu_work" else None):
            m1.die("hash: %s matched %s on the blessed list, expected %s" % (
                name, r and r["name"], name if name != "cpu_work" else "nothing"))
        ms_full, _ = timed(lambda: wbblessed.sha256(wbaot.read_module(wasm)), n)
        res["modules"][name] = {
            "bytes": size, "blessed": r["name"] if r else None,
            "match_ms": ms_match, "no_size_check_ms": ms_full,
            "no_size_check_mb_s": round(size / 1e6 / (ms_full / 1000), 1) if ms_full else None}
        print("bench: hash %-8s %d bytes, match %.3f ms, no size check %.3f ms" % (
            name, size, ms_match, ms_full), file=sys.stderr)
    for r in blessed["runtimes"]:
        path = wbblessed.aot_file(os.path.dirname(out), r)
        try:
            ms, _ = timed(lambda: wbblessed.read_aot(path, r), n)
        except wbblessed.BlessedError as e:
            m1.die("hash: %s" % m1.public(str(e)))
        res["aot"][r["name"]] = {"bytes": r["aot_size"], "read_aot_ms": ms,
                                 "mb_s": round(r["aot_size"] / 1e6 / (ms / 1000), 1)}
        print("bench: hash %s.aot %d bytes, read_aot %.3f ms" % (r["name"], r["aot_size"], ms),
              file=sys.stderr)
    return res


def mem_bytes(s):
    return int(s[:-1]) << {"K": 10, "M": 20, "G": 30}[s[-1]]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", type=int, default=5)
    ap.add_argument("--compiles", type=int, default=1,
                    help="wamrc runs per module (2 or more also checks it's deterministic)")
    ap.add_argument("--cpython", action="store_true",
                    help="also compile and run CPython (about 30 minutes more on the Pi)")
    ap.add_argument("--js-n", type=int, default=2_000_000, help="the JS work loop's length")
    ap.add_argument("--py-n", type=int, default=1_000_000, help="the Python work loop's length")
    ap.add_argument("--hash-runs", type=int, default=20,
                    help="timed calls of each hashing measurement")
    ap.add_argument("--allow-tcg", action="store_true")
    ap.add_argument("--out")
    a = ap.parse_args()
    if a.compiles < 1 or a.runs < 1 or a.hash_runs < 1:
        m1.die("--compiles, --runs and --hash-runs must be at least 1")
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
    try:
        blessed_aots = [wbblessed.aot_file(work, r) for r in wbblessed.load()["runtimes"]]
    except wbblessed.BlessedError as e:
        m1.die("the blessed list: %s" % m1.public(str(e)))
    for f in [product, aot_kernel, wamrc, qjs, tests_cpio, m1.RUSAGE, py_zip] + blessed_aots:
        if not os.path.isfile(f):
            m1.die("missing %s (the CI artifact; or unikernel/build.sh, bench/build-iwasm.sh, "
                   "bench/build-wamrc.sh, bench/fetch-modules.sh, unikernel/build-blessed.sh, "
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
            with zipfile.ZipFile(py_zip) as z:  # hashing always needs python.wasm
                z.extractall(os.path.join(tmp, "py"),
                             None if a.cpython else ["python.wasm"])
        except (OSError, KeyError, ValueError, zipfile.BadZipFile) as e:
            m1.die("the modules: %s" % m1.public(str(e)))
        py = os.path.join(tmp, "py", "python.wasm")
        pylib = os.path.join(tmp, "py", "lib")
        mods = {"cpu_work": cpu, "quickjs": qjs}
        if a.cpython:
            mods["cpython"] = py

        # 4. hashing, first: it needs only the files, and fails fast
        disk = {"before_hash": m1.diskstats()}
        hash_res = hash_costs({"cpu_work": cpu, "quickjs": qjs, "cpython": py}, out,
                              a.hash_runs)
        disk["before_compile"] = m1.diskstats()

        # 1. compile
        compile_res, aots = {}, {}
        for name, wasm in mods.items():
            samples, digests = [], set()
            for i in range(a.compiles):
                o = os.path.join(tmp, "%s-%d.aot" % (name, i))
                samples.append(compile_once(wamrc, wasm, o))
                digests.add(m1.sha256(o))
            aots[name] = o
            o_nb = os.path.join(tmp, "%s-nobounds.aot" % name)
            nb = compile_once(wamrc, wasm, o_nb, WAMRC_NOBOUNDS)
            aots[name + "/nobounds"] = o_nb
            compile_res[name] = {
                "wasm_bytes": os.path.getsize(wasm), "wasm_sha256": m1.sha256(wasm),
                "aot_bytes": os.path.getsize(o), "aot_sha256": sorted(digests),
                # null: compiled once, so not checked
                "deterministic": len(digests) == 1 if a.compiles > 1 else None,
                "samples": samples,
                "wall_s_median": statistics.median(s["wall_s"] for s in samples),
                "cpu_s_median": statistics.median(s["cpu_s"] for s in samples),
                "peak_rss_kib_max": max(s["peak_rss_kib"] for s in samples),
                "nobounds": dict(nb, aot_bytes=os.path.getsize(o_nb),
                                 aot_sha256=m1.sha256(o_nb))}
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
                      os.path.join(tmp, "in-%s-%s-%s.img" % (name, wl, mode))]
            return c + [mods[name]] + args

        disk["before_disks"] = m1.diskstats()
        try:
            for (name, wl), (args, env, grant, _, mem) in loads.items():
                for mode, aot in (("aot", aots[name]), ("aot_nobounds",
                                                        aots[name + "/nobounds"])):
                    tree = wbio.build_tree([(grant, "/lib", False)], 64 << 20) if grant else None
                    # argv[0] as the CLI gives it for the wasm: the module file's name
                    wbio.build_input(os.path.join(tmp, "in-%s-%s-%s.img" % (name, wl, mode)),
                                     aot, [os.path.basename(mods[name])] + args, env=env,
                                     tree=tree, params=wbio.pack_params(
                                         "0", mem_bytes(mem), 1 << 20, 0, aot=True))
        except (OSError, ValueError) as e:
            m1.die("the AOT input disks: %s" % m1.public(str(e)))
        # Warm-up, and the guest RAM the CLI sizes for each interpreted module.
        disk["before_warmup"] = m1.diskstats()
        ram = {}
        for name in mods:
            ram[name] = run_once(cmd(name, "start", "interp"))["guest_ram_mib"]
            run_once(cmd(name, "start", "aot", ram[name]))
            run_once(cmd(name, "start", "aot_nobounds", ram[name]))
        keys = [(n, wl, m) for n in mods for wl in ("start", "work") for m in MODES]
        samples = {k: [] for k in keys}
        disk["before_runs"] = m1.diskstats()
        for i in range(a.runs):
            k0 = i % len(keys)
            for k in keys[k0:] + keys[:k0]:
                samples[k].append(run_once(cmd(*k, ram=ram[k[0]])))
        disk["after_runs"] = m1.diskstats()
        for (name, wl), (_, _, _, want, _) in loads.items():
            seen = {s["last_line"] for m in MODES for s in samples[(name, wl, m)]}
            if len(seen) != 1 or (want and seen != {want}) or \
                    (not want and "checksum" not in next(iter(seen))):
                m1.die("%s %s: outputs %r, expected %r" % (name, wl, sorted(seen), want))
        runs = {}
        for name in mods:
            for mode in MODES:
                st = [s["seconds"] for s in samples[(name, "start", mode)]]
                wk = [s["seconds"] for s in samples[(name, "work", mode)]]
                runs["%s_%s" % (name, mode)] = {
                    "guest_ram_mib": ram[name],
                    "start_s_median": statistics.median(st),
                    "work_total_s_median": statistics.median(wk),
                    "work_s": round(statistics.median(wk) - statistics.median(st), 3),
                    "samples": {wl: samples[(name, wl, mode)] for wl in ("start", "work")}}
            r_i, r_a = runs["%s_interp" % name], runs["%s_aot" % name]
            r_n = runs["%s_aot_nobounds" % name]
            # Each round ran all subjects once: its own aot - aot_nobounds work cost, for spread.
            per_round = [round((samples[(name, "work", "aot")][i]["seconds"] -
                                samples[(name, "start", "aot")][i]["seconds"]) -
                               (samples[(name, "work", "aot_nobounds")][i]["seconds"] -
                                samples[(name, "start", "aot_nobounds")][i]["seconds"]), 3)
                         for i in range(a.runs)]
            runs["%s_bounds_cost" % name] = {
                "start_s": round(r_a["start_s_median"] - r_n["start_s_median"], 3),
                "work_s": round(r_a["work_s"] - r_n["work_s"], 3),
                "work_s_rounds": per_round,
                "work_ratio": round(r_a["work_s"] / r_n["work_s"], 3) if r_n["work_s"] > 0
                else None}
            print("bench: %-8s start %.3f -> %.3f s, work %.3f -> %.3f s; no bounds checks: "
                  "start %.3f s, work %.3f s" % (
                      name, r_i["start_s_median"], r_a["start_s_median"], r_i["work_s"],
                      r_a["work_s"], r_n["start_s_median"], r_n["work_s"]), file=sys.stderr)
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
        # wasmbox run's QEMUs: under the allowlist (ADR 0010) or not; a bench's own aren't
        "qemu_filter_cli": m1.cli_filter(),
        "toolchain": {
            "qemu": ((m1.sh(["qemu-system-aarch64", "--version"]) or "") + "\n").splitlines()[0],
            "unikernel": m1.read(os.path.join(out, "versions.txt")),
            "wamrc_build": m1.read(os.path.join(out, "bench", "wamrc", "wamrc.txt")),
            "libllvm19": m1.sh(["dpkg-query", "-W", "-f=${Version}", "libllvm19"]),
            # The kernel booted (out/aottest/ may be newer than aot.txt describes).
            "aot_kernel_sha256": m1.sha256(aot_kernel),
            "modules": m1.read(os.path.join(mods_dir, "modules.txt")),
            "python": platform.python_version(),
        },
        "cpufreq_before": cpufreq_before,
        "cpufreq_after": m1.cpufreq(),
        "rusage_floor_kib": floor,
        "params": {"runs": a.runs, "compiles": a.compiles, "hash_runs": a.hash_runs,
                   "cpython": a.cpython,
                   "js_n": a.js_n, "py_n": a.py_n if a.cpython else None},
        "method": METHOD,
        "workloads": workloads,
        "compile": compile_res,
        "runs": runs,
        "hash": hash_res,
        # Did a disk (the Pi's SD card) take part? Each phase's I/O; {} is none at all.
        "disk_io": {
            "hash": m1.disk_delta(disk["before_hash"], disk["before_compile"]),
            "compile": m1.disk_delta(disk["before_compile"], disk["before_disks"]),
            "input_disks": m1.disk_delta(disk["before_disks"], disk["before_warmup"]),
            "warmup": m1.disk_delta(disk["before_warmup"], disk["before_runs"]),
            "runs": m1.disk_delta(disk["before_runs"], disk["after_runs"]),
        },
        "filesystems": {"tmp": m1.fs_of(tempfile.gettempdir()), "work": m1.fs_of(work)},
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
