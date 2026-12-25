#!/usr/bin/env python3
"""M1 benchmark (#16, #17): hello.wasm under the WasmBox unikernel (QEMU + KVM), WAMR's iwasm
on Linux, and wasmtime on Linux, on the same host. Writes one JSON file (bench/README.md).

Usage: bench/m1.py --iwasm PATH --wasmtime-tar PATH [--runs N] [--warmup N] [--out FILE]
                   [--allow-tcg]
Needs the unikernel build in $WASMBOX_WORK/out (unikernel/build.sh) and, for the unikernel,
a usable /dev/kvm: without one the script refuses, unless --allow-tcg (development only; the
result is marked "kvm": false and must never be published or compared).
Python standard library only, so it runs as is on the Pi.
"""
import argparse
import datetime
import hashlib
import json
import os
import platform
import re
import select
import shutil
import signal
import statistics
import subprocess
import sys
import tarfile
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
HELLO = re.compile(rb"^hello from wasm\r?$", re.M)
TIMEOUT_S = 60

METHOD = {
    "runs": (
        "Each subject runs --warmup times (discarded), then the subjects take turns, one run each, "
        "--runs rounds, so heat or clock changes spread over all of them alike. cpufreq records "
        "the governor and frequency before and after."
    ),
    "t_first_output_ms": (
        "From just before the process is spawned to the first byte it writes (stdout and stderr "
        "merged into one pipe), monotonic clock. Not comparable across subjects: for the "
        "unikernel it is the guest kernel's first console output, for iwasm and wasmtime it is "
        "the module's line itself (wasi-libc buffers stdout until exit), so there it equals "
        "t_hello."
    ),
    "t_hello_ms": (
        "From spawn to the end of the line 'hello from wasm': in practice the module's end, as "
        "wasi-libc flushes stdout at exit. For the unikernel: QEMU start, guest boot (its console "
        "output included: each character is a trap to QEMU under KVM), module load and run."
    ),
    "t_exit_ms": (
        "From spawn to the process's exit (wait4). For the unikernel this adds the guest's "
        "shutdown and QEMU's teardown."
    ),
    "helper": (
        "Every subject runs under bench/rusage.c (fork, exec, wait4), so every time includes its "
        "cost; helper_true_ms is the helper running /bin/true, the same overhead alone."
    ),
    "peak_rss_kib": (
        "ru_maxrss (KiB) of the process from wait4, taken by bench/rusage.c, a small static "
        "helper that forks and execs the subject: Linux carries ru_maxrss across exec, so a "
        "subject spawned from Python would report Python's RSS. The helper's own floor "
        "(rusage_floor_kib: the helper running /bin/true) is a lower bound on every value. For "
        "the unikernel this is QEMU's resident set, guest RAM it touched included."
    ),
    "size_bytes": (
        "Size of the file that holds the runtime. Not like for like: the unikernel image "
        "excludes QEMU; iwasm and wasmtime are dynamically linked (glibc not counted)."
    ),
    "fairness": (
        "Same hello.wasm for all. The unikernel guest has one vCPU and 256 MiB; iwasm runs on "
        "one thread; wasmtime compiles with Cranelift, which may use several host threads, and "
        "its compilation cache is off, so every run compiles the module."
    ),
    "success": (
        "A run counts only if the process exits 0 and prints 'hello from wasm'; for the "
        "unikernel, also WAMR's tagged result line with status 0 (as unikernel/run.sh checks)."
    ),
    "commit": "The checked-out commit (on a pull request, GitHub's merge commit).",
    "stats": "median, min, max, and quartiles (statistics.quantiles, method 'inclusive').",
}


SCRUB = []  # (host path, placeholder), longest first; filled by main()


def public(x):
    """The repo is public: no host paths (they name users and directories) in results or logs."""
    if isinstance(x, list):
        return [public(v) for v in x]
    if isinstance(x, dict):
        return {k: public(v) for k, v in x.items()}
    if isinstance(x, str):
        for path, name in SCRUB:
            x = x.replace(path, name)
    return x


def scrub(path, name):
    for p in {path, os.path.realpath(path)}:
        if len(p) > 1:
            SCRUB.append((p, name))
    SCRUB.sort(key=lambda t: -len(t[0]))


def die(msg):
    sys.exit(public(f"bench: {msg}"))


RUSAGE = None  # bench/rusage.c, set by main()


def maxrss_of(cmd):
    """Peak RSS (KiB) of cmd, through the helper; cmd's output discarded."""
    with tempfile.NamedTemporaryFile() as f:
        subprocess.run([RUSAGE, f.name, *cmd], stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, check=True)
        return int(open(f.name).read())


def run_once(cmd, env=None, ok=None):
    """Spawn cmd, return (t_first, t_hello, t_exit) in ms and peak RSS in KiB.
    ok: an extra pattern the output must contain."""
    rss = tempfile.NamedTemporaryFile()
    t0 = time.monotonic_ns()
    # Own session: a timeout kills the helper and its child (QEMU) together.
    p = subprocess.Popen([RUSAGE, rss.name, *cmd], stdin=subprocess.DEVNULL,
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env,
                         start_new_session=True)
    fd = p.stdout.fileno()
    out = b""
    t_first = t_hello = None
    deadline = time.monotonic() + TIMEOUT_S
    while True:
        left = deadline - time.monotonic()
        if left <= 0:
            os.killpg(p.pid, signal.SIGKILL)
            p.wait()
            die(f"timed out after {TIMEOUT_S}s: {cmd[0]}")
        r, _, _ = select.select([fd], [], [], left)
        if not r:
            continue
        chunk = os.read(fd, 65536)
        now = time.monotonic_ns()
        if not chunk:
            break
        if t_first is None:
            t_first = now
        out += chunk
        if t_hello is None and HELLO.search(out):
            t_hello = now
    _, status, _ = os.wait4(p.pid, 0)
    t_exit = time.monotonic_ns()
    p.returncode = os.waitstatus_to_exitcode(status)
    p.stdout.close()
    with rss:
        maxrss = int(open(rss.name).read() or 0)
    if p.returncode != 0 or t_hello is None or (ok and not ok.search(out)):
        tail = out.decode(errors="replace")[-600:]
        die(f"{cmd[0]}: exit {p.returncode}, hello seen: {t_hello is not None}, "
            f"result line seen: {not ok or bool(ok.search(out))}\n{tail}")
    ms = lambda t: (t - t0) / 1e6
    return ms(t_first), ms(t_hello), ms(t_exit), maxrss


def stats(xs):
    q = statistics.quantiles(xs, n=4, method="inclusive")
    return {"median": statistics.median(xs), "min": min(xs), "max": max(xs),
            "q1": q[0], "q3": q[2]}


KEYS = ("t_first_output_ms", "t_hello_ms", "t_exit_ms", "peak_rss_kib")


def measure(subjects, runs, warmup):
    """subjects: name -> dict(cmd, env, ok). Warm up each, then take turns, one run each."""
    for name, sj in subjects.items():
        print(f"bench: {name}: {warmup} warm-up runs", file=sys.stderr)
        for _ in range(warmup):
            run_once(sj["cmd"], sj.get("env"), sj.get("ok"))
    raw = {name: {k: [] for k in KEYS} for name in subjects}
    for i in range(runs):
        for name, sj in subjects.items():
            for k, v in zip(KEYS, run_once(sj["cmd"], sj.get("env"), sj.get("ok"))):
                raw[name][k].append(round(v, 3) if isinstance(v, float) else v)
        print(f"bench: round {i + 1}/{runs} done", file=sys.stderr)
    res = {}
    for name in subjects:
        res[name] = {k: {"runs": raw[name][k], **stats(raw[name][k])} for k in KEYS}
        print(f"bench: {name}: t_hello median {res[name]['t_hello_ms']['median']:.1f} ms, "
              f"peak RSS median {res[name]['peak_rss_kib']['median']} KiB", file=sys.stderr)
    return res


def helper_ms(n=20):
    """Wall time of the helper running /bin/true: the overhead in every measured time."""
    xs = []
    for _ in range(n):
        with tempfile.NamedTemporaryFile() as f:
            t0 = time.monotonic_ns()
            subprocess.run([RUSAGE, f.name, "/bin/true"], check=True)
            xs.append(round((time.monotonic_ns() - t0) / 1e6, 3))
    return {"runs": xs, **stats(xs)}


def cpufreq():
    base = "/sys/devices/system/cpu/cpu0/cpufreq"
    return {k: read(os.path.join(base, f)) for k, f in
            (("governor", "scaling_governor"), ("cur_khz", "scaling_cur_freq"),
             ("max_khz", "scaling_max_freq"))}


def diskstats():
    """The whole disks' I/O counters from /proc/diskstats (#153: does the SD card reach the
    timings?): {name: (reads, sectors read, writes, sectors written)}, 512-byte sectors. Loop,
    RAM and zram devices and partitions are left out. {} where there is no /proc/diskstats."""
    res = {}
    for line in (read("/proc/diskstats") or "").splitlines():
        f = line.split()
        if len(f) < 10 or f[2].startswith(("loop", "ram", "zram")) or \
                not os.path.isdir(os.path.join("/sys/block", f[2])):
            continue
        res[f[2]] = (int(f[3]), int(f[5]), int(f[7]), int(f[9]))
    return res


def disk_delta(before, after):
    """What each disk did between two diskstats(): reads, KiB read, writes, KiB written. Disks
    that did nothing are left out, so {} means no disk I/O at all."""
    res = {}
    for name, b in before.items():
        x = after.get(name)
        if x is None:
            continue
        d = [x[i] - b[i] for i in range(4)]
        if any(d):
            res[name] = {"reads": d[0], "read_kib": d[1] // 2, "writes": d[2],
                         "written_kib": d[3] // 2}
    return res


def fs_of(path):
    """The filesystem path lives on, from /proc/self/mounts: {type, source}, or None. The mount
    point isn't recorded: on the Pi it can be the runner's home (ProtectHome=tmpfs). The source
    is a device name (e.g. /dev/mmcblk0p2) or tmpfs, nothing site-specific."""
    path = os.path.realpath(path)
    best, best_mnt = None, None
    for line in (read("/proc/self/mounts") or "").splitlines():
        f = line.split()
        if len(f) < 3:
            continue
        mnt = re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), f[1])
        # >=: of mounts on the same path, the last listed is the visible one
        if (path == mnt or path.startswith(mnt.rstrip("/") + "/")) and \
                (best_mnt is None or len(mnt) >= len(best_mnt)):
            best, best_mnt = {"type": f[2], "source": f[0]}, mnt
    return best


def sh(cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return None


def read(path):
    try:
        with open(path, errors="replace") as f:
            return f.read().strip().strip("\0")
    except OSError:
        return None


CLI_FILTER = set()  # the qemu_filter of every `wasmbox run` result a bench read
MONITORS = set()    # and its monitor (ADR 0013)

# A bench measures QEMU unless one of its arms names Firecracker (--monitor, which wins over
# this): wasmbox's own default is auto since ADR 0015, and would move every number silently.
os.environ.setdefault("WASMBOX_MONITOR", "qemu")


def note_filter(res):
    """Record whether this run's QEMU was under its system-call allowlist (ADR 0010): the
    CLI's runs are, by default, under KVM on arm64 Linux; QEMU started by a bench itself is
    not. Returns res."""
    if res.get("monitor") != "firecracker":  # no QEMU there: its "off" says nothing of the list
        CLI_FILTER.add(res.get("qemu_filter", "not reported"))
    MONITORS.add(res.get("monitor", "not reported"))
    return res


def cli_filter():
    """For a result file's header: what the CLI's runs reported, e.g. ["on"]."""
    return sorted(CLI_FILTER)


def fc_ready(wbcli, accel):
    """Can this host's `wasmbox run` go under Firecracker (ADR 0013)? None, or why not, as
    the CLI (wbcli, the caller's import of it) decides. The binary first: CI's artifact
    drops its exec bit, so where the file is the one the build recorded (SHA256SUMS beside
    it), the bench sets it."""
    fc = wbcli.fc_binary()
    try:
        with open(os.path.join(os.path.dirname(fc), "SHA256SUMS")) as f:
            want = [line.split()[0] for line in f if line.split()[1:] == ["firecracker"]]
        if not os.path.islink(fc) and want == [sha256(fc)] and not os.access(fc, os.X_OK):
            os.chmod(fc, 0o755)
    except (OSError, IndexError):
        pass
    if os.path.isfile(fc) and not os.access(fc, os.X_OK):
        return "Firecracker isn't executable, and isn't the file its build recorded"
    return wbcli.fc_missing(argparse.Namespace(accel=accel, kernel=None, pool=None, fuel=None,
                                               aot=False, qemu_filter=None))


def machine():
    cpu = None
    for line in (read("/proc/cpuinfo") or "").splitlines():
        if line.lower().startswith(("model name", "cpu part")):
            cpu = line.split(":", 1)[1].strip()
            break
    mem = None
    for line in (read("/proc/meminfo") or "").splitlines():
        if line.startswith("MemTotal:"):
            mem = line.split(":", 1)[1].strip()
    return {
        "model": read("/proc/device-tree/model"),
        "cpu": cpu,
        "lscpu_model": sh(["sh", "-c", "lscpu | sed -n 's/^Model name: *//p' | head -1"]),
        "cpus": os.cpu_count(),
        "ram": mem,
        "arch": platform.machine(),
    }


def aottest_kernel(out):
    """The aot kernel for the benches' AOT runs (#146): the `aottest` build, the aot kernel's code
    built apart, the only AOT-capable kernel the test launcher boots a crafted marked disk on
    (ADR 0009 decision 4). unikernel/build.sh's out/aottest/ if there is one, else the CI
    artifact's (design/research/aot-spike/build-bench.sh, out/bench/aot/), installed there.
    None if neither exists. Record m1.sha256() of the kernel returned, the one booted: a local
    out/aottest/ may be newer than the artifact's aot.txt describes."""
    dst = os.path.join(out, "aottest", "wasmbox_qemu-arm64")
    if os.path.isfile(dst):
        return dst
    src = os.path.join(out, "bench", "aot", "wasmbox_qemu-arm64")
    if not os.path.isfile(src):
        return None
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    shutil.copyfile(src, dst)
    return dst


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def pins():
    vals = {}
    for line in open(os.path.join(ROOT, "unikernel", "pins.sh")):
        m = re.match(r"^(WASMTIME_\w+)=(\S+)", line)
        if m:
            vals[m.group(1)] = m.group(2)
    return vals


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--iwasm", required=True,
                    help="bench/build-iwasm.sh output; rusage must be next to it")
    ap.add_argument("--wasmtime-tar", required=True)
    ap.add_argument("--runs", type=int, default=20)
    ap.add_argument("--warmup", type=int, default=3)
    ap.add_argument("--out")
    ap.add_argument("--allow-tcg", action="store_true")
    a = ap.parse_args()
    if a.runs < 2:
        ap.error("--runs must be at least 2")

    work = os.environ.get("WASMBOX_WORK") or os.path.join(
        os.environ.get("XDG_CACHE_HOME") or os.path.expanduser("~/.cache"), "wasmbox", "unikernel")
    out = os.path.join(work, "out")
    kernel = os.path.join(out, "product", "wasmbox_qemu-arm64")
    hello = os.path.join(out, "hello.wasm")
    global RUSAGE
    RUSAGE = os.path.join(os.path.dirname(os.path.abspath(a.iwasm)), "rusage")
    scrub(work, "$WASMBOX_WORK")
    scrub(ROOT, "$REPO")
    scrub(os.path.expanduser("~"), "~")
    for f in (kernel, hello, os.path.join(out, "hello.cpio"), a.iwasm, a.wasmtime_tar, RUSAGE):
        if not os.path.isfile(f):
            die(f"missing {f}")

    kvm = os.access("/dev/kvm", os.R_OK | os.W_OK)
    if not kvm and not a.allow_tcg:
        die("no usable /dev/kvm: numbers come from KVM hosts only (CLAUDE.md)")
    accel = "kvm" if kvm else "tcg"
    env = dict(os.environ, WASMBOX_WORK=work)
    dry = subprocess.run([os.path.join(ROOT, "unikernel", "run.sh"), "-n", "-a", accel],
                         env=env, stdout=subprocess.PIPE)
    if dry.returncode != 0:
        die("unikernel/run.sh -n failed")
    qemu_cmd = [c.decode() for c in dry.stdout.split(b"\0")[:-1]]
    if qemu_cmd[0] != "qemu-system-aarch64" and kvm:
        die("needs the host's qemu-system-aarch64 (no Docker in the measurement)")
    tag = qemu_cmd[-1].split(" -t ")[-1].split()[0]
    uk_ok = re.compile(rb"^wamr\[" + tag.encode() + rb"\]: /hello.wasm exited with 0\r?$", re.M)

    p = pins()
    if sha256(a.wasmtime_tar) != p["WASMTIME_SHA256"]:
        die(f"{a.wasmtime_tar} does not match WASMTIME_SHA256 in unikernel/pins.sh")
    tmp = tempfile.mkdtemp(prefix="wasmbox-bench-")
    scrub(tmp, "$TMP")
    try:
        with tarfile.open(a.wasmtime_tar) as t:
            t.extractall(tmp, filter="data")
        wasmtime = next(os.path.join(d, "wasmtime") for d, _, fs in os.walk(tmp) if "wasmtime" in fs)
        # No compilation cache: every run compiles the module, as a first run would.
        wt_cmd = [wasmtime, "run", "-C", "cache=n", hello]
        wt_env = dict(os.environ, HOME=tmp)

        floor = statistics.median(maxrss_of(["/bin/true"]) for _ in range(5))
        what = {
            "unikernel": ("WasmBox unikernel: Unikraft + WAMR fast interpreter, QEMU " + accel,
                          kernel),
            "iwasm": ("WAMR iwasm on Linux, same WAMR commit and configuration", a.iwasm),
            "wasmtime": ("wasmtime on Linux (Cranelift JIT), compilation cache off", wasmtime),
        }
        specs = {
            "unikernel": {"cmd": qemu_cmd, "ok": uk_ok},
            "iwasm": {"cmd": [a.iwasm, hello]},
            "wasmtime": {"cmd": wt_cmd, "env": wt_env},
        }
        freq_before = cpufreq()
        helper = helper_ms()
        results = measure(specs, a.runs, a.warmup)
        freq_after = cpufreq()
        subjects = {name: {"what": what[name][0], "command": specs[name]["cmd"],
                           "size_bytes": os.path.getsize(what[name][1]), **results[name]}
                    for name in specs}
        toolchain = {
            "qemu": ((sh(["qemu-system-aarch64", "--version"]) or "") + "\n").splitlines()[0]
            or "(in the build image)",
            "unikernel": read(os.path.join(out, "versions.txt")),
            "iwasm": read(os.path.join(os.path.dirname(a.iwasm), "iwasm.txt")),
            "wasmtime": sh([wasmtime, "--version"]),
            "wasmtime_sha256": p["WASMTIME_SHA256"],
            "python": platform.python_version(),
        }
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    commit = sh(["git", "-C", ROOT, "rev-parse", "HEAD"]) or os.environ.get("GITHUB_SHA")
    now = datetime.datetime.now(datetime.timezone.utc)
    result = {
        "benchmark": "m1-hello",
        "date": now.isoformat(timespec="seconds"),
        "commit": commit,
        "kvm": kvm,
        "machine": machine(),
        "kernel": platform.release(),
        "toolchain": toolchain,
        "module": {"path": "hello.wasm", "size_bytes": os.path.getsize(hello),
                   "sha256": sha256(hello)},
        "method": METHOD,
        "rusage_floor_kib": floor,
        "helper_true_ms": helper,
        "cpufreq": {"before": freq_before, "after": freq_after},
        "subjects": subjects,
    }
    result = public(result)
    path = a.out or os.path.join(
        ROOT, "bench", "results", f"m1-{now:%Y%m%dT%H%M%SZ}-{(commit or 'nocommit')[:12]}.json")
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w") as f:
        json.dump(result, f, indent=2)
        f.write("\n")
    print(public(f"bench: wrote {path}"), file=sys.stderr)


if __name__ == "__main__":
    signal.signal(signal.SIGINT, signal.SIG_DFL)
    main()
