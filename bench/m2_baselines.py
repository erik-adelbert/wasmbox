#!/usr/bin/env python3
"""M2 baselines (#45): WasmBox against wasmtime natively, in a rootless container, under gVisor
and in a Firecracker microVM, and against WAMR's iwasm, on one host, taking turns. Writes one
JSON file (METHOD says what each number is).

Runs on the Pi, outside CI (#45: the runner's sandbox can't host the container baselines), as a
user with /dev/kvm and rootless Podman, in a cgroup delegated to it:

  systemd-run --user --scope -p Delegate=yes bench/m2_baselines.py --artifact DIR --out FILE

DIR: CI's `unikernel` artifact of this checkout's commit (design/erika.md says how to get it):
the product kernel, hello.wasm, tests/tests.cpio, bench/{iwasm,rusage,fc-init} and the wasmtime
release. gVisor, Firecracker and Firecracker's guest kernel are downloaded into --cache and
checked against unikernel/pins.sh. A baseline that can't run here is recorded with its error and
left out (--strict: stop instead). Python standard library only.
"""
import argparse
import datetime
import getpass
import hashlib
import json
import os
import random
import re
import select
import shutil
import signal
import socket
import statistics
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
HOST = os.path.join(ROOT, "unikernel", "host")
sys.path.insert(0, HERE)
sys.path.insert(0, HOST)
sys.dont_write_bytecode = True
import m1  # noqa: E402  (public(), scrub(), die(), stats(), machine(), cpufreq(), sh(), read())
import wbcli  # noqa: E402
import wbio  # noqa: E402
import wbpool  # noqa: E402

WASMBOX = os.path.join(HOST, "wasmbox")
TIMEOUT_S = 300
POOL_SIZE = 2
POOL_MEMORY = 128 << 20  # the pool's --memory: room for the memory workload
GUEST_MIB = 256  # Firecracker's guest RAM, as a WasmBox pool slot's
SUBJECTS = ("wasmbox-cold", "wasmbox-pooled", "iwasm", "wasmtime", "wasmtime-podman",
            "wasmtime-gvisor", "wasmtime-firecracker")

METHOD = {
    "subjects": {
        "wasmbox-cold": "`wasmbox run` (this checkout's CLI) on the artifact's product kernel: "
                        "a fresh QEMU (KVM) per run, guest RAM sized for the run, without "
                        "transparent huge pages (--thp off, the default since ADR 0008; "
                        "results before it ran with the host's THP).",
        "wasmbox-pooled": "the same through a `wasmbox pool --size 2` running beside the bench "
                          "(its slots in their own cgroups, 256 MiB guests): a paused QEMU per "
                          "run, used once, THP off as cold. A run that falls back cold fails the "
                          "bench.",
        "iwasm": "WAMR's iwasm on Linux, the unikernel's WAMR commit and configuration (fast "
                 "interpreter): what WasmBox runs, without the VM.",
        "wasmtime": "the pinned wasmtime release on Linux (Cranelift), compilation cache off.",
        "wasmtime-podman": "the same wasmtime in a rootless Podman container: an image FROM "
                           "scratch holding wasmtime, the host's libraries it links and the "
                           "modules; --network none, --cgroups split (the container's cgroup "
                           "inside the run's), the default seccomp and capabilities.",
        "wasmtime-gvisor": "the same wasmtime under gVisor (`runsc do`, systrap platform, no "
                           "network, --ignore-cgroups so it stays in the run's cgroup): the "
                           "host's file system read through gVisor's gofer.",
        "wasmtime-firecracker": "the same wasmtime in a Firecracker microVM: Firecracker's CI "
                                "guest kernel, 1 vCPU, 256 MiB, a read-only ext4 root holding "
                                "wasmtime, its libraries, the modules and a static /init "
                                "(bench/fc-init.c) that runs it and powers the VM off.",
    },
    "workloads": {
        "hello": "hello.wasm: cold start.",
        "cpu": "cpu_work.wasm R rounds (unikernel/tests/cpu_work.c), and cpu0 (0 rounds): "
               "work_ms = median t_exit(R) - median t_exit(0), per subject: throughput "
               "without the start.",
        "mem": "mem_touch.wasm N (unikernel/tests/mem_touch.c): grows linear memory by N MiB "
               "and touches every page (WasmBox: --memory N+16M, which must fit a 256 MiB "
               "slot). mem_extra_kib = median peak(mem) - median peak(hello): what N MiB in "
               "use cost the subject. Other workloads run with WasmBox's --memory 64M.",
    },
    "times": "From just before the spawn (monotonic clock): t_first_ms, the first output byte "
             "(stdout and stderr merged); t_done_ms, the end of the workload's own result line "
             "(Firecracker's runs must also show fc-init's exit 0); t_exit_ms, the process's "
             "exit. Every run "
             "goes through bench/rusage (fork, exec, wait4), as in m1.",
    "memory": "peak_kib: memory.peak of a cgroup made for the run, which every one of the subject's "
              "process joins before exec (the CLI, QEMU, Podman, conmon and the container, "
              "runsc and its sandbox, Firecracker): anon and page cache charged during the run. "
              "For wasmbox-pooled, the CLI's cgroup plus the slot cgroup's peak (the pool's "
              "QEMU runs in its own). maxrss_kib: wait4's ru_maxrss of the subject's first process "
              "(the CLI, podman, runsc, firecracker...), which folds in the children it waited "
              "for: not comparable across subjects. wasmtime-podman's peak is checked to be at "
              "least native wasmtime's (else the container escaped the run's cgroup).",
    "size": "size_bytes, apparent sizes, not like for like: wasmbox: its kernel, QEMU's binary "
            "and the CLI's Python files; iwasm, wasmtime: their binary; wasmtime-podman: the "
            "image (wasmtime and the libraries it links; Podman, conmon and crun not counted); "
            "wasmtime-gvisor: runsc, its gvisor-bin sidecars and wasmtime; wasmtime-firecracker: "
            "firecracker, its guest kernel and the hello root image.",
    "runs": "Each subject's runs of a workload are --warmup (discarded) then --runs, the "
            "subjects in a shuffled order each round. Subjects that fail a first run (the "
            "smoke test) are recorded under unavailable with their output's tail.",
    "stats": "median, min, max, and quartiles (statistics.quantiles, method 'inclusive').",
}


def pins():
    vals = {}
    for line in open(os.path.join(ROOT, "unikernel", "pins.sh")):
        m = re.match(r"^([A-Z][A-Z0-9_]*)=(\S+)", line)
        if m:
            vals[m.group(1)] = re.sub(r"\$(\w+)", lambda g: vals.get(g.group(1), ""),
                                      m.group(2))
    return vals


def digest(path, algo="sha256"):
    h = hashlib.new(algo)
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def fetch(url, want, algo, cache):
    """url into cache, checked against its pinned digest (a bad file is never kept)."""
    os.makedirs(cache, exist_ok=True)
    path = os.path.join(cache, url.rsplit("/", 1)[1])
    if os.path.isfile(path) and digest(path, algo) == want:
        return path
    print("bench: fetching %s" % url, file=sys.stderr)
    part = path + ".part"
    with urllib.request.urlopen(url, timeout=120) as r, open(part, "wb") as f:
        shutil.copyfileobj(r, f)
    got = digest(part, algo)
    if got != want:
        os.remove(part)
        m1.die("%s: %s %s, pinned %s" % (url, algo, got, want))
    os.replace(part, path)
    return path


def extract(tar, dest):
    if not os.path.isdir(dest):
        tmp = dest + ".part"
        shutil.rmtree(tmp, ignore_errors=True)
        with tarfile.open(tar) as t:
            t.extractall(tmp, filter="data")
        os.replace(tmp, dest)
    return dest


# --- cgroups: one per run ----------------------------------------------------------------------

class Cgroups:
    """The delegated cgroup this bench runs in: it moves itself to ctl/, enables the memory
    controller, and makes a leaf per run."""

    def __init__(self):
        rel = None
        for line in open("/proc/self/cgroup"):
            if line.startswith("0::"):
                rel = line[3:].strip()
        self.root = "/sys/fs/cgroup" + (rel or "")
        if rel is None or not os.access(os.path.join(self.root, "cgroup.subtree_control"),
                                        os.W_OK):
            m1.die("no delegated cgroup v2: start the bench under `systemd-run --user --scope "
                   "-p Delegate=yes` (design/erika.md)")
        ctl = os.path.join(self.root, "ctl")
        os.makedirs(ctl, exist_ok=True)
        with open(os.path.join(ctl, "cgroup.procs"), "w") as f:
            f.write(str(os.getpid()))
        others = open(os.path.join(self.root, "cgroup.procs")).read().split()
        if others:
            m1.die("processes other than the bench in %s: %s" % (self.root, " ".join(others)))
        with open(os.path.join(self.root, "cgroup.controllers")) as f:
            have = f.read().split()
        if "memory" not in have:
            m1.die("the delegated cgroup has no memory controller")
        with open(os.path.join(self.root, "cgroup.subtree_control"), "w") as f:
            f.write(" ".join("+" + c for c in ("memory", "pids", "cpu") if c in have))
        self.n = 0

    def leaf(self):
        self.n += 1
        path = os.path.join(self.root, "run-%d" % self.n)
        os.mkdir(path)
        return path

    def done(self, path):
        """memory.peak (KiB), then remove the leaf: what is left (Podman's conmon cleaning up
        after --rm) gets 10 s to end on its own, then is killed."""
        kill = os.path.join(path, "cgroup.kill")
        grace = time.monotonic() + 10
        while time.monotonic() < grace:
            if "populated 0" in open(os.path.join(path, "cgroup.events")).read():
                break
            time.sleep(0.02)
        with open(os.path.join(path, "memory.peak")) as f:
            peak = int(f.read()) >> 10
        deadline = time.monotonic() + 10
        while True:
            dirs = [d for d, _, _ in os.walk(path, topdown=False)]
            for d in dirs:
                try:
                    os.rmdir(d)
                except OSError:
                    pass
            if not os.path.exists(path):
                return peak
            if time.monotonic() > deadline:
                m1.die("run cgroup %s won't empty" % path)
            with open(kill, "w") as f:
                f.write("1")
            time.sleep(0.05)


def join(leaf):
    def child():
        with open(os.path.join(leaf, "cgroup.procs"), "w") as f:
            f.write(str(os.getpid()))
    return child


# --- one run -------------------------------------------------------------------------------------

def run_once(cmd, done_re, cg, env=None, timeout=TIMEOUT_S):
    """Spawn cmd through rusage in a fresh cgroup leaf. Returns a dict of times (ms), peak
    memory, and the output; ok is False (with why) when it failed."""
    leaf = cg.leaf()
    rss = tempfile.NamedTemporaryFile()
    t0 = time.monotonic_ns()
    p = subprocess.Popen([RUSAGE, rss.name, *cmd], stdin=subprocess.DEVNULL,
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env,
                         start_new_session=True, preexec_fn=join(leaf))
    fd = p.stdout.fileno()
    out = bytearray()
    t_first = t_done = None
    why = None
    deadline = time.monotonic() + timeout
    while True:
        left = deadline - time.monotonic()
        if left <= 0:
            why = "timed out after %ss" % timeout
            break
        r, _, _ = select.select([fd], [], [], left)
        if not r:
            continue
        chunk = os.read(fd, 65536)
        now = time.monotonic_ns()
        if not chunk:
            break
        if t_first is None:
            t_first = now
        out += chunk[:max(0, (1 << 20) - len(out))]
        if t_done is None and done_re.search(out):
            t_done = now
    if why:
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    _, status, _ = os.wait4(p.pid, 0)
    t_exit = time.monotonic_ns()
    p.stdout.close()
    rc = os.waitstatus_to_exitcode(status)
    peak = cg.done(leaf)
    with rss:
        maxrss = int(open(rss.name).read() or 0)
    ms = lambda t: round((t - t0) / 1e6, 3) if t else None  # noqa: E731
    if not why and rc != 0:
        why = "exit status %s" % rc
    if not why and t_done is None:
        why = "no result line"
    return {"ok": why is None, "why": why, "t_first_ms": ms(t_first), "t_done_ms": ms(t_done),
            "t_exit_ms": ms(t_exit), "peak_kib": peak, "maxrss_kib": maxrss,
            "output": bytes(out)}


RUSAGE = None
ACCEL = "kvm"


# --- the subjects ------------------------------------------------------------------------------

def ldd_libs(binary):
    """The shared libraries binary loads, as (path the loader uses, real file)."""
    out = subprocess.run(["ldd", binary], capture_output=True, text=True, check=True).stdout
    libs = []
    for line in out.splitlines():
        m = re.search(r"(/\S+)", line.split("=>")[-1])
        if m and os.path.exists(m.group(1)):
            libs.append(m.group(1))
    return [(p, os.path.realpath(p)) for p in libs]


def root_tree(tree, wasmtime, modules, extra=()):
    """A minimal root: wasmtime at /wasmtime, its libraries at their paths, modules in /m."""
    os.makedirs(os.path.join(tree, "m"))
    shutil.copy2(wasmtime, os.path.join(tree, "wasmtime"))
    for path, real in ldd_libs(wasmtime):
        dst = os.path.join(tree, path.lstrip("/"))
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        shutil.copy2(real, dst)
    for name, src in modules.items():
        shutil.copy2(src, os.path.join(tree, "m", name))
    for name, data, mode in extra:
        path = os.path.join(tree, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(data)
        os.chmod(path, mode)


def tree_bytes(tree):
    return sum(os.path.getsize(os.path.join(d, f)) for d, _, fs in os.walk(tree) for f in fs)


class Pool:
    """A wasmbox pool beside the bench, its slots in their own cgroups (under ours)."""

    def __init__(self, tmp, cg, env):
        self.dir = os.path.join(tmp, "pool")
        self.sock = os.path.join(self.dir, "pool.sock")
        pcg = os.path.join(cg.root, "pool")
        os.mkdir(pcg)
        self.log_path = os.path.join(tmp, "pool.log")
        self.log = open(self.log_path, "wb")
        self.proc = subprocess.Popen(
            [sys.executable, WASMBOX, "pool", "--dir", self.dir, "--size", str(POOL_SIZE),
             "--accel", ACCEL, "--memory", str(POOL_MEMORY), "--guest-ram", str(GUEST_MIB),
             "--cgroup", pcg, "--thp", "off"], stdout=subprocess.DEVNULL, stderr=self.log,
            env=env)

    def status(self):
        c = wbpool.PoolClient(self.sock)
        try:
            return c.status()
        finally:
            c.close()

    def settle(self, timeout=60):
        """Wait until the pool holds --size paused slots and nothing else."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                with open(self.log_path, "rb") as f:
                    tail = f.read()[-1500:].decode(errors="replace")
                m1.die("the pool exited (%s):\n%s" % (self.proc.returncode, tail))
            try:
                s = self.status()
            except OSError:
                s = None
            if s and s.get("paused") == POOL_SIZE and not s.get("spawned") and \
                    not s.get("taken") and not s.get("running"):
                return s
            time.sleep(0.005)
        m1.die("the pool didn't settle in %ss" % timeout)

    def close(self):
        self.proc.send_signal(signal.SIGINT)
        try:
            self.proc.wait(60)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
        self.log.close()


def build(a, tmp, cg, want, pools):
    """Every subject's command per workload, its environment, sizes and versions."""
    p = pins()
    art = os.path.abspath(a.artifact)
    kernel = os.path.join(art, "product", "wasmbox_qemu-arm64")
    hello = os.path.join(art, "hello.wasm")
    iwasm = os.path.join(art, "bench", "iwasm")
    fc_init = os.path.join(art, "bench", "fc-init")
    wt_tar = os.path.join(art, "bench", p["WASMTIME_TAR"])
    for f in (kernel, hello, os.path.join(art, "tests", "tests.cpio"), iwasm, RUSAGE, fc_init,
              wt_tar):
        if not os.path.isfile(f):
            m1.die("missing %s: --artifact is CI's uk-m1 artifact of a manual run "
                   "(design/erika.md)" % f)
    if digest(wt_tar) != p["WASMTIME_SHA256"]:
        m1.die("%s does not match WASMTIME_SHA256 in unikernel/pins.sh" % wt_tar)
    for f in (iwasm, RUSAGE, fc_init):  # a downloaded artifact loses its modes
        if not os.access(f, os.X_OK):
            os.chmod(f, 0o755)
    mods = {"hello.wasm": hello}
    files = wbio.read_cpio(os.path.join(art, "tests", "tests.cpio"))
    for name in ("cpu_work.wasm", "mem_touch.wasm"):
        data = next((v for k, v in files.items() if os.path.basename(k) == name), None)
        if data is None:
            m1.die("%s missing from tests.cpio: the artifact predates #45's inputs" % name)
        mods[name] = os.path.join(tmp, name)
        with open(mods[name], "wb") as f:
            f.write(data)
    wt_dir = extract(wt_tar, os.path.join(tmp, "wasmtime"))
    wasmtime = next(os.path.join(d, "wasmtime") for d, _, fs in os.walk(wt_dir)
                    if "wasmtime" in fs)
    work = {
        "hello": ("hello.wasm", [], rb"^hello from wasm\r?$", 64),
        "cpu0": ("cpu_work.wasm", ["0"], rb"^cpu_work: 0 rounds, checksum [0-9a-f]{8}\r?$", 64),
        "cpu": ("cpu_work.wasm", [str(a.rounds)],
                rb"^cpu_work: %d rounds, checksum [0-9a-f]{8}\r?$" % a.rounds, 64),
        "mem": ("mem_touch.wasm", [str(a.mem_mib)],
                rb"^mem_touch: %d MiB touched, checksum %d\r?$" % (a.mem_mib, a.mem_mib * 32640),
                a.mem_mib + 16),
    }
    # WasmBox sizes guest RAM from --memory: the memory workload must fit a pool slot.
    need = wbcli.guest_ram_mib((a.mem_mib + 16) << 20, mods["mem_touch.wasm"])
    if need > GUEST_MIB:
        m1.die("--mem-mib %d needs %d MiB of WasmBox guest RAM, more than a %d MiB slot" % (
            a.mem_mib, need, GUEST_MIB))
    env = {k: v for k, v in os.environ.items() if k != "PYTHONDONTWRITEBYTECODE"}
    # wasmbox's default kernel is $WASMBOX_WORK/out/product/...: the artifact's, so that the
    # pooled path (which runs only the default kernel) and the cold one run the same.
    wbwork = os.path.join(tmp, "wbwork")
    os.mkdir(wbwork)
    os.symlink(art, os.path.join(wbwork, "out"))
    env["WASMBOX_WORK"] = wbwork
    # wasmtime on the host reads its config from HOME: none of the user's (Podman keeps the
    # user's HOME, where its image store is; Firecracker's guest has its own).
    wt_env = dict(env, HOME=tmp)
    subj = {}
    unavailable = {}
    json_out = os.path.join(tmp, "wasmbox.json")

    def wasmbox_cmd(pool):
        def cmd(w):
            mod, args, _, mem = work[w]
            c = [sys.executable, WASMBOX, "run", "--accel", ACCEL, "--timeout", str(TIMEOUT_S),
                 "--memory", "%dM" % mem, "--json", json_out, "--thp", "off"]
            return c + (["--pool", pool.sock] if pool else []) + [mods[mod]] + args
        return cmd
    cli_files = [os.path.join(HOST, f) for f in ("wasmbox", "wbcli.py", "wbio.py", "wbpool.py")]
    qemu = shutil.which("qemu-system-aarch64")
    if not qemu:
        m1.die("needs the host's qemu-system-aarch64")
    wb_size = [kernel, os.path.realpath(qemu)] + cli_files
    subj["wasmbox-cold"] = {"cmd": wasmbox_cmd(None), "size_files": wb_size}
    subj["iwasm"] = {"cmd": lambda w: [iwasm, mods[work[w][0]]] + work[w][1],
                     "size_files": [iwasm]}
    subj["wasmtime"] = {"cmd": lambda w: [wasmtime, "run", "-C", "cache=n",
                                          mods[work[w][0]]] + work[w][1],
                        "size_files": [wasmtime], "env": wt_env}
    versions = {"wasmtime": m1.sh([wasmtime, "--version"]),
                "iwasm": m1.read(os.path.join(art, "bench", "iwasm.txt")),
                "qemu": (m1.sh([qemu, "--version"]) or "").split("\n")[0],
                "python": sys.version.split()[0]}

    def podman_setup():
        """An image FROM scratch, built here (no registry), tagged with wasmtime's version."""
        podman = shutil.which("podman")
        if not podman:
            raise RuntimeError("no podman on this host")
        ctx = os.path.join(tmp, "podman-ctx")
        root_tree(os.path.join(ctx, "root"), wasmtime, mods)
        with open(os.path.join(ctx, "Containerfile"), "w") as f:
            f.write("FROM scratch\nCOPY root/ /\n")
        tag = "localhost/wasmbox-baseline-wasmtime:%s" % p["WASMTIME_VERSION"]
        b = subprocess.run([podman, "build", "-q", "--network", "none", "-t", tag, ctx],
                           capture_output=True, text=True)
        lines = b.stdout.strip().splitlines()
        if b.returncode or not lines:
            raise RuntimeError("podman build (exit %d): %s" % (b.returncode, b.stderr[-600:]))
        shutil.rmtree(ctx)
        size = m1.sh([podman, "image", "inspect", "--format", "{{.Size}}", lines[-1]])
        versions["podman"] = m1.sh([podman, "--version"])
        versions["podman_runtime"] = m1.sh(
            [podman, "info", "--format", "{{.Host.OCIRuntime.Name}} "
             "{{.Host.OCIRuntime.Version}}"])
        return {"cmd": lambda w: [podman, "run", "--rm", "--network", "none", "--pull", "never",
                                  "--cgroups", "split", tag, "/wasmtime", "run", "-C",
                                  "cache=n", "/m/" + work[w][0]] + work[w][1],
                "size_bytes": int(size or 0), "image": lines[-1]}

    def gvisor_setup():
        """runsc do, rootless (or through sudo -n with --gvisor-sudo)."""
        gv = extract(fetch(p["GVISOR_URL"], p["GVISOR_SHA512"], "sha512", a.cache),
                     os.path.join(a.cache, "gvisor-" + p["GVISOR_VERSION"]))
        runsc = os.path.join(gv, "runsc")
        gv_root = os.path.join(tmp, "runsc-root")
        os.makedirs(gv_root)
        pre = ["sudo", "-n"] if a.gvisor_sudo else []
        flags = ["--root", gv_root, "--network=none", "--ignore-cgroups"]
        if not a.gvisor_sudo:
            flags.insert(0, "--rootless")
        versions["runsc"] = (m1.sh([runsc, "--version"]) or "").split("\n")[0]
        return {"cmd": lambda w: pre + [runsc] + flags + ["do", wasmtime, "run", "-C", "cache=n",
                                                          mods[work[w][0]]] + work[w][1],
                "size_files": [runsc, wasmtime] + [
                    os.path.join(d, f) for d, _, fs in os.walk(os.path.join(gv, "gvisor-bin"))
                    for f in fs],
                "mode": "sudo" if a.gvisor_sudo else "rootless", "env": wt_env}

    def firecracker_setup():
        """One read-only ext4 root per workload, its /cmd naming the workload's command."""
        fc_dir = extract(fetch(p["FIRECRACKER_URL"], p["FIRECRACKER_SHA256"], "sha256",
                               a.cache),
                         os.path.join(a.cache, "firecracker-" + p["FIRECRACKER_VERSION"]))
        fc = next((os.path.join(d, f) for d, _, fs in os.walk(fc_dir) for f in fs
                   if f == "firecracker-%s-aarch64" % p["FIRECRACKER_VERSION"]), None)
        if fc is None:
            raise RuntimeError("no firecracker binary in the release archive")
        fc_kernel = fetch(p["FC_KERNEL_URL"], p["FC_KERNEL_SHA256"], "sha256", a.cache)
        mkfs = shutil.which("mkfs.ext4") or "/sbin/mkfs.ext4"
        with open(fc_init, "rb") as f:
            init = f.read()
        cfgs, imgs = {}, []
        for w, (mod, args, _, _) in work.items():
            tree = os.path.join(tmp, "fc-" + w)
            cmd = "\n".join(["/wasmtime", "run", "-C", "cache=n", "/m/" + mod] + args) + "\n"
            root_tree(tree, wasmtime, {mod: mods[mod]},
                      [("init", init, 0o755), ("cmd", cmd.encode(), 0o644)])
            for d in ("proc", "dev", "tmp"):
                os.makedirs(os.path.join(tree, d), exist_ok=True)
            img = os.path.join(tmp, "fc-%s.ext4" % w)
            mib = tree_bytes(tree) * 5 // 4 // (1 << 20) + 16
            r = subprocess.run([mkfs, "-q", "-F", "-t", "ext4", "-O", "^has_journal", "-d",
                                tree, img, "%dM" % mib], capture_output=True, text=True)
            shutil.rmtree(tree)
            if r.returncode:
                raise RuntimeError("mkfs.ext4: " + r.stderr[-600:])
            imgs.append(img)
            cfgs[w] = os.path.join(tmp, "fc-%s.json" % w)
            with open(cfgs[w], "w") as f:
                json.dump({"boot-source": {"kernel_image_path": fc_kernel,
                                           "boot_args": "console=ttyS0 reboot=k panic=1 "
                                                        "pci=off quiet init=/init"},
                           "drives": [{"drive_id": "root", "path_on_host": img,
                                       "is_root_device": True, "is_read_only": True}],
                           "machine-config": {"vcpu_count": 1, "mem_size_mib": GUEST_MIB}}, f)
        versions["firecracker"] = (m1.sh([fc, "--version"]) or "").split("\n")[0]
        # Besides the workload's result line, fc-init's "exit 0": the guest's command ended.
        return {"cmd": lambda w: [fc, "--no-api", "--config-file", cfgs[w], "--level",
                                  "Warning"],
                "size_files": [fc, fc_kernel, imgs[0]],
                "also": re.compile(rb"^fc-init: exit 0\r?$", re.M)}

    for name, setup in (("wasmtime-podman", podman_setup), ("wasmtime-gvisor", gvisor_setup),
                        ("wasmtime-firecracker", firecracker_setup)):
        if name not in want:
            continue
        try:
            subj[name] = setup()
        except Exception as e:  # this baseline can't run here; the others still can
            unavailable[name] = {"why": "setup: %s" % e, "output_tail": None}
            print("bench: %s unavailable: setup: %s" % (name, m1.public(str(e))),
                  file=sys.stderr)
    # The pool last, so that nothing above can fail with it running (main closes it).
    if "wasmbox-pooled" in want:
        pool = Pool(tmp, cg, env)
        pools.append(pool)
        subj["wasmbox-pooled"] = {"cmd": wasmbox_cmd(pool), "size_files": wb_size,
                                  "pool": pool}
    for name in list(subj):
        if name not in want:
            del subj[name]

    for name, s in subj.items():
        if "size_files" in s:
            s["size_bytes"] = sum(os.path.getsize(f) for f in s["size_files"])
        s["done"] = {w: re.compile(work[w][2], re.M) for w in work}
    artifact = {"versions_txt": m1.read(os.path.join(art, "versions.txt")),
                "sha256": {os.path.relpath(f, art): digest(f) for f in
                           (kernel, hello, os.path.join(art, "tests", "tests.cpio"), iwasm,
                            fc_init)},
                "run": a.artifact_run}
    baselines = {"wasmtime": {"version": p["WASMTIME_VERSION"],
                              "sha256": p["WASMTIME_SHA256"]},
                 "gvisor": {"version": p["GVISOR_VERSION"], "url": p["GVISOR_URL"],
                            "sha512": p["GVISOR_SHA512"]},
                 "firecracker": {"version": p["FIRECRACKER_VERSION"],
                                 "url": p["FIRECRACKER_URL"],
                                 "sha256": p["FIRECRACKER_SHA256"]},
                 "firecracker_guest_kernel": {"url": p["FC_KERNEL_URL"],
                                              "sha256": p["FC_KERNEL_SHA256"]}}
    return subj, work, env, versions, unavailable, artifact, baselines


def check(name, s, w, res, tmp):
    """A run's own success conditions beyond its result line."""
    if not res["ok"]:
        return res["why"]
    if s.get("also") and not s["also"].search(res["output"]):
        return "no line matching %r" % s["also"].pattern.decode()
    if name.startswith("wasmbox"):
        j = os.path.join(tmp, "wasmbox.json")
        try:
            with open(j) as f:
                out = m1.note_filter(json.load(f))
        except (OSError, ValueError) as e:
            return "no JSON: %s" % e
        os.remove(j)
        want = "pooled" if name == "wasmbox-pooled" else "cold"
        if out.get("path") != want:
            return "ran %s, not %s: %s" % (out.get("path"), want, out.get("pool_fallback"))
        if out.get("thp") != "off":
            return "ran with THP %s, not off" % out.get("thp")
        if name == "wasmbox-pooled":
            if out.get("slot_memory_peak_kib") is None:
                return "the pooled run reported no slot cgroup peak"
            res["slot_peak_kib"] = out["slot_memory_peak_kib"]
            res["peak_kib"] += out["slot_memory_peak_kib"]
    return None


def gic():
    chips = set()
    for line in (m1.read("/proc/interrupts") or "").splitlines()[1:]:
        m = re.search(r"\b(GIC\S*)", line)
        if m:
            chips.add(m.group(1))
    return sorted(chips)


def main():
    global RUSAGE
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--artifact", default=os.path.join(
        os.environ.get("WASMBOX_WORK") or os.path.join(
            os.environ.get("XDG_CACHE_HOME") or os.path.expanduser("~/.cache"), "wasmbox",
            "unikernel"), "out"),
        help="CI's uk-m1 artifact of a manual run (default $WASMBOX_WORK/out)")
    ap.add_argument("--artifact-run", help="the CI run it came from, for the record")
    ap.add_argument("--cache", default=os.path.join(
        os.environ.get("XDG_CACHE_HOME") or os.path.expanduser("~/.cache"), "wasmbox",
        "baselines"), help="downloads (default ~/.cache/wasmbox/baselines)")
    ap.add_argument("--runs", type=int, default=10)
    ap.add_argument("--warmup", type=int, default=2)
    ap.add_argument("--rounds", type=int, default=1000, help="cpu_work rounds")
    ap.add_argument("--mem-mib", type=int, default=64,
                    help="mem_touch MiB (default 64; at most what a 256 MiB slot allows)")
    ap.add_argument("--subjects", default=",".join(SUBJECTS))
    ap.add_argument("--gvisor-sudo", action="store_true",
                    help="run runsc as root through sudo -n (if rootless runsc can't start); "
                         "needs a NOPASSWD sudoers rule for that runsc: the runs have no tty")
    ap.add_argument("--strict", action="store_true", help="a subject that can't run is fatal")
    ap.add_argument("--seed", type=int)
    ap.add_argument("--out")
    ap.add_argument("--allow-tcg", action="store_true",
                    help="development only: WasmBox under TCG, the result marked kvm false "
                         "(never published)")
    a = ap.parse_args()
    if a.runs < 2 or a.warmup < 0 or a.rounds < 1 or not 1 <= a.mem_mib <= 4095:
        ap.error("--runs >= 2, --warmup >= 0, --rounds >= 1, --mem-mib 1..4095")
    want = [s for s in a.subjects.split(",") if s]
    if set(want) - set(SUBJECTS):
        ap.error("--subjects: one of %s" % ", ".join(SUBJECTS))
    global ACCEL
    if not os.access("/dev/kvm", os.R_OK | os.W_OK):
        if not a.allow_tcg:
            m1.die("no usable /dev/kvm: numbers come from KVM hosts only (CLAUDE.md)")
        ACCEL = "tcg"
    RUSAGE = os.path.join(os.path.abspath(a.artifact), "bench", "rusage")
    seed = a.seed if a.seed is not None else random.SystemRandom().randrange(1 << 32)
    rng = random.Random(seed)
    m1.scrub(os.path.abspath(a.artifact), "$ARTIFACT")
    m1.scrub(a.cache, "$CACHE")
    m1.scrub(ROOT, "$REPO")
    m1.scrub(os.path.expanduser("~"), "~")
    if os.environ.get("XDG_RUNTIME_DIR"):
        m1.scrub(os.environ["XDG_RUNTIME_DIR"], "$XDG_RUNTIME_DIR")
    for name, ph in ((getpass.getuser(), "$USER"), (socket.gethostname(), "$HOST")):
        if len(name) >= 4:  # shorter would hit other words; paths above carry it anyway
            m1.scrub(name, ph)
    cg = Cgroups()
    tmp = tempfile.mkdtemp(prefix="wasmbox-baselines-")
    m1.scrub(tmp, "$TMP")
    pools = []  # build() starts the pool; whatever happens, it is stopped below

    def attempt(name, s, w):
        """One run of a subject: (result, None) or (result, why it failed)."""
        if name.startswith("wasmbox"):
            try:
                os.remove(os.path.join(tmp, "wasmbox.json"))  # never an earlier run's
            except FileNotFoundError:
                pass
        if s.get("pool"):
            s["pool"].settle()
        res = run_once(s["cmd"](w), s["done"][w], cg, s.get("env", env))
        why = check(name, s, w, res, tmp)
        if s.get("pool"):
            s["pool"].settle()  # its refill (a QEMU boot) never overlaps another's run
        return res, why

    try:
        subj, work, env, versions, unavailable, artifact, baselines = build(a, tmp, cg, want,
                                                                           pools)
        cpu_before = m1.cpufreq()
        # Smoke: one hello run each; a subject that fails is left out, with why.
        smoke = {}
        for name in list(subj):
            res, why = attempt(name, subj[name], "hello")
            smoke[name] = res
            if why:
                tail = res["output"].decode(errors="replace")[-800:]
                print("bench: %s unavailable: %s\n%s" % (name, why, m1.public(tail)),
                      file=sys.stderr)
                if a.strict:
                    m1.die("%s can't run (--strict)" % name)
                unavailable[name] = {"why": why, "output_tail": tail}
                del subj[name]
        # The container must be charged to the run's cgroup (--cgroups split): then it costs
        # at least what wasmtime alone does.
        if "wasmtime-podman" in subj and "wasmtime" in subj and \
                smoke["wasmtime-podman"]["peak_kib"] < smoke["wasmtime"]["peak_kib"]:
            why = "the container's memory escaped the run's cgroup (peak %d KiB < wasmtime's " \
                  "%d KiB)" % (smoke["wasmtime-podman"]["peak_kib"],
                               smoke["wasmtime"]["peak_kib"])
            if a.strict:
                m1.die(why)
            unavailable["wasmtime-podman"] = {"why": why, "output_tail": None}
            del subj["wasmtime-podman"]
        if not any(n.startswith("wasmbox") for n in subj):
            m1.die("no WasmBox subject ran: nothing to compare")
        samples = {n: {w: [] for w in work} for n in subj}
        for w in work:
            for i in range(a.warmup + a.runs):
                order = list(subj)
                rng.shuffle(order)
                for name in order:
                    res, why = attempt(name, subj[name], w)
                    if why:
                        m1.die("%s %s: %s\n%s" % (name, w, why, m1.public(
                            res["output"].decode(errors="replace")[-800:])))
                    if i >= a.warmup:
                        for k in ("output", "ok", "why"):
                            res.pop(k)
                        samples[name][w].append(res)
                print("bench: %s round %d/%d" % (w, i + 1, a.warmup + a.runs), file=sys.stderr)
        cpu_after = m1.cpufreq()
    finally:
        for pool in pools:
            pool.close()
        shutil.rmtree(tmp, ignore_errors=True)
    keys = ("t_first_ms", "t_done_ms", "t_exit_ms", "peak_kib", "maxrss_kib")
    results = {}
    for name, per in samples.items():
        r = {"size_bytes": subj[name]["size_bytes"]}
        for k in ("mode", "image"):
            if k in subj[name]:
                r[k] = subj[name][k]
        for w, xs in per.items():
            r[w] = {k: {"runs": [x[k] for x in xs], **m1.stats([x[k] for x in xs])}
                    for k in keys if all(x[k] is not None for x in xs)}
            if name == "wasmbox-pooled":
                r[w]["slot_peak_kib"] = m1.stats([x["slot_peak_kib"] for x in xs])
        r["work_ms"] = r["cpu"]["t_exit_ms"]["median"] - r["cpu0"]["t_exit_ms"]["median"]
        r["mem_extra_kib"] = r["mem"]["peak_kib"]["median"] - r["hello"]["peak_kib"]["median"]
        results[name] = r
        print("bench: %-21s hello %7.1f ms  work %8.1f ms  hello peak %7d KiB  +%d MiB: "
              "+%7d KiB  size %6.1f MiB" % (
                  name, r["hello"]["t_done_ms"]["median"], r["work_ms"],
                  r["hello"]["peak_kib"]["median"], a.mem_mib, r["mem_extra_kib"],
                  r["size_bytes"] / (1 << 20)), file=sys.stderr)
    doc = {
        "benchmark": "m2-baselines",
        "date": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "commit": m1.sh(["git", "-C", ROOT, "rev-parse", "HEAD"]),
        "dirty": bool(m1.sh(["git", "-C", ROOT, "status", "--porcelain", "--untracked-files=no"])),
        "kvm": ACCEL == "kvm",
        "machine": m1.machine(),
        "kernel": os.uname().release,
        # wasmbox run's QEMUs: under the allowlist (ADR 0010) or not
        "qemu_filter_cli": m1.cli_filter(),
        "gic": gic(),
        "cpufreq": {"before": cpu_before, "after": cpu_after},
        "artifact": artifact,
        "baselines": baselines,
        "versions": versions,
        "method": METHOD,
        "params": {"runs": a.runs, "warmup": a.warmup, "rounds": a.rounds,
                   "mem_mib": a.mem_mib, "seed": seed, "pool_size": POOL_SIZE,
                   "guest_mib": GUEST_MIB},
        "unavailable": unavailable,
        "results": results,
    }
    text = json.dumps(m1.public(doc), indent=2, sort_keys=True) + "\n"
    if a.out:
        with open(a.out, "w") as f:
            f.write(text)
    else:
        sys.stdout.write(text)


if __name__ == "__main__":
    main()
