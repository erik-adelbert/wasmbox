#!/usr/bin/env python3
"""End-to-end tests for the guest pool (ADR 0006, #44): `wasmbox pool` and `wasmbox run --pool`.

Usage: unikernel/tests/test_pool.py MODULE_DIR [TESTS_CPIO]   (as test_run.py)
The pool needs qemu-system-aarch64 on a Linux host (KVM on the Pi, TCG elsewhere); without
one, it says so and exits 0 (the build job runs QEMU in a container). Standard library only.
"""
import json
import os
import socket
import shutil
import signal
import subprocess
import sys
import tempfile
import time

# QEMU's own suite: wasmbox's default monitor is auto (ADR 0013), and under it a run that
# names a pool goes cold under Firecracker (ADR 0015).
os.environ["WASMBOX_MONITOR"] = "qemu"

HERE = os.path.dirname(os.path.abspath(__file__))
HOST = os.path.join(os.path.dirname(HERE), "host")
WASMBOX = os.path.join(HOST, "wasmbox")
sys.path.insert(0, HOST)
sys.dont_write_bytecode = True
import wbio  # noqa: E402
import wbpool  # noqa: E402

if not sys.platform.startswith("linux") or not shutil.which("qemu-system-aarch64"):
    print("  test_pool: skipped, no qemu-system-aarch64 on this host (the pool needs one)")
    sys.exit(0)

MODS = sys.argv[1] if len(sys.argv) > 1 else ""
if not os.path.isfile(os.path.join(MODS, "io_args.wasm")) and len(sys.argv) > 2:
    MODS = tempfile.mkdtemp(prefix="wasmbox-mods.")
    for name, data in wbio.read_cpio(sys.argv[2]).items():
        with open(os.path.join(MODS, os.path.basename(name)), "wb") as f:
            f.write(data)
failures = []
count = 0
SCRATCH = tempfile.mkdtemp(prefix="wasmbox-pool-test.")
POOL = os.path.join(SCRATCH, "pool")
SOCK = os.path.join(POOL, "pool.sock")
SIZE = 2


def check(name, cond, detail=""):
    global count
    count += 1
    if cond:
        print("  ok    %s" % name)
    else:
        print("  FAIL  %s %s" % (name, detail))
        failures.append(name)


LOG = os.path.join(SCRATCH, "pool.log")


OVERHEAD = 256 << 20


# The pool's delegated cgroup: WASMBOX_POOL_CGROUP names one (the Pi's runner unit delegates
# one; a privileged container can set one up). Without it the cgroup checks are skipped, unless
# WASMBOX_POOL_REQUIRE_CGROUP is set: then that is a failure.
CGROUP = os.environ.get("WASMBOX_POOL_CGROUP") or "none"
if CGROUP == "none" and os.environ.get("WASMBOX_POOL_REQUIRE_CGROUP"):
    print("  FAIL  a delegated cgroup is required here (WASMBOX_POOL_REQUIRE_CGROUP), and "
          "WASMBOX_POOL_CGROUP names none")
    sys.exit(1)


def start_pool(*flags):
    cmd = [sys.executable, WASMBOX, "pool", "--dir", POOL, "--size", str(SIZE),
           "--cgroup", CGROUP, "--memory-overhead", str(OVERHEAD), *flags]
    with open(LOG, "ab") as log:  # a file: a pipe nobody reads could fill and stall the pool
        p = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=log)
    wait_paused(SIZE, p)
    return p


def cgroup_of(pid):
    with open("/proc/%d/cgroup" % pid) as f:
        for line in f:
            if line.startswith("0::"):
                return "/sys/fs/cgroup" + line[3:].strip()


def status():
    c = wbpool.PoolClient(SOCK)
    try:
        return c.status()
    finally:
        c.close()


def wait_paused(n, proc=None, limit=300):
    end = time.monotonic() + limit
    while time.monotonic() < end:
        if proc is not None and proc.poll() is not None:
            with open(LOG, "rb") as f:
                sys.exit("the pool exited: %s" % f.read()[-2000:].decode("utf-8", "replace"))
        try:
            if status()["paused"] >= n:
                return True
        except OSError:
            pass
        time.sleep(0.05)
    return False


def cold_qemu_thp(flags, sock=SOCK, seccomp=None):
    """THP_enabled of the QEMU a cold loop.wasm run starts, seen while it loops. seccomp: a list
    that gets the same QEMU's Seccomp field (2: a filter, #126)."""
    with tempfile.TemporaryDirectory() as d:
        j = os.path.join(d, "r.json")
        cold = subprocess.Popen([sys.executable, WASMBOX, "run", "--pool", sock, "--json", j,
                                 *flags, "--timeout", "8",
                                 os.path.join(MODS, "loop.wasm")],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        seen_thp, end = [], time.monotonic() + 120
        while not seen_thp and time.monotonic() < end and cold.poll() is None:
            for pid in os.listdir("/proc"):
                try:
                    with open("/proc/%s/stat" % pid) as f:
                        ppid = int(f.read().rsplit(")", 1)[1].split()[1])
                    if pid.isdigit() and ppid == cold.pid:
                        with open("/proc/%s/cmdline" % pid, "rb") as f:
                            if f.read().split(b"\0")[0].endswith(b"qemu-system-aarch64"):
                                seen_thp.append(thp_enabled(int(pid)))
                                if seccomp is not None:
                                    seccomp.append(qemu_seccomp(int(pid), cold.pid))
                except (OSError, ValueError, IndexError):
                    continue
            time.sleep(0.05)
        cold.wait(120)  # its timeout stops it and its QEMU: never killed from here
    return seen_thp


def run(module, *args, flags=(), sock=SOCK, wait=True):
    if wait:
        wait_paused(1)
    with tempfile.TemporaryDirectory() as d:
        j = os.path.join(d, "r.json")
        p = subprocess.run([sys.executable, WASMBOX, "run", "--pool", sock, "--json", j, *flags,
                            os.path.join(MODS, module), *args],
                           capture_output=True, timeout=900)
        with open(j) as f:
            res = json.load(f)
    return p, res


def status_field(pid, name):
    with open("/proc/%d/status" % pid) as f:
        return [ln.split()[1] for ln in f if ln.startswith(name + ":")][0]


SANDBOX_WANT = (b"obsolete=deny", b"elevateprivileges=deny", b"spawn=deny",
                b"resourcecontrol=deny")


def qemu_seccomp(pid, parent):
    """A QEMU's own seccomp filter (#126): its cmdline asks for it with every deny, and it has
    two filters more than its parent: WasmBox's jail (wbjail, #135) and QEMU's own, so not only
    one it inherited. QEMU installs it a few ms
    after exec: read until it shows, up to 2 s. "ok", or what was seen."""
    with open("/proc/%d/cmdline" % pid, "rb") as f:
        c = f.read().split(b"\0")
    if b"-sandbox" not in c or not all(w in c[c.index(b"-sandbox") + 1] for w in SANDBOX_WANT):
        return "no -sandbox in its cmdline"
    base = int(status_field(parent, "Seccomp_filters"))
    end, n = time.monotonic() + 2, base
    while time.monotonic() < end:
        n = int(status_field(pid, "Seccomp_filters"))
        # a third from its first KVM_RUN where its allowlist is on (ADR 0010)
        if n in (base + 2, base + 3) and status_field(pid, "Seccomp") == "2":
            return "ok"
        time.sleep(0.01)
    return "filters %d, its parent's %d" % (n, base)


def thp_enabled(pid):
    """The kernel's word on a process's transparent huge pages: 1, or 0 under
    PR_SET_THP_DISABLE (#105)."""
    with open("/proc/%d/status" % pid) as f:
        return [ln.split()[1] for ln in f if ln.startswith("THP_enabled:")][0]


def qemus():
    """Live QEMUs of this pool (their command lines name its directory)."""
    n = []
    for pid in os.listdir("/proc"):
        if pid.isdigit():
            try:
                with open("/proc/%s/cmdline" % pid, "rb") as f:
                    cmd = f.read()
                with open("/proc/%s/stat" % pid) as f:
                    zombie = f.read().rsplit(")", 1)[1].split()[0] == "Z"
            except OSError:
                continue
            if cmd.split(b"\0")[0].endswith(b"qemu-system-aarch64") and \
                    POOL.encode() in cmd and not zombie:
                n.append(int(pid))
    return n


pool = start_pool()
try:
    check("the pool keeps its paused slots, mode 0700", status()["paused"] == SIZE and
          os.stat(POOL).st_mode & 0o777 == 0o700 and os.stat(SOCK).st_mode & 0o777 == 0o600,
          status())

    st = status()
    if CGROUP == "none":
        print("  cgroup checks skipped: no delegated cgroup (set WASMBOX_POOL_CGROUP)")
    else:
        cg = st["cgroup"]
        want = st["limits"]["guest_ram_mib"] * (1 << 20) + OVERHEAD
        rows = []
        for pid in qemus():
            d = cgroup_of(pid)
            with open(os.path.join(d, "memory.max")) as f:
                mx = f.read().strip()
            with open(os.path.join(d, "memory.oom.group")) as f:
                grp = f.read().strip()
            with open(os.path.join(d, "pids.max")) as f:
                pids = f.read().strip()
            rows.append((os.path.dirname(d) == cg and os.path.basename(d).startswith("slot-"),
                         mx == str(want), grp == "1", pids != "max"))
        with open(os.path.join(cg, "pool", "cpu.weight")) as f:
            weight = f.read().strip()
        own = {cgroup_of(q) for q in qemus()}
        check("each paused QEMU in its own slot cgroup: memory.max guest RAM + overhead, "
              "memory.oom.group set, pids.max", cg and len(rows) == SIZE and len(own) == SIZE
              and all(all(x) for x in rows) and st["slot_memory_max"] == want, (cg, rows, st))
        check("the pool's own leaf outweighs the slots for CPU", weight == "10000", weight)

    seen = set()
    p, r = run("io_args.wasm", "a b", "é", flags=["--env", "A=1"])
    seen.add(r.get("slot"))
    first_cpu = r.get("qemu_cpu_ms")
    check("a pooled run: argv, env, exit", r.get("path") == "pooled" and r["status"] == "exit" and
          p.stdout == "argc=3\nargv[0]=io_args.wasm\nargv[1]=a b\nargv[2]=é\nenv=A=1\n".encode()
          and p.returncode == 0, (p.stdout, p.stderr[-300:], r))
    check("the JSON reports the slot", isinstance(r.get("slot"), str) and
          r.get("slot_age_ms", -1) >= 0 and r.get("qemu_cpu_ms") is not None and
          r.get("qemu_peak_rss_kib", 0) > 0 and r.get("slot_cgroup") is (CGROUP != "none") and
          (CGROUP == "none" or (r.get("slot_memory_peak_kib") or 0) > 0), r)
    if CGROUP != "none":
        end = time.monotonic() + 10
        gone = os.path.join(status()["cgroup"], "slot-" + str(r.get("slot")))
        while os.path.exists(gone) and time.monotonic() < end:
            time.sleep(0.05)
        check("a slot's cgroup is removed after its run", not os.path.exists(gone), gone)

    data = bytes(range(256)) * 1024
    path = os.path.join(SCRATCH, "stdin")
    with open(path, "wb") as f:
        f.write(data)
    p, r = run("io_echo.wasm", flags=["--stdin", path])
    check("stdin through a slot's fixed-size disk", r.get("path") == "pooled" and
          p.stdout == data and p.stderr == b"echo: %d bytes\n" % len(data), (r, p.stderr[-200:]))

    seen.add(r.get("slot"))
    cpus = []
    for i in range(4):
        p, r = run("io_args.wasm")
        seen.add(r.get("slot"))
        cpus.append(r.get("qemu_cpu_ms") or 0)
    check("each run gets its own slot, never one used before", len(seen) == 6 and
          None not in seen, seen)
    # Six guests reaped by now: summed, the last would read about six times the first.
    check("CPU time is the run's own, not the sum of the pool's guests",
          first_cpu is not None and cpus[-1] < 2.5 * max(first_cpu, 50), (first_cpu, cpus))

    # Slots older than the timeout: counted from spawn, the run would stop at once.
    wait_paused(SIZE)
    time.sleep(4)
    t = time.monotonic()
    p, r = run("io_spin.wasm", flags=["--timeout", "3"])
    took = time.monotonic() - t
    check("timeout counts from cont, not from the slot's spawn", r.get("path") == "pooled" and
          r["status"] == "timeout" and r.get("slot_age_ms", 0) >= 4000 and
          3 <= r["seconds"] < 8 and took >= 3, (r, took))

    p, r = run("io_spin.wasm", flags=["--cpu-ms", "500", "--timeout", "120"])
    # The spin uses one vCPU: the run's wall time is about its CPU time.
    check("cpu-limit: the run gets its 500 ms of CPU after cont",
          r.get("path") == "pooled" and r["status"] == "cpu-limit" and
          r.get("qemu_cpu_at_cont_ms") is not None and r["seconds"] >= 0.4 and
          500 <= (r.get("qemu_cpu_ms") or 0) < 3000, r)

    p, r = run("io_flood.wasm", "100000", flags=["--max-output", "1000"])
    check("output-limit", r.get("path") == "pooled" and r["status"] == "output-limit" and
          len(p.stdout) <= 1000, r)

    wait_paused(SIZE)
    p, r = run("io_args.wasm", flags=["--memory", "128M"])
    st = status()
    check("a run needing more than a slot runs cold, and no slot is used",
          r.get("path") == "cold" and "more than a slot" in r.get("pool_fallback", "") and
          r["status"] == "exit" and st["paused"] == SIZE and st["taken"] == 0, (r, st))

    with tempfile.TemporaryDirectory() as d:
        j = os.path.join(d, "r.json")
        p = subprocess.run([sys.executable, WASMBOX, "run", "--pool", SOCK, "--json", j,
                            "--stdin", "-", os.path.join(MODS, "io_echo.wasm")],
                           input=b"piped", capture_output=True, timeout=900)
        with open(j) as f:
            r = json.load(f)
    check("stdin from a pipe runs cold, and none of it is lost", r.get("path") == "cold" and
          "stdin" in r.get("pool_fallback", "") and p.stdout == b"piped", (r, p.stdout))

    other = "tcg" if status()["accel"] == "kvm" else "kvm"
    p, r = run("io_args.wasm", flags=["--accel", other])
    check("a pool of another accelerator: cold, and the JSON names the right one",
          r.get("path") == "cold" and "the pool runs" in r.get("pool_fallback", "") and
          r.get("accel") == other, r)

    # THP (ADR 0008): a default pool's slots are off THP; a run asking the host's runs cold, and
    # its QEMU keeps THP (seen while it loops, before its timeout).
    wait_paused(SIZE)
    offs = [thp_enabled(q) for q in qemus()]
    check("a default pool's slot QEMUs are off THP, and its status says so",
          offs == ["0"] * SIZE and status()["thp"] == "off", (offs, status().get("thp")))
    seen_thp = cold_qemu_thp(["--thp", "host"])
    p, r = run("io_args.wasm", flags=["--thp", "host"])
    check("THP host against a default pool: cold, its QEMU keeps THP, and the JSON says so",
          seen_thp == ["1"] and r.get("path") == "cold" and r.get("thp") == "host" and
          "THP off" in r.get("pool_fallback", ""), (seen_thp, r))
    p, r = run("io_args.wasm", flags=["--thp", "off"])
    check("THP off asked of a default pool: pooled", r.get("path") == "pooled" and
          r.get("thp") == "off", r)
    seen_sc = []
    seen_thp = cold_qemu_thp([], sock=os.path.join(POOL, "none.sock"), seccomp=seen_sc)
    p, r = run("io_args.wasm", sock=os.path.join(POOL, "none.sock"))
    check("a default cold run: its QEMU off THP, and the JSON says so",
          seen_thp == ["0"] and r.get("path") == "cold" and r.get("thp") == "off", (seen_thp, r))
    check("a cold run's QEMU runs under its own seccomp filter too (#126), and the kernel says so",
          seen_sc == ["ok"], seen_sc)

    cmds, filters, extra = [], [], []
    for pid in qemus():
        with open("/proc/%d/cmdline" % pid, "rb") as f:
            cmds.append(f.read().split(b"\0"))
        with open("/proc/%d/status" % pid) as f:
            filters += [ln.split()[1] for ln in f if ln.startswith("Seccomp:")]
        # Two filters more than the pool: WasmBox's jail (#135) and QEMU's own.
        extra.append(int(status_field(pid, "Seccomp_filters")) -
                     int(status_field(int(status_field(pid, "PPid")), "Seccomp_filters")))
    want = (b"obsolete=deny", b"elevateprivileges=deny", b"spawn=deny", b"resourcecontrol=deny")
    check("every slot's QEMU runs under seccomp (-sandbox on, deny all), and the kernel says so",
          cmds and all(b"-sandbox" in c and all(w in c[c.index(b"-sandbox") + 1] for w in want)
                       for c in cmds) and filters == ["2"] * len(cmds), (cmds, filters))
    check("every slot's QEMU also runs in WasmBox's jail (#135): two filters over the pool's",
          extra == [2] * len(cmds), extra)

    # Protocol abuse: a go before a take, an oversized frame, a non-object. Each costs the
    # client its connection, and the pool serves on.
    # A socket of this user's in a directory others can write: the client won't use it.
    shared = os.path.join(SCRATCH, "shared")
    os.mkdir(shared)
    os.chmod(shared, 0o777)
    os.symlink(SOCK, os.path.join(shared, "pool.sock"))
    p, r = run("io_args.wasm", sock=os.path.join(shared, "pool.sock"))
    check("a pool socket in a directory others can write: cold", r.get("path") == "cold" and
          "only it can write" in r.get("pool_fallback", ""), r)

    for label, data in (("go before take", wbpool.jframe({"op": "go", "timeout": 1})),
                        ("oversized frame", wbpool.FRAME.pack(b"J", 1 << 30)),
                        ("not an object", wbpool.frame(b"J", b"[1]")),
                        ("unknown frame type", wbpool.frame(b"C", b"x"))):
        k = socket.socket(socket.AF_UNIX)
        k.settimeout(10)
        k.connect(SOCK)
        k.sendall(data)
        try:
            closed = k.recv(1) == b""
        except OSError:
            closed = True
        k.close()
        check("protocol: %s closes the connection" % label, closed and status()["paused"] >= 0)
    p, r = run("io_args.wasm")
    check("the pool still serves after protocol abuse", r.get("path") == "pooled" and
          r["status"] == "exit", r)

    p, r = run("io_args.wasm", flags=["--fuel", "100000000"])
    check("--fuel runs cold (the pool's kernel has no metering)",
          r.get("path") == "cold" and "fuel" in r.get("pool_fallback", "") and
          r["status"] == "exit", r)

    # The kernel matched by its stat, not its hash (#83): only the very file the pool hashed.
    import wbcli  # noqa: E402
    kernel = os.path.join(wbcli.work_dir(), "out", "product", "wasmbox_qemu-arm64")
    copy = os.path.join(SCRATCH, "kernel-copy")
    shutil.copyfile(kernel, copy)
    small = {"memory": 1 << 16}

    def take_by(match):
        wait_paused(1)
        c = wbpool.PoolClient(SOCK)
        try:
            got, why = c.take(small, match)
            if got:
                os.close(got[1])
                os.close(got[2])
            return got[0]["kernel_sha256"] if got else why
        finally:
            c.close()
    sha = wbpool.file_sha256(kernel)
    by_stat = take_by({"kernel_sha256": None, "kernel_stat": wbpool.stat_key(os.stat(kernel))})
    by_copy = take_by({"kernel_sha256": None, "kernel_stat": wbpool.stat_key(os.stat(copy))})
    stale = wbpool.stat_key(os.stat(kernel))
    stale[4] -= 1  # another ctime: the file was rewritten since
    by_stale = take_by({"kernel_sha256": None, "kernel_stat": stale})
    by_none = take_by({"kernel_sha256": None})
    by_hash = take_by({"kernel_sha256": wbpool.file_sha256(copy)})
    check("a take matches the kernel by its stat only when it is the file the pool hashed",
          by_stat == sha and by_hash == sha and all(
              isinstance(w, str) and w.endswith("of that kernel")
              for w in (by_copy, by_stale, by_none)), (by_stat, by_copy, by_stale, by_none))
    p, r = run("io_args.wasm", "a")
    check("a pooled run matches the kernel by its stat, and reports the pool's hash of it",
          r.get("path") == "pooled" and r.get("kernel_match") == "stat" and
          r.get("kernel_sha256") == sha, r)
    if os.access(kernel, os.W_OK):
        # A new ctime, same contents and times: the pool trusts the stat again only once that
        # ctime is RACY_S old; until then the CLI sends the hash, which still matches.
        st = os.stat(kernel)
        os.utime(kernel, ns=(st.st_atime_ns, st.st_mtime_ns))
        p, r = run("io_args.wasm", "a")
        check("a kernel changed less than RACY_S ago: the CLI matches it by its hash",
              r.get("path") == "pooled" and r.get("kernel_match") == "sha256" and
              r.get("kernel_sha256") == sha, r)

    p, r = run("io_args.wasm", sock=os.path.join(SCRATCH, "none.sock"), wait=False)
    check("no pool: cold", r.get("path") == "cold" and "no pool" in r.get("pool_fallback", "")
          and r["status"] == "exit", r)

    # A client killed mid-run: its slot's QEMU dies with it; the pool refills and serves on.
    wait_paused(SIZE)
    before = set(qemus())
    c = subprocess.Popen([sys.executable, WASMBOX, "run", "--pool", SOCK, "--timeout", "600",
                          os.path.join(MODS, "io_spin.wasm")], stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL)
    end = time.monotonic() + 120
    while status()["running"] < 1 and time.monotonic() < end:  # cont sent: the guest runs
        time.sleep(0.05)
    time.sleep(1)
    gone = set(qemus()) - before  # the running slot's QEMU is one of the live ones
    c.kill()
    c.wait()
    end = time.monotonic() + 60
    while time.monotonic() < end and not (before - set(qemus())):
        time.sleep(0.1)
    ok = wait_paused(SIZE, pool, 60)
    after = set(qemus())
    check("a client that goes away takes its slot's QEMU down", ok and
          len(before - after) == 1 and len(after) == SIZE, (before, after, gone, status()))

    # A slot is handed out once: a client that takes one and never runs it holds it; when it
    # goes, the slot is killed, not returned.
    cl = wbpool.PoolClient(SOCK)
    got, _ = cl.take({})
    desc, a, b = got
    os.close(a)
    os.close(b)
    st = status()
    cl.close()
    end = time.monotonic() + 30
    gone = os.path.join(POOL, "slot-" + desc["slot"])
    while os.path.exists(gone) and time.monotonic() < end:
        time.sleep(0.1)
    check("a taken slot is never paused again", st["taken"] == 1 and
          not os.path.exists(gone) and desc["slot"] not in seen, st)

    # SIGTERM: the pool takes its QEMUs and slots down.
    pool.send_signal(signal.SIGTERM)
    rc = pool.wait(60)
    left = [n for n in os.listdir(POOL) if n.startswith("slot-")]
    check("SIGTERM: no QEMU and no slot left", rc == 0 and not qemus() and not left,
          (rc, qemus(), left))

    # A pool with the host's THP (ADR 0008): its slot QEMUs keep THP; a run asking it is pooled,
    # a run that doesn't ask takes a slot anyway (decision 3), one asking off runs cold.
    pool = start_pool("--thp", "host")
    ons = [thp_enabled(q) for q in qemus()]
    p, r = run("io_args.wasm", flags=["--thp", "host"])
    p, r2 = run("io_args.wasm")
    p, r3 = run("io_args.wasm", flags=["--thp", "off"])
    check("a pool with the host's THP: its slot QEMUs keep THP; asking host is pooled, not "
          "asking is pooled, asking off runs cold", ons == ["1"] * SIZE and
          r.get("path") == "pooled" and r.get("thp") == "host" and status()["thp"] == "host" and
          r2.get("path") == "pooled" and r2.get("thp") == "host" and
          r3.get("path") == "cold" and r3.get("thp") == "off", (ons, r, r2, r3))
    pool.send_signal(signal.SIGTERM)
    pool.wait(60)

    # An earlier pool's slot cgroup, with a process in it: the next pool in the same cgroup kills
    # it whole. (A pool in a fresh cgroup each time has none: there PR_SET_PDEATHSIG does this.)
    pool = start_pool()
    if CGROUP != "none":
        cg = status()["cgroup"]
        stale = os.path.join(cg, "slot-" + "f" * 16)
        os.mkdir(stale)
        sleeper = subprocess.Popen(["sleep", "600"])
        with open(os.path.join(stale, "cgroup.procs"), "w") as f:
            f.write(str(sleeper.pid))
        pool.send_signal(signal.SIGTERM)
        pool.wait(60)
        pool = start_pool()
        try:
            sleeper.wait(30)
        except subprocess.TimeoutExpired:
            sleeper.kill()
            sleeper.wait()
        check("a starting pool kills an earlier pool's slot cgroup whole, then removes it",
              sleeper.returncode == -signal.SIGKILL and not os.path.exists(stale),
              (sleeper.returncode, os.path.exists(stale)))

    # A slot whose QEMU passes its memory limit: OOM-killed whole, and the pool says why.
    # (A paused QEMU is small: the test lowers one slot's memory.max below its use.)
    if CGROUP != "none":
        wait_paused(SIZE)
        with open(LOG, "ab") as f:  # the slot between the markers dies on purpose
            f.write(b"\n-- OOM test --\n")
        size = os.path.getsize(LOG)
        victim = qemus()[0]
        vcg = cgroup_of(victim)
        with open(os.path.join(vcg, "memory.max"), "w") as f:
            f.write(str(1 << 20))
        end = time.monotonic() + 60
        said = ""
        while time.monotonic() < end and "memory limit" not in said:
            time.sleep(0.2)
            with open(LOG, "rb") as f:
                f.seek(size)
                said = f.read().decode("utf-8", "replace")
        gone = victim not in qemus()
        ok = wait_paused(SIZE, pool, 120)
        with open(LOG, "ab") as f:
            f.write(b"\n-- end of the OOM test --\n")
        check("a QEMU over its slot's memory.max is OOM-killed whole, the pool says so and "
              "replaces it", "memory limit" in said and gone and ok and
              not os.path.exists(vcg), (said[-600:], gone, ok))

    # SIGKILL: no clean-up runs; each QEMU dies with the pool (PR_SET_PDEATHSIG).
    had = len(qemus())
    pool.kill()
    pool.wait()
    end = time.monotonic() + 30
    while qemus() and time.monotonic() < end:
        time.sleep(0.1)
    check("SIGKILL: the pool's QEMUs die with it", had == SIZE and not qemus(), (had, qemus()))

    # The pool's directory: its own, 0700, not a symlink.
    for label, prep in (("mode 0755", lambda d: os.chmod(d, 0o755)),
                        ("a symlink", lambda d: (os.rename(d, d + ".real"),
                                                 os.symlink(d + ".real", d)))):
        d = os.path.join(SCRATCH, "bad-" + label.split()[-1])
        os.mkdir(d, 0o700)
        prep(d)
        q = subprocess.run([sys.executable, WASMBOX, "pool", "--dir", d, "--size", "1"],
                           capture_output=True, timeout=60)
        check("the pool refuses a directory of %s" % label, q.returncode != 0 and
              b"0700" in q.stderr, q.stderr[-300:])
    with open(LOG, "rb") as f:
        log = f.read().decode("utf-8", "replace")
    if "-- OOM test --" in log:  # those slots die on purpose: everything else is checked
        head, rest = log.split("-- OOM test --", 1)
        log = head + rest.split("-- end of the OOM test --", 1)[-1]
    check("the pool logged no failure", "failed" not in log and "Traceback" not in log,
          log[-1500:])
finally:
    if pool.poll() is None:
        pool.kill()
        pool.wait()
    for pid in qemus():
        os.kill(pid, signal.SIGKILL)
    shutil.rmtree(SCRATCH, ignore_errors=True)

print("test_pool: %d/%d passed" % (count - len(failures), count))
sys.exit(1 if failures else 0)
