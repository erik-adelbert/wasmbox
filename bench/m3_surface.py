#!/usr/bin/env python3
"""WasmBox's attack surface towards the host, measured (#186, M3; design/threat-model.md,
"Attack surface": the method).

What hostile code in the guest can reach on the host is QEMU: the devices it emulates, and
through QEMU the host kernel's system calls and KVM. Three measurements, none needing root:

1. syscalls: `wasmbox run` (cold) and `wasmbox pool` with its runs (pooled), each under
   `strace -f`, over a few workloads, interpreted and --aot. From the trace, QEMU's processes
   (the ones that exec qemu-system-aarch64) and their threads: the system calls they make,
   with counts, the ioctl requests, and the calls refused with EPERM, EACCES or ENOSYS (the
   filters at work). Each QEMU's calls are split at its first ioctl(KVM_RUN): before it no
   guest code has run. Under TCG there is no such call and nothing is split. What is seen is
   what these workloads make QEMU do, a lower bound on what a guest can make it do; the
   filters (QEMU's -sandbox, wbjail's) are denylists, and what they leave open is in `policy`.
   Since ADR 0010 `wasmbox` also puts QEMU under an allowlist from that first KVM_RUN, on by
   default under KVM on arm64 Linux: a trace then shows only calls inside the list (one
   outside kills QEMU, and the run fails here). `--qemu-filter off` traces without it, to
   look for calls the list lacks; `policy.qemu_filter` says which this run was. The
   library's own `seccomp` call comes just before the KVM_RUN line, so it counts as before
   the guest; a `clone3` the list answers with ENOSYS shows under `refused`.
   Then the same over the rare paths (`rare_workloads`, #212): a timeout's kill, an idle
   guest, a refused module, the memory limit and a heap exhausted, large memory, output and
   stdin, a grant over its cap; under `rare`, with the calls and ioctl requests the common
   workloads did not show (`new_calls`, in the phase the guest runs in where the trace is
   split, else over the whole run; `new_ioctl_requests`, over the whole run). Each run's exit
   code, output size and grant error are kept, to show it took its path. `arguments`: for
   the calls an allowlist would test by argument (ioctl's request, mmap's and mprotect's
   protection, clone's flags, fcntl's command, madvise's advice, the paths opened, whether
   tgkill aims at QEMU itself), the values seen once the guest runs. Not covered: a host I/O error
   on a disk, and QEMU's own handling of a signal (the launcher and the pool end it with
   SIGKILL).
2. devices: one QEMU started as the CLI starts it (wbcli.qemu_command, in its jail), stopped
   before any guest code (-S), asked over QMP for its device tree (info qtree) and its flat
   memory map (info mtree -f): the devices on the machine and the regions QEMU emulates
   (i/o), which are the guest's ways into QEMU's code.
3. kvm_exits (KVM; under --allow-tcg the flow runs and finds no counters): the same QEMU
   with a workload, run to the guest's shutdown
   (-no-shutdown keeps QEMU for the question), then QMP query-stats: KVM's own counters for
   the VM and its vCPU, the exits by class among them. QEMU 7.1 and Linux 5.14 at least;
   whatever fails here is recorded as an error, not fatal.

The pooled runs use --cgroup none: the cgroup writes are the pool's, not QEMU's.
Needs strace, qemu-system-aarch64, the product and aot kernels, the test modules and the wamrc
bundle (unikernel/build.sh, unikernel/tests/run-tests.sh, unikernel/build-wamrc.sh). On TCG
(--allow-tcg) the sets are TCG's, not the product's on KVM: for trying the script only.

Usage: bench/m3_surface.py [--allow-tcg] [--out FILE]
"""
import argparse
import datetime
import json
import os
import platform
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "unikernel", "host"))
sys.path.insert(0, HERE)
sys.dont_write_bytecode = True
import m1  # noqa: E402
import wbaot  # noqa: E402
import wbcli  # noqa: E402
import wbio  # noqa: E402
import wbjail  # noqa: E402

WASMBOX = os.path.join(ROOT, "unikernel", "host", "wasmbox")
# name: (module in the test cpio, flags, arguments, expected status, a :rw grant at /g)
WORKLOADS = {
    "hello": ("hello.wasm", [], [], "exit", False),
    "compute": ("cpu_work.wasm", [], [], "exit", False),
    "output_limit": ("io_flood.wasm", ["--max-output", "65536"], ["1000000"], "output-limit",
                     False),
    "grant_write": ("fs_probe.wasm", ["--dir-out-max", "64K"],
                    ["write", "/g/new.txt", "new", "mkdir", "/g/d"], "exit", True),
    "trap": ("oob.wasm", [], [], "trap", False),
    "cpu_limit": ("loop.wasm", ["--cpu-ms", "1000"], [], "cpu-limit", False),
}
# The rare paths (#212): what QEMU does when a run ends another way, idles, or moves much
# data. Same shape, plus the run's stdin; kept apart from WORKLOADS so that table's numbers
# stay comparable. "bad.wasm" is written here, not a test module.
MiB = 1 << 20
RARE = {
    "timeout": ("loop.wasm", ["--timeout", "3"], [], "timeout", False),
    "sleep": ("io_sleep.wasm", [], ["1"], "exit", False),
    "exit_code": ("exit3.wasm", [], [], "exit", False),
    "recursion": ("recurse.wasm", [], [], "trap", False),
    "bad_module": ("bad.wasm", [], [], "refused", False),
    "memory_limit": ("mem_limit.wasm", ["--memory", "16M"], [str(16 * MiB)], "exit", False),
    "heap_exhausted": ("heapoom.wasm", ["--memory", "16M"], [], "exit", False),
    "large_memory": ("mem_limit.wasm", ["--memory", "256M"], [str(256 * MiB)], "exit", False),
    "large_output": ("io_flood.wasm", ["--max-output", str(32 * MiB)], [str(24 * MiB)], "exit",
                     False),
    "large_stdin": ("io_echo.wasm", ["--max-output", str(2 * MiB)], [], "exit", False,
                    bytes(range(256)) * 4096),
    "grant_over_cap": ("fs_probe.wasm", ["--dir-out-max", "1M"], ["big", "/g/big", "2"], "exit",
                       True),
}
INTERP_ONLY = ("bad_module",)  # wamrc refuses it on the host: no QEMU under --aot
BAD_MODULE = b"\0asm\1\0\0\0\xff\xff garbage"
EXIT_WORKLOADS = ("hello", "compute", "output_limit")  # for kvm_exits: no grant, they end alone
# What an execve line holds when it starts the monitor traced: QEMU here; m3_surface_fc.py
# sets Firecracker's path.
EXE = "qemu-system-aarch64"
LINE = re.compile(r"^(\d+)\s+(?:(\w+)\(|<\.\.\. (\w+) resumed>)(.*)$")
REFUSED = re.compile(r"= -1 (EPERM|EACCES|ENOSYS)\b")


def split_args(rest):
    """The arguments of a traced call, split at top-level commas (strings and brackets kept
    whole); an unfinished call gives what was printed."""
    out, cur, depth, quote, i = [], "", 0, False, 0
    while i < len(rest):
        c = rest[i]
        if quote:
            cur += c
            if c == "\\" and i + 1 < len(rest):
                i += 1
                cur += rest[i]
            elif c == '"':
                quote = False
        elif c == '"':
            quote = True
            cur += c
        elif c in "([{":
            depth += 1
            cur += c
        elif c in ")]}":
            if depth == 0:
                break
            depth -= 1
            cur += c
        elif c == "," and depth == 0:
            out.append(cur.strip())
            cur = ""
        elif rest.startswith(" <unfinished", i):
            break
        else:
            cur += c
        i += 1
    if cur.strip():
        out.append(cur.strip())
    return out


def argument(name, rest, own):
    """What an allowlist would test of a call: the argument that selects what it does. None
    for the calls with nothing of the kind. `own` is the QEMU's pid."""
    a = split_args(rest)

    def at(i):
        return a[i] if len(a) > i else "?"
    if name == "ioctl":
        return at(1)
    if name == "mmap":
        return "%s, %s" % (at(2), at(3))
    if name in ("mprotect", "madvise"):
        return at(2)
    if name in ("clone", "clone3"):
        m = re.search(r"flags=([A-Z_|0-9a-fx]+)", rest)
        return m.group(1) if m else "?"
    if name == "fcntl":
        return at(1)
    if name in ("openat", "unlinkat"):
        # one name per kind of path: no run's or slot's random name, no number
        path = re.sub(r"/(wasmbox\.|slot-|run\.)[^/\"]+", r"/\1*", m1.public(at(1)))
        path = re.sub(r"/(proc|task|fd)/\d+", r"/\1/N", path)
        # the host's time zone is the site's business, not a result's
        path = re.sub(r"/zoneinfo/[^\"]+", "/zoneinfo/*", path)
        path = re.sub(r"/locale/[^\"]+", "/locale/*", path)  # nor its language
        return "%s, %s" % (path, at(2)) if name == "openat" else path
    if name in ("tgkill", "kill"):
        return "itself" if at(0) == str(own) else "another process"
    if name == "futex":
        return at(1)
    if name in ("eventfd2", "prctl", "socket", "seccomp"):
        return at(1) if name == "eventfd2" else at(0)
    return None


def parse_trace(path):
    """QEMU's system calls in an `strace -f` log: per phase, {name: count}; the ioctl
    requests; the refused calls. QEMU's processes are those that exec it, and their threads."""
    root, cut = {}, set()  # tid -> its QEMU's pid; the QEMUs past their first KVM_RUN
    # strace often prints a new thread's first calls before its parent's clone returns: the
    # parents are read first.
    parent = {}
    with open(path, errors="replace") as f:
        for line in f:
            m = LINE.match(line)
            if m and (m.group(2) or m.group(3)) in ("clone", "clone3", "fork", "vfork"):
                r = re.search(r"= (\d+)$", line.strip())
                if r:
                    parent.setdefault(int(r.group(1)), int(m.group(1)))
    phases = {"before_guest": {}, "guest_running": {}}
    ioctls, refused, qemus, detail = {}, {}, 0, {}
    with open(path, errors="replace") as f:
        for line in f:
            m = LINE.match(line)
            if not m:
                continue
            tid, name, resumed, rest = int(m.group(1)), m.group(2), m.group(3), m.group(4)
            if name == "execve" or resumed == "execve":
                # An unfinished execve's result is on its "resumed" line, which doesn't name
                # the program: note_pending() found those tids.
                ours = EXE in line if name else tid in pending
                if ours and line.rstrip().endswith("= 0"):
                    root[tid] = tid
                    qemus += 1
                continue
            if tid not in root:
                up = parent.get(tid)
                while up is not None and up not in root:
                    up = parent.get(up)
                if up is None:
                    continue
                root[tid] = root[up]
            q = root[tid]
            if name is None:  # the call was counted where it began
                e = REFUSED.search(rest)
                if e:
                    refused.setdefault(resumed, {}).setdefault(e.group(1), 0)
                    refused[resumed][e.group(1)] += 1
                continue
            if name == "ioctl":
                req = re.match(r"\d+, (_IOC\([^)]*\)|[A-Za-z0-9_]+(?: or [A-Za-z0-9_]+)*)", rest)
                req = req.group(1) if req else "?"
                ioctls[req] = ioctls.get(req, 0) + 1
                if req == "KVM_RUN":
                    cut.add(q)
            ph = phases["guest_running" if q in cut else "before_guest"]
            ph[name] = ph.get(name, 0) + 1
            arg = argument(name, rest, q)
            if arg is not None:
                d = detail.setdefault(q, {}).setdefault(q in cut, {}).setdefault(name, {})
                d[arg] = d.get(arg, 0) + 1
            e = REFUSED.search(rest)
            if e:
                refused.setdefault(name, {}).setdefault(e.group(1), 0)
                refused[name][e.group(1)] += 1
    # The arguments, of the phase the guest runs in: in a trace with a KVM_RUN, each QEMU's
    # calls from its own first one on (a QEMU killed before it gives none); in a trace without
    # (TCG), all of them.
    args = {}
    for q, by in detail.items():
        for name, vals in (by.get(True, {}) if cut else by.get(False, {})).items():
            for v, c in vals.items():
                args.setdefault(name, {})
                args[name][v] = args[name].get(v, 0) + c
    # The files opened before any guest code, whatever the trace: what a jail must allow.
    opened = {}
    for by in detail.values():
        for v, c in by.get(False, {}).get("openat", {}).items():
            opened[v] = opened.get(v, 0) + c
    return {"qemu_processes": qemus, "split_at_kvm_run": bool(cut),
            "opened_before_guest": dict(sorted(opened.items())),
            "arguments": {k: dict(sorted(args[k].items())) for k in sorted(args)},
            "before_guest": dict(sorted(phases["before_guest"].items())),
            "guest_running": dict(sorted(phases["guest_running"].items())),
            "ioctl_requests": dict(sorted(ioctls.items())),
            "refused": {k: refused[k] for k in sorted(refused)}}


pending = set()  # tids whose execve of QEMU was cut by another thread's line


def note_pending(path):
    """The tids whose `execve(".../qemu-system-aarch64"` line is unfinished: its result comes
    on a later `<... execve resumed>` line, which doesn't name the program."""
    pending.clear()
    with open(path, errors="replace") as f:
        for line in f:
            if "execve(" in line and EXE in line and "unfinished" in line:
                pending.add(int(line.split()[0]))


def merge(a, b):
    """Add trace summary b into a."""
    if a is None:
        return b
    for k in ("before_guest", "guest_running", "ioctl_requests"):
        for n, c in b[k].items():
            a[k][n] = a[k].get(n, 0) + c
        a[k] = dict(sorted(a[k].items()))
    for n, vals in b["arguments"].items():
        for v, c in vals.items():
            a["arguments"].setdefault(n, {})
            a["arguments"][n][v] = a["arguments"][n].get(v, 0) + c
        a["arguments"][n] = dict(sorted(a["arguments"][n].items()))
    a["arguments"] = dict(sorted(a["arguments"].items()))
    for n, errs in b["refused"].items():
        for e, c in errs.items():
            a["refused"].setdefault(n, {})
            a["refused"][n][e] = a["refused"][n].get(e, 0) + c
    for v, c in b.get("opened_before_guest", {}).items():
        a["opened_before_guest"][v] = a["opened_before_guest"].get(v, 0) + c
    a["opened_before_guest"] = dict(sorted(a["opened_before_guest"].items()))
    a["qemu_processes"] += b["qemu_processes"]
    a["split_at_kvm_run"] = a["split_at_kvm_run"] or b["split_at_kvm_run"]
    return a


def run_args(scratch, name, mods, mode, extra=(), table=None):
    """The `wasmbox run` arguments for a workload, and the JSON it writes."""
    w = (table or WORKLOADS)[name]
    mod, flags, argv, _, grant = w[:5]
    path = os.path.join(scratch, mod)
    if not os.path.exists(path):
        with open(path, "wb") as f:
            f.write(BAD_MODULE if mod == "bad.wasm" else mods[mod])
    if len(w) > 5:
        stdin = os.path.join(scratch, "stdin")
        with open(stdin, "wb") as f:
            f.write(w[5])
        flags = flags + ["--stdin", stdin]
    j = os.path.join(scratch, "r.json")
    if os.path.exists(j):
        os.remove(j)
    g = []
    if grant:
        d = os.path.join(scratch, "grant")
        shutil.rmtree(d, ignore_errors=True)
        os.mkdir(d)
        g = ["--dir", d + ":/g:rw"]
    return ([sys.executable, WASMBOX, "run", "--json", j, "--timeout", "600",
             "--aot" if mode == "aot" else "--interp"] + list(extra) + flags + g + [path] + argv,
            j)


def check(name, mode, j, p, table=None):
    try:
        with open(j) as f:
            r = m1.note_filter(json.load(f))
    except (OSError, ValueError):
        m1.die("%s %s: no result: %s" % (name, mode, m1.public(
            p.stderr.decode(errors="replace")[-400:])))
    if r.get("status") != (table or WORKLOADS)[name][3] or r.get("mode") != mode:
        m1.die("%s %s: %s" % (name, mode, {k: r.get(k) for k in (
            "status", "mode", "error", "path")}))
    return r


def seen(r):
    """What shows that a run took the path it was meant to: its code, its output's size, and
    the grant's error if it had one."""
    d = {"accel": r.get("accel"), "code": r.get("code"), "stdout_bytes": r.get("stdout_bytes")}
    err = [g.get("error") for g in r.get("grants") or [] if g.get("error")]
    if err:
        d["grant_error"] = err[0]
    return d


def cold(scratch, mods, mode, env, table=None):
    total, per = None, {}
    for name in table or WORKLOADS:
        cmd, j = run_args(scratch, name, mods, mode, ["--thp", "off"], table)
        trace = os.path.join(scratch, "trace")
        p = subprocess.run(["strace", "-f", "-qq", "-o", trace] + cmd, capture_output=True,
                           timeout=1200, env=env)
        r = check(name, mode, j, p, table)
        if r.get("path") != "cold" or not r.get("confined"):
            m1.die("%s %s: not a confined cold run: %s" % (name, mode, r))
        note_pending(trace)
        t = parse_trace(trace)
        if t["qemu_processes"] != 1:
            m1.die("%s %s: %d QEMUs in the trace" % (name, mode, t["qemu_processes"]))
        per[name] = dict(seen(r), calls=sum(t["guest_running"].values()) or sum(
            t["before_guest"].values()))
        total = merge(total, t)
    total["workloads"] = per
    return total


def pooled(scratch, mods, mode, env, accel, table=None):
    """A pool of one slot under strace, a run of each workload through it."""
    d = os.path.join(scratch, "pool-%s%s" % (mode, "-rare" if table else ""))
    os.mkdir(d, 0o700)
    trace = os.path.join(scratch, "trace-pool")
    cmd = ["strace", "-f", "-qq", "-o", trace, sys.executable, WASMBOX, "pool", "--dir", d,
           "--size", "1", "--cgroup", "none", "--accel", accel] + (
               # slots large enough for the rare paths' largest runs
               ["--dir-out-max", "1M", "--memory", "256M", "--max-output", str(32 * MiB),
                "--guest-ram", "560"] if table else ["--dir-out-max", "64K"]) + (
               ["--aot"] if mode == "aot" else [])
    pool = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.PIPE, env=env, start_new_session=True)
    per = {}
    try:
        sock = os.path.join(d, "pool.sock")
        end = time.monotonic() + 120
        while not os.path.exists(sock):
            if pool.poll() is not None or time.monotonic() > end:
                m1.die("the pool didn't start: %s" % m1.public(
                    pool.stderr.read().decode(errors="replace")[-400:]))
            time.sleep(0.1)
        for name in table or WORKLOADS:
            for _ in range(600):  # until the slot is paused and ready again
                cmd, j = run_args(scratch, name, mods, mode, ["--pool", sock],
                                  table)  # a fresh grant
                p = subprocess.run(cmd, capture_output=True, timeout=1200, env=env)
                try:
                    with open(j) as f:
                        r = m1.note_filter(json.load(f))
                except (OSError, ValueError):
                    r = {}
                if r.get("path") == "pooled":
                    break
                time.sleep(0.2)
            r = check(name, mode, j, p, table)
            if r.get("path") != "pooled":
                m1.die("%s %s: not a pooled run: %s" % (name, mode, r))
            per[name] = seen(r)
    finally:
        try:
            os.killpg(pool.pid, signal.SIGTERM)
            pool.wait(timeout=60)
        except ProcessLookupError:
            pool.wait()
        except subprocess.TimeoutExpired:
            os.killpg(pool.pid, signal.SIGKILL)
            pool.wait()
    note_pending(trace)
    t = parse_trace(trace)
    if t["qemu_processes"] < len(table or WORKLOADS):
        m1.die("pooled %s: %d QEMUs in the trace" % (mode, t["qemu_processes"]))
    t["workloads"] = per
    return t


class Qmp:
    def __init__(self, path, proc):
        end = time.monotonic() + 60
        while True:
            try:
                self.s = socket.socket(socket.AF_UNIX)
                self.s.connect(path)
                break
            except OSError:
                self.s.close()
                if proc.poll() is not None or time.monotonic() > end:
                    raise RuntimeError("QEMU's QMP socket didn't come up")
                time.sleep(0.05)
        self.s.settimeout(600)
        self.f = self.s.makefile("rwb")
        self.events = []
        self._read()  # the greeting
        self.cmd("qmp_capabilities")

    def _read(self):
        line = self.f.readline()
        if not line:
            raise RuntimeError("QMP closed")
        return json.loads(line)

    def cmd(self, name, **args):
        self.f.write(json.dumps({"execute": name, "arguments": args}).encode() + b"\n")
        self.f.flush()
        while True:
            r = self._read()
            if "event" in r:
                self.events.append(r["event"])
            elif "error" in r:
                raise RuntimeError("%s: %s" % (name, r["error"].get("desc")))
            elif "return" in r:
                return r["return"]

    def wait_event(self, name):
        while name not in self.events:
            r = self._read()
            if "event" in r:
                self.events.append(r["event"])


def boot(scratch, accel, kernel, module, aot, extra, argv=(), cap=1 << 20):
    """QEMU as the cold path starts it (wbcli.qemu_command, the jail), plus `extra` and a QMP
    socket in its run directory. Returns (process, Qmp, the run directory, the output disk's
    size)."""
    d = tempfile.mkdtemp(prefix="run.", dir=scratch)
    os.chmod(d, 0o700)
    tag = os.urandom(8).hex()
    rootfs = os.path.join(d, "rootfs.cpio")
    wbio.write_rootfs(rootfs)
    wbio.build_input(os.path.join(d, "in.img"), module, ["m.wasm"] + list(argv),
                     params=wbio.pack_params(tag, 64 << 20, cap, 0, 0, aot=aot))
    size = wbio.make_output(os.path.join(d, "out.img"), cap)
    cmd, container = wbcli.qemu_command(accel, kernel, rootfs, d, 0, tag, 256, 64 << 20,
                                        max_output=cap)
    if container:
        m1.die("needs qemu-system-aarch64 on the host")
    qmp = os.path.join(d, "qmp.sock")
    jail = wbcli.make_jail([kernel, rootfs], d)
    try:
        proc, _ = wbcli.spawn(cmd + ["-S", "-qmp", "unix:%s,server=on,wait=off" % qmp] + extra,
                              None, None, jail)
    finally:
        if jail:
            jail.close()
    try:
        return proc, Qmp(qmp, proc), d, size
    except BaseException:
        proc.kill()
        proc.wait()
        proc.stdout.close()
        raise


def stop(proc, q):
    try:
        q.cmd("quit")
    except (RuntimeError, OSError, ValueError):
        pass
    try:
        proc.wait(timeout=30)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
    proc.stdout.close()


def devices(scratch, accel, kernel, module):
    proc, q, _, _ = boot(scratch, accel, kernel, module, False, [])
    try:
        qtree = q.cmd("human-monitor-command", **{"command-line": "info qtree"})
        mtree = q.cmd("human-monitor-command", **{"command-line": "info mtree -f"})
    finally:
        stop(proc, q)
    devs = {}
    for m in re.finditer(r"^\s*dev: ([^,\s]+)", qtree, re.M):
        devs[m.group(1)] = devs.get(m.group(1), 0) + 1
    # The flat view of the guest's memory: the i/o regions are QEMU's (or KVM's) to emulate.
    view = mtree.split('FlatView #')
    system = next((v for v in view if 'AS "memory"' in v), mtree)
    io = {}
    # romd too (the flash banks): reads are memory, writes go to the device's code.
    for m in re.finditer(r"^\s*([0-9a-f]{16})-([0-9a-f]{16}) \(prio -?\d+, (?:i/o|romd)\): "
                         r"(\S+)", system, re.M):
        n = int(m.group(2), 16) - int(m.group(1), 16) + 1
        e = io.setdefault(m.group(3), {"regions": 0, "bytes": 0})
        e["regions"] += 1
        e["bytes"] += n
    return {"devices": dict(sorted(devs.items())), "device_count": sum(devs.values()),
            "io_regions": dict(sorted(io.items())),
            "io_region_count": sum(e["regions"] for e in io.values())}


def kvm_exits(scratch, accel, kernel, module, aot, name):
    """KVM's counters after workload `name` ran to the guest's shutdown. Under TCG (for
    trying the flow) the counters are none."""
    _, flags, argv, want, _ = WORKLOADS[name]
    cap = int(flags[flags.index("--max-output") + 1]) if "--max-output" in flags else 1 << 20
    proc, q, d, size = boot(scratch, accel, kernel, module, aot, ["-no-shutdown"], argv, cap)
    try:
        q.cmd("cont")
        q.wait_event("SHUTDOWN")
        out = {}
        for target in ("vm", "vcpu"):
            got = q.cmd("query-stats", target=target)
            for entry in got:
                if entry.get("provider") != "kvm":
                    continue
                for s in entry.get("stats", []):
                    if isinstance(s.get("value"), int) and not isinstance(s["value"], bool):
                        k = "%s.%s" % (target, s["name"])
                        out[k] = out.get(k, 0) + s["value"]
    finally:
        stop(proc, q)
    res = wbio.parse_output(os.path.join(d, "out.img"), size)
    if not res.status or res.status[0] != want:
        raise RuntimeError("the guest ended as %r, not %s" % (res.status or res.error, want))
    return {"status": res.status[0], "stats": dict(sorted(out.items()))}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--allow-tcg", action="store_true")
    ap.add_argument("--qemu-filter", choices=["on", "off"],
                    help="trace with or without QEMU's allowlist (default: wasmbox's own)")
    ap.add_argument("--out")
    a = ap.parse_args()
    if a.qemu_filter:  # wasmbox run and pool read it; the runs' JSON says what applied
        os.environ["WASMBOX_QEMU_FILTER"] = a.qemu_filter
    work = wbcli.work_dir()
    m1.scrub(work, "$WASMBOX_WORK")
    m1.scrub(ROOT, "$REPO")
    for v, n in ((os.environ.get("RUNNER_TEMP"), "$RUNNER_TEMP"), (os.path.expanduser("~"), "~")):
        if v:
            m1.scrub(v, n)
    for tool in ("qemu-system-aarch64", "strace"):
        if not shutil.which(tool):
            m1.die("needs %s on the host" % tool)
    kvm = os.access("/dev/kvm", os.R_OK | os.W_OK)
    if not kvm and not a.allow_tcg:
        m1.die("no usable /dev/kvm: the product's surface is KVM's (--allow-tcg to try)")
    accel = "kvm" if kvm else "tcg"
    out = os.path.join(work, "out")
    kernels = {"interp": os.path.join(out, "product", "wasmbox_qemu-arm64"),
               "aot": os.path.join(out, "aot", "wasmbox_qemu-arm64")}
    for k in kernels.values():
        if not os.path.isfile(k):
            m1.die("missing %s (unikernel/build.sh product aot)" % m1.public(k))
    bundle = wbaot.bundle_dir(work)
    if not os.path.isfile(os.path.join(bundle, "SHA256SUMS")):
        m1.die("missing the wamrc bundle (unikernel/build-wamrc.sh)")
    try:
        mods = wbio.read_cpio(os.path.join(out, "tests", "tests.cpio"))
    except (OSError, ValueError) as e:
        m1.die("the test modules (unikernel/tests/run-tests.sh): %s" % e)
    scratch = tempfile.mkdtemp(prefix="wasmbox-surface.")
    m1.scrub(scratch, "$TMP")
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1",
               WASMBOX_AOT_CACHE=os.path.join(scratch, "aotcache"))
    res = {"cold": {}, "pooled": {}, "rare": {"cold": {}, "pooled": {}}, "kvm_exits": {}}
    try:
        for mode in ("interp", "aot"):
            for name in WORKLOADS:  # compile each module once, outside the traces
                cmd, j = run_args(scratch, name, mods, mode)
                check(name, mode, j, subprocess.run(cmd, capture_output=True, timeout=1200,
                                                    env=env))
            res["cold"][mode] = cold(scratch, mods, mode, env)
            res["pooled"][mode] = pooled(scratch, mods, mode, env, accel)
            print("bench: %-6s cold %d syscalls with the guest running (%d before), pooled %d "
                  "(%d)" % (mode, len(res["cold"][mode]["guest_running"]),
                            len(res["cold"][mode]["before_guest"]),
                            len(res["pooled"][mode]["guest_running"]),
                            len(res["pooled"][mode]["before_guest"])), file=sys.stderr)
            rare = {k: v for k, v in RARE.items() if mode == "interp" or k not in INTERP_ONLY}
            for name in rare:
                cmd, j = run_args(scratch, name, mods, mode, table=rare)
                check(name, mode, j, subprocess.run(cmd, capture_output=True, timeout=1200,
                                                    env=env), rare)
            res["rare"]["cold"][mode] = cold(scratch, mods, mode, env, rare)
            res["rare"]["pooled"][mode] = pooled(scratch, mods, mode, env, accel, rare)
            for path in ("cold", "pooled"):
                phase = "guest_running" if res[path][mode]["split_at_kvm_run"] else \
                    "before_guest"
                r = res["rare"][path][mode]
                r["new_calls"] = sorted(set(r[phase]) - set(res[path][mode][phase]))
                r["new_ioctl_requests"] = sorted(set(r["ioctl_requests"]) -
                                                 set(res[path][mode]["ioctl_requests"]))
                print("bench: %-6s %s, the rare paths: %d syscalls, new: %s; new ioctl "
                      "requests: %s" % (mode, path, len(r[phase]), ", ".join(r["new_calls"]) or
                                        "none", ", ".join(r["new_ioctl_requests"]) or "none"),
                      file=sys.stderr)
        hello = os.path.join(scratch, "hello.wasm")
        try:
            res["devices"] = devices(scratch, accel, kernels["interp"], hello)
        except (RuntimeError, OSError, ValueError) as e:
            res["devices"] = {"error": m1.public(str(e))}
        print("bench: %s devices, %s emulated regions" % (
            res["devices"].get("device_count", "no"),
            res["devices"].get("io_region_count", "no")), file=sys.stderr)
        if kvm or a.allow_tcg:
            for mode in ("interp", "aot"):
                res["kvm_exits"][mode] = {}
                for name in EXIT_WORKLOADS:
                    path = os.path.join(scratch, WORKLOADS[name][0])
                    try:
                        if mode == "aot":
                            with open(path, "rb") as f:
                                code = wbaot.compile_to(f.read(), bundle)
                            path = os.path.join(scratch, "m.aot")
                            with open(path, "wb") as f:
                                f.write(code)
                        res["kvm_exits"][mode][name] = kvm_exits(
                            scratch, accel, kernels[mode], path, mode == "aot", name)
                    except (RuntimeError, OSError, ValueError, wbaot.CompileError) as e:
                        res["kvm_exits"][mode][name] = {"error": m1.public(str(e))}
                    print("bench: kvm exits %s %s: %s" % (mode, name, m1.public(str(
                        res["kvm_exits"][mode][name].get("stats", {}).get(
                            "vcpu.exits", res["kvm_exits"][mode][name].get(
                                "error", "no counters (TCG)"))))),
                          file=sys.stderr)
    finally:
        shutil.rmtree(scratch, ignore_errors=True)

    commit = m1.sh(["git", "-C", ROOT, "rev-parse", "HEAD"]) or os.environ.get("GITHUB_SHA")
    now = datetime.datetime.now(datetime.timezone.utc)
    result = m1.public({
        "benchmark": "m3-surface",
        "date": now.isoformat(timespec="seconds"),
        "commit": commit,
        "script_sha256": m1.sha256(os.path.abspath(__file__)),
        "kvm": kvm,
        "machine": m1.machine(),
        "kernel": platform.release(),
        "toolchain": {
            "qemu": ((m1.sh(["qemu-system-aarch64", "--version"]) or "") + "\n").splitlines()[0],
            "strace": ((m1.sh(["strace", "-V"]) or "") + "\n").splitlines()[0],
            "unikernel": m1.read(os.path.join(work, "out", "versions.txt")),
            "wamrc_bundle": m1.read(os.path.join(bundle, "wamrc.txt")),
            "python": platform.python_version(),
        },
        "method": __doc__,
        "workloads": {k: {"module": v[0], "flags": v[1], "args": v[2], "status": v[3],
                          "rw_grant": v[4]} for k, v in WORKLOADS.items()},
        "rare_workloads": {k: {"module": v[0], "flags": v[1], "args": v[2], "status": v[3],
                               "rw_grant": v[4], "stdin_bytes": len(v[5]) if len(v) > 5 else 0,
                               "modes": ["interp"] if k in INTERP_ONLY else ["interp", "aot"]}
                           for k, v in RARE.items()},
        "policy": {
            "qemu_sandbox": wbcli.SANDBOX[1],
            "jail_seccomp": {"EACCES": list(wbjail.EACCES_CALLS),
                             "EPERM": [c for c in wbjail.EPERM_CALLS if c in wbjail.ARCHES.get(
                                 platform.machine(), (None, {}))[1]],
                             "ENOSYS": list(wbjail.ENOSYS_CALLS),
                             "socket": "AF_UNIX only", "foreign_abi": "killed"},
            "note": "Both filters are denylists: every other system call the kernel has is "
                    "open to QEMU. Landlock limits the files (wbjail.py). Where qemu_filter "
                    "is on, the allowlist below is over them from QEMU's first KVM_RUN.",
            # what the traced `wasmbox` runs reported: ["on"], ["off"] (emulation, or asked)
            "qemu_filter": m1.cli_filter(),
            "allowlist": {"calls": sorted(wbjail.RUN_ALLOW + wbjail.RUN_REASONED),
                          # ioctl (by request, below), calls allowed for some arguments
                          # only, and clone3 and unlinkat, answered with an error number
                          "by_argument_or_errno": sorted(
                              set(wbjail.RUN_NR) - set(wbjail.RUN_ALLOW + wbjail.RUN_REASONED)),
                          "ioctl_requests": {k: "0x%x" % v for k, v in
                                             sorted(wbjail.RUN_IOCTL.items())},
                          "note": "wbjail.run_program has the argument rules; any other "
                                  "call kills QEMU"},
        },
        "results": res,
    })
    path = a.out or os.path.join(
        ROOT, "bench", "results", f"m3-surface-{now:%Y%m%dT%H%M%SZ}-{(commit or 'nocommit')[:12]}.json")
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w") as f:
        json.dump(result, f, indent=2)
        f.write("\n")
    print(m1.public(f"bench: wrote {path}"), file=sys.stderr)


if __name__ == "__main__":
    main()
