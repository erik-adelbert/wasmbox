#!/usr/bin/env python3
"""M2 cold start (#43): where a run's time goes before the module, and what a lighter VMM path
removes.

Each variant is the product run's QEMU command (unikernel/host/wbcli.py qemu_command, hello.wasm
on the run disks) with one change. QEMU is started directly, so the variants keep the host's
transparent huge pages: on memory, `base` is the product as launched with --thp host, not
wasmbox's default since ADR 0008 (off). The cli and cli_thp_off sections pass --thp explicitly.
They take turns, one run each per round, so heat and clock changes spread over all of them
alike. Per run, from just before QEMU is spawned (monotonic
clock): the first console byte, the guest's "main at" line (and the guest's own clock there,
-B 1), the module's exit line, and QEMU's exit. "qemu-alone" times QEMU itself: the same
machine with no guest running (-S), to its reply to qmp_capabilities, then quit.

"cli" is the whole product path, run by run: `wasmbox run hello.wasm` cold, and the same through
a `wasmbox pool` (ADR 0006), taking turns; with what a paused slot holds in memory and how fast
the pool refills.

Needs qemu-system-aarch64 on the host and KVM for numbers worth publishing (CLAUDE.md);
--allow-tcg is for checking the script, and its numbers are not to be committed.
Usage: bench/m2_coldstart.py [--runs 15] [--warmup 2] [--out FILE] [--allow-tcg]
"""
import argparse
import datetime
import importlib.util
import json
import os
import platform
import random
import re
import select
import shutil
import socket
import statistics
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(ROOT, "unikernel", "host"))
sys.dont_write_bytecode = True
import m1  # noqa: E402
import wbio  # noqa: E402

import wbcli as wasmbox  # noqa: E402  (the CLI's code)

MEMORY = 64 << 20  # wasmbox's default --memory
METHOD = {
    "runs": "Each variant runs --warmup rounds (discarded), then the variants take turns, one "
            "run each, --runs rounds, in an order shuffled each round (seed recorded). cpufreq "
            "records the governor and frequency before and after. A run whose QEMU writes "
            "anything to stderr fails the bench.",
    "t_first_ms": "Spawn to QEMU's first console byte: QEMU's start and the guest's boot up to "
                  "its first output (the main line: the kernel prints no banner since #43).",
    "t_main_ms": "Spawn to the end of the guest's 'main at' line (-B 1): the guest reached "
                 "main().",
    "guest_main_us": "Unikraft's monotonic clock at main(): it starts at ukplat_time_init, after "
                     "the early boot, constructors, heap and interrupt setup, so it covers only "
                     "what follows (vfs, initrd, virtio probe).",
    "guest_counter_us": "CNTVCT_EL0 / CNTFRQ_EL0 at main(): under KVM the virtual counter starts "
                        "near the VM's creation, so this is the guest's whole life to main(), "
                        "early boot included (an assumption: compare with t_main_ms).",
    "t_done_ms": "Spawn to the end of the 'exited with 0' line: the module ran and its status "
                 "record is written.",
    "t_exit_ms": "Spawn to QEMU's exit (waitpid): adds the guest's shutdown and QEMU's teardown.",
    "paused": "ADR 0006's pooled run, not a one-change variant. QEMU is spawned with -S and "
              "QMP on a unix socket, so the machine is built and the kernel loaded but no "
              "guest code has run. Once QMP is ready (t_ready_ms, from spawn: the pool's refill "
              "time, not part of the run), the clock restarts: the run's input is written in "
              "place into the slot's fixed-size in.img (header version 2, with its own tag, "
              "which the console must show), QMP cont is sent and its reply awaited, and every "
              "other time is from that restart. Compare its t_done_ms with base's. Left out: "
              "the client-to-pool handoff (ADR 0006's socket); a slot that waited paused for "
              "long (colder caches). Guest RAM is sized for hello, as base's; a real slot is "
              "sized before it knows the module, usually larger (see ram-1G). The console is "
              "read from after cont's reply, so first and main can lag by under 1 ms.",
    "cli": "The product path end to end. A `wasmbox pool --size 2` runs beside the bench, in its "
           "own cgroup when the runner delegates one (pool_cgroup). Each round, in a shuffled "
           "order: `wasmbox run --json hello.wasm` (cold) and the same with --pool (pooled), "
           "and, where the host can (cli_firecracker), a third subject, fc: the same cold run "
           "with --monitor firecracker, on the fc kernel, under its jail and WasmBox's filter "
           "for it (ADR 0013; its qemu_peak_rss_kib is Firecracker's peak RSS, which can't read "
           "below what the CLI itself held when it forked: the kernel carries that mark across "
           "exec, about 16 MiB where tried), "
           "each with the product's defaults for its path: cold sizes guest RAM for the module, "
           "a slot has the pool's --guest-ram (guest_ram_mib per run; pool_limits). t_cli_ms "
           "is the CLI process from spawn to exit, so it includes Python's start (both alike). "
           "The CLI runs as a user's install would: Python writes its modules' bytecode at "
           "its first run and loads it afterwards, even where the bench itself runs with "
           "PYTHONDONTWRITEBYTECODE; the bench runs the CLI once, unmeasured, before its "
           "rounds, and cli_bytecode_cached says that this interpreter's cache of the CLI's "
           "code was there before the first measured run. "
           "seconds is the run as the JSON reports it (cold: QEMU's spawn to its exit; "
           "pooled: from go). steps_ms: when each step of the CLI ended, in ms from the "
           "spawn, from the JSON's timeline (one CLOCK_MONOTONIC for the bench, the CLI and "
           "the pool): python_start (the CLI's first statement), imported, parsed; cold: "
           "cold_input (input, output and rootfs files written), cold_spawn (QEMU's spawn "
           "begins), cold_spawned (Popen returned), cold_reaped (QEMU gone), cold_finished (output read); pooled: pool_needs (the run's needs and the "
           "kernel's hash), pool_taken, pool_input, pool_cont (the pool handles the go, just "
           "before QMP cont) and pool_reaped (the pool's own times), pool_done (its done received), pool_finished; then output (stdout written) "
           "and exit (the bench saw the process end). Before each run the bench waits until the pool is settled: "
           "--size paused slots and nothing else (no slot spawning, taken or being killed). "
           "A pooled run takes a slot, and the pool starts its replacement at once: that "
           "QEMU's start shares the machine with the pooled run (a cold run has nothing "
           "beside it), as it would in use. refill_ms: once per round, every paused slot is "
           "taken at once, and the time from the first take to the pool reporting --size "
           "paused slots again: the replacements' spawn to their QMP-ready pause, with the "
           "pool's own work (slot setup one after the other, its QMP polling) included. A "
           "pooled run that went cold anyway fails the bench. Paused slot memory, sampled "
           "when settled, per paused QEMU: rss_anon_kib (RssAnon: its own pages, mostly guest "
           "RAM the boot touched), pss_kib (smaps_rollup Pss: QEMU's shared binary and "
           "libraries divided among the processes using them), rss_kib (VmRSS, shared pages "
           "counted in full); and, with a cgroup, the slot cgroup's memory.stat anon and file "
           "(file pages are charged to the cgroup that read them first, often another, so "
           "file is small and order-dependent). slot_age_ms: how long the slot a pooled run "
           "got had waited paused. cli is all of this with the host's transparent huge pages "
           "(QEMU asks for them on guest RAM); cli_thp_off the same again with --thp off for "
           "the pool and the CLI (#105): QEMU without them. cli_filter_off, where wasmbox runs "
           "QEMU under its system-call allowlist by default (ADR 0010: KVM on arm64 Linux), "
           "is cli again with --qemu-filter off for the pool and the CLI. The two differ by "
           "the list and all that comes with it: its program built by the launcher, the "
           "library preloaded into QEMU, the filter's install at the first KVM_RUN, one more "
           "filter on each of QEMU's system calls (the jail's own and QEMU's -sandbox are "
           "there on both sides), and the launcher's or the pool's check that it is there. "
           "The sections are not interleaved, so a difference of a few ms is within the "
           "drift between sections (cpufreq, order). Each section says what its runs "
           "reported (qemu_filter); the header's qemu_filter_cli is the default sections'. The "
           "sections run one after the other, "
           "in a seeded random order (cli_order), each with the cpufreq after it. Each cold run's "
           "qemu_peak_rss_kib is kept too.",
    "qemu-alone": "The base machine and devices with -S (no guest code runs) and -qmp stdio. "
                  "t_first_ms is the QMP greeting, which QEMU sends before it builds the board; "
                  "t_main_ms is the reply to qmp_capabilities, which comes from the main loop, "
                  "so after the board, RAM, kernel and devices: QEMU's own start. t_exit_ms "
                  "after 'quit'.",
}


def opt(cmd, flag, value):
    """cmd with the value after the first `flag` replaced."""
    cmd = list(cmd)
    cmd[cmd.index(flag) + 1] = value
    return cmd


def drop(cmd, *items):
    """cmd without the given flag/value pairs (by the flag and, if given, the value)."""
    cmd = list(cmd)
    for flag, value in items:
        for i in range(len(cmd) - 1):
            if cmd[i] == flag and (value is None or cmd[i + 1] == value):
                del cmd[i:i + 2]
                break
    return cmd


def probe_gic(cmd):
    """Which interrupt controller QEMU builds for this command, asked over QMP before any guest
    code runs: query-gic-capabilities, and the GIC devices in `info qtree`. Under KVM,
    kvm-arm-gic is KVM's in-kernel GIC (the host GIC's virtualization interface); arm_gic is
    QEMU's own, emulated in userspace."""
    c = opt(cmd, "-serial", "none") + ["-S", "-qmp", "stdio"]
    if c[0] == "docker":
        c.insert(c.index("run") + 1, "-i")
    qmp = "".join(json.dumps(m) + "\n" for m in (
        {"execute": "qmp_capabilities"}, {"execute": "query-gic-capabilities"},
        {"execute": "human-monitor-command", "arguments": {"command-line": "info qtree"}},
        {"execute": "quit"}))
    try:
        p = subprocess.run(c, input=qmp.encode(), capture_output=True, timeout=60)
    except subprocess.TimeoutExpired:
        return {"error": "QEMU did not answer in time"}
    res = {}
    for line in p.stdout.decode("utf-8", "replace").splitlines():
        try:
            ret = json.loads(line).get("return")
        except ValueError:
            continue
        if isinstance(ret, list):
            res["capabilities"] = ret
        elif isinstance(ret, str):
            res["devices"] = sorted(set(re.findall(r"dev: ([\w-]*gic[\w-]*)", ret)))
    if "devices" not in res:
        res["error"] = "no answer: %s" % p.stderr[-300:].decode("utf-8", "replace")
    return res


def append_bench(cmd):
    i = cmd.index("-append")
    return opt(cmd, "-append", cmd[i + 1].replace(" -- ", " -- -B 1 ", 1))


def variants(base_cmd, padded_cmd, initrd_cmd, ram):
    """name: (what, command). Each differs from base in one thing. (main adds `paused`, which
    doesn't: see METHOD.)"""
    m = base_cmd[base_cmd.index("-machine") + 1]
    high = m.replace(",highmem=off", "")  # the product has it off up to 3 GiB (ADR 0011)
    q = base_cmd.index("qemu-system-aarch64")
    v = {
        # QEMU started directly, with the host's THP: since ADR 0008, wasmbox's own default
        # is off, so on memory this is the product as launched with --thp host.
        "base": ("the product run, as wasmbox launches it with --thp host (-m %dM)" % ram,
                 base_cmd),
        "qemu-alone": ("the same machine and devices, no guest code (-S), to the qmp_capabilities reply",
                       drop(base_cmd, ("-serial", None), ("-monitor", None)) +
                       ["-S", "-qmp", "stdio"]),
        "ram-64M": ("guest RAM 64 MiB", opt(base_cmd, "-m", "64M")),
        "ram-1G": ("guest RAM 1 GiB", opt(base_cmd, "-m", "1024M")),
        "ram-4G": ("guest RAM 4 GiB (with the high window, as the product at that size)",
                   opt(opt(base_cmd, "-machine", high), "-m", "4096M")),
        "no-disks": ("no virtio-blk devices: hello.wasm in the initrd (M1's path; the module's "
                     "output goes to the console, and the initrd holds it)", initrd_cmd),
        "nographic": ("-nographic (M1's console) instead of -nodefaults -serial stdio",
                      [c for c in drop(base_cmd, ("-display", "none"), ("-monitor", "none"),
                                       ("-serial", "stdio")) if c != "-nodefaults"] +
                      ["-nographic"]),
        "highmem-on": ("the machine without highmem=off (the product before ADR 0011)",
                       opt(base_cmd, "-machine", high)),
        "acpi-off": ("-machine ...,acpi=off", opt(base_cmd, "-machine", m + ",acpi=off")),
        "no-user-config": ("-no-user-config", base_cmd[:q + 1] + ["-no-user-config"] +
                           base_cmd[q + 1:]),
        "image-16M": ("the same kernel Image padded with zeros to 16 MiB: QEMU reads and copies "
                      "the whole file; a larger kernel's own costs (bss, text) aren't in it",
                      padded_cmd),
    }
    return v


SLOT_IN = 1 << 20  # a paused slot's in.img: fixed when QEMU starts (ADR 0004, 0006)


class QmpError(Exception):
    pass


def qmp_ready(path, p, deadline):
    """Connect to a paused QEMU's QMP socket and negotiate. Returns the socket."""
    while True:
        if p.poll() is not None:
            raise QmpError("QEMU exited before its QMP socket was ready")
        if time.monotonic() > deadline:
            raise QmpError("QMP not ready in time")
        try:
            s = socket.socket(socket.AF_UNIX)
            s.connect(path)
            break
        except (FileNotFoundError, ConnectionRefusedError):  # not bound, or not listening yet
            s.close()
            time.sleep(0.001)
    qmp_until(s, b'{"QMP"', deadline)
    s.sendall(b'{"execute":"qmp_capabilities"}\n')
    qmp_until(s, b'"return"', deadline)
    return s


def qmp_until(s, mark, deadline):
    """Read until mark; an error reply, a closed socket or the deadline raise QmpError."""
    buf = b""
    while mark not in buf:
        if b'"error"' in buf:
            raise QmpError("QMP error: %s" % buf[-300:].decode("utf-8", "replace"))
        left = deadline - time.monotonic()
        if left <= 0:
            raise QmpError("QMP: no %r in time" % mark)
        s.settimeout(left)
        try:
            b = s.recv(4096)
        except socket.timeout:
            raise QmpError("QMP: no %r in time" % mark)
        if not b:
            raise QmpError("QMP closed before %r" % mark)
        buf += b
    return buf


def run_once(cmd, tmp, out_size, qmp=False, timeout=60, paused=None):
    """One run: times in ms from spawn, the guest's main_us, and whether it succeeded.
    paused: (QMP socket path on the host, a function writing the run's input, the run's tag):
    the times are then from the start of that write, t_ready_ms is spawn to QMP ready, and the
    console must show the run's tag (the guest took its parameters from the header)."""
    if out_size:
        wbio.make_output(os.path.join(tmp, "out.img"), out_size - wbio.STATUS_RESERVE)
    if paused:
        with open(os.path.join(tmp, "in.img"), "wb") as f:  # a fresh, zeroed slot disk
            f.truncate(SLOT_IN)
        if os.path.exists(paused[0]):
            os.unlink(paused[0])
    if cmd[0] == "docker":  # --allow-tcg checks only: no fixed name (the last one may still
        cmd = drop(cmd, ("--name", None))  # be going away), and QMP needs stdin through
        if qmp:
            cmd = cmd[:2] + ["-i"] + cmd[2:]
        cmd = cmd[:2] + ["--label", "wasmbox-bench"] + cmd[2:]
        while subprocess.run(["docker", "ps", "-q", "--filter", "label=wasmbox-bench"],
                             capture_output=True).stdout.strip():
            time.sleep(0.2)  # the last run's container still holds the disks
    t0 = time.monotonic()
    err = tempfile.TemporaryFile()
    p = subprocess.Popen(cmd, stdin=subprocess.PIPE if qmp else subprocess.DEVNULL,
                         stdout=subprocess.PIPE, stderr=err)
    t_ready = None
    if paused:
        try:
            q = qmp_ready(paused[0], p, t0 + timeout)
            t_ready = (time.monotonic() - t0) * 1000
            t0 = time.monotonic()  # the run starts: write its input, then cont
            paused[1]()
            q.sendall(b'{"execute":"cont"}\n')
            qmp_until(q, b'"return"', t0 + timeout)
            q.close()
        except BaseException as e:  # never leave a paused QEMU behind (the Pi runner)
            p.kill()
            p.wait()
            err.seek(0)
            m1.die("paused run failed: %s\nQEMU stderr: %s" % (
                e, err.read()[-1500:].decode("utf-8", "replace")))
    buf = bytearray()
    t = {"first": None, "main": None, "done": None}
    main_us = counter_us = None
    state = 0  # QMP: 1 greeting answered, 2 capabilities acknowledged and quit sent
    fd = p.stdout.fileno()
    while True:
        left = t0 + timeout - time.monotonic()
        if left <= 0:
            p.kill()
            p.wait()
            m1.die("run timed out: %s\n%s" % (m1.public(" ".join(cmd)),
                                               bytes(buf[-1500:]).decode("utf-8", "replace")))
        r, _, _ = select.select([fd], [], [], left)
        if not r:
            continue
        chunk = os.read(fd, 65536)
        now = (time.monotonic() - t0) * 1000
        if not chunk:
            break
        if t["first"] is None:
            t["first"] = now
        buf += chunk
        # Each chunk can be one byte: scan only the new bytes and the 512 before them.
        tail = bytes(buf[-(len(chunk) + 512):])
        try:
            if qmp and state == 0 and b'{"QMP"' in buf:
                p.stdin.write(b'{"execute":"qmp_capabilities"}\n')
                p.stdin.flush()
                state = 1
            elif qmp and state == 1 and b'"return"' in buf:
                t["main"] = now
                p.stdin.write(b'{"execute":"quit"}\n')
                p.stdin.flush()
                state = 2
        except BrokenPipeError:
            break
        if t["main"] is None and not qmp:
            m = re.search(rb"\]: main at (\d+) us, cntvct (\d+), cntfrq (\d+)\r?\n", tail)
            if m:
                t["main"], main_us = now, int(m.group(1))
                counter_us = int(m.group(2)) * 1000000 // max(int(m.group(3)), 1)
        if t["done"] is None and re.search(rb"exited with 0\r?\n", tail):
            t["done"] = now
    p.wait()
    t_exit = (time.monotonic() - t0) * 1000
    err.seek(0)
    qemu_err = err.read()
    err.close()
    if qemu_err:
        m1.die("QEMU wrote to stderr (it would shift the times): %s\n%s" % (
            m1.public(" ".join(cmd)), qemu_err[-1500:].decode("utf-8", "replace")))
    if qmp:
        ok = state == 2 and p.returncode == 0
    else:
        ok = p.returncode == 0 and t["main"] is not None and t["done"] is not None
        if ok and paused:
            ok = ("wamr[%s]:" % paused[2]).encode() in buf
        if ok and out_size:
            out = wbio.parse_output(os.path.join(tmp, "out.img"), out_size)
            ok = out.status == ("exit", 0) and bytes(out.stdout).startswith(b"hello")
    if not ok:
        m1.die("run failed: %s\n%s" % (m1.public(" ".join(cmd)),
                                       bytes(buf[-1500:]).decode("utf-8", "replace")))
    return {"t_first_ms": t["first"], "t_main_ms": t["main"], "t_done_ms": t["done"],
            "t_exit_ms": t_exit, "guest_main_us": main_us, "guest_counter_us": counter_us,
            "t_ready_ms": t_ready}


def bench_cgroup(tag):
    """A cgroup for the pool beside the job's, as the kvm job makes one (design/erika.md 6d):
    when this process runs in a delegated service cgroup's "runner" leaf. None elsewhere; on
    the runner, a failure stops the bench (results without the product's cgroups would pass
    for the real thing). tag: one cgroup per pool (#105 runs two, one after the other)."""
    try:
        with open("/proc/self/cgroup") as f:
            own = next(line[3:].strip() for line in f if line.startswith("0::"))
    except (OSError, StopIteration):
        return None
    svc = "/sys/fs/cgroup" + os.path.dirname(own)
    if os.path.basename(own) != "runner":
        return None
    try:
        with open(os.path.join(svc, "cgroup.subtree_control"), "w") as f:
            f.write("+cpu +memory +pids")
        d = os.path.join(svc, "wasmbox-bench-%d-%s" % (os.getpid(), tag))
        os.mkdir(d)  # the runner's job-cleanup.sh removes it
        return d
    except OSError as e:
        m1.die("the runner's cgroup isn't delegated (design/erika.md 6d): %s" % e)


def bytecode_current(src):
    """Whether this interpreter's cached bytecode of src is there and current: what Python
    checks before using it (its magic number, and src's mtime and size as the cache records)."""
    try:
        with open(importlib.util.cache_from_source(src), "rb") as f:
            head = f.read(16)
        st = os.stat(src)
    except OSError:
        return False
    word = lambda i: int.from_bytes(head[i:i + 4], "little")  # noqa: E731
    return len(head) == 16 and head[:4] == importlib.util.MAGIC_NUMBER and word(4) == 0 and \
        word(8) == int(st.st_mtime) & 0xFFFFFFFF and word(12) == st.st_size & 0xFFFFFFFF


def cli_bench(accel, runs, warmup, rng, tmp, thp="host", qfilter=None, fc=False):
    """The "cli" section: `wasmbox run` cold against pooled, end to end (METHOD["cli"]); thp:
    the pool's and the CLI's --thp; qfilter: their --qemu-filter, None for the default; fc:
    a third subject, the same cold run with Firecracker as the monitor (#241)."""
    tag = thp + ("-filter-" + qfilter if qfilter else "")
    asked = ["--qemu-filter", qfilter] if qfilter else []
    cli = os.path.join(ROOT, "unikernel", "host", "wasmbox")
    hello_ = os.path.join(os.environ.get("WASMBOX_WORK") or os.path.join(
        os.environ.get("XDG_CACHE_HOME") or os.path.expanduser("~/.cache"), "wasmbox",
        "unikernel"), "out", "hello.wasm")
    pdir = os.path.join(tmp, "pool-" + tag)
    sock = os.path.join(pdir, "pool.sock")
    cg = bench_cgroup("thp-" + tag)
    size = 2
    plog = os.path.join(tmp, "pool-%s.log" % tag)
    with open(plog, "wb") as log:
        pool = subprocess.Popen([sys.executable, cli, "pool", "--dir", pdir, "--size",
                                 str(size), "--accel", accel, "--cgroup", cg or "none",
                                 "--thp", thp] + asked,
                                stdout=subprocess.DEVNULL, stderr=log)

    def status():
        c = wasmbox.wbpool.PoolClient(sock)
        try:
            return c.status()
        finally:
            c.close()

    def slot_dirs():
        return [n for n in os.listdir(pdir) if n.startswith("slot-")]

    def full(settled=True, timeout=120):
        """--size paused slots; settled: and nothing else (none spawning, taken, running or
        still being killed: its directory goes last)."""
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            try:
                st = status()
                if st.get("paused", 0) >= size and (not settled or (
                        st.get("paused") == size and not st.get("spawned") and
                        not st.get("taken") and not st.get("running") and
                        len(slot_dirs()) == size)):
                    return st
            except OSError:
                pass
            if pool.poll() is not None:
                break
            time.sleep(0.001)
        with open(plog, "rb") as f:
            m1.die("the pool never settled: %s" % f.read()[-1500:].decode("utf-8", "replace"))

    def kib(path, key):
        with open(path) as f:
            for line in f:
                if line.startswith(key + ":"):
                    return int(line.split()[1])
        return None

    def paused_memory():
        """Per paused slot (call when settled: every slot directory is a paused slot)."""
        out = []
        for n in slot_dirs():
            m = {}
            for p in os.listdir("/proc"):
                if not p.isdigit():
                    continue
                try:
                    with open("/proc/%s/cmdline" % p, "rb") as f:
                        if os.path.join(pdir, n).encode() not in f.read():
                            continue
                    m["rss_kib"] = kib("/proc/%s/status" % p, "VmRSS")
                    m["rss_anon_kib"] = kib("/proc/%s/status" % p, "RssAnon")
                    m["pss_kib"] = kib("/proc/%s/smaps_rollup" % p, "Pss")
                except OSError:
                    pass
            if cg:
                try:
                    with open(os.path.join(cg, n, "memory.stat")) as f:
                        st = dict(line.split() for line in f)
                    m["cgroup_anon_kib"] = int(st["anon"]) >> 10
                    m["cgroup_file_kib"] = int(st["file"]) >> 10
                except (OSError, KeyError, ValueError):
                    pass
            out.append(m)
        return out

    def one(kind):
        pooled, monitor = kind == "pooled", "firecracker" if kind == "fc" else "qemu"
        j = os.path.join(tmp, "cli.json")
        if os.path.exists(j):
            os.remove(j)
        cmd = [sys.executable, cli, "run", "--json", j, "--accel", accel, "--thp", thp,
               "--monitor", monitor] + (asked if monitor == "qemu" else [])
        if pooled:
            cmd += ["--pool", sock]
        t0 = time.monotonic()
        # Its own session: on a timeout the CLI and its cold QEMU go together.
        p = subprocess.Popen(cmd + [hello_], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             start_new_session=True, env=cli_env)
        try:
            stdout, stderr = p.communicate(timeout=120)
        except subprocess.TimeoutExpired:
            os.killpg(p.pid, 9)
            p.communicate()
            m1.die("cli run timed out")
        t_cli = (time.monotonic() - t0) * 1000
        if not os.path.exists(j):
            m1.die("cli run wrote no JSON (exit %s): %s" % (p.returncode, stderr[-800:]))
        with open(j) as f:
            res = json.load(f)
        if not qfilter:  # the header's qemu_filter_cli: the default sections only
            m1.note_filter(res)
        if res.get("status") != "exit" or res.get("code") != 0 or res.get("thp") != thp or \
                stdout != b"hello from wasm\n" or res.get("monitor") != monitor:
            m1.die("cli run failed: %s %s" % (res, stderr[-500:]))
        if monitor != "qemu":  # no QEMU, no allowlist of QEMU's: its own filter instead
            return t0, t_cli, res
        filters.add(res.get("qemu_filter", "not reported"))
        if qfilter and res.get("qemu_filter") != qfilter:
            m1.die("cli run asked for --qemu-filter %s and reports %r" % (
                qfilter, res.get("qemu_filter")))
        return t0, t_cli, res

    # As a user's install runs: Python caches the CLI's bytecode at its first run (a warm-up
    # run here), whatever this bench's own environment says (METHOD["cli"]).
    cli_env = {k: v for k, v in os.environ.items() if k != "PYTHONDONTWRITEBYTECODE"}

    def steps(res, t0, t_cli):
        """The run's timeline, in ms from the bench's spawn (METHOD["cli"])."""
        tl = res.get("timeline")
        if not tl:
            m1.die("cli run's JSON has no timeline")
        at = (tl["start"] - t0) * 1000
        out = {"python_start": round(at, 2)}
        out.update({k: round(at + v, 2) for k, v in sorted(tl["ms"].items(), key=lambda kv: kv[1])})
        out["exit"] = round(t_cli, 2)
        return out

    samples = {"cold": [], "pooled": []}
    if fc:
        samples["fc"] = []
    refill, ages, mem, fallbacks = [], [], [], 0
    filters = set()  # what this section's runs reported: one value, or the comparison is off
    try:
        limits = full()["limits"]
        one("cold")  # unmeasured: the CLI's bytecode is written here (METHOD["cli"])
        cached = bytecode_current(wasmbox.__file__)
        for rnd in range(warmup + runs):
            order = sorted(samples)
            rng.shuffle(order)
            for n in order:
                full()
                if rnd >= warmup and n == "pooled":
                    mem += paused_memory()
                t_spawn, t_cli, res = one(n)
                if n == "pooled":
                    if res.get("path") != "pooled":
                        fallbacks += 1
                    elif rnd >= warmup:
                        ages.append(res["slot_age_ms"])
                if rnd >= warmup:
                    samples[n].append({"t_cli_ms": round(t_cli, 2),
                                       "seconds": res.get("seconds"), "path": res.get("path"),
                                       "guest_ram_mib": res.get("guest_ram_mib"),
                                       "slot_cgroup": res.get("slot_cgroup"),
                                       "qemu_peak_rss_kib": res.get("qemu_peak_rss_kib"),
                                       "steps_ms": steps(res, t_spawn, t_cli)})
            # Refill: every paused slot taken at once (and dropped: the pool kills them); the
            # time until the pool is full again is its replacements' spawn to paused.
            full()
            takers = [wasmbox.wbpool.PoolClient(sock) for _ in range(size)]
            t0 = time.monotonic()
            for c in takers:
                got, why = c.take({"memory": 1 << 16}, {"thp": thp})
                if got is None:
                    m1.die("refill: take failed: %s" % why)
                os.close(got[1])
                os.close(got[2])
            full(settled=False)  # the takers hold their slots: --size paused beside them
            if rnd >= warmup:
                refill.append((time.monotonic() - t0) * 1000)
            for c in takers:
                c.close()  # the pool kills those slots; the next full() waits for that
    finally:
        pool.send_signal(2)
        stuck = False
        try:
            pool.wait(60)
        except subprocess.TimeoutExpired:
            stuck = True
            pool.kill()
            pool.wait()
    if stuck:  # its slots' QEMUs might outlive it, beside the next section's (#105)
        m1.die("the pool didn't stop within 60 s of SIGINT")
    if fallbacks:
        m1.die("%d pooled runs went cold: the comparison would be wrong" % fallbacks)
    if len(filters) != 1:
        m1.die("one section's runs differ on QEMU's allowlist: %s" % sorted(filters))
    out = {"thp": thp, "qemu_filter": filters.pop(),
           "pool_size": size, "pool_cgroup": cg is not None, "pool_limits": limits,
           "pooled_fallbacks": fallbacks,
           "cli_bytecode_cached": cached}
    for n, xs in samples.items():
        out[n] = {"runs": xs, "t_cli_ms": m1.stats([x["t_cli_ms"] for x in xs]),
                  "seconds_ms": m1.stats([x["seconds"] * 1000 for x in xs]),
                  "steps_ms": {k: m1.stats([x["steps_ms"][k] for x in xs])
                               for k in xs[0]["steps_ms"]
                               if all(k in x["steps_ms"] for x in xs)}}
    out["refill_ms"] = m1.stats(refill)
    out["slot_age_ms"] = m1.stats(ages)
    out["paused_slot_memory"] = {
        k: m1.stats([m[k] for m in mem if m.get(k) is not None])
        for k in ("rss_anon_kib", "pss_kib", "rss_kib", "cgroup_anon_kib", "cgroup_file_kib")
        if any(m.get(k) is not None for m in mem)}
    pm = out["paused_slot_memory"]
    for n in ("cold", "fc"):  # the monitor's peak RSS (the CLI names the field for QEMU)
        if samples.get(n) and all(x["qemu_peak_rss_kib"] for x in samples[n]):
            out[n]["qemu_peak_rss_kib"] = m1.stats([x["qemu_peak_rss_kib"]
                                                    for x in samples[n]])
    if fc:
        print("bench: cli (THP %s) Firecracker cold %7.1f ms (CLI, median); run %.1f ms; peak "
              "RSS %s KiB" % (thp, out["fc"]["t_cli_ms"]["median"],
                              out["fc"]["seconds_ms"]["median"],
                              out["fc"].get("qemu_peak_rss_kib", {}).get("median")),
              file=sys.stderr)
    print("bench: cli (THP %s, allowlist %s) cold %7.1f ms  pooled %7.1f ms (CLI, medians); runs %.1f / %.1f ms; "
          "refill %.1f ms; paused slot: anon %s KiB, pss %s KiB%s" % (
              thp, out["qemu_filter"], out["cold"]["t_cli_ms"]["median"], out["pooled"]["t_cli_ms"]["median"],
              out["cold"]["seconds_ms"]["median"], out["pooled"]["seconds_ms"]["median"],
              out["refill_ms"]["median"], pm.get("rss_anon_kib", {}).get("median"),
              pm.get("pss_kib", {}).get("median"),
              ", cgroup anon %s KiB" % pm["cgroup_anon_kib"]["median"]
              if "cgroup_anon_kib" in pm else ""), file=sys.stderr)
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--runs", type=int, default=15)
    ap.add_argument("--warmup", type=int, default=2)
    ap.add_argument("--out")
    ap.add_argument("--allow-tcg", action="store_true")
    ap.add_argument("--seed", type=int)
    a = ap.parse_args()
    if a.runs < 2:
        ap.error("--runs must be at least 2")
    work = os.environ.get("WASMBOX_WORK") or os.path.join(
        os.environ.get("XDG_CACHE_HOME") or os.path.expanduser("~/.cache"), "wasmbox", "unikernel")
    out = os.path.join(work, "out")
    m1.scrub(work, "$WASMBOX_WORK")
    m1.scrub(ROOT, "$REPO")
    if os.environ.get("RUNNER_TEMP"):
        m1.scrub(os.environ["RUNNER_TEMP"], "$RUNNER_TEMP")
    m1.scrub(os.path.expanduser("~"), "~")
    kvm = os.access("/dev/kvm", os.R_OK | os.W_OK)
    if not kvm and not a.allow_tcg:
        m1.die("no usable /dev/kvm: numbers come from KVM hosts only (CLAUDE.md)")
    if kvm and not shutil.which("qemu-system-aarch64"):
        m1.die("needs the host's qemu-system-aarch64 (no Docker in the measurement)")
    accel = "kvm" if kvm else "tcg"
    product = os.path.join(out, "product", "wasmbox_qemu-arm64")
    hello = os.path.join(out, "hello.wasm")
    hello_cpio = os.path.join(out, "hello.cpio")
    for f in (product, hello, hello_cpio):
        if not os.path.isfile(f):
            m1.die("missing %s (unikernel/build.sh product)" % f)

    tmp = tempfile.mkdtemp(prefix="wasmbox-bench.")
    m1.scrub(tmp, "$TMP")
    try:
        wbio.build_input(os.path.join(tmp, "in.img"), hello, ["hello.wasm"])
        out_size = wbio.make_output(os.path.join(tmp, "out.img"), 1 << 20)
        rootfs = os.path.join(tmp, "rootfs.cpio")
        wbio.write_rootfs(rootfs)
        ram = wasmbox.guest_ram_mib(MEMORY, hello)
        tag = os.urandom(8).hex()

        def cmd_for(kernel, rootfs_=rootfs, d=tmp):
            c, container = wasmbox.qemu_command(accel, kernel, rootfs_, d, 60, tag, ram, MEMORY,
                                                max_output=1 << 20)
            if container and kvm:
                m1.die("the measurement can't run QEMU in a container")
            return append_bench(c)

        base = cmd_for(product)
        gic = probe_gic(base)
        print("bench: interrupt controller: %s" % json.dumps(gic), file=sys.stderr)
        if kvm and "kvm-arm-gic" not in gic.get("devices", []):
            print("bench: warning: KVM without its in-kernel GIC", file=sys.stderr)
        initrd = cmd_for(product, hello_cpio)
        initrd = drop(initrd, ("-drive", None), ("-device", None), ("-drive", None),
                      ("-device", None))
        i = initrd.index("-append")
        initrd[i + 1] = re.sub(r" -- .*", " -- -t %s -B 1 -m %d -o %d /hello.wasm" % (
            tag, MEMORY, 1 << 20), initrd[i + 1])
        padded = os.path.join(tmp, "img16m", "wasmbox_qemu-arm64")
        os.makedirs(os.path.dirname(padded))
        shutil.copyfile(product, padded)
        with open(padded, "r+b") as f:
            f.truncate(16 << 20)
        vs = variants(base, cmd_for(padded), initrd, ram)
        # ADR 0006's pooled run: its own slot directory and disks, QMP on a socket there.
        slot = os.path.join(tmp, "slot")
        os.mkdir(slot, 0o700)
        slot_out = wbio.make_output(os.path.join(slot, "out.img"), 1 << 20)
        sock = os.path.join(slot, "qmp.sock")
        pcmd = cmd_for(product, d=slot)
        pcmd += ["-S", "-qmp", "unix:%s,server=on,wait=off" % (
            "/d/qmp.sock" if pcmd[0] == "docker" else sock)]
        run_tag = os.urandom(8).hex()

        def write_slot():
            wbio.build_input(os.path.join(slot, "in.img"), hello, ["hello.wasm"],
                             params=wbio.pack_params(run_tag, MEMORY, 1 << 20), size=SLOT_IN)

        vs["paused"] = ("ADR 0006: a paused, pre-built QEMU; the run writes its input, then cont",
                        pcmd)
        samples = {n: [] for n in vs}
        freq_before = m1.cpufreq()
        seed = a.seed if a.seed is not None else random.SystemRandom().randrange(1 << 32)
        rng = random.Random(seed)
        disk_before = None
        for rnd in range(a.warmup + a.runs):
            if rnd == a.warmup:
                disk_before = m1.diskstats()  # the measured rounds only
            order = list(vs)
            rng.shuffle(order)  # no variant always follows the same one
            for n in order:
                cmd = vs[n][1]
                if n == "paused":
                    r = run_once(cmd, slot, slot_out, paused=(sock, write_slot, run_tag))
                else:
                    r = run_once(cmd, tmp, 0 if n in ("no-disks", "qemu-alone") else out_size,
                                 qmp=n == "qemu-alone")
                if rnd >= a.warmup:
                    samples[n].append(r)
        freq_after = m1.cpufreq()
        disk_runs = m1.disk_delta(disk_before or {}, m1.diskstats())

        results = {}
        for n, (what, cmd) in vs.items():
            res = {"what": what, "command": cmd, "runs": samples[n]}
            for k in ("t_first_ms", "t_main_ms", "t_done_ms", "t_exit_ms", "guest_main_us",
                      "guest_counter_us", "t_ready_ms"):
                xs = [s[k] for s in samples[n] if s[k] is not None]
                if xs:
                    res[k] = m1.stats(xs)
            results[n] = res
            print("bench: %-15s first %7.1f  main %7s  done %7s  exit %7.1f ms%s" % (
                n, res["t_first_ms"]["median"],
                "%.1f" % res["t_main_ms"]["median"] if "t_main_ms" in res else "-",
                "%.1f" % res["t_done_ms"]["median"] if "t_done_ms" in res else "-",
                res["t_exit_ms"]["median"],
                "  (from cont; ready %.1f ms after spawn)" % res["t_ready_ms"]["median"]
                if "t_ready_ms" in res else ""), file=sys.stderr)
        sizes = {"product": os.path.getsize(product),
                 "image-16M": os.path.getsize(padded)}
        # Where wasmbox runs QEMU under its allowlist by default (ADR 0010), a third section
        # without it: what the list costs a run, measured beside the default.
        legs = {"host": ("host", None), "off": ("off", None)}
        if wasmbox.qemu_filter(None, accel, None):
            legs["filter-off"] = ("host", "off")
        cli_order = sorted(legs)
        rng.shuffle(cli_order)  # none always last (a warmer cache, cpufreq drift)
        clis = {}
        fc_why = m1.fc_ready(wasmbox, accel)
        print("bench: Firecracker beside QEMU in the cli sections: %s" % (fc_why or "yes"),
              file=sys.stderr)
        for leg in cli_order:
            thp, qfilter = legs[leg]
            clis[leg] = cli_bench(accel, a.runs, a.warmup, rng, tmp, thp, qfilter,
                                  fc=not fc_why and not qfilter)
            clis[leg]["cpufreq_after"] = m1.cpufreq()
        cli_result, cli_thp_off = clis["host"], clis["off"]
        cli_filter_off = clis.get("filter-off")
        if cli_filter_off and cli_result["qemu_filter"] != "on":
            m1.die("the default section ran without QEMU's allowlist where it applies")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    commit = m1.sh(["git", "-C", ROOT, "rev-parse", "HEAD"]) or os.environ.get("GITHUB_SHA")
    now = datetime.datetime.now(datetime.timezone.utc)
    result = m1.public({
        "benchmark": "m2-coldstart",
        "date": now.isoformat(timespec="seconds"),
        "commit": commit,
        "kvm": kvm,
        "machine": m1.machine(),
        "kernel": platform.release(),
        # wasmbox run's QEMUs: under the allowlist (ADR 0010) or not; a bench's own aren't
        "qemu_filter_cli": m1.cli_filter(),
        "toolchain": {
            "qemu": ((m1.sh(["qemu-system-aarch64", "--version"]) or "") + "\n").splitlines()[0],
            "unikernel": m1.read(os.path.join(out, "versions.txt")),
            "python": platform.python_version(),
        },
        "cpufreq": {"before": freq_before, "after": freq_after},
        # Did a disk (the Pi's SD card) take part in the measured rounds? {} is none at all.
        "disk_io": {"variants": disk_runs},
        "filesystems": {"tmp": m1.fs_of(tempfile.gettempdir()), "work": m1.fs_of(work)},
        "gic": gic,
        "module": {"path": "hello.wasm", "size_bytes": os.path.getsize(hello),
                   "sha256": m1.sha256(hello)},
        "image_bytes": sizes,
        "guest_ram_mib": ram,
        "seed": seed,
        "method": METHOD,
        "variants": results,
        "cli": cli_result,
        "cli_thp_off": cli_thp_off,
        # None where the list doesn't apply (emulation, another architecture)
        "cli_filter_off": cli_filter_off,
        "cli_order": cli_order,
        # The "fc" subject of cli and cli_thp_off: there, or why not (ADR 0013, #241)
        "cli_firecracker": fc_why or "measured",
    })
    path = a.out or os.path.join(
        ROOT, "bench", "results",
        f"m2-coldstart-{now:%Y%m%dT%H%M%SZ}-{(commit or 'nocommit')[:12]}.json")
    with open(path, "w") as f:
        json.dump(result, f, indent=1)
        f.write("\n")
    print("bench: wrote %s" % m1.public(path), file=sys.stderr)


if __name__ == "__main__":
    main()
