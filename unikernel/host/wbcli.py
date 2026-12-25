"""wasmbox run: run one WASI module in a fresh WasmBox guest (ADR 0004, #38).

Usage: wasmbox run [options] MODULE.wasm [ARG...]

  --env NAME=value     add to the module's environment (repeatable; empty by default)
  --stdin FILE         the module's stdin ('-' = this process's stdin; default: empty)
  --dir HOST:GUEST[:ro|:rw]
                       grant the directory HOST to the module at the absolute path GUEST,
                       read-only unless :rw (ADR 0007). Repeatable, up to 8, paths not
                       nested. A copy: the guest gets its files and directories in RAM, never
                       the host directory. A symlink or other special file in it is refused.
                       No grant: the module has no files beyond stdin, stdout and stderr.
                       :rw: if the module exits (any code), HOST is replaced by what the
                       module left there, checked as hostile first; files and directories
                       only, modes 0644/0755/0755, times not kept. After a trap, a limit or
                       a crash, HOST is left as it was. The JSON's grants say what happened.
  --dir-max SIZE       the most the grants may take together (default 64M, at most 1G), and
                       at most 16384 files and directories. Hard-linked files are refused.
  --dir-out-max SIZE   the most the :rw grants may bring back together (default --dir-max,
                       at most 1G); a grant over what is left isn't written back.
  --timeout SECONDS    wall-clock limit for the whole run, boot included (default 60; tcg 300)
  --memory SIZE        the module's linear memory limit, e.g. 64M (default), 64K..4G in 64 KiB
                       steps. A module whose initial memory is larger is refused; memory.grow
                       past it returns -1. Guest RAM is sized from it and the module, and is
                       the hard bound on everything else (tables, code, WASI buffers): those
                       fail cleanly when it runs out, and can make memory.grow fail early.
                       A run that needs more RAM than this machine has is a host-error.
  --fuel N             instruction limit, 1..2^31-1 fast-interpreter dispatches; running out
                       is status fuel. Deterministic, but not a CPU bound: host calls and bulk
                       memory operations take time without fuel. Pair it with --cpu-ms. A
                       module that runs code at instantiation (start section, _initialize,
                       __post_instantiate) is refused. Runs on the fuel kernel (the product
                       plus WAMR's metering, about 8% slower: ADR 0005).
  --aot                compile the module to native code and run that (ADR 0009 decision 1),
                       on the aot kernel: wamrc in its own jail (wbaot), the result cached per
                       user ($XDG_CACHE_HOME/wasmbox/aot, or $WASMBOX_AOT_CACHE; at most
                       $WASMBOX_AOT_CACHE_MAX bytes, default 1G, least recently used out
                       first). A compile that fails or times out fails the run (host-error),
                       never falls back to the interpreter. Not with --fuel or --interp. With
                       --pool, only a pool started with --aot serves it (ADR 0009 decision 2);
                       any other runs it cold. The JSON's mode says which ran: interp, aot or
                       aot-blessed (below).
  --interp             the interpreter: the default, except for a blessed runtime
                       Blessed runtimes (unikernel/blessed.json: QuickJS, CPython; ADR 0009
                       decision 11): a wasm that is one of them byte for byte runs its pinned
                       .aot (out/blessed/, unikernel/build-blessed.sh) on the aot kernel, cold
                       (never pooled), mode aot-blessed; with --aot too, compiling nothing.
                       The .aot is read and hashed before every boot: any other bytes, a
                       symlink or not a regular file refuse the run. Not built: interpreted,
                       the JSON's blessed_note says why. --interp, --fuel or --kernel: as asked.
  --cpu-ms N           QEMU's CPU time limit (all threads, boot included); status cpu-limit.
                       With the host's QEMU on Linux, polled every 20 ms; on macOS and in the
                       build-image container, whole seconds (the kernel's RLIMIT_CPU).
  --max-output BYTES   cap on the guest's output log: stdout + stderr, plus 8 bytes of framing
                       per write (default 1 MiB). A write past it keeps what fits and stops
                       the module: status output-limit (124), truncated output returned.
  --json FILE          write the result as JSON ('-' = stderr)
  --console FILE       save the guest's console log
  --accel kvm|tcg      default: kvm if /dev/kvm is usable, else tcg ($WASMBOX_ACCEL overrides)
  --monitor M          auto (default), firecracker, or qemu ($WASMBOX_MONITOR; ADR 0013).
                       auto: Firecracker where it can run, else QEMU. Firecracker: arm64
                       Linux with KVM, built by unikernel/build.sh fc (fcfuel for --fuel,
                       fcaot for compiled runs), cold runs only. The result's "monitor" says
                       which ran, and "monitor_fallback" why auto took QEMU.
  --kernel FILE        default: $WASMBOX_WORK/out/product/wasmbox_qemu-arm64
  --rootfs FILE        default: a generated initrd holding only /dev and /tmp
  --pool SOCKET        run in a paused QEMU from `wasmbox pool` (ADR 0006): the result comes
                       without QEMU's start. --timeout and --cpu-ms then count from the moment
                       the guest is released, and the JSON's path is "pooled". With no pool,
                       no paused slot, --fuel, --kernel or --rootfs, or a run that needs more
                       than a slot offers, the run goes cold (path "cold", pool_fallback why).
                       The pool is QEMU's: under --monitor auto, where Firecracker can run,
                       the run goes cold under Firecracker instead, which is faster (ADR
                       0015; the result's pool_skipped says so). --monitor qemu uses the pool.

wasmbox pool --dir DIR [--size N] [--memory SIZE] [--max-output BYTES] [--dir-out-max SIZE]
             [--guest-ram MIB] [--input-size SIZE] [--accel kvm|tcg] [--aot] [--kernel FILE]
  Keeps N (default 2) paused QEMUs of one class, the product kernel (with --aot, the aot
  kernel: it then serves only `wasmbox run --aot`, as a run's kernel must match), for
  `wasmbox run --pool DIR/pool.sock`: each slot offers at most those limits, and is used
  once. DIR is the pool's own (0700; an earlier pool's slots there are deleted). Serves
  clients of its own uid only.
  Host QEMU on Linux only; runs until SIGTERM, SIGINT or SIGHUP, which take its QEMUs down.
  Each slot's QEMU runs in its own cgroup (memory.max: guest RAM + --memory-overhead, no swap,
  killed whole on OOM; pids.max; a CPU weight below the pool's). The pool needs a cgroup v2
  delegated to its user with the cpu, memory and pids controllers, by default its own:
  `systemd-run --user --scope -p Delegate=yes wasmbox pool ...` gives one. --cgroup none runs
  without, for a host that can't delegate.

The module's stdout and stderr go to this process's stdout and stderr, as written by the module
(up to the cap). Exit status:
  the module's exit code (0..255; larger codes give 255) when it exited (but 126 if a :rw
  grant couldn't be written back);
  124 a limit stopped it (timeout, cpu-limit, fuel, output-limit);
  125 trap, or the guest stopped without a status (crash);
  126 WasmBox refused the module or the run failed on the host.
The JSON result tells these apart exactly: status is one of exit, trap, refused, crash,
timeout, cpu-limit, fuel, output-limit, host-error. Codes 124-126 from the module itself are
only distinguishable there.

QEMU: qemu-system-aarch64 on the host if present, else the pinned build image (tcg only).
Python standard library only. This is the CLI's code; `wasmbox` (beside it) runs it, so that
its bytecode is cached like any module's (#83).
"""
import argparse
import json
import os
import re
import resource
import select
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.realpath(__file__))
sys.path.insert(0, HERE)
import wbaot  # noqa: E402
import wbblessed  # noqa: E402
import wbcache  # noqa: E402
import wbio  # noqa: E402
import wbpool  # noqa: E402
from wbpool import cpu_ms, reap, stop  # noqa: E402,F401

UNIKERNEL = os.path.dirname(HERE)
# The timeline's origin, CLOCK_MONOTONIC on Linux (one clock for every process): main() gets
# the launcher's, taken before any import.
T_START = time.monotonic()
TIMELINE = {}  # step -> ms since T_START, in the JSON's "timeline" (#83)


def mark(step, at=None):
    """Note when a step of the run ended (at: a time.monotonic() from elsewhere: the pool)."""
    TIMELINE[step] = round(((time.monotonic() if at is None else at) - T_START) * 1000, 2)

EXIT_TIMEOUT, EXIT_CRASH, EXIT_HOST = 124, 125, 126
CONSOLE_KEEP = 64 * 1024  # bytes of guest console kept in memory (the tail)
CONSOLE_FILE_MAX = 16 << 20  # at most this much of it goes to --console
MAX_OUTPUT = 1 << 31  # --max-output limit (the guest's records are capped at 2^30 each)
MAX_MEMORY = 4 << 30  # the wasm32 address space
# Guest RAM = BASE + PER_LIMIT x --memory + PER_MODULE x module size + PER_CODE x code
# section size (#39). Measured under TCG (RAM sizes, not timings): the smallest RAM at which
# tests/mem_limit.c still reaches its limit is about 2 x limit + 23 MiB (limits 1..256 MiB; a
# grow reallocates, so old and new memory coexist), plus about 1 x the module's size (8 and
# 33 MiB data segments); fast-interp code takes about 16 bytes per byte of a dense code section
# (4 MiB: 69 MiB, 16 MiB: 261 MiB). Below that, loading or memory.grow fails cleanly: the guest
# never crashed. Tables, locals and WASI buffers are bounded only by guest RAM, not --memory.
GUEST_RAM_BASE = 32 << 20
GUEST_RAM_PER_LIMIT = 2
GUEST_RAM_PER_MODULE = 1.5
GUEST_RAM_PER_CODE = 17
# Grants (ADR 0007): the tree region is read into one buffer, and each file is copied into its
# own ramfs buffer while the region is still there; the kernel's buddy allocator rounds each up
# to a power of two (wbio.buddy). Each file or directory also costs a ramfs node, a vnode, a
# dentry and copies of its name and path, each at least a page: 16 KiB an entry, measured with
# 1-byte files under TCG (#42: 2048 files +32 MiB, 8192 +127 MiB; one 8 MiB file +28 MiB).
# wbio.MAX_GRANT_ENTRIES caps the count.
GUEST_RAM_PER_ENTRY = 10 << 10  # plus the file's data, which wbio counts with buddy()
GUEST_RAM_PER_NAME = 2
GUEST_RAM_PER_OUT = 3  # x --dir-out-max, when there is a :rw grant
MAX_DIR = 1 << 30
GRANTS_MAX = 8  # as the guest's (uk_grants.h)


def work_dir():
    w = os.environ.get("WASMBOX_WORK")
    if w:
        return w
    cache = os.environ.get("XDG_CACHE_HOME") or os.path.join(os.path.expanduser("~"), ".cache")
    return os.path.join(cache, "wasmbox", "unikernel")


def kvm_usable():
    return os.access("/dev/kvm", os.R_OK | os.W_OK)


def build_image():
    git = subprocess.run(["git", "-C", UNIKERNEL, "hash-object", "Dockerfile"],
                         capture_output=True, text=True, check=True)
    img = "wasmbox-unikernel:" + git.stdout.strip()[:12]
    if subprocess.run(["docker", "image", "inspect", img], capture_output=True).returncode:
        subprocess.run(["docker", "build", "-q", "-t", img, UNIKERNEL], check=True,
                       stdout=subprocess.DEVNULL)
    return img


def parse_size(text):
    """Bytes from '64M', '64MiB', '1G', '512K', '65536' (binary units)."""
    m = re.fullmatch(r"([0-9]{1,12})(?:([KMG])(?:i?B)?)?", text.strip(), re.IGNORECASE)
    if not m:
        raise ValueError("bad size %r" % text)
    return int(m.group(1)) << {None: 0, "K": 10, "M": 20, "G": 30}[
        m.group(2) and m.group(2).upper()]


def code_size(path):
    """Bytes of the module's code section, or of the whole file if it doesn't parse (the
    guest refuses such a module anyway). Only an estimate for guest RAM."""
    with open(path, "rb") as f:
        data = f.read()
    pos = 8
    if data[:8] != b"\0asm\1\0\0\0":
        return len(data)
    while pos < len(data):
        sid, pos = data[pos], pos + 1
        size = shift = 0
        while True:
            if pos >= len(data) or shift > 28:
                return len(data)
            b, pos = data[pos], pos + 1
            size |= (b & 0x7F) << shift
            shift += 7
            if not b & 0x80:
                break
        if sid == 10:
            return min(size, len(data))
        pos += size
    return 0


def parse_dir(text):
    """--dir HOST:GUEST[:ro|:rw] -> (host, guest, rw). The guest path starts with '/' and holds no
    ':', so the last ':' before it splits the two."""
    mode = "ro"
    for m in ("ro", "rw"):
        if text.endswith(":" + m):
            text, mode = text[:-len(m) - 1], m
    host, sep, guest = text.rpartition(":")
    if not sep or not host:
        raise wbio.GrantError("%r is not HOST:GUEST[:ro|:rw]" % text)
    # "link/" or "link/." would hide a symlink from islink and O_NOFOLLOW.
    host = os.path.normpath(host)
    if not os.path.isdir(host) or os.path.islink(host):
        raise wbio.GrantError("%s: not a directory" % host)
    if mode == "rw":
        why = wbio.swap_ok(host)
        if why:
            raise wbio.GrantError("%s: can't be read-write: %s" % (host, why))
    return host, guest, mode == "rw"


def _chain(path):
    """(st_dev, st_ino) of path and each directory above it."""
    out, path = [], os.path.realpath(path)
    while True:
        st = os.stat(path)
        out.append((st.st_dev, st.st_ino))
        up = os.path.dirname(path)
        if up == path:
            return out
        path = up


def overlap(grants):
    """Refuse a :rw grant whose host directory is, holds or lies in another grant's: one
    write-back would undo the other's. By device and inode, so case-insensitive aliases count."""
    chains = [_chain(h) for h, _, _ in grants]
    for i, (h, _, rw) in enumerate(grants):
        for j, (h2, _, rw2) in enumerate(grants):
            if i < j and (rw or rw2) and (chains[i][0] in chains[j] or chains[j][0] in chains[i]):
                raise wbio.GrantError("%s and %s overlap, and one is read-write" % (h, h2))


def state_dirs(opts):
    """WasmBox's own state, as (what, path, kind): what a module must never write through a :rw
    grant (threat model G3, ADR 0009 decision 4, #134). Whoever writes these chooses what later
    runs boot or run. kind "tree": no grant may be, hold or lie in it; "file": the directory of
    a file in use (the kernel, the initrd), so only grants that are or hold it reach the file.
    Paths given through symlinks count twice, as given and resolved."""
    cache = wbcache.cache_home()
    out = [("WasmBox's code", UNIKERNEL, "tree"), ("the work directory", work_dir(), "tree"),
           ("the default work directory", os.path.join(cache, "wasmbox", "unikernel"), "tree")]
    if sys.pycache_prefix:
        out.append(("the CLI's bytecode cache", sys.pycache_prefix, "tree"))
    # The AOT cache: native code later runs boot (ADR 0009 decision 7).
    out.append(("the AOT cache", wbcache.default_dir(), "tree"))
    for what, f in (("the kernel's directory", opts.kernel),
                    ("the initrd's directory", opts.rootfs)):
        if f:
            out += [(what, os.path.dirname(os.path.abspath(f)), "file"),
                    (what, os.path.dirname(os.path.realpath(f)), "file")]
    # A pool named but left unused (auto, ADR 0015) is still other runs' state.
    pool = opts.pool or getattr(opts, "pool_skipped", None)
    if pool:
        out += [("the pool's directory", os.path.dirname(os.path.abspath(pool)), "pool"),
                ("the pool's directory", os.path.dirname(os.path.realpath(pool)), "pool")]
    return out


def refuse_state(grants, state):
    """Refuse a :rw grant that reaches WasmBox's state (state_dirs), and any grant over a pool's
    directory (it holds other runs' disks). By device and inode of the real paths, as overlap()
    does, so symlinks and case-insensitive aliases count. A state path that doesn't exist yet
    counts as its nearest existing directory: a grant holding that could create it."""
    chains = []
    for what, path, kind in state:
        p, exists = os.path.realpath(path), True
        while not os.path.isdir(p):
            p, exists = os.path.dirname(p), False
        chains.append((what, path, kind, _chain(p), exists))
    for host, _, rw in grants:
        g = _chain(host)
        for what, path, kind, c, exists in chains:
            if not rw and kind != "pool":
                continue
            inside = exists and kind != "file" and c[0] in g
            if g[0] in c or inside:
                raise wbio.GrantError("%s overlaps %s (%s), refused: %s" % (
                    host, what, path, "it holds other runs' disks" if not rw else
                    "a module could rewrite what later runs boot or run"))


def tree_room(opts):
    """Output-disk bytes for the copy-out of :rw grants (io-format.md): the budget, a record
    header per guest chunk and per grant's last one, and a skip record per grant."""
    return tree_room_n(opts.tree_cap, len(opts.rw)) if opts.rw else 0


def tree_room_n(tree_cap, n):
    """tree_room for n :rw grants and a budget of tree_cap bytes."""
    return (tree_cap + wbio.OUT_RECORD.size * (tree_cap // wbio.COPY_OUT_CHUNK + 2 * n)
            + (wbio.OUT_RECORD.size + wbio.COPY_SKIP.size) * n)


def copy_back(opts, out, disk):
    """Write each :rw grant back, if the module exited: what goes in the JSON's grants."""
    done = []
    for i in opts.rw:
        host, guest = opts.grants[i][:2]
        g = {"guest": guest, "written_back": False, "error": None}
        t = out.trees.get(i)
        if not out.status or out.status[0] != "exit":
            g["error"] = "the module didn't exit: left as it was"
        elif t is None:
            g["error"] = "no copy-out from the guest"
        elif t["skip"]:
            reason, err, size = t["skip"]
            g["error"] = ("%d bytes, over --dir-out-max" % size if reason == 1 else
                          "the guest couldn't read it back (errno %d)" % err)
        else:
            try:
                g["entries"], g["bytes"] = wbio.copy_back(disk, t["spans"], host,
                                                          opts.dir_out_max)
                g["written_back"] = True
            except wbio.GrantError as e:
                g["error"] = "refused, left as it was: %s" % e
            except OSError as e:
                g["error"] = "left as it was: %s" % e
        if g["error"]:
            sys.stderr.write("wasmbox: --dir %s: not written back: %s\n" % (guest, g["error"]))
        done.append(g)
    return done


def guest_ram_mib(memory, module, tree=0, stats=None, out_max=0):
    """Guest RAM for a linear-memory limit, a module, and a tree region of `tree` bytes whose
    contents wbio counted in `stats`: see GUEST_RAM_* (measured, #39)."""
    stats = stats or {}
    need = (GUEST_RAM_BASE + GUEST_RAM_PER_LIMIT * memory
            + GUEST_RAM_PER_MODULE * os.path.getsize(module) + GUEST_RAM_PER_CODE * code_size(module)
            + grants_ram(tree, stats)
            # A :rw grant grows in ramfs: a file's buffer is reallocated as it grows.
            + GUEST_RAM_PER_OUT * out_max)
    return -(-int(need) // (1 << 20))


def grants_ram(tree, stats):
    """Heap for the grants: every block the guest allocates for them (the tree buffer, ukcpio's
    region per grant, each file's buffer: wbio.buddy), plus the per-entry costs, plus the largest
    block once more. The heap starts at an aligned base, so its first block of 2^k bytes lies at
    offset 2^k: below that the space only holds smaller blocks (measured: one 130 MiB file needs
    two 256 MiB blocks, refused without the extra one)."""
    if not tree:
        return 0
    blocks = wbio.buddy(tree) + stats.get("regions", 0) + stats.get("data", 0)
    return (blocks + max(wbio.buddy(tree), stats.get("largest", 0))
            + GUEST_RAM_PER_ENTRY * stats.get("entries", 0)
            + GUEST_RAM_PER_NAME * stats.get("names", 0))


def host_ram_mib():
    """This machine's RAM in MiB, or None if unknown."""
    try:
        if sys.platform == "darwin":
            out = subprocess.run(["sysctl", "-n", "hw.memsize"], capture_output=True, text=True)
            return int(out.stdout) >> 20
        with open("/proc/meminfo") as f:
            for line in f:
                if line.startswith("MemTotal:"):
                    return int(line.split()[1]) >> 10
    except (OSError, ValueError):
        pass
    return None


# QEMU's seccomp filter, on every run where QEMU runs on Linux, cold or pooled (ADR 0006's
# threat model; the threat model's G1, #126). On Linux a QEMU without seccomp fails the run
# rather than run unfiltered; macOS has no seccomp (Homebrew's QEMU rejects -sandbox), and its
# Docker fallback's QEMU is Linux's. an escaped guest's QEMU can't spawn, raise its privileges or change
# scheduling and CPU affinity, and obsolete syscalls are refused. (It can still raise its own
# soft RLIMIT_CPU up to the hard one: the CLI and the pool poll its CPU time too.)
SANDBOX = ["-sandbox", "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny"]


HIGHMEM_OFF_MAX_MIB = 3072  # virt's RAM below 4 GiB starts at 1 GiB


FSTAB = 'vfs.fstab=[ "none:/:ramfs" "initrd0:/:extract" "none:/dev:devfs" ]'


def guest_args(tag, memory, max_output, fuel=None, tree_cap=0, kernel_args=""):
    """The guest's command line: Unikraft's part, then the application's after "--".
    kernel_args: what a monitor needs in Unikraft's part (Firecracker's console)."""
    return "wasmbox %s%s -- -t %s -m %d -o %d%s%s" % (
        FSTAB, " " + kernel_args if kernel_args else "", tag, memory, max_output,
        " -f %d" % fuel if fuel else "", " -T %d" % tree_cap if tree_cap else "")


# --- Firecracker (ADR 0013) --------------------------------------------------------------
MONITORS = ("auto", "qemu", "firecracker")
# Firecracker v1.19, arch/aarch64/layout.rs, SERIAL_MEM_START: its device tree names no
# stdout-path, so Unikraft's early console is told where the serial port is.
FC_SERIAL = 0x40002000
# console=: on arm64 Firecracker makes a serial device only if the command line asks for one.
FC_KERNEL_ARGS = "console=ttyS0 ns16550.base=%#x" % FC_SERIAL
# Firecracker catches these signals and exits with a code of its own (src/vmm/src/lib.rs,
# FcExitCode): its seccomp filter's trap, and the CPU limit's SIGXCPU.
# Firecracker's whole environment. TZ: its libc reads the time zone at its first log line,
# which may come after its filter, and the filter has no openat; with this it opens nothing
# (and the jail holds no /etc/localtime). Nothing of the user's environment reaches it.
FC_ENV = {"TZ": "UTC0"}
FC_SYS_CPU = "/sys/devices/system/cpu"  # read while it builds the guest's device tree
FC_BAD_SYSCALL = 148
FC_SIGXFSZ = 151
FC_SIGXCPU = 154


def fc_binary():
    """The pinned Firecracker, as unikernel/build.sh fc put it. This file and no other: never
    one from PATH (ADR 0013, decision 8)."""
    return os.path.join(work_dir(), "out", "firecracker", "firecracker")


def fc_filter():
    """WasmBox's seccomp filter for Firecracker, compiled by the build (fc-seccomp.py): its
    default's rules minus the features these runs don't start (sockets, io_uring, memfd)."""
    return os.path.join(work_dir(), "out", "firecracker", "seccomp.bpf")


def fc_variant(opts):
    """The build variant a Firecracker run boots: the product's, the fuel kernel's or the
    aot kernel's code, built for Firecracker (unikernel/build.sh)."""
    return "fcfuel" if opts.fuel is not None else "fcaot" if opts.aot else "fc"


def fc_kernel(opts=None):
    """The kernel a Firecracker run boots; with no run named, the product's."""
    return os.path.join(work_dir(), "out", fc_variant(opts) if opts else "fc",
                        "wasmbox_fc-arm64")


# In the result of an auto run that named a pool and ran under Firecracker (ADR 0015).
POOL_SKIPPED = ("a cold Firecracker run starts faster than a pooled QEMU (ADR 0015): the pool "
                "wasn't used; --monitor qemu uses it")


def fc_missing(opts, pool_ok=False):
    """Why this run can't go under Firecracker: a sentence, or None if it can. The host first,
    then what Firecracker runs don't do. pool_ok: a --pool doesn't count (auto, ADR 0015)."""
    if not sys.platform.startswith("linux") or os.uname().machine != "aarch64":
        return "Firecracker needs an arm64 Linux host"
    if opts.accel == "tcg":
        return "Firecracker has no emulation (--accel tcg)"
    if not kvm_usable():
        return "Firecracker needs KVM (/dev/kvm isn't usable)"
    if getattr(opts, "qemu_filter", None) == "on":
        return "--qemu-filter on is QEMU's: Firecracker runs under its own filters"
    if opts.kernel:
        return "--kernel: not under Firecracker yet"
    if opts.pool and not pool_ok:
        return "--pool: a QEMU pool; Firecracker runs cold (ADR 0015)"
    v = fc_variant(opts)
    for f, what, built in ((fc_binary(), "the Firecracker binary", "fc"),
                           (fc_kernel(opts), "the %s kernel" % v, v),
                           (fc_filter(), "Firecracker's filter", "fc")):
        # As the build wrote it: a link would name a file outside WasmBox's state (G3).
        if os.path.islink(f) or not os.path.isfile(f):
            return "%s isn't built (unikernel/build.sh %s): %s" % (what, built, f)
    return None


def pick_monitor(opts):
    """(monitor, why not Firecracker or None). qemu: as asked. firecracker: it or an error.
    auto: Firecracker where it can run, else QEMU with the reason. Under auto a cold
    Firecracker run is preferred to a QEMU pool (ADR 0015): the pool named is then not used
    (opts.pool_skipped), and --monitor qemu is how to use it."""
    opts.pool_skipped = None
    if opts.monitor == "qemu":
        return "qemu", None
    auto = opts.monitor == "auto"
    why = fc_missing(opts, pool_ok=auto)
    if why is None:
        if auto and opts.pool:
            opts.pool_skipped, opts.pool = opts.pool, None
        return "firecracker", None
    if opts.monitor == "firecracker":
        raise RuntimeError("--monitor firecracker: %s" % why)
    return "qemu", why


def fc_command(kernel, rootfs, tmp, tag, ram_mib, memory, max_output=0, tree_cap=0,
               fuel=None):
    """Firecracker's command, and its configuration written in the run's directory. One
    process per run and no API socket (ADR 0013, decision 4); always under a seccomp filter
    of its own making (no --no-seccomp, ever): WasmBox's, shorter than its default."""
    cfg = os.path.join(tmp, "fc.json")
    conf = {
        "boot-source": {"kernel_image_path": kernel, "initrd_path": rootfs,
                        "boot_args": guest_args(tag, memory, max_output, fuel, tree_cap,
                                                FC_KERNEL_ARGS)},
        "drives": [{"drive_id": "in", "path_on_host": os.path.join(tmp, "in.img"),
                    "is_root_device": False, "is_read_only": True},
                   {"drive_id": "out", "path_on_host": os.path.join(tmp, "out.img"),
                    "is_root_device": False, "is_read_only": False}],
        "machine-config": {"vcpu_count": 1, "mem_size_mib": ram_mib}}
    fd = os.open(cfg, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(conf, f)
    return [fc_binary(), "--no-api", "--config-file", cfg, "--level", "Warning",
            "--seccomp-filter", fc_filter()]


def qemu_command(accel, kernel, rootfs, tmp, timeout, tag, ram_mib, memory, fuel=None,
                 cpu_limit=None, max_output=0, tree_cap=0):
    """The QEMU command (a list) and the container name, if it runs in one."""
    # highmem=off (ADR 0011): no PCIe window above 4 GiB, one emulated region fewer in the
    # guest's reach. It is all `virt` lets us remove. It leaves 3 GiB for RAM: a guest
    # larger than that (--memory from about 1.5G: RAM is twice the limit and more) keeps it.
    # dump-guest-core=off (#244): guest RAM is left out of a core dump of QEMU. A second
    # wall behind the core limit (no_core), and the only one where that limit is 0 (the
    # container; a host whose hard limit is 0): a limit of 0 stops a core file but not a
    # core piped to a handler (systemd-coredump, apport).
    low = ",dump-guest-core=off" + (",highmem=off" if ram_mib <= HIGHMEM_OFF_MAX_MIB else "")
    if accel == "kvm":
        machine = ["-machine", "virt,gic-version=host" + low, "-accel", "kvm", "-cpu", "host"]
    else:
        # tb-size: TCG's code buffer, 1 GiB by default; 128 MiB keeps QEMU inside a pool slot's
        # memory.max (guest RAM + --memory-overhead).
        machine = ["-machine", "virt" + low, "-accel", "tcg,tb-size=128", "-cpu", "cortex-a72"]

    def args(k, r, d, linux):
        return machine + [
            "-m", "%dM" % ram_mib, "-nodefaults", "-display", "none", "-monitor", "none",
            "-serial", "stdio", "-no-reboot", "-nic", "none", *(SANDBOX if linux else []),
            "-kernel", k, "-initrd", r,
            "-drive", "file=%s/in.img,if=none,id=in,format=raw,readonly=on" % d,
            "-device", "virtio-blk-device,drive=in,discard=off,write-zeroes=off",
            "-drive", "file=%s/out.img,if=none,id=out,format=raw" % d,
            "-device", "virtio-blk-device,drive=out,discard=off,write-zeroes=off",
            "-append", guest_args(tag, memory, max_output, fuel, tree_cap)]

    if shutil.which("qemu-system-aarch64"):
        return ["qemu-system-aarch64"] + args(kernel, rootfs, tmp,
                                              sys.platform.startswith("linux")), None
    if accel != "tcg":
        raise RuntimeError("no host QEMU: KVM needs qemu-system-aarch64 on the host")
    img = build_image()
    name = "wasmbox-run-" + tag
    kd, rd = os.path.dirname(kernel), os.path.dirname(rootfs)
    # Same uid as this process: the run directory stays 0700 and its files 0600.
    cmd = ["docker", "run", "--rm", "--name", name,
           "--user", "%d:%d" % (os.getuid(), os.getgid()),
           "-v", "%s:/k:ro" % kd, "-v", "%s:/r:ro" % rd, "-v", "%s:/d" % tmp, img,
           "timeout", "-s", "KILL", str(int(timeout) + 1)]
    # No core file in the container either (its limits are the daemon's, not this process's).
    limits = "ulimit -c 0"
    secs = 0
    if cpu_limit:  # whole seconds in the container: soft < hard, so the kill is SIGXCPU (152)
        secs = -(-cpu_limit // 1000)
        limits += ' && ulimit -S -t "$0" && ulimit -H -t "$(($0 + 1))"'
    cmd += ["bash", "-c", limits + ' && exec "$@"', str(secs)]
    cmd += ["qemu-system-aarch64"]
    return cmd + args("/k/" + os.path.basename(kernel), "/r/" + os.path.basename(rootfs),
                      "/d", True), name


class Console:
    """The guest's console: kept in memory up to CONSOLE_KEEP (the tail), copied to a file up
    to CONSOLE_FILE_MAX, and watched for the run's tag (proof the guest booted)."""

    def __init__(self, path, tag):
        self.tail = bytearray()
        self.f = open(path, "wb") if path else None
        self.written = 0
        self.mark = ("wamr[%s]:" % tag).encode()
        self.booted = False

    def feed(self, chunk):
        if not self.booted and self.mark in self.tail[-len(self.mark):] + chunk:
            self.booted = True
        self.tail += chunk
        del self.tail[:-CONSOLE_KEEP]
        if self.f and self.written < CONSOLE_FILE_MAX:
            part = chunk[:CONSOLE_FILE_MAX - self.written]
            self.f.write(part)
            self.written += len(part)

    def close(self):
        if self.f:
            self.f.close()

    def text(self):
        return bytes(self.tail[-2048:]).decode("utf-8", "replace")


def watch(proc, console, deadline, cpu_limit=None, qfilter=False):
    """Stream the console until QEMU exits, the deadline passes, or (host QEMU, Linux) its CPU
    time passes cpu_limit ms. Returns None, "timeout" or "cpu-limit"; with qfilter,
    "unfiltered" if the guest is seen running and QEMU's allowlist isn't on."""
    fd = proc.stdout.fileno()
    checked = not qfilter
    while True:
        left = deadline - time.monotonic()
        if left <= 0:
            return "timeout"
        if cpu_limit is not None:
            used = cpu_ms(proc.pid)
            if used is not None and used > cpu_limit:
                return "cpu-limit"
        ready, _, _ = select.select([fd], [], [], min(left, 0.02 if cpu_limit else 1.0))
        if ready:
            chunk = os.read(fd, 65536)
            if not chunk:
                reap(proc, True)
                return None
            console.feed(chunk)
            if not checked and console.booted:  # the guest printed: KVM_RUN has happened
                checked = True
                if filter_missing(proc.pid):
                    return "unfiltered"
        else:
            reap(proc, False)
            if proc.returncode is not None:
                return None


def write_input(opts, module, argv, path, tag, size=None):
    """The run's input disk at path: a fresh file sized to the input, or (size) written in
    place into an existing disk of exactly that size (a pool slot's). Version 2: the run's
    parameters are on the disk; the kernel's command line holds the ceilings (ADR 0006)."""
    stdin = None
    try:
        if opts.stdin == "-":
            stdin = sys.stdin.buffer
        elif opts.stdin:
            stdin = open(opts.stdin, "rb")
        if opts.input_disk:  # test-only: a crafted disk, as is: the bytes main() checked
            with open(path, "wb") as f:
                f.write(opts.crafted)
            return
        # --aot: the .aot (main() wrote it) in the module's place, the header's AOT mark
        # (version 3).
        code = opts.aot_path if opts.aot else module
        wbio.build_input(path, code, [os.path.basename(module)] + argv, opts.env, stdin,
                         opts.tree, wbio.pack_params(tag, opts.memory, opts.max_output,
                                                     opts.tree_cap, opts.fuel or 0,
                                                     aot=opts.aot),
                         size=size)
    finally:
        if stdin is not None and stdin is not sys.stdin.buffer:
            stdin.close()


def run_ram_mib(opts, module):
    """Guest RAM for the run, refused if the machine hasn't that much."""
    ram = opts.guest_ram or guest_ram_mib(opts.memory, module, len(opts.tree or b""),
                                             opts.tree_stats, opts.tree_cap)
    if opts.aot and not opts.guest_ram:
        # The .aot in RAM twice, the file and its loaded mapping, above the wasm's estimate.
        # An estimate (#153 measures it).
        ram += -(-2 * os.path.getsize(opts.aot_path) // (1 << 20))
    host = host_ram_mib()
    if host and ram > host:
        raise RuntimeError("the run needs %d MiB of guest RAM (--memory %d MiB and the "
                           "module), more than this machine's %d MiB" %
                           (ram, opts.memory >> 20, host))
    return ram


def no_core():
    """This process and what it starts write no core, to a file or to a handler (ADR 0014).
    A limit of 0 stops a core file, but the kernel ignores it where core_pattern pipes to a
    handler (systemd-coredump, apport). A limit of exactly 1 byte stops both: the kernel
    skips the pipe for it (fs/coredump.c: the value it gives its own helpers) and no core
    file is that small. Where the hard limit is already 0, it stays."""
    hard = resource.getrlimit(resource.RLIMIT_CORE)[1]
    resource.setrlimit(resource.RLIMIT_CORE, (min(1, hard),) * 2 if hard >= 0 else (1, 1))


def spawn(cmd, cpu_ms_limit, container, jail=None, env=None, fsize=None):
    """Start QEMU (or its container) with its console on a pipe. On host QEMU with a CPU
    limit, the kernel's backstop: RLIMIT_CPU in whole seconds (SIGXCPU).
    With a jail (wbjail, host QEMU on Linux), QEMU is confined last, just before exec.
    No core file of QEMU (#244): a signal that kills it (SIGXCPU, its allowlist's SIGSYS, a
    crash) would write one. The limit (no_core) is set on this process and inherited, so
    no preexec_fn is needed for it (a pool's slots set their own, wbpool; the container's
    is in its command, where it is 0: there the machine's dump-guest-core=off keeps guest
    RAM out of a piped core, qemu_command).
    fsize: the largest file the monitor may write (RLIMIT_FSIZE; Firecracker, ADR 0014: the
    output disk's size, so a compromised one can't grow it to fill the user's disk)."""
    backstop_s = -(-cpu_ms_limit // 1000) + 1 if cpu_ms_limit else None
    no_core()

    def setup():
        if cpu_ms_limit:
            resource.setrlimit(resource.RLIMIT_CPU, (backstop_s, backstop_s + 1))
        if fsize:
            resource.setrlimit(resource.RLIMIT_FSIZE, (fsize, fsize))
        if jail:
            jail.setup()

    proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, start_new_session=True, env=env,
                            preexec_fn=setup if (cpu_ms_limit or jail or fsize) and not container
                            else None)
    return proc, backstop_s


def make_jail(files_ro, run_dir, qfilter=False, exe=None):
    """The monitor's confinement where it runs on a Linux host (threat model G2, #135), else
    None. qfilter: QEMU, with its allowlist from the first KVM_RUN (ADR 0010).
    exe: a monitor outside the system's directories (Firecracker, in the work directory),
    which the jail must let the child execute."""
    if not sys.platform.startswith("linux"):
        return None
    import wbjail  # ctypes: only where it applies
    try:
        if exe:
            # Firecracker is one static binary: nothing of /usr, /etc or /proc. Its jail is
            # what the Pi's trace saw it open before any guest code (bench/m3_surface_fc.py,
            # #239): itself, KVM, the CPU's cache description (for the guest's device
            # tree), the kernel, the initrd and the run's directory. Not /etc/localtime: its
            # log lines are then in UTC.
            rw = wbjail.FS_READ_FILE | wbjail.FS_WRITE_FILE
            extra = [(exe, wbjail.FS_READ_FILE | wbjail.FS_EXECUTE)]
            extra += [(f, acc) for f, acc in (("/dev/kvm", rw), (FC_SYS_CPU, wbjail.READ))
                      if os.path.exists(f)]
            return wbjail.Jail(files_ro, run_dir, system=False, extra=extra)
        return wbjail.Jail(files_ro, run_dir, shim=shim_path() if qfilter else None)
    except wbjail.Unsupported as e:
        raise RuntimeError(str(e))


def shim_path():
    return os.path.join(work_dir(), "out", "shim", "wbshim.so")


def qemu_filter(asked, accel, container):
    """Whether QEMU gets its allowlist (ADR 0010): True or False. It applies to host QEMU
    under KVM on arm64 Linux, and is on there unless the flag or the environment says off
    (for diagnosis). Asked for by flag where it can't apply, it is an error."""
    want = asked or os.environ.get("WASMBOX_QEMU_FILTER") or "on"
    if want not in ("on", "off"):
        raise RuntimeError("WASMBOX_QEMU_FILTER: on or off")
    applies = accel == "kvm" and not container and sys.platform.startswith("linux") and \
        os.uname().machine == "aarch64"
    if want == "on" and not applies and asked:
        raise RuntimeError("--qemu-filter on needs host QEMU under KVM on arm64 Linux")
    return want == "on" and applies


def filter_missing(pid):
    """True if QEMU, its guest running, is not under its allowlist."""
    import wbjail
    n = wbjail.filters(pid)
    # above this process's own: a filter it runs under (a container's, systemd's) is
    # inherited by QEMU and proves nothing
    return n is None or n < (wbjail.filters(os.getpid()) or 0) + wbjail.RUN_FILTERS


MONITOR_NAME = {"qemu": "QEMU", "firecracker": "Firecracker"}
UNFILTERED = "the guest ran without QEMU's system-call allowlist (ADR 0010)"
FILTER_KILL = "QEMU made a system call outside its allowlist and was killed (ADR 0010)"
FC_FSIZE_KILL = ("Firecracker tried to write a file past its size limit and was stopped "
                 "(ADR 0014)")
FC_FILTER_KILL = "Firecracker made a system call outside its filters and was stopped (ADR 0013)"


def finish(opts, result, out_path, out_size, proc, container, stopped, console, backstop_s):
    """After QEMU is gone: read the output disk, copy back :rw grants, and decide the status.
    Returns (result, stdout, stderr)."""
    if not container:
        ru = getattr(proc, "rusage", None)
        if ru is not None:  # QEMU's own peak RSS (KiB on Linux) and CPU time
            result["qemu_peak_rss_kib"] = ru.ru_maxrss // 1024 if sys.platform == "darwin" \
                else ru.ru_maxrss
            result["qemu_cpu_ms"] = int((ru.ru_utime + ru.ru_stime) * 1000)
    out = wbio.parse_output(out_path, out_size, opts.max_output)
    if opts.rw:
        result["grants"] = copy_back(opts, out, out_path)
    # This process's own peak RSS (KiB on Linux): bounded by the output disk, not by what
    # the module tried to write (#41).
    own = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    result["host_peak_rss_kib"] = own // 1024 if sys.platform == "darwin" else own
    # The guest's cap can exceed the request by up to 511 bytes: trim to the request.
    room = opts.max_output
    stdout = bytes(out.stdout[:room])
    stderr = bytes(out.stderr[:max(room - len(stdout), 0)])
    truncated = out.truncated or len(stdout) < len(out.stdout) or len(stderr) < len(out.stderr)
    result.update(stdout_bytes=len(stdout), stderr_bytes=len(stderr), truncated=truncated)
    # The kernel's CPU backstop: SIGXCPU (or the SIGKILL after it) on QEMU itself, or, in the
    # container, the same signal seen through timeout(1) as 128 + signal.
    # A SIGKILL counts only if QEMU's measured CPU time reached the backstop (not the OOM
    # killer, say); in the container only SIGXCPU (152) does.
    rc = proc.returncode
    rlimit_hit = bool(opts.cpu_ms) and stopped is None and (
        (container and rc == 128 + signal.SIGXCPU) or
        (result.get("monitor") == "firecracker" and rc == FC_SIGXCPU) or
        (not container and (rc == -signal.SIGXCPU or (
            rc == -signal.SIGKILL and backstop_s is not None and
            result.get("qemu_cpu_ms", 0) >= backstop_s * 1000))))
    if stopped == "unfiltered":
        result.update(status="host-error", error=UNFILTERED)
    elif result.get("monitor") == "firecracker" and (rc == FC_BAD_SYSCALL or
                                                     rc == -signal.SIGSYS):
        # Its own filter (exit 148, from its SIGSYS handler) or ours under it: as below.
        result.update(status="host-error", error=FC_FILTER_KILL, console_tail=console.text(),
                      monitor_filter_kill=True)
    elif result.get("monitor") == "firecracker" and rc in (FC_SIGXFSZ, -signal.SIGXFSZ):
        # It tried to grow a file past its limit (spawn's fsize, ADR 0014): not vouched for.
        result.update(status="host-error", error=FC_FSIZE_KILL, console_tail=console.text())
    elif rc == -signal.SIGSYS:
        # Whatever the module had time to say (ADR 0010, decision 4): a QEMU that left its
        # list isn't vouched for, and a call the list misses must not pass unseen.
        result.update(status="host-error", error=FILTER_KILL, console_tail=console.text(),
                      qemu_filter_kill=True)
    elif out.status:  # the module finished: a limit that fired during shutdown doesn't count
        result.update(status=out.status[0], code=out.status[1])
    elif stopped == "timeout":
        result.update(status="timeout", error="no result within %ss" % opts.timeout)
    elif stopped == "cpu-limit" or rlimit_hit:
        result.update(status="cpu-limit", error="%s used more than %d ms of CPU" % (
            MONITOR_NAME.get(result.get("monitor"), "QEMU"), opts.cpu_ms))
    elif not console.booted:
        result.update(status="host-error", console_tail=console.text(),
                      error="the guest never started (%s exit %s%s)" % (
                          MONITOR_NAME.get(result.get("monitor"), "QEMU"),
                          rc, ": its jail couldn't be applied" if rc == 126 and
                          result.get("confined") and not console.text() else ""))
    else:
        result.update(status="crash", error=out.error, console_tail=console.text())
    if result["status"] == "refused":
        result["console_tail"] = console.text()
    return result, stdout, stderr


class _Gone:
    """What finish() needs of a QEMU the pool ran and reaped."""

    def __init__(self, returncode):
        self.returncode = returncode
        self.rusage = None


def pool_needs(opts, module, argv, stdin_size):
    """What the run needs of a slot (wbpool's limits), or raises like run_ram_mib."""
    if opts.input_disk:
        in_size = len(opts.crafted)
    else:
        in_size = wbio.input_size(opts.aot_path if opts.aot else module,
                                  [os.path.basename(module)] + argv, opts.env,
                                  stdin_size, opts.tree)
    return {"guest_ram_mib": run_ram_mib(opts, module), "memory": opts.memory,
            "out_cap": opts.max_output, "tree_cap": opts.tree_cap, "in_size": in_size,
            "out_size": wbio._up(opts.max_output + tree_room(opts) + wbio.STATUS_RESERVE)}


def run_pooled(opts, module, argv):
    """The pooled path (ADR 0006): a paused QEMU from the pool at opts.pool. Returns
    (result, stdout, stderr), or (None, why, None) when the run should go cold instead: no pool,
    no paused slot, or a run that needs more than a slot offers."""
    if opts.fuel:
        return None, "the pool runs the product kernel (no --fuel)", None
    if opts.kernel != opts.default_kernel or opts.rootfs:
        return None, "the pool runs its own kernel and rootfs", None
    # Only a regular file is known to be read whole and can be read again: anything else
    # (a pipe, a terminal, '-') goes cold, so a fallback never loses stdin.
    stdin_size = 0
    if opts.stdin:
        try:
            st = os.stat(opts.stdin) if opts.stdin != "-" else os.fstat(0)
        except OSError as e:
            raise RuntimeError("--stdin: %s" % e)
        if opts.stdin == "-" or not stat.S_ISREG(st.st_mode):
            return None, "stdin is not a regular file", None
        stdin_size = st.st_size
    needs = pool_needs(opts, module, argv, stdin_size)
    # The kernel's identity: its stat first (hashing it costs ~16 ms on the Pi); a pool that
    # didn't hash that very file finds no slot "of that kernel", and then gets the hash.
    try:
        match = {"accel": opts.accel, "kernel_sha256": None,
                 "kernel_stat": wbpool.stat_key(os.stat(opts.kernel))}
    except OSError as e:
        return None, "the kernel: %s" % e, None
    if opts.thp is not None:  # ADR 0008: only an explicit --thp must match the pool's
        match["thp"] = opts.thp
    if opts.qemu_filter is not None:  # the same for --qemu-filter (ADR 0010)
        match["qemu_filter"] = opts.qemu_filter
    mark("pool_needs")
    try:
        client = wbpool.PoolClient(opts.pool)
    except OSError as e:
        return None, "no pool at %s: %s" % (opts.pool, e), None
    fds = []
    try:
        try:
            got, why = client.take(needs, match)
            kernel_match = "stat"
            if got is None and why.endswith("of that kernel"):
                match = {"accel": opts.accel, "kernel_sha256": wbpool.file_sha256(opts.kernel)}
                if opts.thp is not None:
                    match["thp"] = opts.thp
                if opts.qemu_filter is not None:
                    match["qemu_filter"] = opts.qemu_filter
                got, why = client.take(needs, match)
                kernel_match = "sha256"
        except (OSError, ValueError) as e:
            return None, "the pool: %s" % e, None
        if got is None:
            return None, why, None
        mark("pool_taken")
        desc, in_fd, out_fd = got
        fds = [in_fd, out_fd]
        # A pool older than the flag ignores it in the match: an explicit request it didn't
        # honour isn't run on its slot.
        if opts.qemu_filter is not None and desc.get("qemu_filter", "off") != opts.qemu_filter:
            return None, "the pool runs QEMU's allowlist %s" % desc.get("qemu_filter", "off"), None
        lim = desc["limits"]
        in_path, out_path = "/proc/self/fd/%d" % in_fd, "/proc/self/fd/%d" % out_fd
        # The slot's own tag: the guest prints under it from boot, before it reads the header,
        # and the header carries it too, so one tag holds for the whole console.
        tag = desc["slot"]
        try:
            if opts.input_disk:  # test-only: a crafted disk, as is, into the fixed-size slot
                crafted = opts.crafted
                if len(crafted) > lim["in_size"]:
                    raise ValueError("the input disk is larger than the slot's")
                os.pwrite(in_fd, crafted, 0)
            else:
                write_input(opts, module, argv, in_path, tag, size=lim["in_size"])
        except (ValueError, OSError) as e:  # stdin is a regular file: it can be read again
            return None, "writing the slot's input failed: %s" % e, None
        mark("pool_input")
        result = {"status": "host-error", "code": None, "stdout_bytes": 0, "stderr_bytes": 0,
                  "truncated": False, "error": None, "accel": desc["accel"], "path": "pooled",
                  "monitor": "qemu",
                  "thp": desc.get("thp", "host"), "qemu_filter": desc.get("qemu_filter", "off"),
                  "slot": desc["slot"], "slot_age_ms": desc["age_ms"], "memory": opts.memory,
                  "guest_ram_mib": lim["guest_ram_mib"], "tree_bytes": len(opts.tree or b""),
                  "kernel": desc["kernel"], "kernel_sha256": desc["kernel_sha256"],
                  "kernel_match": kernel_match, "slot_cgroup": desc.get("cgroup", False)}
        console = Console(opts.console, tag)
        start = time.monotonic()
        done = None
        try:
            client.go(opts.timeout, opts.cpu_ms)
            for kind, data in client.events(start + opts.timeout + 30):
                if kind == b"C":
                    console.feed(data)
                else:
                    done = data
        finally:
            console.close()
        mark("pool_done")
        if done.get("op") != "done":
            raise RuntimeError("unexpected message from the pool")
        for step in ("cont", "reaped"):  # the pool's own times, on the same clock
            if isinstance(done.get("t_" + step), (int, float)):
                mark("pool_" + step, done["t_" + step])
        result.update(seconds=done["seconds"], qemu_cpu_ms=done["cpu_ms"],
                      qemu_cpu_at_cont_ms=done["cpu_at_cont_ms"],
                      qemu_peak_rss_kib=done["maxrss_kib"],
                      console_dropped=done.get("console_dropped", 0),
                      slot_memory_peak_kib=done.get("cgroup_memory_peak_kib"))
        stopped = done["stopped"] if done["stopped"] in ("timeout", "cpu-limit") else None
        result, stdout, stderr = finish(opts, result, out_path, lim["out_size"],
                                        _Gone(done["returncode"]), None, stopped, console, None)
        mark("pool_finished")
        if done.get("error") == wbpool.UNFILTERED:  # whatever the module had time to say
            result.update(status="host-error", code=None, error="the pool: %s" % UNFILTERED)
        # The pool stopped the run, or failed it: never the module's fault.
        if (done["stopped"] == "pool" or done.get("error")) and \
                result["status"] in ("crash", "host-error"):
            result.update(status="host-error", code=None,
                          error="the pool: %s" % (done.get("error") or "stopped"))
        if opts.input_disk:
            seen = os.pread(in_fd, lim["in_size"], 0)
            result["input_disk_unchanged"] = seen[:len(crafted)] == crafted and \
                not any(seen[len(crafted):])
        return result, stdout, stderr
    finally:
        for fd in fds:
            os.close(fd)
        client.close()


def run(opts, module, argv):
    """The cold path: a fresh QEMU for this run, in its own 0700 directory."""
    result = {"status": "host-error", "code": None, "stdout_bytes": 0, "stderr_bytes": 0,
              "truncated": False, "error": None, "accel": opts.accel, "path": "cold",
              "monitor": opts.monitor_used}
    if opts.monitor_why:
        result["monitor_fallback"] = opts.monitor_why
    fc = opts.monitor_used == "firecracker"
    tag = os.urandom(8).hex()
    with tempfile.TemporaryDirectory(prefix="wasmbox.") as tmp:  # 0700
        in_path, out_path = os.path.join(tmp, "in.img"), os.path.join(tmp, "out.img")
        old = os.umask(0o077)
        try:
            write_input(opts, module, argv, in_path, tag)
            out_size = wbio.make_output(out_path, opts.max_output + tree_room(opts))
            rootfs = opts.rootfs
            if not rootfs:
                rootfs = os.path.join(tmp, "rootfs.cpio")
                wbio.write_rootfs(rootfs)
        finally:
            os.umask(old)
        mark("cold_input")
        ram = run_ram_mib(opts, module)
        result.update(memory=opts.memory, guest_ram_mib=ram, tree_bytes=len(opts.tree or b""),
                      kernel=os.path.basename(os.path.dirname(opts.kernel)))
        if fc:
            cmd, container = fc_command(opts.kernel, rootfs, tmp, tag, ram, opts.memory,
                                        opts.max_output, opts.tree_cap, opts.fuel), None
            qfilter = False
            result["monitor_filter"] = "wasmbox"  # fc_filter(), not Firecracker's default
        else:
            cmd, container = qemu_command(opts.accel, opts.kernel, rootfs, tmp, opts.timeout,
                                          tag, ram, opts.memory, opts.fuel, opts.cpu_ms,
                                          opts.max_output, opts.tree_cap)
            qfilter = qemu_filter(opts.qemu_filter, opts.accel, container)
        result["qemu_filter"] = "on" if qfilter else "off"
        # ADR 0008: off by default where it applies (host QEMU on Linux), else the host's. Set
        # in this process before the spawn: QEMU inherits it (the jail's preexec_fn, on Linux,
        # costs Python's vfork fast path anyway). An explicit --thp off that can't apply is an
        # error.
        thp = opts.thp
        if thp == "off" and container:  # it would run with the host's THP while the JSON said off
            raise RuntimeError("--thp off needs QEMU on the host, not in a container")
        if thp is None:
            thp = "host" if container or not sys.platform.startswith("linux") else "off"
        if thp == "off":
            try:
                wbpool.thp_off_self()
            except OSError:
                if opts.thp == "off":
                    raise
                thp = "host"
        result["thp"] = thp
        console = Console(opts.console, tag)
        start = time.monotonic()
        mark("cold_spawn", start)  # the spawn begins
        jail = None if container else make_jail(
            [opts.kernel, rootfs] + ([fc_filter()] if fc else []), tmp, qfilter,
            fc_binary() if fc else None)
        result["confined"] = jail is not None
        try:
            proc, backstop_s = spawn(cmd, opts.cpu_ms, container, jail, FC_ENV if fc else None,
                                     out_size if fc else None)
        finally:
            if jail:
                jail.close()
        mark("cold_spawned")
        try:
            stopped = watch(proc, console, start + opts.timeout,
                            opts.cpu_ms if not container else None, qfilter)
        finally:
            stop(proc, container)
            console.close()
        result["seconds"] = round(time.monotonic() - start, 3)
        mark("cold_reaped")
        result, stdout, stderr = finish(opts, result, out_path, out_size, proc, container,
                                        stopped, console, backstop_s)
        mark("cold_finished")
        if opts.input_disk:
            with open(in_path, "rb") as b:
                result["input_disk_unchanged"] = b.read() == opts.crafted
    return result, stdout, stderr


def exit_status(result):
    s = result["status"]
    if s == "exit" and any(not g["written_back"] for g in result.get("grants", [])):
        return EXIT_HOST
    if s == "exit":
        c = result["code"]
        return c if 0 <= c <= 255 else 255
    return {"timeout": EXIT_TIMEOUT, "fuel": EXIT_TIMEOUT, "cpu-limit": EXIT_TIMEOUT,
            "output-limit": EXIT_TIMEOUT,
            "trap": EXIT_CRASH,
            "crash": EXIT_CRASH}.get(s, EXIT_HOST)


def pool_main(opts):
    """wasmbox pool: keep --size paused QEMUs of one class for wasmbox run --pool (ADR 0006).
    Host QEMU on Linux only; runs until SIGTERM or SIGINT."""
    def die(msg):
        sys.stderr.write("wasmbox pool: %s\n" % msg)
        sys.exit(2)

    if not sys.platform.startswith("linux") or not shutil.which("qemu-system-aarch64"):
        die("needs Linux and qemu-system-aarch64 on the host")
    if not 1 <= opts.size <= 64:
        die("--size must be 1..64")
    if not 64 << 10 <= opts.memory <= MAX_MEMORY or opts.memory % (64 << 10):
        die("--memory must be a multiple of 64 KiB, from 64K to 4G")
    if not 0 <= opts.max_output <= MAX_OUTPUT or not 0 <= opts.dir_out_max <= MAX_DIR:
        die("--max-output must be 0..2^31 and --dir-out-max 0..1G")
    if not 16 <= opts.guest_ram <= 1 << 20 or not wbio.SECTOR <= opts.input_size <= 1 << 40 \
            or opts.input_size % wbio.SECTOR:
        die("--guest-ram must be 16..2^20 MiB, --input-size a multiple of 512")
    host = host_ram_mib()
    if host and opts.guest_ram * opts.size > host:
        die("%d slots of %d MiB are more than this machine's %d MiB" %
            (opts.size, opts.guest_ram, host))
    accel = opts.accel or ("kvm" if kvm_usable() else "tcg")
    if opts.aot and opts.kernel:
        die("--aot picks the aot kernel: not with --kernel")
    kernel = os.path.abspath(opts.kernel or os.path.join(
        work_dir(), "out", "aot" if opts.aot else "product", "wasmbox_qemu-arm64"))
    if not os.path.isfile(kernel):
        die("missing %s (unikernel/build.sh builds the kernel)" % kernel)
    thp = opts.thp or "off"  # ADR 0008: off by default where it applies
    if thp == "off":
        # Here, in the pool's own process, which the slots inherit: a prctl that fails here
        # would fail in every slot child, which would only back off and retry forever.
        try:
            wbpool.thp_off_self()
        except OSError as e:
            if opts.thp == "off":
                die(str(e))
            thp = "host"
    try:
        qfilter = qemu_filter(opts.qemu_filter, accel, None)
        if qfilter and not os.path.isfile(shim_path()):
            raise RuntimeError("QEMU's allowlist needs %s (unikernel/build.sh)" % shim_path())
    except RuntimeError as e:
        die(str(e))
    root = os.path.abspath(opts.dir)
    rootfs = os.path.join(root, "rootfs.cpio")
    cap = opts.max_output + (tree_room_n(opts.dir_out_max, GRANTS_MAX) if opts.dir_out_max else 0)
    limits = {"guest_ram_mib": opts.guest_ram, "memory": opts.memory,
              "out_cap": opts.max_output, "tree_cap": opts.dir_out_max,
              "in_size": opts.input_size, "out_size": wbio._up(cap + wbio.STATUS_RESERVE)}

    def make_cmd(slot_dir, tag):
        cmd, container = qemu_command(accel, kernel, rootfs, slot_dir, 0, tag, opts.guest_ram,
                                      opts.memory, None, None, opts.max_output,
                                      opts.dir_out_max)
        assert container is None
        return cmd  # with SANDBOX, as every run's QEMU

    if not 1 <= opts.max_age <= 86400:
        die("--max-age must be 1..86400 seconds")
    if opts.cgroup == "none":
        cgroup = None
        sys.stderr.write("wasmbox pool: no cgroups (--cgroup none): a running guest's QEMU can "
                         "take memory from the paused slots and the pool\n")
    else:
        try:
            cgroup = wbpool.Cgroups.own() if opts.cgroup == "auto" else \
                os.path.abspath(opts.cgroup)
        except (OSError, RuntimeError) as e:
            die("cgroup: %s" % e)
    if not 16 << 20 <= opts.memory_overhead <= 16 << 30:
        die("--memory-overhead must be 16M..16G")
    pool = wbpool.Pool(root, opts.size, make_cmd, lambda path: wbio.make_output(path, cap),
                       limits, kernel, accel, opts.max_age, cgroup=cgroup,
                       memory_overhead=opts.memory_overhead, thp=thp,
                       confine=lambda d: make_jail([kernel, rootfs], d, qfilter),
                       qemu_filter=qfilter)
    try:
        pool.open()  # creates root (0700), kills an earlier pool's QEMUs, clears its slots
    except (OSError, RuntimeError) as e:
        die("%s%s" % (e, "\n  a delegated cgroup: systemd-run --user --scope -p Delegate=yes "
                      "wasmbox pool ...; or --cgroup none" if cgroup else ""))
    old = os.umask(0o077)
    try:
        wbio.write_rootfs(rootfs)
    finally:
        os.umask(old)
    sys.stderr.write("wasmbox pool: %s, %d slots, %s\n" % (pool.sock_path, opts.size,
                                                          json.dumps(limits, sort_keys=True)))

    def stop_(*_):
        pool.running = False
    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(sig, stop_)
    try:
        pool.serve()
    finally:
        pool.close()
    sys.exit(0)


TEST_LAUNCHER = "unikernel/tests/wasmbox-test"
# Kernels the test launcher may boot an AOT-marked disk on (ADR 0009 decision 4), by their
# build variant (the build's out/<variant>/): those that refuse the mark themselves, to test
# that they do, and the test-only ones. Not `aot`, the product's AOT kernel, nor a kernel
# anywhere else. The aot kernel takes nothing but marked disks (#146), so no crafted disk runs
# native code on it. Firecracker's builds likewise: fc and fcfuel refuse the mark as product
# and fuel do (the same code), fcaot is the product's AOT kernel and stays out.
MARK_KERNELS = ("product", "fuel", "quiet", "tight", "wxprobe", "aottest", "aotdeny", "aotsep",
                "fc", "fcfuel")
FC_VARIANTS = ("fc", "fcfuel", "fcaot")


def kernel_variant(kernel):
    """The build variant of a kernel (a real path) at <work dir>/out/<variant>/ under the
    name the build gives that variant (wasmbox_fc-arm64 for Firecracker's, wasmbox_qemu-arm64
    for the others), the build's own out/; None for any other path."""
    out = os.path.realpath(os.path.join(work_dir(), "out"))
    d, name = os.path.split(kernel)
    variant = os.path.basename(d)
    if os.path.dirname(d) != out or name != (
            "wasmbox_fc-arm64" if variant in FC_VARIANTS else "wasmbox_qemu-arm64"):
        return None
    return variant


def main(start=None, test=False):
    """test: the test launcher (TEST_LAUNCHER), the only one that takes --input-disk."""
    global T_START
    if start is not None:
        T_START = start
    mark("imported")
    ap = argparse.ArgumentParser(prog="wasmbox-test" if test else "wasmbox", description=__doc__.split("\n")[0],
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run", usage="wasmbox run [options] MODULE.wasm [ARG...]")
    r.add_argument("--env", action="append", default=[])
    r.add_argument("--stdin")
    r.add_argument("--dir", action="append", default=[])
    r.add_argument("--dir-max", type=parse_size, default="64M")
    r.add_argument("--dir-out-max", type=parse_size)
    r.add_argument("--timeout", type=float)
    r.add_argument("--max-output", type=int, default=1 << 20)
    r.add_argument("--memory", type=parse_size, default="64M")
    r.add_argument("--fuel", type=int)
    r.add_argument("--aot", action="store_true")
    r.add_argument("--interp", action="store_true")
    r.add_argument("--cpu-ms", type=int)
    r.add_argument("--guest-ram", type=int, help=argparse.SUPPRESS)  # MiB, for measurements
    # Test-only (tests/security/, bench/): boot on this input disk as is; MODULE still sizes RAM.
    # Only the test launcher takes it (ADR 0009 decision 4): with an AOT mark, a disk as is
    # would run the caller's native code at EL1.
    r.add_argument("--input-disk", help=argparse.SUPPRESS)
    r.add_argument("--json")
    r.add_argument("--console")
    r.add_argument("--accel", choices=["kvm", "tcg"], default=os.environ.get("WASMBOX_ACCEL"))
    r.add_argument("--thp", choices=wbpool.THP_MODES,
                   help="QEMU's transparent huge pages: off (the default where QEMU runs on a "
                   "Linux host, ADR 0008) or the host's setting; with --pool, a slot must "
                   "match only when this is given")
    r.add_argument("--qemu-filter", choices=["on", "off"],
                   help="QEMU's system-call allowlist from its first KVM_RUN (ADR 0010): KVM "
                   "on an arm64 Linux host only, and on there by default "
                   "($WASMBOX_QEMU_FILTER); off is for diagnosis; with --pool, a slot must "
                   "match only when this is given")
    r.add_argument("--monitor", choices=MONITORS,
                   default=os.environ.get("WASMBOX_MONITOR") or "auto",
                   help="what runs the guest (ADR 0013): auto (the default: Firecracker where "
                   "it can run, else QEMU, the result saying why), firecracker (arm64 Linux "
                   "with KVM, after unikernel/build.sh fc; an error where it can't run), or "
                   "qemu")
    r.add_argument("--kernel")
    r.add_argument("--rootfs")
    r.add_argument("--pool", help="a pool's socket: run in one of its paused QEMUs if one "
                   "fits (ADR 0006), else cold")
    r.add_argument("module")
    r.add_argument("args", nargs=argparse.REMAINDER)
    p = sub.add_parser("pool", usage="wasmbox pool --dir DIR [options]",
                       help="keep paused QEMUs for wasmbox run --pool DIR/pool.sock")
    p.add_argument("--dir", required=True, help="the pool's 0700 directory (socket, slots)")
    p.add_argument("--size", type=int, default=2, help="paused slots kept (default 2)")
    p.add_argument("--memory", type=parse_size, default="64M",
                   help="the most --memory a run may ask (default 64M)")
    p.add_argument("--max-output", type=int, default=1 << 20,
                   help="the most --max-output a run may ask (default 1 MiB)")
    p.add_argument("--dir-out-max", type=parse_size, default=0,
                   help="the most a run's :rw grants may bring back (default 0: none)")
    p.add_argument("--guest-ram", type=int, default=256, help="guest RAM in MiB (default 256)")
    p.add_argument("--input-size", type=parse_size, default="64M",
                   help="each slot's input disk, sparse (default 64M)")
    p.add_argument("--accel", choices=["kvm", "tcg"], default=os.environ.get("WASMBOX_ACCEL"))
    p.add_argument("--thp", choices=wbpool.THP_MODES,
                   help="the slots' transparent huge pages: off (the default, ADR 0008) or "
                   "the host's setting")
    p.add_argument("--qemu-filter", choices=["on", "off"],
                   help="the slots' QEMUs under the system-call allowlist (ADR 0010; on "
                   "where it applies, KVM on arm64 Linux, unless $WASMBOX_QEMU_FILTER or "
                   "this says off)")
    p.add_argument("--aot", action="store_true",
                   help="slots on the aot kernel, for wasmbox run --aot only (ADR 0009 "
                   "decision 2)")
    p.add_argument("--kernel")
    p.add_argument("--cgroup", default="auto",
                   help="the delegated cgroup v2 directory the pool puts its slots in (auto: "
                   "its own; none: no cgroups, for a host without delegation)")
    p.add_argument("--memory-overhead", type=parse_size, default="256M",
                   help="each slot's memory.max above its guest RAM, for QEMU (default 256M)")
    p.add_argument("--max-age", type=float, default=3600.0,
                   help="seconds a slot may wait paused before it is replaced (default 3600)")
    if len(sys.argv) > 1 and sys.argv[1] == "pool":
        pool_main(ap.parse_args())
    opts = ap.parse_args()
    if opts.input_disk and not test:
        r.error("--input-disk is test-only: it boots a disk as is, so only the test launcher, "
                "%s, takes it (ADR 0009 decision 4)" % TEST_LAUNCHER)
    if opts.aot and (opts.fuel is not None or opts.interp):
        r.error("--aot runs native code: not with %s (WAMR meters only the interpreter; ADR "
                "0009 decision 1)" % ("--fuel" if opts.fuel is not None else "--interp"))
    if opts.aot and opts.input_disk:
        r.error("--aot with --input-disk: the disk is booted as is")
    opts.aot_path, opts.aot_info, aot_dir = None, {}, None
    out = os.path.join(work_dir(), "out")
    # A blessed runtime (ADR 0009 decisions 1 and 11, #151): a wasm that is, byte for byte, one
    # of unikernel/blessed.json's runs its pinned .aot on the aot kernel, cold, by default.
    # Not with --interp or --fuel (the interpreter), --kernel (the kernel named runs as asked)
    # or --input-disk; --aot on it takes the blessed .aot instead of compiling.
    opts.blessed, blessed_note = None, None
    if not (opts.interp or opts.fuel is not None or opts.input_disk or
            (opts.kernel and not opts.aot)):
        try:
            rt = wbblessed.match(os.path.realpath(opts.module))
        except (wbblessed.BlessedError, ValueError, OSError) as e:  # the list only
            r.error("the blessed list: %s" % e)
        if rt:
            built = [f for f in (wbblessed.aot_file(work_dir(), rt),
                                 os.path.join(out, "aot", "wasmbox_qemu-arm64"))
                     if not os.path.lexists(f)]  # anything else in its place: refused below
            if built:
                blessed_note = "%s is blessed, but %s isn't built (unikernel/build-blessed.sh, " \
                    "unikernel/build.sh aot): %s" % (rt["name"], " nor ".join(built),
                                                     "compiled" if opts.aot else "interpreted")
            else:
                opts.blessed, opts.aot = rt, True
    # --fuel needs WAMR's instruction metering: the fuel kernel (ADR 0005); --aot the aot
    # kernel (ADR 0009 decision 2).
    # (The pool compares the two: an --aot pool runs the aot kernel, decision 2.)
    if opts.monitor not in MONITORS:
        r.error("WASMBOX_MONITOR: one of %s" % ", ".join(MONITORS))
    try:
        opts.monitor_used, opts.monitor_why = pick_monitor(opts)
    except RuntimeError as e:
        r.error(str(e))
    if opts.monitor_used == "firecracker":
        opts.kernel = fc_kernel(opts)
    opts.default_kernel = os.path.abspath(os.path.join(
        out, "aot" if opts.aot else "product", "wasmbox_qemu-arm64"))
    opts.kernel = os.path.abspath(opts.kernel or os.path.join(
        out, "fuel" if opts.fuel else "aot" if opts.aot else "product", "wasmbox_qemu-arm64"))
    opts.rootfs = os.path.abspath(opts.rootfs) if opts.rootfs else None
    if opts.input_disk:
        # The kernel checked is the kernel booted (a symlink resolved once), and the disk's bytes
        # checked are the bytes written: read once, here.
        opts.kernel = os.path.realpath(opts.kernel)
        opts.default_kernel = os.path.realpath(opts.default_kernel)  # the pool compares the two
        try:
            with open(opts.input_disk, "rb") as f:
                opts.crafted = f.read()
        except OSError as e:
            r.error("--input-disk: %s" % e)
        version = wbio.header_version(opts.crafted)
        if version == wbio.IN_VERSION_AOT and kernel_variant(opts.kernel) not in MARK_KERNELS:
            r.error("--input-disk: an AOT-marked disk boots only on a kernel that refuses it or a "
                    "test kernel (%s), not %s (ADR 0009 decision 4)"
                    % (", ".join(MARK_KERNELS), opts.kernel))
    opts.accel = opts.accel or ("kvm" if kvm_usable() else "tcg")
    if opts.monitor_used == "firecracker" and opts.accel != "kvm":
        r.error("--monitor firecracker: KVM only")
    if opts.timeout is None:
        opts.timeout = 60.0 if opts.accel == "kvm" else 300.0
    if not 0 <= opts.max_output <= MAX_OUTPUT or opts.timeout <= 0:
        ap.error("--max-output must be in 0..2^31 and --timeout > 0")
    if opts.fuel is not None and not 1 <= opts.fuel <= (1 << 31) - 1:
        ap.error("--fuel must be 1..2^31-1 (WAMR's instruction counter is an int)")
    if opts.cpu_ms is not None and opts.cpu_ms < 1:
        ap.error("--cpu-ms must be >= 1")
    if opts.guest_ram is not None and not 16 <= opts.guest_ram <= 1 << 20:
        ap.error("--guest-ram must be 16..2^20 MiB")
    if not 64 << 10 <= opts.memory <= MAX_MEMORY or opts.memory % (64 << 10):
        ap.error("--memory must be a multiple of 64 KiB, from 64K to 4G")
    if not 1 <= opts.dir_max <= MAX_DIR:
        ap.error("--dir-max must be 1..1G")
    if opts.dir_out_max is None:
        opts.dir_out_max = opts.dir_max
    if not 1 <= opts.dir_out_max <= MAX_DIR:
        ap.error("--dir-out-max must be 1..1G")
    opts.tree, opts.tree_stats, opts.grants = None, {}, []
    if opts.dir:
        try:
            opts.grants = [parse_dir(d) for d in opts.dir]
            overlap(opts.grants)
            refuse_state(opts.grants, state_dirs(opts))
            opts.tree = wbio.build_tree(opts.grants, opts.dir_max, opts.tree_stats)
        except (wbio.GrantError, OSError) as e:
            ap.error("--dir: %s" % e)
    opts.rw = [i for i, g in enumerate(opts.grants) if g[2]]
    opts.tree_cap = opts.dir_out_max if opts.rw else 0
    mark("parsed")
    try:  # the run's private .aot copy goes on every path, an interrupt or a bug included
        try:
            for f in (opts.kernel, opts.rootfs or opts.kernel, opts.module):
                if not os.path.isfile(f):
                    raise RuntimeError("missing %s (unikernel/build.sh builds the kernel)" % f)
            result = why = None
            if opts.blessed:
                # The pinned .aot, checked now, read once: these bytes are what is packed.
                data = wbblessed.read_aot(wbblessed.aot_file(work_dir(), opts.blessed),
                                          opts.blessed)
                opts.aot_info.update(blessed=opts.blessed["name"],
                                     module_sha256=opts.blessed["wasm_sha256"],
                                     aot_sha256=opts.blessed["aot_sha256"])
            elif opts.aot:
                # Compiled (or from the cache) before anything boots; a failure fails the run.
                # The module's path resolved once (the interpreter follows a symlink too);
                # read_module then refuses one in its place.
                data = wbcache.compiled(
                    wbaot.read_module(os.path.realpath(opts.module)),
                    wbaot.bundle_dir(work_dir()), info=opts.aot_info)
            if opts.aot:
                # One private copy for this run, cold or pooled: what goes on the input disk.
                aot_dir = tempfile.mkdtemp(prefix="wasmbox-aot.")  # 0700
                opts.aot_path = os.path.join(aot_dir, "module.aot")
                fd = os.open(opts.aot_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC,
                             0o600)
                with os.fdopen(fd, "wb") as f:
                    f.write(data)
                mark("aot")
            if opts.pool and opts.blessed:
                why = "a blessed runtime runs cold (ADR 0009 decision 11)"
            elif opts.pool:
                result, stdout, stderr = run_pooled(opts, opts.module, opts.args)
                if result is None:
                    why = stdout
            if result is None:
                result, stdout, stderr = run(opts, opts.module, opts.args)
                if opts.pool:
                    result["pool_fallback"] = why
        except (RuntimeError, ValueError, OSError, subprocess.CalledProcessError) as e:
            result, stdout, stderr = {"status": "host-error", "code": None,
                                      "error": str(e)}, b"", b""
    finally:
        if aot_dir:
            shutil.rmtree(aot_dir, ignore_errors=True)
    result.setdefault("monitor", opts.monitor_used)
    if opts.monitor_why:
        result.setdefault("monitor_fallback", opts.monitor_why)
    if opts.pool_skipped:
        result["pool_skipped"] = POOL_SKIPPED
    result["mode"] = "aot-blessed" if opts.blessed else "aot" if opts.aot else "interp"
    result.update(opts.aot_info)
    if blessed_note:
        result["blessed_note"] = blessed_note
    sys.stdout.buffer.write(stdout)
    sys.stdout.buffer.flush()
    sys.stderr.buffer.write(stderr)
    if result["status"] not in ("exit",):
        sys.stderr.write("wasmbox: %s%s\n" % (result["status"],
                                              ": " + result["error"] if result.get("error") else ""))
    if opts.json:
        mark("output")
        # When each step ended, in ms from the launcher's first statement; "start" is that
        # moment on CLOCK_MONOTONIC (seconds), so a caller can place the steps on its own clock.
        result["timeline"] = {"start": T_START, "ms": TIMELINE}
        text = json.dumps(result, indent=2, sort_keys=True) + "\n"
        if opts.json == "-":
            sys.stderr.write(text)
        else:
            with open(opts.json, "w") as f:
                f.write(text)
    # Everything is written: exit without the interpreter's teardown (tens of ms on the Pi).
    sys.stdout.flush()
    sys.stderr.flush()
    os._exit(exit_status(result))


if __name__ == "__main__":
    main()
