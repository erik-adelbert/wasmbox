"""WasmBox's guest pool (ADR 0006): paused, unbooted QEMUs, each used once.

The pool spawns QEMUs with -S, waits until QMP answers (the machine is built, no guest code has
run), and hands one slot's disks to one client of its own uid, as descriptors. The client
writes the run's input and asks for the run; the pool sends QMP cont, forwards the console,
enforces the run's time and CPU limits, and reports QEMU's exit and its own rusage (wait4).

The pool parses no disk, touches no path from a request and copies nothing back: the client
does all of that, as the caller. What it reads: frames from clients of its uid (SO_PEERCRED),
QMP replies, and the guests' console bytes, which it only forwards. Linux and host QEMU only.

Wire format, both ways: a frame is a type byte, a 4-byte little-endian length, then the payload.
Type J is a JSON object; type C is console bytes (pool to client only). The pool's reply to
"take" carries the slot's in.img and out.img descriptors (SCM_RIGHTS).

  client: {"op": "take", "needs": {LIMIT: N, ...}, "match": {"accel": A, "kernel_sha256": H}}
          or, instead of hashing the kernel, "match": {"accel": A, "kernel_sha256": null,
          "kernel_stat": [DEV, INO, SIZE, MTIME_NS, CTIME_NS]}: the kernel file the pool hashed,
          if its stat matches (else no slot "of that kernel", and the client sends the hash)
  pool:   {"ok": true, "slot": ID, "limits": {...}, "accel": A, "kernel": NAME,
          "kernel_sha256": H, "age_ms": T} + 2 descriptors; or {"ok": false, "error": WHY}
          (no matching paused slot, or a need above a slot's limit: nothing is taken, and the
          client runs cold)
  client: {"op": "status"}  (no slot taken)
  pool:   {"spawned": N, "paused": N, "taken": N, "running": N, "accel": A, ...}
  client: {"op": "go", "timeout": SECONDS, "cpu_ms": N or null}  (soon after take)
  pool:   C frames, then {"op": "done", "returncode": RC, "stopped": null|"timeout"|
          "cpu-limit"|"pool", "seconds": S, "cpu_ms": N, "cpu_at_cont_ms": N, "maxrss_kib": N,
          "t_cont": T, "t_reaped": T (time.monotonic(): the go, and QEMU gone),
          "console_dropped": N, "error": null or WHY}

A slot's states go one way: spawned -> paused -> taken -> running -> dead. A client that
disconnects before its run ends, or doesn't send go in time, gets its slot killed. Each QEMU
dies with the pool (PR_SET_PDEATHSIG); a running one also has the kernel's CPU backstop
(RLIMIT_CPU, set at cont). A pool that starts kills the QEMUs an earlier one left in its
directory, by its cgroup (each slot has one: Cgroups) or, without, by command line. The client
checks that the pool runs as its own uid.
"""

import array
import fcntl
import json
import os
import resource
import selectors
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import time

FRAME = struct.Struct("<cI")
MAX_JSON = 64 << 10  # a control message, either way
CLIENT_BUF_MAX = 1 << 20  # console bytes queued for a slow client; past this they're dropped
MAX_CLIENTS = 256
PRE_RUN_KEEP = 4096  # QEMU's own output before cont, kept for the pool's log
SPAWN_BACKOFF = 1.0  # seconds before respawning after a slot died before its run
RACY_S = 2  # seconds a kernel's ctime must be old before its stat stands for its hash
TAKEN_HOLD = 0.1  # seconds the refill waits for a taken slot's go (#83)
KILLED_HOLD = 1.0  # seconds the refill waits for a killed slot to be reaped and removed
SPAWN_TIMEOUT = 120.0  # spawned to paused, or the slot is killed
TAKE_TIMEOUT = 10.0  # taken to go, or the slot is killed
QMP_REPLY_TIMEOUT = 10.0  # cont sent to its reply
SUN_PATH_MAX = 107
PR_SET_PDEATHSIG = 1
PR_SET_THP_DISABLE = 41  # inherited across fork and exec (#105)
THP_MODES = ("host", "off")


# --- processes -------------------------------------------------------------------------------

def cpu_ms(pid):
    """CPU time (user + system, all threads) of a process, in ms; None if unknown."""
    try:
        with open("/proc/%d/stat" % pid) as f:
            fields = f.read().rsplit(")", 1)[1].split()
        return (int(fields[11]) + int(fields[12])) * 1000 // os.sysconf("SC_CLK_TCK")
    except (OSError, ValueError, IndexError):
        return None


def reap(proc, block):
    """Reap QEMU with wait4: its own rusage, never RUSAGE_CHILDREN (which, in a process that
    reaps many guests, sums them all; ADR 0006). Sets proc.returncode once QEMU is gone; returns
    its rusage, or None (still running, or no rusage: test proc.returncode)."""
    if proc.returncode is not None:
        return getattr(proc, "rusage", None)
    try:
        pid, status, ru = os.wait4(proc.pid, 0 if block else os.WNOHANG)
    except ChildProcessError:  # SIGCHLD ignored (inherited): the kernel reaped it, as Popen
        proc.returncode, proc.rusage = 0, None  # assumes, with no status or rusage
        return None
    if pid == 0:
        return None
    proc.returncode = os.waitstatus_to_exitcode(status)
    proc.rusage = ru
    return ru


def stop(proc, container):
    """Make sure QEMU is gone and reaped."""
    if proc.returncode is None:
        reap(proc, False)
    if proc.returncode is None:
        if container:
            subprocess.run(["docker", "kill", container], capture_output=True)
        os.killpg(proc.pid, signal.SIGKILL)
        reap(proc, True)


def rusage_fields(ru):
    """(cpu ms, peak RSS KiB) of a wait4 rusage."""
    rss = ru.ru_maxrss // 1024 if sys.platform == "darwin" else ru.ru_maxrss
    return int((ru.ru_utime + ru.ru_stime) * 1000), rss


CGROUP_FS = "/sys/fs/cgroup"
CGROUP_CONTROLLERS = ("cpu", "memory", "pids")
POOL_CPU_WEIGHT = 10000  # the pool's own leaf: enforcement runs first under load (max 10000)
SLOT_CPU_WEIGHT = 100
SLOT_PIDS_MAX = 512  # QEMU's threads
QEMU_OOM_SCORE_ADJ = 500  # raised in each QEMU (unprivileged): the OOM killer prefers them


def _write(path, text):
    with open(path, "w") as f:
        f.write(text)


def _read(path):
    with open(path) as f:
        return f.read()


class Cgroups:
    """The pool's delegated cgroup v2 (ADR 0006): the pool moves itself into DIR/pool, and each
    slot's QEMU runs in DIR/slot-ID, with memory.max (guest RAM plus QEMU's overhead, no swap,
    the whole slot killed on OOM), pids.max and a CPU weight below the pool's. A slot is
    killed with cgroup.kill, every thread of it; an earlier pool's slots are found the same
    way. The pool needs DIR delegated to its uid, with the cpu, memory and pids controllers
    (systemd: Delegate= on the pool's unit, or `systemd-run --user --scope -p Delegate=yes`),
    and DIR to itself: one pool per DIR.

    These limits hold against the guest, not against a QEMU the guest escaped into: that QEMU
    runs as the pool's uid, so it could rewrite its own slot's limits or move itself into
    DIR/pool (seccomp doesn't stop open/write). A uid per slot is ADR 0006's stronger fix."""

    def __init__(self, path, log):
        self.path = path
        self.log = log
        self.warned_swap = False

    @staticmethod
    def own():
        with open("/proc/self/cgroup") as f:
            for line in f:
                if line.startswith("0::"):
                    return CGROUP_FS + line[3:].strip().rstrip("/")
        raise RuntimeError("no cgroup v2 for this process")

    def setup(self):
        p = self.path
        if os.statvfs(p).f_flag & os.ST_RDONLY:
            raise RuntimeError("cgroupfs is read-only here (systemd's ProtectControlGroups=?)")
        if not os.path.exists(os.path.join(p, "cgroup.kill")):
            raise RuntimeError("no cgroup.kill in %s (needs Linux 5.14 or later)" % p)
        missing = set(CGROUP_CONTROLLERS) - set(_read(os.path.join(p, "cgroup.controllers"))
                                                .split())
        if missing:
            raise RuntimeError("cgroup %s lacks the %s controller(s)" % (
                p, " ".join(sorted(missing))))
        for name in ("cgroup.procs", "cgroup.subtree_control"):
            if not os.access(os.path.join(p, name), os.W_OK):
                raise RuntimeError("cgroup %s is not delegated to this user" % p)
        leaf = os.path.join(p, "pool")
        os.makedirs(leaf, exist_ok=True)
        _write(os.path.join(leaf, "cgroup.procs"), str(os.getpid()))
        others = _read(os.path.join(p, "cgroup.procs")).split()
        if others:
            raise RuntimeError("cgroup %s holds other processes (%s): run the pool alone in it"
                               % (p, " ".join(others[:5])))
        mates = [q for q in _read(os.path.join(leaf, "cgroup.procs")).split()
                 if q != str(os.getpid())]
        if mates:  # another pool: its slots are not leftovers
            raise RuntimeError("cgroup %s already has a pool (pid %s)" % (p, mates[0]))
        _write(os.path.join(p, "cgroup.subtree_control"),
               " ".join("+" + c for c in CGROUP_CONTROLLERS))
        _write(os.path.join(leaf, "cpu.weight"), str(POOL_CPU_WEIGHT))

    def slot_path(self, sid):
        return os.path.join(self.path, "slot-" + sid)

    def new_slot(self, sid, memory_max):
        d = self.slot_path(sid)
        os.mkdir(d)
        try:
            _write(os.path.join(d, "memory.max"), str(memory_max))
            _write(os.path.join(d, "memory.oom.group"), "1")
            try:
                _write(os.path.join(d, "memory.swap.max"), "0")
            except FileNotFoundError:  # swap accounting is off: the slot can't be kept off swap
                if not self.warned_swap:
                    self.warned_swap = True
                    self.log("no memory.swap.max (swap accounting off): slots may swap")
            _write(os.path.join(d, "pids.max"), str(SLOT_PIDS_MAX))
            _write(os.path.join(d, "cpu.weight"), str(SLOT_CPU_WEIGHT))
        except BaseException:
            self.remove(sid)
            raise
        return os.path.join(d, "cgroup.procs")

    def kill(self, sid):
        try:
            _write(os.path.join(self.slot_path(sid), "cgroup.kill"), "1")
        except FileNotFoundError:
            pass

    def oom(self, sid):
        """None, "slot" (QEMU passed the slot's memory.max) or "host" (the host ran out and
        its OOM killer picked this slot)."""
        ev = {}
        try:
            for line in _read(os.path.join(self.slot_path(sid), "memory.events")).splitlines():
                k, v = line.split()
                ev[k] = int(v)
        except (OSError, ValueError):
            return None
        if ev.get("oom", 0):
            return "slot"
        if ev.get("oom_kill", 0):
            return "host"
        return None

    def memory_peak(self, sid):
        try:
            return int(_read(os.path.join(self.slot_path(sid), "memory.peak")))
        except (OSError, ValueError):
            return None

    def remove(self, sid):
        """rmdir once empty; False while it still holds a process."""
        try:
            os.rmdir(self.slot_path(sid))
        except FileNotFoundError:
            pass
        except OSError:
            return False
        return True

    def kill_leftovers(self):
        """Every slot cgroup an earlier pool left: killed whole, then removed."""
        for name in os.listdir(self.path):
            if not name.startswith("slot-"):
                continue
            sid = name[5:]
            self.log("killing an earlier pool's slot %s (cgroup)" % sid)
            self.kill(sid)
            end = time.monotonic() + 10
            while not self.remove(sid):
                if time.monotonic() > end:
                    raise RuntimeError("an earlier pool's slot cgroup %s won't empty"
                                       % self.slot_path(sid))
                time.sleep(0.05)


def thp_off_fn():
    """A pre-exec step that keeps the child, and what it execs, off transparent huge pages
    (#95, #105). Loaded here, in the parent: the child only calls it. The CLI imports ctypes
    for this only, and only with --thp off. OSError where there is no prctl (not Linux)."""
    import ctypes
    try:
        prctl = ctypes.CDLL(None, use_errno=True).prctl
    except (AttributeError, OSError):
        raise OSError("--thp off needs Linux's prctl(PR_SET_THP_DISABLE)") from None
    one, zero = ctypes.c_ulong(1), ctypes.c_ulong(0)

    def off():
        if prctl(PR_SET_THP_DISABLE, one, zero, zero, zero) != 0:
            os._exit(127)
    return off


def thp_off_self():
    """Turn transparent huge pages off for this process and what it execs from now on (ADR 0008
    decision 2: set before the spawn, so QEMU inherits it without a pre-exec step). Raises
    OSError where it can't."""
    import ctypes
    try:
        prctl = ctypes.CDLL(None, use_errno=True).prctl
    except (AttributeError, OSError):
        raise OSError("--thp off needs Linux's prctl(PR_SET_THP_DISABLE)") from None
    if prctl(PR_SET_THP_DISABLE, ctypes.c_ulong(1), ctypes.c_ulong(0), ctypes.c_ulong(0),
             ctypes.c_ulong(0)) != 0:
        raise OSError(ctypes.get_errno(), "prctl(PR_SET_THP_DISABLE) failed")


# QEMU's allowlist (ADR 0010; wbjail.run_program): wbjail's filter, QEMU's own, and the list.
RUN_FILTERS = 3
UNFILTERED = "the guest ran without QEMU's system-call allowlist (ADR 0010)"
FILTER_GRACE = 0.5  # seconds a running slot's QEMU may show too few filters


def _seccomp_filters(pid):
    """How many seccomp filters the process has (Linux 5.9+), or None."""
    try:
        for line in _read("/proc/%d/status" % pid).splitlines():
            if line.startswith("Seccomp_filters:"):
                return int(line.split()[1])
    except (OSError, ValueError, IndexError):
        pass
    return None


def _slot_child(parent, cgroup_procs, thp="host", jail=None):
    """In the QEMU child, before exec: into the slot's cgroup first (everything after is
    accounted there), no core dump of guest RAM, preferred by the OOM killer, killed if the
    pool dies. Runs in the pool, and the returned setup in the child: the import, libc's
    loading and prctl's lookup happen here, not after the fork (the CLI imports ctypes only
    for --thp off: #83)."""
    import ctypes
    prctl = ctypes.CDLL(None, use_errno=True).prctl
    thp_off = thp_off_fn() if thp == "off" else None

    def setup():
        if cgroup_procs is not None:  # raises: Popen fails in the pool, which backs off
            _write(cgroup_procs, str(os.getpid()))
        try:  # only raised: never below what it inherited
            cur = int(_read("/proc/self/oom_score_adj"))
            if cur < QEMU_OOM_SCORE_ADJ:
                _write("/proc/self/oom_score_adj", str(QEMU_OOM_SCORE_ADJ))
        except (OSError, ValueError):
            pass
        hard = resource.getrlimit(resource.RLIMIT_CORE)[1]  # as wbcli.no_core (ADR 0014)
        resource.setrlimit(resource.RLIMIT_CORE, (min(1, hard),) * 2 if hard >= 0 else (1, 1))
        if thp_off:
            thp_off()
        if prctl(PR_SET_PDEATHSIG, signal.SIGKILL, 0, 0, 0) != 0:
            os._exit(127)
        if os.getppid() != parent:  # the pool died before prctl
            os._exit(127)
        if jail:  # last: the cgroup and /proc writes above are outside its allowlist
            jail.setup()
    return setup


def stat_key(st):
    """A file's identity and version: ctime can't be set back, so a rewrite changes it."""
    return [st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns]


def file_sha256(path):
    import hashlib  # only when hashing: wasmbox run's start-up doesn't pay for it (#83)
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# --- frames ----------------------------------------------------------------------------------

def peer_uid(sock):
    creds = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    return struct.unpack("3i", creds)[1]


def frame(kind, data):
    return FRAME.pack(kind, len(data)) + data


def jframe(obj):
    return frame(b"J", json.dumps(obj, sort_keys=True).encode())


class Frames:
    """Splits a byte stream into frames; refuses oversized or unknown ones."""

    def __init__(self, kinds, limit):
        self.buf = bytearray()
        self.kinds = kinds
        self.limit = limit

    def feed(self, data):
        self.buf += data
        out = []
        while len(self.buf) >= FRAME.size:
            kind, n = FRAME.unpack_from(self.buf)
            if kind not in self.kinds or n > self.limit:
                raise ValueError("bad frame")
            if len(self.buf) < FRAME.size + n:
                break
            data = bytes(self.buf[FRAME.size:FRAME.size + n])
            del self.buf[:FRAME.size + n]
            if kind == b"J":
                try:
                    obj = json.loads(data)
                except (ValueError, RecursionError):
                    raise ValueError("bad message")
                if not isinstance(obj, dict):
                    raise ValueError("bad message")
                data = obj
            out.append((kind, data))
        return out


# --- the pool --------------------------------------------------------------------------------

class Slot:
    def __init__(self, pool):
        self.id = os.urandom(8).hex()  # also the boot tag: [0-9a-f]{16}
        self.dir = os.path.join(pool.root, "slot-" + self.id)
        self.in_path = os.path.join(self.dir, "in.img")
        self.out_path = os.path.join(self.dir, "out.img")
        self.qmp_path = os.path.join(self.dir, "qmp.sock")
        self.kernel_sha256 = pool.kernel_sha256
        os.mkdir(self.dir, 0o700)
        try:
            old = os.umask(0o077)
            try:
                with open(self.in_path, "wb") as f:  # sparse and zero; never resized after this
                    f.truncate(pool.limits["in_size"])
                out_size = pool.make_output(self.out_path)
            finally:
                os.umask(old)
            if out_size != pool.limits["out_size"]:
                raise OSError("output disk of %d bytes, not %d" % (
                    out_size, pool.limits["out_size"]))
            cmd = pool.make_cmd(self.dir, self.id) + [
                "-S", "-qmp", "unix:%s,server=on,wait=off" % self.qmp_path]
            procs = pool.cgroups.new_slot(self.id, pool.slot_memory_max) \
                if pool.cgroups else None
            jail = pool.confine(self.dir) if pool.confine else None
            try:
                self.proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL,
                                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                             start_new_session=True,
                                             preexec_fn=_slot_child(os.getpid(), procs,
                                                                    pool.thp, jail))
            finally:
                if jail:
                    jail.close()
        except BaseException:
            shutil.rmtree(self.dir, ignore_errors=True)
            if pool.cgroups:
                pool.cgroups.remove(self.id)
            raise
        os.set_blocking(self.proc.stdout.fileno(), False)
        self.state = "spawned"
        self.filter_checked = False
        self.filter_seen = None  # when the count was first found short
        self.born = time.monotonic()
        self.paused_at = None
        self.taken_at = None
        self.qmp = None
        self.qmp_buf = b""
        self.qmp_step = None
        self.qmp_sent = None
        self.pre = bytearray()
        self.eof = False
        self.client = None
        self.t0 = None
        self.deadline = None
        self.cpu_limit = None
        self.cpu0 = None
        self.stopped = None
        self.error = None
        self.killed = False
        self.killed_at = None
        self.backstop_s = None


class Client:
    def __init__(self, conn):
        self.conn = conn
        self.frames = Frames((b"J",), MAX_JSON)
        self.out = bytearray()
        self.dropped = 0
        self.slot = None
        self.closed = False


class Pool:
    """size paused slots of one class. make_cmd(slot_dir, tag) is the QEMU command without -S
    and QMP; make_output(path) creates the output disk and returns its size; limits are what
    a slot offers (numbers: guest_ram_mib, memory, out_cap, tree_cap, in_size, out_size);
    kernel is the kernel file, accel what QEMU runs on. At most 2 x size QEMUs live: size
    spawned or paused, size taken or running. max_age: a paused slot older is replaced."""

    def __init__(self, root, size, make_cmd, make_output, limits, kernel, accel,
                 max_age=3600.0, log=None, cgroup=None, memory_overhead=256 << 20, thp="host",
                 confine=None, qemu_filter=False):
        self.root = root
        # The slots' QEMUs get their allowlist at the first KVM_RUN (ADR 0010; confine sets
        # it up): checked on each run when the guest first prints.
        self.qemu_filter = bool(qemu_filter)
        # Above the pool's own count: a filter the pool runs under is inherited by QEMU.
        self.filters_needed = (_seccomp_filters(os.getpid()) or 0) + RUN_FILTERS
        self.confine = confine  # confine(slot_dir): the slot's QEMU's jail (wbjail), or None
        self.cgroup_path = cgroup  # a delegated cgroup v2 directory, or None: no cgroups
        self.cgroups = None
        self.slot_memory_max = limits["guest_ram_mib"] * (1 << 20) + memory_overhead
        self.cgroup_pending = []  # slot ids whose cgroup still held a process at finish
        self.size = size
        self.make_cmd = make_cmd
        self.make_output = make_output
        self.limits = dict(limits)
        self.kernel = kernel
        self.accel = accel
        if thp not in THP_MODES:
            raise ValueError("thp: one of %s" % ", ".join(THP_MODES))
        self.thp = thp
        self.max_age = max_age
        # Long enough to write a full input disk at 16 MiB/s (an SD card, say).
        self.take_timeout = TAKE_TIMEOUT + self.limits["in_size"] / (16 << 20)
        self.log = log or (lambda msg: sys.stderr.write("wasmbox pool: %s\n" % msg))
        self.sel = selectors.DefaultSelector()
        self.slots = []
        self.clients = 0
        self.next_spawn = 0.0
        self.next_kernel_check = 0.0
        self.kernel_stat = None
        self.kernel_sha256 = None
        self.listen_paused_until = None
        self.running = True
        self.sock_path = os.path.join(root, "pool.sock")
        self.listener = None

    # setup and teardown

    def open(self):
        if len(os.path.join(self.root, "slot-" + "0" * 16, "qmp.sock")) > SUN_PATH_MAX:
            raise RuntimeError("%s is too long a path for the slots' QMP sockets" % self.root)
        os.makedirs(self.root, 0o700, exist_ok=True)
        st = os.lstat(self.root)
        if not os.path.isdir(self.root) or os.path.islink(self.root) or \
                st.st_uid != os.getuid() or st.st_mode & 0o077:
            raise RuntimeError("%s must be a directory of this user's, mode 0700" % self.root)
        self.lock = os.open(os.path.join(self.root, "pool.lock"),
                            os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600)
        try:
            fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError("another pool runs in %s" % self.root)
        if self.cgroup_path:
            self.cgroups = Cgroups(self.cgroup_path, self.log)
            self.cgroups.setup()
            self.cgroups.kill_leftovers()
        self.kill_leftovers()
        for name in os.listdir(self.root):  # an earlier pool's slots hold earlier runs' data
            p = os.path.join(self.root, name)
            if name.startswith("slot-"):
                shutil.rmtree(p, ignore_errors=True)
            elif name == "pool.sock":
                os.unlink(p)
        self.check_kernel()
        self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        old = os.umask(0o177)
        try:
            self.listener.bind(self.sock_path)
        finally:
            os.umask(old)
        self.listener.listen(64)
        self.listener.setblocking(False)
        self.sel.register(self.listener, selectors.EVENT_READ, ("listen", None))

    def kill_leftovers(self):
        """QEMUs of this uid whose command line names one of this directory's slots: an
        earlier pool's, which PR_SET_PDEATHSIG didn't take down (it was another QEMU's parent
        that died, say). A cgroup per slot will find them better."""
        mark = (os.path.join(self.root, "slot-")).encode()
        for pid in os.listdir("/proc"):
            if not pid.isdigit():
                continue
            try:
                if os.stat("/proc/" + pid).st_uid != os.getuid():
                    continue
                with open("/proc/%s/cmdline" % pid, "rb") as f:
                    cmd = f.read().split(b"\0")
            except OSError:
                continue
            if cmd and os.path.basename(cmd[0]).startswith(b"qemu-system") and \
                    any(mark in a for a in cmd):
                self.log("killing an earlier pool's QEMU, pid %s" % pid)
                try:
                    os.kill(int(pid), signal.SIGKILL)
                except OSError:
                    pass

    def close(self):
        """Stop: every QEMU killed and reaped, its client told, the socket removed."""
        for s in list(self.slots):
            s.stopped = s.stopped or "pool"
            self.kill_proc(s)
            reap(s.proc, True)
            self.finish(s)
        for c in [k.data[1] for k in list(self.sel.get_map().values()) if k.data[0] == "client"]:
            self.flush(c)
            self.drop(c)
        if self.listener:
            try:
                self.sel.unregister(self.listener)
            except (KeyError, ValueError):
                pass
            self.listener.close()
            try:
                os.unlink(self.sock_path)
            except OSError:
                pass

    # the loop

    def serve(self, until=None):
        """Run until self.running is false (SIGTERM, SIGINT) or until() returns true."""
        while self.running and not (until and until()):
            try:
                self.refill()
            except Exception as e:
                self.log("refill: %r" % e)
                self.next_spawn = time.monotonic() + SPAWN_BACKOFF
            for key, ev in self.sel.select(self.tick_interval()):
                what, obj = key.data
                try:
                    if what == "listen":
                        self.accept()
                    elif what == "client" and not obj.closed:
                        self.client_event(obj, ev)
                    elif what == "console" and obj.state != "dead":
                        self.console(obj)
                    elif what == "qmp" and obj.state != "dead":
                        self.qmp_read(obj)
                except Exception as e:  # one event's failure never stops the others' limits
                    self.log("%s event failed: %r" % (what, e))
                    if what == "client":
                        self.drop(obj)
                    elif what in ("console", "qmp"):
                        obj.error = obj.error or "pool: %r" % e
                        self.kill_proc(obj)
            self.tick()

    def tick_interval(self):
        # Spawning slots, and the slots refill() holds for: their end is seen at once.
        if any(s.state == "spawned" for s in self.slots) or self.holding(time.monotonic()):
            return 0.005
        if any(s.state == "running" for s in self.slots):
            return 0.02
        return 0.2

    def check_kernel(self):
        """The kernel's sha256, recomputed when its file changes: paused slots of an older
        kernel are replaced."""
        key = stat_key(os.stat(self.kernel))
        if key != self.kernel_stat:
            sha = file_sha256(self.kernel)
            # The hash is that stat's only if the file didn't change while it was read, and
            # only once its ctime is RACY_S old: a rewrite within a coarse timestamp's tick
            # could leave the same stat. Until then the next check hashes it again, and no
            # client matches by stat (they send the hash).
            stable = stat_key(os.stat(self.kernel)) == key and \
                time.time_ns() - key[4] >= RACY_S * 10**9
            self.kernel_stat = key if stable else None
            if self.kernel_sha256 is not None and sha != self.kernel_sha256:
                self.log("the kernel changed: replacing paused slots")
            self.kernel_sha256 = sha
        for s in self.slots:
            if s.state in ("spawned", "paused") and s.kernel_sha256 != self.kernel_sha256:
                self.kill_proc(s)

    def holding(self, now):
        """Spawning a slot holds this loop (tens of ms on the Pi). Not while a slot just handed
        out waits for its client's go (TAKEN_HOLD at most), nor before a killed slot is reaped
        and gone (KILLED_HOLD at most): the go, and the end of a slot, come first. Never with
        no paused slot left: then the next take needs one."""
        if not any(s.state == "paused" and not s.killed for s in self.slots):
            return False
        return any((s.state == "taken" and not s.killed and now - s.taken_at < TAKEN_HOLD) or
                   (s.killed and s.state != "dead" and now - s.killed_at < KILLED_HOLD)
                   for s in self.slots)

    def refill(self):
        now = time.monotonic()
        if now >= self.next_kernel_check:
            self.next_kernel_check = now + 1.0
            try:
                self.check_kernel()
            except OSError as e:
                self.log("kernel: %s" % e)
                self.next_spawn = now + SPAWN_BACKOFF
        if self.holding(now):
            return
        live = [s for s in self.slots if s.state != "dead" and not s.killed]
        while sum(s.state in ("spawned", "paused") for s in live) < self.size and \
                len(live) < 2 * self.size and now >= self.next_spawn:
            try:
                s = Slot(self)
            except Exception as e:
                self.log("spawn failed: %r" % e)
                self.next_spawn = now + SPAWN_BACKOFF
                return
            self.slots.append(s)
            live.append(s)
            self.sel.register(s.proc.stdout, selectors.EVENT_READ, ("console", s))

    def tick(self):
        now = time.monotonic()
        if self.cgroup_pending:
            self.cgroup_pending = [i for i in self.cgroup_pending if not self.cgroups.remove(i)]
        if self.listen_paused_until is not None and now >= self.listen_paused_until:
            self.listen_paused_until = None
            self.sel.register(self.listener, selectors.EVENT_READ, ("listen", None))
        for s in list(self.slots):
            try:
                self.tick_slot(s, now)
            except Exception as e:  # this slot dies, the others' limits hold
                self.log("slot %s: %r" % (s.id, e))
                s.error = s.error or "pool: %r" % e
                try:
                    self.kill_proc(s)
                    reap(s.proc, False)  # never blocks: a later tick finishes it otherwise
                    if s.proc.returncode is not None:
                        self.finish(s)
                except Exception as e2:  # it can't even be finished: forget it
                    self.log("slot %s: %r" % (s.id, e2))
                    if s in self.slots:
                        self.slots.remove(s)

    def tick_slot(self, s, now):
        if s.state == "spawned":
            if now - s.born > SPAWN_TIMEOUT:
                s.error = "not paused within %ds" % SPAWN_TIMEOUT
                self.kill_proc(s)
            else:
                self.qmp_connect(s)
        elif s.state == "paused" and now - s.paused_at > self.max_age:
            self.kill_proc(s)
        elif s.state == "taken" and now - s.taken_at > self.take_timeout:
            s.error = "no go within %ds of take" % self.take_timeout
            self.kill_proc(s)
        elif s.state == "running" and not s.killed:
            self.filter_ok(s)
            if now >= s.deadline:
                s.stopped = s.stopped or "timeout"
                self.kill_proc(s)
            if s.cpu_limit is not None and not s.killed:
                used = cpu_ms(s.proc.pid)
                if used is not None and used - s.cpu0 > s.cpu_limit:
                    s.stopped = s.stopped or "cpu-limit"
                    self.kill_proc(s)
            if s.qmp_step == "cont" and now - s.qmp_sent > QMP_REPLY_TIMEOUT and \
                    not s.killed:
                s.error = "QMP cont: no reply"
                self.kill_proc(s)
        if s.state != "dead":
            reap(s.proc, False)
            if s.proc.returncode is not None:
                self.finish(s)

    # QMP

    def qmp_connect(self, s):
        if s.qmp is not None:
            return
        q = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        q.setblocking(False)  # never block the loop on a full backlog
        try:
            q.connect(s.qmp_path)
        except (FileNotFoundError, ConnectionRefusedError, BlockingIOError, InterruptedError):
            q.close()
            return
        except OSError as e:
            q.close()
            s.error = "QMP connect: %s" % e
            self.kill_proc(s)
            return
        s.qmp = q
        s.qmp_step = "greeting"
        self.sel.register(q, selectors.EVENT_READ, ("qmp", s))

    def qmp_send(self, s, data):
        """QMP commands are a few bytes on a fresh unix socket: they never block in practice;
        if one can't go whole, the slot dies."""
        try:
            n = s.qmp.send(data)
        except OSError as e:
            n, err = 0, e
        else:
            err = None
        if n != len(data):
            s.error = "QMP send: %s" % (err or "short write")
            self.kill_proc(s)
            return False
        return True

    def qmp_read(self, s):
        try:
            data = s.qmp.recv(65536)
        except BlockingIOError:
            return
        except OSError:
            data = b""
        if not data:
            self.sel.unregister(s.qmp)
            s.qmp.close()
            s.qmp = None
            if s.state in ("spawned", "paused", "taken") or s.qmp_step == "cont":
                s.error = s.error or "QMP closed"
                self.kill_proc(s)
            return
        s.qmp_buf = (s.qmp_buf + data)[-65536:]
        while b"\n" in s.qmp_buf:
            line, s.qmp_buf = s.qmp_buf.split(b"\n", 1)
            try:
                msg = json.loads(line)
            except (ValueError, RecursionError):
                continue
            if not isinstance(msg, dict) or "event" in msg:
                continue
            if "error" in msg:
                s.error = "QMP: %s" % str(msg["error"])[:200]
                self.kill_proc(s)
                return
            if s.qmp_step == "greeting" and "QMP" in msg:
                if self.qmp_send(s, b'{"execute":"qmp_capabilities"}\n'):
                    s.qmp_step = "capabilities"
            elif s.qmp_step == "capabilities" and "return" in msg:
                s.qmp_step = None
                if s.state == "spawned":
                    s.state = "paused"
                    s.paused_at = time.monotonic()
            elif s.qmp_step == "cont" and "return" in msg:
                s.qmp_step = None

    # clients

    def accept(self):
        try:
            conn, _ = self.listener.accept()
        except BlockingIOError:
            return
        except OSError as e:  # out of descriptors, say: stop accepting for a second
            self.log("accept: %s" % e)
            self.sel.unregister(self.listener)
            self.listen_paused_until = time.monotonic() + 1.0
            return
        try:
            uid = peer_uid(conn)
        except OSError:
            conn.close()
            raise
        if uid != os.getuid() or self.clients >= MAX_CLIENTS:
            self.log("refused a client (uid %d, %d clients)" % (uid, self.clients))
            conn.close()
            return
        conn.setblocking(False)
        self.clients += 1
        c = Client(conn)
        self.sel.register(conn, selectors.EVENT_READ, ("client", c))

    def client_event(self, c, ev):
        if ev & selectors.EVENT_WRITE:
            self.flush(c)
        if not ev & selectors.EVENT_READ or c.closed:
            return
        try:
            data = c.conn.recv(65536)
        except BlockingIOError:
            return
        except OSError:
            data = b""
        if not data:
            self.drop(c)
            return
        try:
            msgs = c.frames.feed(data)
        except ValueError:
            self.drop(c)
            return
        for _, m in msgs:
            if c.closed:
                return
            op = m.get("op")
            if op == "take" and c.slot is None and isinstance(m.get("needs", {}), dict) and \
                    isinstance(m.get("match", {}), dict):
                self.take(c, m.get("needs", {}), m.get("match", {}))
            elif op == "status" and c.slot is None:
                states = [s.state for s in self.slots]
                st = {k: states.count(k) for k in ("spawned", "paused", "taken", "running")}
                st.update(accel=self.accel, thp=self.thp, kernel_sha256=self.kernel_sha256,
                          qemu_filter="on" if self.qemu_filter else "off",
                          cgroup=self.cgroups.path if self.cgroups else None,
                          slot_memory_max=self.slot_memory_max if self.cgroups else None,
                          limits=self.limits)
                self.send(c, jframe(st))
            elif op == "go" and c.slot is not None and c.slot.state == "taken" and \
                    not c.slot.killed:
                self.go(c, m)
            else:
                self.drop(c)

    def take(self, c, needs, match):
        for k, v in sorted(needs.items()):
            if k not in self.limits or not isinstance(v, int) or isinstance(v, bool) or \
                    v > self.limits[k]:
                self.send(c, jframe({"ok": False, "error": "needs more than a slot: %s" % k}))
                return
        if match.get("accel", self.accel) != self.accel:
            self.send(c, jframe({"ok": False, "error": "the pool runs %s" % self.accel}))
            return
        # ADR 0008 decision 3: only an explicit --thp must match; a run that doesn't ask takes
        # a slot whatever the pool runs (its result reports the pool's).
        if "thp" in match and match["thp"] != self.thp:
            self.send(c, jframe({"ok": False, "error": "the pool runs THP %s" % self.thp}))
            return
        mine = "on" if self.qemu_filter else "off"
        if match.get("qemu_filter", mine) != mine:
            self.send(c, jframe({"ok": False,
                                 "error": "the pool runs QEMU's allowlist %s" % mine}))
            return
        want = match.get("kernel_sha256", self.kernel_sha256)
        if want is None and self.kernel_stat is not None and \
                match.get("kernel_stat") == self.kernel_stat:
            want = self.kernel_sha256  # the client's kernel is the file this pool hashed
        paused = [s for s in self.slots if s.state == "paused" and not s.killed and
                  s.kernel_sha256 == want]
        if not paused:
            self.send(c, jframe({"ok": False, "error": "no paused slot%s" % (
                "" if want == self.kernel_sha256 else " of that kernel")}))
            return
        s = min(paused, key=lambda x: x.paused_at)
        s.state = "taken"  # first: a slot is handed out once
        s.taken_at = time.monotonic()
        s.client = c
        c.slot = s
        fds = []
        try:
            fds = [os.open(s.in_path, os.O_RDWR | os.O_CLOEXEC),
                   os.open(s.out_path, os.O_RDWR | os.O_CLOEXEC)]
            msg = jframe({"ok": True, "slot": s.id, "limits": self.limits, "accel": self.accel,
                          "thp": self.thp, "qemu_filter": "on" if self.qemu_filter else "off",
                          "kernel": os.path.basename(os.path.dirname(self.kernel)),
                          "kernel_sha256": s.kernel_sha256,
                          "cgroup": bool(self.cgroups),
                          "age_ms": round((s.taken_at - s.paused_at) * 1000, 1)})
            self.flush(c)
            if c.out:
                raise OSError("client not reading")
            sent = c.conn.sendmsg([msg], [(socket.SOL_SOCKET, socket.SCM_RIGHTS,
                                           array.array("i", fds))])
            if sent != len(msg):
                c.out += msg[sent:]
                self.want_write(c)
        except OSError as e:
            self.log("slot %s: handing out failed: %s" % (s.id, e))
            self.drop(c)
        finally:
            for fd in fds:
                os.close(fd)

    def go(self, c, m):
        s = c.slot
        timeout = m.get("timeout")
        limit = m.get("cpu_ms")
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or \
                not 0 < timeout <= 86400 or (limit is not None and (
                    isinstance(limit, bool) or not isinstance(limit, int) or
                    not 1 <= limit <= 86400 * 1000)):
            self.drop(c)
            return
        s.cpu0 = cpu_ms(s.proc.pid) or 0
        s.cpu_limit = limit
        # The kernel's backstop, should the pool stop polling (or hang): --cpu-ms, else the
        # timeout at full use of every host CPU. SIGXCPU at the soft limit, SIGKILL a second on.
        budget = limit if limit is not None else int(timeout * 1000) * (os.cpu_count() or 1)
        s.backstop_s = -(-(s.cpu0 + budget) // 1000) + 1
        try:
            _, hard = resource.prlimit(s.proc.pid, resource.RLIMIT_CPU)
            if hard != resource.RLIM_INFINITY and hard < s.backstop_s + 1:
                raise OSError("QEMU's hard CPU limit (%ds) is below the run's" % hard)
            resource.prlimit(s.proc.pid, resource.RLIMIT_CPU, (s.backstop_s, s.backstop_s + 1))
        except OSError as e:
            s.error = "prlimit: %s" % e
            self.kill_proc(s)
            return
        s.t0 = time.monotonic()
        s.deadline = s.t0 + timeout
        s.state = "running"
        s.qmp_sent = s.t0
        if s.qmp is None:
            s.error = "QMP closed before cont"
            self.kill_proc(s)
        elif self.qmp_send(s, b'{"execute":"cont"}\n'):
            s.qmp_step = "cont"

    def send(self, c, data, console=False):
        if c.closed:
            return
        if len(c.out) + len(data) > CLIENT_BUF_MAX:
            if console:
                c.dropped += len(data)
                return
            if len(c.out) > CLIENT_BUF_MAX + MAX_JSON:  # a client that never reads
                self.drop(c)
                return
        c.out += data
        self.flush(c)

    def flush(self, c):
        if c.closed:
            return
        while c.out:
            try:
                n = c.conn.send(c.out)
            except BlockingIOError:
                self.want_write(c)
                return
            except OSError:
                self.drop(c)
                return
            del c.out[:n]
        self.sel.modify(c.conn, selectors.EVENT_READ, ("client", c))

    def want_write(self, c):
        self.sel.modify(c.conn, selectors.EVENT_READ | selectors.EVENT_WRITE, ("client", c))

    def drop(self, c):
        """The client is gone (or broke the protocol): its slot, if any, dies with it."""
        if c.closed:
            return
        c.closed = True
        self.clients -= 1
        try:
            self.sel.unregister(c.conn)
        except (KeyError, ValueError):
            pass
        c.conn.close()
        s = c.slot
        if s is not None and s.state != "dead":
            s.client = None
            self.kill_proc(s)

    # consoles and endings

    def console(self, s):
        try:
            data = os.read(s.proc.stdout.fileno(), 65536)
        except BlockingIOError:
            return
        except OSError:
            data = b""
        if not data:
            self.sel.unregister(s.proc.stdout)
            s.eof = True
            return
        if s.state == "running" and not self.filter_ok(s):
            return
        if s.state == "running" and s.client is not None:
            self.send(s.client, frame(b"C", data), console=True)
        elif s.state in ("spawned", "paused", "taken"):
            s.pre += data
            del s.pre[:-PRE_RUN_KEEP]

    def filter_ok(self, s):
        """A running slot's QEMU is under its allowlist, or not yet known not to be. Called
        on every console read and tick until the count is there. Console bytes mean the
        guest printed, so KVM_RUN has happened; but QEMU's own words can come first (its
        stderr is on this pipe), so the count may be short for FILTER_GRACE from the first
        look. Past that the slot is killed, and False returned."""
        if not self.qemu_filter or s.filter_checked or s.killed:
            return True
        n = _seccomp_filters(s.proc.pid)
        now = time.monotonic()
        if n is not None and n >= self.filters_needed:
            s.filter_checked = True
        elif s.filter_seen is None:
            s.filter_seen = now
        elif now - s.filter_seen > FILTER_GRACE:
            s.error = UNFILTERED
            self.kill_proc(s)
            return False
        return True

    def kill_proc(self, s):
        """SIGKILL, the whole slot's cgroup too; never waits: tick() reaps and finishes it."""
        if not s.killed:
            s.killed_at = time.monotonic()
        s.killed = True
        if self.cgroups:
            self.cgroups.kill(s.id)
        if s.proc.returncode is None:
            try:
                os.killpg(s.proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass

    def finish(self, s):
        """QEMU is gone: report to the client, delete the slot, never reuse it."""
        if s.state == "dead":
            return
        reaped = time.monotonic()
        was = s.state
        s.state = "dead"
        if not s.eof:
            try:
                self.sel.unregister(s.proc.stdout)
            except (KeyError, ValueError):
                pass
            try:  # the console's last bytes, if any are still in the pipe
                while True:
                    data = os.read(s.proc.stdout.fileno(), 65536)
                    if not data:
                        break
                    if was == "running" and s.client is not None:
                        self.send(s.client, frame(b"C", data), console=True)
            except OSError:
                pass
        s.proc.stdout.close()
        if s.qmp is not None:
            try:
                self.sel.unregister(s.qmp)
            except (KeyError, ValueError):
                pass
            s.qmp.close()
            s.qmp = None
        if was == "running" and self.qemu_filter and not s.filter_checked and not s.error:
            s.error = UNFILTERED  # gone before its filters were ever seen: not vouched for
        oom = self.cgroups.oom(s.id) if self.cgroups else None
        if oom and not (s.killed and s.stopped):  # the cause: what followed (QMP closed) isn't
            s.error = ("QEMU passed the slot's memory limit (%d MiB)" % (
                self.slot_memory_max >> 20) if oom == "slot" else
                "the host ran out of memory and killed this slot")
        if was in ("spawned", "paused") and s.stopped != "pool":
            expected = s.killed and s.error is None  # replaced: too old, or a new kernel
            if not expected:
                self.log("slot %s died %s (QEMU exit %s)%s: %s" % (
                    s.id, "before pausing" if was == "spawned" else "while paused",
                    s.proc.returncode, " " + s.error if s.error else "",
                    bytes(s.pre[-500:]).decode("utf-8", "replace")))
                self.next_spawn = time.monotonic() + SPAWN_BACKOFF
        c = s.client
        if c is not None and not c.closed:
            ru = getattr(s.proc, "rusage", None)
            cpu, rss = rusage_fields(ru) if ru is not None else (None, None)
            rc = s.proc.returncode
            if s.stopped is None and not oom and s.backstop_s and (rc == -signal.SIGXCPU or (
                    rc == -signal.SIGKILL and not s.killed and cpu is not None and
                    cpu >= s.backstop_s * 1000)):
                s.stopped = "cpu-limit"  # the kernel's backstop fired
            peak = self.cgroups.memory_peak(s.id) if self.cgroups else None
            done = {"op": "done", "returncode": s.proc.returncode, "stopped": s.stopped,
                    "cgroup_memory_peak_kib": None if peak is None else peak >> 10,
                    "seconds": round(time.monotonic() - s.t0, 3) if s.t0 else None,
                    "cpu_ms": None if cpu is None else max(cpu - (s.cpu0 or 0), 0),
                    "cpu_at_cont_ms": s.cpu0, "maxrss_kib": rss,
                    "console_dropped": c.dropped, "error": s.error,
                    "t_cont": s.t0, "t_reaped": reaped}
            self.send(c, jframe(done))
        shutil.rmtree(s.dir, ignore_errors=True)
        self.slots.remove(s)
        if self.cgroups and not self.cgroups.remove(s.id):
            self.cgroups.kill(s.id)  # a thread still exiting: removed by a later tick
            self.cgroup_pending.append(s.id)


# --- the client ------------------------------------------------------------------------------

class PoolClient:
    """One run through the pool. take() returns ((reply, in_fd, out_fd), None), or
    (None, why): the caller then runs cold."""

    def __init__(self, path, timeout=5.0):
        # Only a pool of this user's, in a directory only this user can change: anyone else
        # serving the path would get the run's input and forge its output.
        st = os.lstat(os.path.dirname(os.path.abspath(path)))
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o022:
            raise OSError("%s: not in a directory of this user's that only it can write"
                          % path)
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(timeout)
        try:
            self.sock.connect(path)
            if peer_uid(self.sock) != os.getuid():
                raise OSError("%s is served by another user" % path)
        except OSError:
            self.sock.close()
            raise
        self.frames = Frames((b"J", b"C"), max(MAX_JSON, 65536))
        self.pending = []

    def close(self):
        self.sock.close()

    def _reply(self):
        while not self.pending:
            data = self.sock.recv(65536)
            if not data:
                raise OSError("the pool closed the connection")
            self.pending += self.frames.feed(data)
        return self.pending.pop(0)

    def take(self, needs, match=None):
        self.sock.sendall(jframe({"op": "take", "needs": needs, "match": match or {}}))
        fds = array.array("i")
        try:
            while not self.pending:
                data, anc, _, _ = self.sock.recvmsg(65536, socket.CMSG_SPACE(2 * fds.itemsize))
                for level, typ, cdata in anc:
                    if level == socket.SOL_SOCKET and typ == socket.SCM_RIGHTS:
                        fds.frombytes(cdata[:len(cdata) - len(cdata) % fds.itemsize])
                if not data:
                    raise OSError("the pool closed the connection")
                self.pending += self.frames.feed(data)
            kind, reply = self.pending.pop(0)
            if kind != b"J":
                raise OSError("bad reply from the pool")
            if not reply.get("ok"):
                return None, str(reply.get("error"))
            if len(fds) != 2:
                raise OSError("the pool sent %d descriptors, not 2" % len(fds))
        except BaseException:
            for fd in fds:
                os.close(fd)
            raise
        return (reply, fds[0], fds[1]), None

    def status(self):
        self.sock.sendall(jframe({"op": "status"}))
        return self._reply()[1]

    def go(self, timeout, cpu_limit):
        self.sock.sendall(jframe({"op": "go", "timeout": timeout, "cpu_ms": cpu_limit}))

    def events(self, deadline):
        """Yield (b"C", bytes) and finally (b"J", done)."""
        while True:
            while self.pending:
                m = self.pending.pop(0)
                yield m
                if m[0] == b"J":
                    return
            left = deadline - time.monotonic()
            if left <= 0:
                raise OSError("no answer from the pool in time")
            self.sock.settimeout(left)
            data = self.sock.recv(1 << 17)
            if not data:
                raise OSError("the pool closed the connection during the run")
            self.pending += self.frames.feed(data)
