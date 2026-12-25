#!/usr/bin/env python3
"""QEMU's system-call allowlist once the guest runs (#212, ADR 0010).

A guest that escapes becomes QEMU. From QEMU's first KVM_RUN a preloaded library
(unikernel/host/wbshim.c) installs the list wbjail.run_program writes; anything outside it
kills QEMU. Four layers are tested, the first three on any arm64 Linux, emulated or not:

1. The list, decision by decision, with a BPF interpreter: what it allows, and that it is
   exactly this (every system-call number, with plain arguments): a change to the list has
   to change this test. `ioctl` by request, no executable and no file mapping, `clone` only
   for a thread, `tgkill` only on the process itself, nothing opened for writing.
2. The kernel enforcing it: a child process installs the list and makes one call. Calls
   inside it succeed; calls outside it kill the child with SIGSYS.
3. The library: without a filter, or with a malformed one, the program it is loaded into
   exits (125) before doing anything; with one, nothing is filtered until an ioctl(KVM_RUN),
   and from that call every thread of the process is.
4. The product under KVM (skipped by name elsewhere): runs end as they do without the list,
   cold and pooled, interpreted and AOT, and say `qemu_filter: on`; while a guest runs,
   every thread of its QEMU, cold and pooled, has three filters more than this test (a
   waiting slot's has two); a library that doesn't load stops the run with a host-error; a
   run that asks for no list doesn't take a slot that has one.
   The list is on by default there; the flag or WASMBOX_QEMU_FILTER=off turns it off, for
   diagnosis. Under emulation the flag is refused, and the default doesn't apply.

5. A guest kernel that makes QEMU ask KVM for something outside the list (#227): the flash
   probe kernel (flashprobe.c) writes to the machine's flash, and QEMU must remove a memory
   slot to emulate it. Under the list QEMU is killed there: the run is a host-error that
   says so, and the next run is normal. Without the list, and under emulation (the
   control, on any host), the write reaches the flash and the probe reads its table back.

Fail closed: a missing library is an error before QEMU starts.

Usage: tests/security/qemu/test_filter.py [MODULE_DIR]
MODULE_DIR defaults to the build's out/tests/rootfs, else the modules of out/tests/tests.cpio.
Needs the library (unikernel/build.sh); for layer 4 the product and aot kernels, the test
modules and the wamrc bundle; for layer 5 the flashprobe kernel.
"""
import ctypes
import errno
import hashlib
import json
import os
import platform
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time

# QEMU's own suite: wasmbox's default monitor is auto (ADR 0013), and under it a run that
# names a pool goes cold under Firecracker (ADR 0015).
os.environ["WASMBOX_MONITOR"] = "qemu"

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
HOST = os.path.join(ROOT, "unikernel", "host")
sys.path.insert(0, HOST)
sys.dont_write_bytecode = True
import wbcli  # noqa: E402
import wbjail  # noqa: E402

WASMBOX = os.path.join(HOST, "wasmbox")
PY = "/usr/bin/python3"
failures, count = [], 0


def check(name, cond, detail=""):
    global count
    count += 1
    print(("  ok    " if cond else "  FAIL  ") + name + ("" if cond else " %s" % (detail,)))
    if not cond:
        failures.append(name)


def skip(name, why):
    print("  skip  %s: %s" % (name, why))


if not sys.platform.startswith("linux") or platform.machine() != "aarch64":
    print("test_filter: arm64 Linux only")
    sys.exit(0)

KILL, ALLOW, ERRNO = 0x80000000, 0x7fff0000, 0x00050000
ENOSYS, EACCES = 38, 13
AARCH64 = 0xC00000B7
PID = 4242
N = wbjail.RUN_NR
PROG = wbjail.run_program(PID)


def decide(nr, args=(), arch=AARCH64, prog=PROG):
    """What the program returns for one call: a classic BPF interpreter, the few
    instructions the program uses."""
    args = [a & 0xFFFFFFFFFFFFFFFF for a in args] + [0] * (6 - len(args))
    data = struct.pack("=IIQ6Q", nr, arch, 0, *args)
    ins = [struct.unpack("=HBBI", prog[i:i + 8]) for i in range(0, len(prog), 8)]
    pc = acc = steps = 0
    while True:
        code, jt, jf, k = ins[pc]
        pc += 1
        steps += 1
        if steps > len(ins):
            raise ValueError("a backward jump")
        if code == 0x20:
            acc = struct.unpack_from("=I", data, k)[0]
        elif code == 0x15:
            pc += jt if acc == k else jf
        elif code == 0x54:
            acc &= k
        elif code == 0x06:
            return k
        else:
            raise ValueError("instruction %#x" % code)


# ---------------------------------------------------------------- 1. the list
print("the list (%d instructions)" % (len(PROG) // 8))
check("the program fits the library's buffer and the kernel's limit",
      len(PROG) % 8 == 0 and len(PROG) // 8 <= 1024, len(PROG))
THREAD = 0x3D0F00
CASES = [
    ("ioctl KVM_RUN", N["ioctl"], (5, 0xAE80), ALLOW),
    ("ioctl KVM_SET_ONE_REG", N["ioctl"], (5, 0x4010AEAC), ALLOW),
    ("ioctl TCSETS (the console)", N["ioctl"], (1, 0x5402), ALLOW),
    ("ioctl TCGETS2 (glibc 2.42's)", N["ioctl"], (1, 0x802C542A), ALLOW),
    ("ioctl KVM_SET_DEVICE_ATTR (a GICv3's tables at stop)", N["ioctl"], (5, 0x4018AEE1), ALLOW),
    ("ioctl KVM_GET_DIRTY_LOG", N["ioctl"], (5, 0x4010AE42), KILL),
    ("ioctl KVM_CREATE_VM", N["ioctl"], (5, 0xAE01), KILL),
    ("ioctl KVM_SET_USER_MEMORY_REGION", N["ioctl"], (5, 0x4020AE46), KILL),
    ("ioctl KVM_CREATE_DEVICE", N["ioctl"], (5, 0xC00CAEE0), KILL),
    ("ioctl FIONREAD", N["ioctl"], (1, 0x541B), KILL),
    ("ioctl TIOCSTI", N["ioctl"], (1, 0x5412), KILL),
    ("ioctl 0", N["ioctl"], (1, 0), KILL),
    ("mmap, read-write, private and anonymous", N["mmap"], (0, 4096, 3, 0x22), ALLOW),
    ("mmap, PROT_NONE, a stack", N["mmap"], (0, 4096, 0, 0x20022), ALLOW),
    ("mmap, PROT_EXEC", N["mmap"], (0, 4096, 4, 0x22), KILL),
    ("mmap, read and exec", N["mmap"], (0, 4096, 5, 0x22), KILL),
    ("mmap, read, write and exec", N["mmap"], (0, 4096, 7, 0x22), KILL),
    ("mmap, a file", N["mmap"], (0, 4096, 3, 0x02, 3), KILL),
    ("mmap, shared", N["mmap"], (0, 4096, 3, 0x21), KILL),
    ("mmap, MAP_FIXED over something", N["mmap"], (4096, 4096, 3, 0x32), KILL),
    ("mmap, allowed protection in the low half only", N["mmap"], (0, 4096, 3 | 1 << 32, 0x22),
     KILL),
    ("mmap, allowed flags in the low half only", N["mmap"], (0, 4096, 3, 0x22 | 1 << 40), KILL),
    ("mprotect, read-write", N["mprotect"], (0, 4096, 3), ALLOW),
    ("mprotect, none", N["mprotect"], (0, 4096, 0), ALLOW),
    ("mprotect, exec", N["mprotect"], (0, 4096, 4), KILL),
    ("mprotect, read and exec", N["mprotect"], (0, 4096, 5), KILL),
    ("mprotect, read, write and exec", N["mprotect"], (0, 4096, 7), KILL),
    ("madvise MADV_DONTNEED", N["madvise"], (0, 4096, 4), ALLOW),
    ("madvise MADV_MERGEABLE (KSM)", N["madvise"], (0, 4096, 12), KILL),
    ("madvise MADV_HUGEPAGE", N["madvise"], (0, 4096, 14), KILL),
    ("fcntl F_SETFL", N["fcntl"], (3, 4), ALLOW),
    ("fcntl F_OFD_SETLK", N["fcntl"], (3, 37), ALLOW),
    ("fcntl F_SETOWN", N["fcntl"], (3, 8), KILL),
    ("fcntl F_DUPFD", N["fcntl"], (3, 0), KILL),
    ("clone, a thread", N["clone"], (THREAD,), ALLOW),
    ("clone, a process (SIGCHLD)", N["clone"], (17,), KILL),
    ("clone, a thread in a new user namespace", N["clone"], (THREAD | 0x10000000,), KILL),
    ("clone, a thread without CLONE_THREAD", N["clone"], (THREAD & ~0x10000,), KILL),
    ("clone3 (glibc falls back to clone)", N["clone3"], (), ERRNO | ENOSYS),
    ("tgkill, itself", N["tgkill"], (PID, 7, 10), ALLOW),
    ("tgkill, another process", N["tgkill"], (1, 1, 9), KILL),
    ("tgkill, its pid in the low half only", N["tgkill"], (PID | 1 << 32, 7, 10), KILL),
    ("openat, read-only", N["openat"], (-100, 0, 0x80000), ALLOW),
    ("openat, write-only", N["openat"], (-100, 0, 1), KILL),
    ("openat, read-write", N["openat"], (-100, 0, 2), KILL),
    ("openat, O_CREAT", N["openat"], (-100, 0, 0x40), KILL),
    ("openat, O_TRUNC", N["openat"], (-100, 0, 0x200), KILL),
    ("openat, O_TMPFILE", N["openat"], (-100, 0, 0x404000), KILL),
    ("newfstatat on a descriptor (an older glibc's fstat)", N["newfstatat"],
     (3, 0, 0, 0x1000), ALLOW),
    ("newfstatat on a path", N["newfstatat"], (-100, 0, 0, 0), KILL),
    ("newfstatat on a path, not following links", N["newfstatat"], (-100, 0, 0, 0x100), KILL),
    ("fallocate", 47, (3, 0, 0, 4096), KILL),
    ("unlinkat (Landlock's answer)", N["unlinkat"], (), ERRNO | EACCES),
    ("read, on another architecture's ABI", N["read"], (), KILL, 0xC000003E),
    ("read, as 32-bit arm", N["read"], (), KILL, 0x40000028),
]
for case in CASES:
    name, nr, args, want = case[:4]
    got = decide(nr, args, *case[4:])
    check("%s: %s" % (name, {ALLOW: "allowed", KILL: "killed"}.get(want, "errno %d" % (
        want & 0xFFFF))), got == want, hex(got))

# Exactly this list: every number, with arguments that pass each rule where there is one.
GOOD_ARGS = {"ioctl": (5, 0xAE80), "mmap": (0, 4096, 3, 0x22), "mprotect": (0, 4096, 3),
             "madvise": (0, 4096, 4), "fcntl": (3, 4), "clone": (THREAD,), "tgkill": (PID, 1, 0),
             "openat": (-100, 0, 0), "newfstatat": (3, 0, 0, 0x1000)}
EXPECT_ALLOWED = sorted(
    "ioctl futex ppoll read write writev readv pread64 pwrite64 preadv pwritev close eventfd2 "
    "fdatasync munmap rseq set_robust_list exit exit_group getpid rt_sigprocmask rt_sigreturn "
    "clock_nanosleep recvmsg sendmsg getsockname mmap mprotect madvise fcntl clone tgkill "
    "openat restart_syscall sigaltstack gettid nanosleep sched_yield getrandom brk lseek fstat "
    "pwritev2 preadv2 fsync clock_gettime newfstatat".split())
names = {v: k for k, v in N.items()}
allowed, other = [], []
for nr in range(0, 1024):
    got = decide(nr, GOOD_ARGS.get(names.get(nr), ()))
    if got == ALLOW:
        allowed.append(names.get(nr, str(nr)))
    elif got != KILL:
        other.append((names.get(nr, str(nr)), got))
check("the calls allowed are exactly the %d listed" % len(EXPECT_ALLOWED),
      sorted(allowed) == EXPECT_ALLOWED,
      sorted(set(allowed) ^ set(EXPECT_ALLOWED)))
check("the only calls refused with an error number are clone3 and unlinkat; all others die",
      sorted(other) == [("clone3", ERRNO | ENOSYS), ("unlinkat", ERRNO | EACCES)], other)
NEVER = {"execve": 221, "execveat": 281, "socket": 198, "socketpair": 199, "bind": 200,
         "listen": 201, "connect": 203, "accept4": 242, "sendto": 206, "ptrace": 117,
         "prctl": 167, "seccomp": 277, "kill": 129, "tkill": 130, "memfd_create": 279,
         "io_uring_setup": 425, "bpf": 280, "mount": 40, "unshare": 97, "setns": 268,
         "process_vm_writev": 271, "open_by_handle_at": 265, "userfaultfd": 282,
         "perf_event_open": 241, "keyctl": 219, "pidfd_open": 434, "mremap": 216,
         "landlock_restrict_self": 446, "setuid": 146, "chroot": 51, "pipe2": 59, "dup3": 24,
         "epoll_create1": 20, "signalfd4": 74, "rt_sigaction": 134, "prlimit64": 261}
bad = [n for n, nr in NEVER.items() if decide(nr) != KILL or decide(nr, (1, 2, 3, 4, 5, 6)) != KILL]
check("none of %d calls an escaped QEMU would want is in it" % len(NEVER), not bad, bad)
check("the list is for one process: its pid is checked",
      wbjail.run_program(7) != wbjail.run_program(8))
for pid in (0, -1, 1 << 30):
    try:
        wbjail.run_program(pid)
        check("run_program refuses pid %d" % pid, False)
    except ValueError:
        check("run_program refuses pid %d" % pid, True)

# ---------------------------------------------------------------- 2. the kernel enforces it
print("the kernel, on a child under the list")
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
SCRATCH = tempfile.mkdtemp(prefix="wasmbox-filter.")
RO = os.path.join(SCRATCH, "ro")
with open(RO, "w") as f:
    f.write("x")


def under_list(nr, *args, before=None, program=None):
    """A child installs the list, makes the call, and exits with 0 (the call succeeded) or
    its errno. Returns ("exit", code) or ("signal", number). before: run in the child ahead
    of the list (what QEMU would hold already); it returns the call's arguments.
    program: another filter than QEMU's list (Firecracker's, section 2b)."""
    pid = os.fork()
    if pid == 0:
        try:
            if before:
                args = before()
            args = [ctypes.c_long(a) if isinstance(a, int) else a for a in args]
            prog = ctypes.create_string_buffer(program or wbjail.run_program(os.getpid()))
            fprog = ctypes.create_string_buffer(
                struct.pack("=HxxxxxxQ", len(prog.raw) // 8, ctypes.addressof(prog)), 16)
            if libc.prctl(wbjail.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 or \
                    libc.prctl(wbjail.PR_SET_SECCOMP, wbjail.SECCOMP_MODE_FILTER, fprog, 0, 0) != 0:
                os._exit(200)
            r = libc.syscall(ctypes.c_long(nr), *args)
            os._exit(0 if r >= 0 else min(ctypes.get_errno(), 199) or 199)
        finally:
            os._exit(201)
    _, st = os.waitpid(pid, 0)
    if os.WIFSIGNALED(st):
        return ("signal", os.WTERMSIG(st))
    return ("exit", os.WEXITSTATUS(st))


path = ctypes.c_char_p(RO.encode())
KILLED = ("signal", signal.SIGSYS)
NR_PROBE = dict(N, socket=198, execve=221, prctl=167, seccomp=277, kill=129, ptrace=117,
                memfd_create=279, bind=200)
PROBES = [
    ("getpid", ("getpid",), ("exit", 0)),
    ("an anonymous read-write mapping", ("mmap", 0, 4096, 3, 0x22, -1, 0), ("exit", 0)),
    ("opening a file read-only", ("openat", -100, path, 0), ("exit", 0)),
    ("clone3 answers ENOSYS", ("clone3", 0, 0), ("exit", ENOSYS)),
    ("unlinkat answers EACCES", ("unlinkat", -100, path, 0), ("exit", EACCES)),
    ("a socket", ("socket", 1, 1, 0), KILLED),
    ("an executable mapping", ("mmap", 0, 4096, 5, 0x22, -1, 0), KILLED),
    ("a file mapping", ("mmap", 0, 4096, 1, 0x02, 0, 0), KILLED),
    ("making memory executable", ("mprotect", 0, 4096, 5), KILLED),
    ("opening a file for writing", ("openat", -100, path, 1), KILLED),
    ("execve", ("execve", path, 0, 0), KILLED),
    ("prctl", ("prctl", 15, 0, 0, 0, 0), KILLED),
    ("another seccomp call", ("seccomp", 2, 0, 0), KILLED),
    ("kill", ("kill", 1, 0), KILLED),
    ("tgkill on another process", ("tgkill", 1, 1, 0), KILLED),
    ("ptrace", ("ptrace", 0, 0, 0, 0), KILLED),
    ("memfd_create", ("memfd_create", path, 0), KILLED),
    ("an ioctl outside the list (FIONREAD)", ("ioctl", 0, 0x541B, 0), KILLED),
    ("forking", ("clone", 17, 0, 0, 0, 0), KILLED),
]
for name, (call, *args), want in PROBES:
    got = under_list(NR_PROBE[call], *args)
    check("%s: %s" % (name, "killed (SIGSYS)" if want == KILLED else
                      "passes" if want == ("exit", 0) else "refused"), got == want, got)
# G2's residue, as an escaped QEMU would try it (ADR 0012). A datagram needs a socket: none
# can be made under the list, so these give the child one first, which QEMU doesn't hold.
DGRAM = os.path.join(SCRATCH, "dgram")
receiver = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
receiver.bind(DGRAM)
receiver.setblocking(False)
KEEP = []  # what the child's raw calls point at


def dgram(call):
    def before():
        s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        addr = ctypes.create_string_buffer(struct.pack("=H", socket.AF_UNIX) + DGRAM.encode(), 110)
        data = ctypes.create_string_buffer(b"x")
        KEEP.extend((s, addr, data))
        if call == "sendto":
            return (s.fileno(), data, 1, 0, addr, 110)
        iov = ctypes.create_string_buffer(struct.pack("=QQ", ctypes.addressof(data), 1), 16)
        msg = ctypes.create_string_buffer(
            struct.pack("=QIxxxxQQQQIxxxx", ctypes.addressof(addr), 110,
                        ctypes.addressof(iov), 1, 0, 0, 0), 56)
        KEEP.extend((iov, msg))
        return (s.fileno(), msg, 0)
    return before


def arrived():
    try:
        return receiver.recv(16)
    except BlockingIOError:
        return None


got = under_list(206, before=dgram("sendto"))
check("a datagram by sendto, on a socket held from before: killed (SIGSYS), nothing arrives",
      got == KILLED and arrived() is None, got)
# sendmsg is in the list (the pool's control connection, a stream socket). The filter sees
# no socket's type and no destination: on a datagram socket it would deliver. QEMU holds
# none and can make none under the list; this records that the list alone doesn't stop it.
got = under_list(N["sendmsg"], before=dgram("sendmsg"))
check("residue, recorded: sendmsg with a destination passes the list on a datagram socket",
      got == ("exit", 0) and arrived() == b"x", got)
receiver.close()
STATBUF = ctypes.create_string_buffer(256)
got = under_list(N["newfstatat"], -100, path, STATBUF, 0)
check("stat of a path (newfstatat, no flag): killed (SIGSYS)", got == KILLED, got)
got = under_list(291, -100, path, 0, 0x7ff, STATBUF)
check("statx: killed (SIGSYS)", got == KILLED, got)
# The fstat of glibc 2.34 to 2.38 is newfstatat(fd, "", buf, AT_EMPTY_PATH). The filter
# sees the flag, not the string: with a path the same call is a stat.
got = under_list(N["newfstatat"], -100, path, STATBUF, 0x1000)
check("residue, recorded: newfstatat with AT_EMPTY_PATH and a path passes (a stat)",
      got == ("exit", 0), got)
missing = ctypes.c_char_p((RO + ".missing").encode())
got = under_list(N["newfstatat"], -100, missing, STATBUF, 0x1000)
check("and it is the path that is resolved: a missing one answers ENOENT",
      got == ("exit", errno.ENOENT), got)
got = under_list(N["ioctl"], 0, 0x5401, 0)  # TCGETS on stdin: passes the list, whatever it says
check("an ioctl in the list (TCGETS) reaches the kernel", got[0] == "exit", got)

# ---------------------------------------------------------------- 2b. Firecracker's filter
# ADR 0013 decision 5, #239. Firecracker runs under a filter WasmBox derives from its own
# (unikernel/fc-seccomp.py, not a protected file): the filter is pinned here, so that a
# wider one needs this file changed. The build leaves the compiled filter Firecracker
# loads (seccomp.bpf) and the same programs one file a thread, as the kernel takes them.
print("Firecracker's filter")
FC_DIR = os.path.dirname(wbcli.fc_filter())
FC_ALLOW, FC_TRAP = 0x7FFF0000, 0x00030000
FC_NR = dict(epoll_ctl=21, epoll_pwait=22, ioctl=29, close=57, read=63, write=64, pread64=67,
             pwrite64=68, fsync=82, timerfd_settime=86, exit=93, exit_group=94, futex=98,
             clock_gettime=113, sched_yield=124, restart_syscall=128, tkill=130,
             sigaltstack=132, rt_sigprocmask=135, rt_sigreturn=139, brk=214, munmap=215,
             mremap=216, mmap=222, madvise=233)
FC_COMMON = """close write exit exit_group clock_gettime sched_yield restart_syscall sigaltstack
rt_sigprocmask rt_sigreturn brk munmap mremap""".split()
# thread: (allowed whatever the arguments, allowed for some arguments only)
FC_LISTS = {
    "api": ([], []),
    "vcpu": (FC_COMMON, "ioctl futex tkill mmap madvise".split()),
    "vmm": (FC_COMMON + "epoll_ctl epoll_pwait read pread64 pwrite64 fsync madvise".split(),
            "ioctl timerfd_settime futex tkill mmap".split()),
}
KVM_RUN_, TIOCGWINSZ_ = 0xAE80, 0x5413
FC_GRID = [0, 1, 3, 4, 6, 35, 0x22, 128, 129, 137, TIOCGWINSZ_, KVM_RUN_, 0x4010AEAB, 0x4010AEAC,
           0x8004AE98, 0xAE01]
# The pin itself: the compiled programs, byte for byte (the release's compiler is
# deterministic). The lists below can't see every argument a rule may test; these can't miss
# one. They change with the generator's lists or with Firecracker's version, and then this
# file does. FC_VERSION: the release they were compiled from and by.
FC_VERSION = "v1.19.0"
# As sha256sum prints them.
FC_SHA256 = dict(reversed(line.split()) for line in """
105eb86c58abb87a806cfd154bbc21ba04a318546db7f9382718adb136cdd245  seccomp.bpf
d55190fa640718eff36a4ce19274bd402d9ed966880694591868f2624c995801  seccomp-api.bpf
908aab11e55d3a33359bbbf9e07a894692bad24065870ac5bb77e828e441536d  seccomp-vcpu.bpf
55526910d23f170d6e62b7f3592ba2f47c7949e236ee6fb2905d1662d8355b2e  seccomp-vmm.bpf
""".splitlines() if line)
fc_files = {}
for name in FC_SHA256:
    try:
        with open(os.path.join(FC_DIR, name), "rb") as f:
            fc_files[name] = f.read()
    except OSError:
        pass
if not fc_files and not os.path.isfile(wbcli.fc_binary()):
    print("  note  no Firecracker in the work directory (unikernel/build.sh fc): its filter "
          "isn't checked")
elif len(fc_files) != len(FC_SHA256):
    check("Firecracker is built with its filter and the filter's programs", False,
          sorted(set(FC_SHA256) - set(fc_files)))
else:
    with open(os.path.join(FC_DIR, "VERSION")) as f:
        check("the filter was compiled for Firecracker %s" % FC_VERSION,
              f.read().strip() == FC_VERSION)
    for name in sorted(FC_SHA256):
        got = hashlib.sha256(fc_files[name]).hexdigest()
        check("%s is the pinned one, byte for byte" % name, got == FC_SHA256[name], got)
    progs = {t: fc_files["seccomp-%s.bpf" % t] for t in ("api", "vcpu", "vmm")}
    loaded = fc_files["seccomp.bpf"]
    body = progs["api"] + progs["vcpu"] + progs["vmm"]
    check("the filter Firecracker loads is these three programs and a short header",
          loaded.endswith(body) and len(loaded) - len(body) == 18 and
          loaded[3:13] == b"apivcpuvmm", len(loaded) - len(body))
    for t in ("api", "vcpu", "vmm"):
        always, some, odd = [], [], set()
        for nr in range(0, 600):
            res = {decide(nr, (0, a1, a2, a3), prog=progs[t])
                   for a1 in FC_GRID for a2 in (0, 3, 4, 5, 7) for a3 in (0, 1, 0x22, 0x32)}
            odd |= res - {FC_ALLOW, FC_TRAP}
            if res == {FC_ALLOW}:
                always.append(nr)
            elif FC_ALLOW in res:
                some.append(nr)
        want_always, want_some = (sorted(FC_NR[n] for n in names) for names in FC_LISTS[t])
        check("%s: it allows or traps, nothing else" % t, not odd, odd)
        check("%s: %d calls pass whatever their arguments, and no other" % (t, len(want_always)),
              always == want_always, always)
        check("%s: %d calls pass for some arguments, and no other" % (t, len(want_some)),
              some == want_some, some)
        check("%s: another architecture's call is killed" % t,
              decide(FC_NR["write"], arch=0xC000003E, prog=progs[t]) == 0, t)
    A, T = FC_ALLOW, FC_TRAP
    FC_CASES = [
        ("vcpu", "ioctl KVM_RUN", "ioctl", (5, KVM_RUN_), A),
        ("vcpu", "ioctl KVM_SET_ONE_REG", "ioctl", (5, 0x4010AEAC), T),
        ("vcpu", "ioctl KVM_CREATE_VM", "ioctl", (5, 0xAE01), T),
        ("vcpu", "ioctl TIOCGWINSZ", "ioctl", (1, TIOCGWINSZ_), T),
        ("vcpu", "a read", "read", (0, 0, 1), T),
        ("vcpu", "a write to a disk", "pwrite64", (3, 0, 1, 0), T),
        ("vcpu", "madvise MADV_DONTNEED", "madvise", (0, 4096, 4), A),
        ("vcpu", "madvise MADV_HUGEPAGE", "madvise", (0, 4096, 14), T),
        ("vcpu", "anonymous read-write memory", "mmap", (0, 4096, 3, 0x22, -1, 0), A),
        ("vcpu", "anonymous read-only memory", "mmap", (0, 4096, 1, 0x22, -1, 0), T),
        ("vmm", "ioctl TIOCGWINSZ", "ioctl", (1, TIOCGWINSZ_), A),
        ("vmm", "ioctl KVM_RUN", "ioctl", (5, KVM_RUN_), T),
        ("vmm", "ioctl TCSETS", "ioctl", (1, 0x5402), T),
        ("vmm", "ioctl KVM_SET_USER_MEMORY_REGION", "ioctl", (4, 0x4020AE46), T),
        ("vmm", "anonymous read-write memory", "mmap", (0, 4096, 3, 0x22, -1, 0), A),
        ("vmm", "anonymous executable memory", "mmap", (0, 4096, 7, 0x22, -1, 0), T),
        ("vmm", "a shared file mapping", "mmap", (0, 4096, 1, 0x01, 3, 0), T),
        ("vmm", "a fixed mapping", "mmap", (0, 4096, 3, 0x32, -1, 0), T),
        ("vmm", "tkill with SIGABRT", "tkill", (1, 6), A),
        ("vmm", "tkill with SIGKILL", "tkill", (1, 9), T),
        ("vmm", "futex FUTEX_WAKE_PRIVATE", "futex", (0, 129), A),
        ("vmm", "futex FUTEX_LOCK_PI", "futex", (0, 6), T),
        ("vmm", "timerfd_settime, relative", "timerfd_settime", (3, 0), A),
        ("vmm", "timerfd_settime, absolute", "timerfd_settime", (3, 1), T),
    ]
    for t, name, call, args, want in FC_CASES:
        got = decide(FC_NR[call], args, prog=progs[t])
        check("%s: %s %s" % (t, name, "passes" if want == A else "is trapped"), got == want,
              hex(got))
    # What Firecracker's default allows and ours must not, and what neither may.
    FC_GONE = dict(openat=56, socket=198, connect=203, sendto=206, sendmsg=211, recvmsg=212,
                   accept4=242, clone=220, clone3=435, execve=221, mprotect=226,
                   memfd_create=279, io_uring_setup=425, io_uring_enter=426, prctl=167,
                   seccomp=277, rt_sigaction=134, ptrace=117, kill=129, tgkill=131,
                   unlinkat=35, ftruncate=46, fallocate=47, eventfd2=19, getrandom=278,
                   bpf=280, userfaultfd=282, process_vm_writev=271, mount=40, setuid=146)
    for t in ("vcpu", "vmm"):
        passed = sorted(n for n, nr in FC_GONE.items()
                        if any(decide(nr, (0, a1, a2, a3), prog=progs[t]) != FC_TRAP
                               for a1 in FC_GRID for a2 in (0, 3) for a3 in (0, 0x22)))
        check("%s: %d calls a compromised Firecracker would want are all trapped"
              % (t, len(FC_GONE)), not passed, passed)
    # The kernel, on a child under each program. A trap with no handler is SIGSYS.
    FC_PROBES = [
        ("vmm", "close of no descriptor reaches the kernel", ("close", -1), ("exit", errno.EBADF)),
        ("vmm", "a socket: killed", ("socket", 1, 1, 0), KILLED),
        ("vmm", "opening a file read-only: killed", ("openat", -100, path, 0), KILLED),
        ("vmm", "ioctl KVM_RUN: killed", ("ioctl", -1, KVM_RUN_, 0), KILLED),
        ("vmm", "making memory executable: killed", ("mprotect", 0, 4096, 5), KILLED),
        ("vmm", "a new thread: killed", ("clone", 0x10F00, 0, 0, 0, 0), KILLED),
        ("vcpu", "ioctl KVM_RUN on no descriptor reaches the kernel",
         ("ioctl", -1, KVM_RUN_, 0), ("exit", errno.EBADF)),
        ("vcpu", "ioctl KVM_CREATE_VM: killed", ("ioctl", -1, 0xAE01, 0), KILLED),
        ("vcpu", "a read: killed", ("read", -1, 0, 0), KILLED),
        ("vcpu", "opening a file read-only: killed", ("openat", -100, path, 0), KILLED),
        ("api", "close: killed, like any call", ("close", -1), KILLED),
    ]
    FC_PROBE_NR = dict(FC_NR, **FC_GONE)
    for t, name, (call, *args), want in FC_PROBES:
        got = under_list(FC_PROBE_NR[call], *args, program=progs[t])
        check("the kernel, %s: %s" % (t, name), got == want, got)

# ---------------------------------------------------------------- 3. the library
print("the library")
SHIM = wbcli.shim_path()
if not os.path.isfile(SHIM):
    check("the library is built (unikernel/build.sh): %s" % os.path.basename(SHIM), False)
else:
    sums = os.path.join(os.path.dirname(SHIM), "SHA256SUMS")
    import hashlib
    with open(SHIM, "rb") as f:
        digest = hashlib.sha256(f.read()).hexdigest()
    with open(sums) as f:
        check("the library matches its recorded checksum", f.read().split()[:1] == [digest])

    def loaded(env, code):
        e = {"PATH": "/usr/bin:/bin", "LD_PRELOAD": SHIM}
        e.update(env)
        return subprocess.run([PY, "-I", "-c", code], env=e, capture_output=True, timeout=60)

    p = loaded({}, "print('ran')")
    check("loaded without a filter: the program exits 125 and runs nothing",
          p.returncode == 125 and b"ran" not in p.stdout, (p.returncode, p.stdout, p.stderr))
    for name, value in (("an empty filter", ""), ("a filter that isn't hex", "zz" * 8),
                        ("half an instruction", "06000000"),
                        ("a filter longer than the buffer", "0600000000000080" * 1025)):
        p = loaded({wbjail.SHIM_ENV: value}, "print('ran')")
        check("loaded with %s: exits 125 and runs nothing" % name,
              p.returncode == 125 and b"ran" not in p.stdout, (p.returncode, p.stderr))
    # A list for whatever pid the child gets isn't known here: the child builds its own and
    # re-executes itself with it, as wbjail does before exec.
    CHILD = r'''
import ctypes, os, sys, threading
sys.path.insert(0, %r); sys.dont_write_bytecode = True
if "STAGE2" not in os.environ:
    import wbjail
    os.environ[wbjail.SHIM_ENV] = wbjail.run_program(os.getpid()).hex()
    os.environ["LD_PRELOAD"] = %r
    os.environ["STAGE2"] = "1"
    # as the jail does for QEMU: without it the kernel takes no filter from an ordinary user
    ctypes.CDLL(None).prctl(wbjail.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
    os.execv(sys.executable, [sys.executable, "-I", "-c", open(sys.argv[1]).read(), sys.argv[1]])
def filters(tid):
    fd = os.open("/proc/self/task/%%d/status" %% tid, os.O_RDONLY)
    data = os.read(fd, 8192).decode()
    os.close(fd)
    return [l.split()[1] for l in data.splitlines() if l.startswith("Seccomp_filters:")][0]
libc = ctypes.CDLL(None, use_errno=True)
gate, tids = threading.Event(), []
def other():
    tids.append(threading.get_native_id())
    gate.wait()
t = threading.Thread(target=other)
t.start()
while not tids:
    pass
me = threading.get_native_id()
env = "%%s %%s" %% (os.environ.get(%r), os.environ.get("LD_PRELOAD"))
before = filters(me), filters(tids[0])
libc.ioctl(-1, 0x5401, 0)                    # not KVM_RUN: nothing happens
middle = filters(me)
libc.ioctl(-1, 0xAE80, 0)                    # KVM_RUN on no descriptor: the trigger
after = filters(me), filters(tids[0])
libc.ioctl(-1, 0xAE80, 0)                    # again: installed once
again = filters(me)
os.write(1, ("%%s|%%s|%%s|%%s|%%s\n" %% (env, before, middle, after, again)).encode())
if sys.argv[-1] == "socket":
    libc.socket(1, 1, 0)
    os.write(1, b"survived\n")
os._exit(0)
''' % (HOST, SHIM, wbjail.SHIM_ENV)
    script = os.path.join(SCRATCH, "child.py")
    with open(script, "w") as f:
        f.write(CHILD)
    p = subprocess.run([PY, "-I", script, script], capture_output=True, timeout=60,
                       env={"PATH": "/usr/bin:/bin"})
    out = p.stdout.decode().strip()
    f = (out.split("|") + [""] * 5)[:5]
    check("loaded with the list: the program runs, and the library clears its two variables",
          p.returncode == 0 and f[0] == "None None", (p.returncode, out, p.stderr[-300:]))
    # Counts are relative: this test may itself run under filters (a CI runner's service).
    base = wbjail.filters(os.getpid()) or 0
    b, b1 = str(base), str(base + 1)
    check("no filter more before the first ioctl(KVM_RUN), nor after another ioctl",
          f[1] == str((b, b)) and f[2] == b, out)
    check("after it, the calling thread and the other thread each have one more: the list",
          f[3] == str((b1, b1)), out)
    check("a second KVM_RUN installs nothing more", f[4] == b1, out)
    p = subprocess.run([PY, "-I", "-c", CHILD.replace(
        "ctypes.CDLL(None).prctl(wbjail.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)", "pass"), script],
        capture_output=True, timeout=60, env={"PATH": "/usr/bin:/bin"})
    with open("/proc/self/status") as st:
        nnp = [line.split()[1] for line in st if line.startswith("NoNewPrivs:")] == ["1"]
    if nnp:  # inherited: the kernel would take the filter
        skip("where the kernel refuses the filter, the program exits 125 at the trigger",
             "this process already has no_new_privs")
    else:
        check("where the kernel refuses the filter (no no_new_privs), the program exits 125 "
              "at the trigger", p.returncode == 125 and b"refused the filter" in p.stderr,
              (p.returncode, p.stdout[-100:], p.stderr[-100:]))
    with open(script, "w") as f:
        f.write(CHILD.replace('sys.argv[-1] == "socket"', "True"))
    p = subprocess.run([PY, "-I", script, script], capture_output=True, timeout=60,
                       env={"PATH": "/usr/bin:/bin"})
    check("then a socket() kills the process (SIGSYS)",
          p.returncode == -signal.SIGSYS and b"survived" not in p.stdout,
          (p.returncode, p.stdout[-200:]))

# ---------------------------------------------------------------- fail closed
for bad in ("a b.so", "a:b.so"):  # the loader would split the name and only warn
    with open(os.path.join(SCRATCH, bad), "w") as f:
        f.write("x")
    try:
        wbjail.Jail(run_dir=SCRATCH, shim=os.path.join(SCRATCH, bad)).close()
        check("a library path the loader would split (%r) is refused" % bad, False)
    except wbjail.Unsupported:
        check("a library path the loader would split (%r) is refused" % bad, True)
try:
    wbjail.Jail(run_dir=SCRATCH, shim=os.path.join(SCRATCH, "no-such.so")).close()
    check("a missing library is an error before QEMU starts", False)
except wbjail.Unsupported:
    check("a missing library is an error before QEMU starts", True)

# ---------------------------------------------------------------- 4. the product
print("the product")
MODS = sys.argv[1] if len(sys.argv) > 1 else os.path.join(wbcli.work_dir(), "out", "tests",
                                                          "rootfs")
if not os.path.isfile(os.path.join(MODS, "hello.wasm")):
    # the Pi's CI artifact carries only the cpio
    cpio = os.path.join(wbcli.work_dir(), "out", "tests", "tests.cpio")
    if os.path.isfile(cpio):
        import wbio
        MODS = os.path.join(SCRATCH, "mods")
        os.mkdir(MODS)
        for name, data in wbio.read_cpio(cpio).items():
            with open(os.path.join(MODS, os.path.basename(name)), "wb") as f:
                f.write(data)
ACCEL = os.environ.get("WASMBOX_ACCEL") or ("kvm" if wbcli.kvm_usable() else "tcg")
KVM = ACCEL == "kvm"


def run(module, *args, flags=(), env=None):
    j = os.path.join(SCRATCH, "r.json")
    if os.path.exists(j):
        os.remove(j)
    e = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    e.pop("WASMBOX_QEMU_FILTER", None)
    e.update(env or {})
    p = subprocess.run([sys.executable, WASMBOX, "run", "--json", j, *flags,
                        os.path.join(MODS, module), *args], capture_output=True, timeout=900,
                       env=e)
    try:
        with open(j) as f:
            return p, json.load(f)
    except (OSError, ValueError):
        return p, {}


if not os.path.isfile(os.path.join(MODS, "hello.wasm")):
    check("the test modules are there (%s)" % MODS, False)
elif KVM and not wbcli.kvm_usable():
    check("WASMBOX_ACCEL=kvm, and /dev/kvm is usable", False)
elif not KVM:
    p, r = run("hello.wasm", flags=["--qemu-filter", "on"])
    check("under emulation --qemu-filter on is refused, and says what it needs",
          p.returncode == 126 and b"needs host QEMU under KVM" in p.stderr,
          (p.returncode, p.stderr[-200:]))
    for env in ({}, {"WASMBOX_QEMU_FILTER": "on"}):
        p, r = run("hello.wasm", env=env)
        check("under emulation the default%s doesn't apply, and the result says off" % (
            " (and the variable's)" if env else ""),
            r.get("status") == "exit" and r.get("qemu_filter") == "off", r.get("qemu_filter"))
    for name in ("runs under the list end as without it", "every thread of a running QEMU has "
                 "three filters", "a pool's slots are under the list", "a library that doesn't "
                 "load stops the run"):
        skip(name, "no KVM here")
else:
    RUNS = [
        ("hello", "hello.wasm", [], [], "exit"),
        ("a trap", "oob.wasm", [], [], "trap"),
        ("the output limit", "io_flood.wasm", ["--max-output", "65536"], ["1000000"],
         "output-limit"),
        ("the CPU limit", "loop.wasm", ["--cpu-ms", "1000"], [], "cpu-limit"),
        ("24 MiB of output", "io_flood.wasm", ["--max-output", str(32 << 20)],
         [str(24 << 20)], "exit"),
        ("256 MiB of memory", "mem_limit.wasm", ["--memory", "256M"], [str(256 << 20)], "exit"),
    ]
    for mode in ("--interp", "--aot"):
        for name, mod, flags, args, status in RUNS:
            p, r = run(mod, *args, flags=[mode, "--qemu-filter", "on"] + flags)
            check("%s, %s, under the list: %s, and no call outside it" % (
                name, mode[2:], status),
                r.get("status") == status and r.get("qemu_filter") == "on" and
                r.get("accel") == "kvm" and not r.get("qemu_filter_kill"),
                {k: r.get(k) for k in ("status", "qemu_filter", "accel", "qemu_filter_kill",
                                       "error")})
    p, r = run("hello.wasm")
    check("without the flag or the variable, the list is on", r.get("status") == "exit" and
          r.get("qemu_filter") == "on", r.get("qemu_filter"))
    p, r = run("hello.wasm", env={"WASMBOX_QEMU_FILTER": "off"})
    check("the variable turns it off (diagnosis), and the result says so",
          r.get("status") == "exit" and r.get("qemu_filter") == "off", r.get("qemu_filter"))
    p, r = run("hello.wasm", flags=["--qemu-filter", "off"])
    check("so does the flag", r.get("status") == "exit" and r.get("qemu_filter") == "off",
          r.get("qemu_filter"))
    p, r = run("hello.wasm", flags=["--qemu-filter", "on"], env={"WASMBOX_QEMU_FILTER": "off"})
    check("and the flag wins over the variable", r.get("status") == "exit" and
          r.get("qemu_filter") == "on", r.get("qemu_filter"))
    p, r = run("hello.wasm", flags=["--qemu-filter", "off"], env={"WASMBOX_QEMU_FILTER": "on"})
    check("either way", r.get("status") == "exit" and r.get("qemu_filter") == "off",
          r.get("qemu_filter"))

    def qemu_threads(parent, want, wait=60):
        """The seccomp filter counts of every thread of the QEMU that is a child of
        `parent`, once its main thread has `want` filters, else what was seen last."""
        seen, end = None, time.monotonic() + wait
        while time.monotonic() < end:
            for pid in [d for d in os.listdir("/proc") if d.isdigit()]:
                try:
                    with open("/proc/%s/cmdline" % pid, "rb") as f:
                        cmd = f.read()
                    with open("/proc/%s/stat" % pid) as f:
                        ppid = int(f.read().rsplit(")", 1)[1].split()[1])
                    if b"qemu-system" not in cmd or ppid != parent:
                        continue
                    seen = [wbjail.filters(int(pid))]
                    for t in os.listdir("/proc/%s/task" % pid):
                        with open("/proc/%s/task/%s/status" % (pid, t)) as f:
                            seen += [int(line.split()[1]) for line in f
                                     if line.startswith("Seccomp_filters:")]
                except (OSError, ValueError, IndexError):
                    continue
                if seen and seen[0] == want:
                    return seen
            time.sleep(0.02)
        return seen

    j = os.path.join(SCRATCH, "spin.json")
    spin = subprocess.Popen([sys.executable, WASMBOX, "run", "--json", j, "--qemu-filter", "on",
                             "--timeout", "8", os.path.join(MODS, "loop.wasm")],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    WANT = (wbjail.filters(os.getpid()) or 0) + wbjail.RUN_FILTERS
    seen = qemu_threads(spin.pid, WANT)
    spin.wait()
    check("while a guest spins, every thread of its QEMU has three filters more than this "
          "process", bool(seen) and len(seen) > 2 and set(seen) == {WANT}, seen)
    try:
        with open(j) as f:
            r = json.load(f)
    except (OSError, ValueError):
        r = {}
    check("and the spinning run ends at its timeout, not on a call outside the list",
          r.get("status") == "timeout" and not r.get("qemu_filter_kill"), r.get("status"))

    # The guard (ADR 0010 decision 5): a library the loader can't load is only warned about,
    # and QEMU runs without the list. A work directory like the real one but for a library
    # that isn't one: the run must be stopped and say why.
    real = os.path.join(wbcli.work_dir(), "out")
    fake = os.path.join(SCRATCH, "work")
    os.makedirs(os.path.join(fake, "out", "shim"))
    for name in os.listdir(real):
        if name != "shim":
            os.symlink(os.path.join(real, name), os.path.join(fake, "out", name))
    with open(os.path.join(fake, "out", "shim", "wbshim.so"), "w") as f:
        f.write("not a library\n")
    p, r = run("hello.wasm", flags=["--qemu-filter", "on"], env={"WASMBOX_WORK": fake})
    check("a library that doesn't load: the guest is stopped, a host-error says it ran "
          "without the list, and the module's output is not returned",
          r.get("status") == "host-error" and "without QEMU's system-call allowlist" in (
              r.get("error") or "") and b"hello from wasm" not in p.stdout,
          ({k: r.get(k) for k in ("status", "error", "qemu_filter")}, p.stdout[-100:]))

    for mode in ("", "--aot"):
        d = os.path.join(SCRATCH, "pool" + mode)
        pool = subprocess.Popen([sys.executable, WASMBOX, "pool", "--dir", d, "--size", "1",
                                 "--cgroup", "none"] + (
                                     # the first pool by its default, the second by the flag
                                     ["--qemu-filter", "on", mode] if mode else []),
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.PIPE, start_new_session=True)
        sock = os.path.join(d, "pool.sock")
        try:
            end = time.monotonic() + 120
            while not os.path.exists(sock) and pool.poll() is None and time.monotonic() < end:
                time.sleep(0.1)
            label = "pooled%s" % (", aot" if mode else "")
            if pool.poll() is not None or not os.path.exists(sock):
                check("the pool starts with --qemu-filter on (%s)" % label, False,
                      pool.stderr.read().decode(errors="replace")[-300:] if pool.poll()
                      is not None else "no socket")
                continue
            # A waiting slot hasn't run its guest: its QEMU has the two denylists only.
            seen = qemu_threads(pool.pid, WANT - 1, wait=30)
            check("a waiting slot's QEMU has two filters more than this process, not yet "
                  "the list (%s)" % label, bool(seen) and set(seen) == {WANT - 1}, seen)
            for name, mod, flags, args, status in RUNS[:4]:
                end = time.monotonic() + 90
                while True:  # until a slot is ready
                    p, r = run(mod, *args, flags=["--pool", sock] + ([mode] if mode else []) +
                               flags)
                    if r.get("path") == "pooled" or time.monotonic() > end or \
                            pool.poll() is not None:
                        break
                    time.sleep(0.2)
                check("%s, %s, under the list: %s, and no call outside it" % (
                    name, label, status),
                    r.get("path") == "pooled" and r.get("status") == status and
                    r.get("qemu_filter") == "on" and not r.get("qemu_filter_kill"),
                    {k: r.get(k) for k in ("path", "status", "qemu_filter", "error")})
            if not mode:
                j = os.path.join(SCRATCH, "spin.json")
                spin = subprocess.Popen([sys.executable, WASMBOX, "run", "--json", j, "--pool",
                                         sock, "--timeout", "8",
                                         os.path.join(MODS, "loop.wasm")],
                                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                seen = qemu_threads(pool.pid, WANT, wait=30)
                spin.wait()
                check("while a pooled guest spins, every thread of its QEMU has three filters "
                      "more than this process", bool(seen) and len(seen) > 2 and
                      set(seen) == {WANT}, seen)
                p, r = run("hello.wasm", flags=["--pool", sock, "--qemu-filter", "off"])
                check("a run that asks for no list doesn't take a slot of this pool, which "
                      "says why: it runs cold, without",
                      r.get("path") == "cold" and r.get("qemu_filter") == "off" and
                      r.get("pool_fallback") == "the pool runs QEMU's allowlist on",
                      {k: r.get(k) for k in ("path", "qemu_filter", "pool_fallback")})
        finally:
            try:
                os.killpg(pool.pid, signal.SIGTERM)
                pool.wait(timeout=60)
            except ProcessLookupError:
                pass
            except subprocess.TimeoutExpired:
                os.killpg(pool.pid, signal.SIGKILL)
                pool.wait()
            pool.stderr.close()

# --- 5. a guest kernel that writes to the flash (#227) -------------------------------------
print("== a guest kernel that writes to the machine's flash")
PROBE = os.path.join(wbcli.work_dir(), "out", "flashprobe", "wasmbox_qemu-arm64")
REACHED = "flash: NOT BLOCKED, query table reads QRY"


def probe_run(*flags):
    p, r = run("hello.wasm", flags=["--kernel", PROBE, *flags])
    return r, r.get("console_tail") or ""


if not os.path.isfile(PROBE):
    check("the flash probe kernel is there (unikernel/build.sh flashprobe)", False, PROBE)
elif not os.path.isfile(os.path.join(MODS, "hello.wasm")):
    check("the test modules are there (%s)" % MODS, False)
else:
    # The control: without the list the write reaches the device. The probe leaves no
    # result on the output disk, so the run is a crash; its console tells.
    r, tail = probe_run(*(["--qemu-filter", "off"] if KVM else []))
    check("without the list the probe's write reaches the flash (%s)" % ACCEL,
          r.get("status") == "crash" and r.get("qemu_filter") == "off" and
          not r.get("qemu_filter_kill") and "flash: attempt" in tail and REACHED in tail and
          "/flash exited with 0" in tail,
          {k: r.get(k) for k in ("status", "qemu_filter", "error", "console_tail")})
    if not KVM:
        skip("under the list the write kills QEMU, and the next run is normal", "no KVM here")
    else:
        r, tail = probe_run()
        check("under the list the write kills QEMU: a host-error that says so",
              r.get("status") == "host-error" and r.get("error") == wbcli.FILTER_KILL and
              r.get("qemu_filter") == "on" and r.get("qemu_filter_kill") is True,
              {k: r.get(k) for k in ("status", "qemu_filter", "error", "qemu_filter_kill")})
        # Between the attempt and the read-back: which call killed it isn't shown, only that
        # one outside the list did (the result's error) and that the write went no further.
        check("QEMU died at the write: the probe got no further",
              "flash: attempt" in tail and "NOT BLOCKED" not in tail and
              "exited with" not in tail, tail[-300:])
        p, r = run("hello.wasm")
        check("the next run is normal, under the list",
              r.get("status") == "exit" and r.get("code") == 0 and
              r.get("qemu_filter") == "on" and not r.get("qemu_filter_kill"),
              {k: r.get(k) for k in ("status", "code", "qemu_filter", "error")})

import shutil  # noqa: E402
shutil.rmtree(SCRATCH, ignore_errors=True)
print("test_filter: %d/%d passed" % (count - len(failures), count))
sys.exit(1 if failures else 0)
