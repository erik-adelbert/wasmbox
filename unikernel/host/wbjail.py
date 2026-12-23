"""Contain QEMU on a Linux host, without root (threat model G2 tier 1, #135, ADR 0009).

A guest that escapes through a QEMU or KVM bug becomes QEMU, running as the user. QEMU's own
`-sandbox on` stops it spawning or changing privileges, not opening the user's files, the
network or Unix sockets. So, in the child before QEMU is exec'd:

- Landlock (Linux 5.13+): a filesystem allowlist. QEMU reads its installation (/usr, /lib),
  /etc, its own /proc entry, /proc/sys, /sys, the kernel and the initrd; reads and writes only
  the run's directory (its disks) and the devices it needs. ABI 4 (Linux 6.7+) also denies
  every TCP bind and connect; ABI 6 (6.12+) also scopes signals and abstract Unix sockets.
- seccomp, stacked under QEMU's own filter: connect() fails (the network and Unix sockets:
  Docker's, ssh-agent's), socket() only for AF_UNIX (the pool's QMP socket, which QEMU
  serves and never connects to), and io_uring_setup, ptrace, process_vm_readv/writev and the
  metadata calls Landlock doesn't mediate (chmod, chown, utimes, xattrs, truncate by path)
  fail. io_uring would run a connect outside seccomp's view; QEMU falls back without it. A
  foreign syscall ABI, x32 included, is killed.

Left (tier 2, M3): kill() on the user's other processes below Linux 6.12; a datagram to a Unix
datagram socket QEMU can name (by path; abstract ones too below 6.12), since sendto needs no
connect; stat() of any path; and what the allowlist itself holds. A kernel without Landlock
fails the run rather than running QEMU unconfined.

Most of the work is done in the parent. The child adds one rule (its own /proc entry: only it
knows its pid), then restricts itself: Python code after fork, safe because neither the CLI nor
the pool runs threads.
"""
import ctypes
import errno
import os
import platform
import struct

# Landlock (include/uapi/linux/landlock.h); the syscall numbers are the generic ones.
SYS_CREATE_RULESET, SYS_ADD_RULE, SYS_RESTRICT_SELF = 444, 445, 446
CREATE_RULESET_VERSION = 1
RULE_PATH_BENEATH, RULE_NET_PORT = 1, 2
FS_EXECUTE, FS_WRITE_FILE, FS_READ_FILE, FS_READ_DIR = 1, 2, 4, 8
FS_REMOVE_DIR, FS_REMOVE_FILE, FS_MAKE_CHAR, FS_MAKE_DIR = 16, 32, 64, 128
FS_MAKE_REG, FS_MAKE_SOCK, FS_MAKE_FIFO, FS_MAKE_BLOCK, FS_MAKE_SYM = 256, 512, 1024, 2048, 4096
FS_REFER, FS_TRUNCATE = 8192, 16384  # ABI 2, ABI 3
NET_BIND_TCP, NET_CONNECT_TCP = 1, 2  # ABI 4
SCOPE_ABSTRACT_UNIX, SCOPE_SIGNAL = 1, 2  # ABI 6
FS_ABI1 = (1 << 13) - 1
FILE_ONLY = FS_EXECUTE | FS_WRITE_FILE | FS_READ_FILE | FS_TRUNCATE
READ = FS_READ_FILE | FS_READ_DIR
READ_EXEC = READ | FS_EXECUTE
# The run's directory: its disks (read, write), and the pool's QMP socket (QEMU binds it).
# Nothing can be removed or created there but a socket.
RUN_DIR = READ | FS_WRITE_FILE | FS_TRUNCATE | FS_MAKE_SOCK

# seccomp (include/uapi/linux/seccomp.h, filter.h, audit.h)
PR_SET_NO_NEW_PRIVS, PR_SET_SECCOMP, SECCOMP_MODE_FILTER = 38, 22, 2
RET_ALLOW, RET_ERRNO, RET_KILL_PROCESS = 0x7fff0000, 0x00050000, 0x80000000
BPF_LD_W_ABS, BPF_JEQ_K, BPF_JGE_K, BPF_RET_K = 0x20, 0x15, 0x35, 0x06
AF_UNIX = 1
X32_BIT = 0x40000000
# Per arch: AUDIT_ARCH, socket, and what fails with which errno. Metadata calls fail too:
# Landlock doesn't mediate chmod, chown, utimes or xattrs, and QEMU needs none of them.
EACCES_CALLS = ("connect",)
EPERM_CALLS = ("ptrace", "process_vm_readv", "process_vm_writev", "chmod", "fchmod",
               "fchmodat", "fchmodat2", "chown", "fchown", "lchown", "fchownat", "setxattr",
               "lsetxattr", "fsetxattr", "removexattr", "lremovexattr", "fremovexattr", "utime",
               "utimes", "futimesat", "utimensat", "truncate")
ENOSYS_CALLS = ("io_uring_setup",)
# strict (wamrc's jail, wbaot): an allowlist, aarch64 only (the bundle's arch). A compile is
# one process making a couple dozen syscalls (strace of every module here, CPython included:
# no thread, no socket, no new process; #147). Those, the CLI's own between the filter and the
# exec, and harmless neighbours (readv, nanosleep, ...) are allowed. No clone at all: a thread
# that execs becomes a process without the parent-death signal; kill and tgkill only on itself;
# madvise only with ordinary advice (no KSM merging, a side channel to QEMU's guests);
# prlimit64 only to read its own limits; fcntl only F_DUPFD, F_GETFD, F_SETFD, F_GETFL,
# F_DUPFD_CLOEXEC; ioctl only TCGETS (isatty). Anything else fails with EPERM (clone3 with
# ENOSYS, so glibc falls back to clone): no socket, no signal or SIGIO owner, no acting on
# another process, no session, namespace or key.
STRICT_AUDIT = 0xC00000B7
STRICT_NR = {
    "read": 63, "write": 64, "readv": 65, "writev": 66, "pread64": 67, "openat": 56,
    "close": 57, "close_range": 436, "fstat": 80, "newfstatat": 79, "lseek": 62, "mmap": 222,
    "munmap": 215, "mprotect": 226, "mremap": 216, "madvise": 233, "brk": 214, "futex": 98,
    "getcwd": 17, "rt_sigprocmask": 135, "rt_sigaction": 134, "rt_sigreturn": 139,
    "sigaltstack": 132, "set_tid_address": 96, "set_robust_list": 99, "rseq": 293,
    "getrandom": 278, "faccessat": 48, "faccessat2": 439, "execve": 221, "exit": 93,
    "exit_group": 94, "getpid": 172, "gettid": 178, "sched_yield": 124, "clock_gettime": 113,
    "clock_nanosleep": 115, "nanosleep": 101, "clone": 220, "clone3": 435, "kill": 129,
    "tgkill": 131, "prlimit64": 261, "ioctl": 29, "fcntl": 25}
STRICT_ALLOW = ("read", "write", "readv", "writev", "pread64", "openat", "close",
                "close_range", "fstat", "newfstatat", "lseek", "mmap", "munmap", "mprotect",
                "mremap", "brk", "futex", "getcwd", "rt_sigprocmask",
                "rt_sigaction", "rt_sigreturn", "sigaltstack", "set_tid_address",
                "set_robust_list", "rseq", "getrandom", "faccessat", "faccessat2", "execve",
                "exit", "exit_group", "getpid", "gettid", "sched_yield", "clock_gettime",
                "clock_nanosleep", "nanosleep")
STRICT_FCNTL = (0, 1, 2, 3, 1030)  # F_DUPFD, F_GETFD, F_SETFD, F_GETFL, F_DUPFD_CLOEXEC
TCGETS = 0x5401
# MADV_NORMAL, _RANDOM, _SEQUENTIAL, _WILLNEED, _DONTNEED, _FREE
STRICT_MADVISE = (0, 1, 2, 3, 4, 8)
# run (ADR 0010, #212): QEMU's allowlist from its first KVM_RUN on, aarch64 and KVM only.
# The library wbshim.so, preloaded into QEMU, installs it; until then the two denylists
# stand alone, and no guest instruction has run. The calls are the union of what QEMU made
# with the guest running over three traces on the Pi (bench/README.md, "Attack surface"),
# and RUN_REASONED, which no trace showed and the same code can need under other timings.
# Everything else kills QEMU.
RUN_NR = {
    "ioctl": 29, "futex": 98, "ppoll": 73, "read": 63, "write": 64, "writev": 66,
    "readv": 65, "pread64": 67, "pwrite64": 68, "preadv": 69, "pwritev": 70, "close": 57,
    "eventfd2": 19, "fdatasync": 83, "madvise": 233, "mmap": 222, "mprotect": 226,
    "munmap": 215, "openat": 56, "fcntl": 25, "clone": 220, "clone3": 435, "rseq": 293,
    "set_robust_list": 99, "exit": 93, "exit_group": 94, "getpid": 172, "tgkill": 131,
    "rt_sigprocmask": 135, "rt_sigreturn": 139, "clock_nanosleep": 115, "recvmsg": 212,
    "sendmsg": 211, "getsockname": 204, "unlinkat": 35,
    "restart_syscall": 128, "sigaltstack": 132, "gettid": 178, "nanosleep": 101,
    "sched_yield": 124, "getrandom": 278, "brk": 214, "lseek": 62, "fstat": 80,
    "pwritev2": 287, "preadv2": 286, "fsync": 82, "clock_gettime": 113, "newfstatat": 79}
RUN_ALLOW = ("futex", "ppoll", "read", "write", "writev", "readv", "pread64", "pwrite64",
             "preadv", "pwritev", "close", "eventfd2", "fdatasync", "munmap", "rseq",
             "set_robust_list", "exit", "exit_group", "getpid", "rt_sigprocmask",
             "rt_sigreturn", "clock_nanosleep", "recvmsg", "sendmsg", "getsockname")
RUN_REASONED = ("restart_syscall", "sigaltstack", "gettid", "nanosleep", "sched_yield",
                "getrandom", "brk", "lseek", "fstat", "pwritev2", "preadv2", "fsync",
                "clock_gettime")  # and newfstatat as fstat, below
# ioctl, by request: KVM on the vCPU and the VM, and the console's terminal settings. The
# filter sees no descriptor's kind: 0x4010AEAB is KVM_GET_ONE_REG on a vCPU and
# KVM_ARM_SET_DEVICE_ADDR on the VM. Reasoned, not seen on the Pi: the terminal requests of
# glibc 2.42+ (TCGETS2, TCSETS2, TCSETSW2, TCSETSF2), and KVM_SET_DEVICE_ATTR, with which
# QEMU saves a GICv3's pending tables when the VM stops (the Pi's GIC is v2).
RUN_IOCTL = {
    "TCGETS2": 0x802C542A, "TCSETS2": 0x402C542B, "TCSETSW2": 0x402C542C,
    "TCSETSF2": 0x402C542D, "KVM_SET_DEVICE_ATTR": 0x4018AEE1,
    "KVM_RUN": 0xAE80, "KVM_GET_ONE_REG": 0x4010AEAB, "KVM_SET_ONE_REG": 0x4010AEAC,
    "KVM_IRQ_LINE": 0x4008AE61, "KVM_IOEVENTFD": 0x4040AE79, "KVM_GET_MP_STATE": 0x8004AE98,
    "KVM_SET_MP_STATE": 0x4004AE99, "KVM_GET_VCPU_EVENTS": 0x8040AE9F,
    "KVM_SET_VCPU_EVENTS": 0x4040AEA0, "TCGETS": 0x5401, "TCSETS": 0x5402}
# PROT_NONE, PROT_READ|PROT_WRITE: nothing executable. (mprotect can still make read-only
# data writable again, RELRO included: residue.)
RUN_PROT = (0, 3)
# MAP_PRIVATE|MAP_ANONYMOUS, alone or with MAP_STACK or MAP_NORESERVE: no file, nothing shared
RUN_MAP = (0x22, 0x20022, 0x4022)
# A thread, as glibc makes one: CLONE_VM|FS|FILES|SIGHAND|THREAD|SYSVSEM|SETTLS|
# PARENT_SETTID|CHILD_CLEARTID.
RUN_CLONE = 0x3D0F00
RUN_MADVISE = (4, 8)  # MADV_DONTNEED, MADV_FREE
RUN_FCNTL = (3, 4, 36, 37)  # F_GETFL, F_SETFL, F_OFD_GETLK, F_OFD_SETLK
# openat: nothing for writing, created, truncated or anonymous (O_ACCMODE, O_CREAT, O_TRUNC,
# __O_TMPFILE). Which paths is Landlock's question.
RUN_OPEN_MASK = 0x3 | 0x40 | 0x200 | 0x400000
BPF_AND_K = 0x54
AT_EMPTY_PATH = 0x1000  # newfstatat(fd, "", ..., AT_EMPTY_PATH): glibc 2.34-2.38's fstat
SHIM_ENV = "WASMBOX_QEMU_BPF"  # the program, in hex, for wbshim.so
ARCHES = {
    "aarch64": (0xC00000B7, {
        "socket": 198, "connect": 203, "ptrace": 117, "process_vm_readv": 270,
        "process_vm_writev": 271, "io_uring_setup": 425, "fchmod": 52, "fchmodat": 53,
        "fchmodat2": 452, "fchownat": 54, "fchown": 55, "setxattr": 5, "lsetxattr": 6,
        "fsetxattr": 7, "removexattr": 14, "lremovexattr": 15, "fremovexattr": 16,
        "utimensat": 88, "truncate": 45}),
    "x86_64": (0xC000003E, {
        "socket": 41, "connect": 42, "ptrace": 101, "process_vm_readv": 310,
        "process_vm_writev": 311, "io_uring_setup": 425, "chmod": 90, "fchmod": 91,
        "fchmodat": 268, "fchmodat2": 452, "chown": 92, "fchown": 93, "lchown": 94,
        "fchownat": 260, "setxattr": 188, "lsetxattr": 189, "fsetxattr": 190,
        "removexattr": 197, "lremovexattr": 198, "fremovexattr": 199, "utime": 132,
        "utimes": 235, "futimesat": 261, "utimensat": 280, "truncate": 76}),
}

_libc = ctypes.CDLL(None, use_errno=True)
_libc.syscall.restype = ctypes.c_long


class Unsupported(RuntimeError):
    pass


def abi():
    """The kernel's Landlock ABI version, 0 without Landlock."""
    v = _libc.syscall(SYS_CREATE_RULESET, None, ctypes.c_size_t(0),
                      ctypes.c_uint32(CREATE_RULESET_VERSION))
    return max(v, 0)


class Ruleset:
    """A Landlock ruleset, built in the parent: paths are opened now, so a path that's missing
    or a kernel that refuses is an error here, not in the child."""

    def __init__(self):
        self.abi = abi()
        if self.abi < 1:
            raise Unsupported("no Landlock here (Linux 5.13+ with 'landlock' in lsm=, and no "
                              "syscall filter hiding it): QEMU isn't run unconfined (threat "
                              "model G2)")
        fs = FS_ABI1 | (FS_REFER if self.abi >= 2 else 0) | (FS_TRUNCATE if self.abi >= 3 else 0)
        self.fs = fs
        net = NET_BIND_TCP | NET_CONNECT_TCP if self.abi >= 4 else 0
        scoped = SCOPE_ABSTRACT_UNIX | SCOPE_SIGNAL if self.abi >= 6 else 0
        attr = struct.pack("=QQQ", fs, net, scoped)
        size = 8 if self.abi < 4 else 16 if self.abi < 6 else 24
        buf = ctypes.create_string_buffer(attr[:size], size)
        self.fd = _libc.syscall(SYS_CREATE_RULESET, buf, ctypes.c_size_t(size),
                                ctypes.c_uint32(0))
        if self.fd < 0:
            raise OSError(ctypes.get_errno(), "landlock_create_ruleset")

    def allow(self, path, access):
        """Allow access beneath path (a directory), or on path (a file: file rights only)."""
        fd = os.open(path, os.O_PATH | os.O_CLOEXEC)
        try:
            if not os.path.isdir(path):
                access &= FILE_ONLY
            rule = ctypes.create_string_buffer(struct.pack("=Qi", access & self.fs, fd), 12)
            if _libc.syscall(SYS_ADD_RULE, ctypes.c_int(self.fd), ctypes.c_int(RULE_PATH_BENEATH),
                             rule, ctypes.c_uint32(0)) < 0:
                raise OSError(ctypes.get_errno(), "landlock_add_rule %s" % path)
        finally:
            os.close(fd)

    def allow_if_exists(self, path, access):
        if os.path.exists(path):
            self.allow(path, access)

    def close(self):
        if self.fd >= 0:
            os.close(self.fd)
            self.fd = -1


def _bpf(code, jt, jf, k):
    return struct.pack("=HBBI", code, jt, jf, k)


def _assemble(prog, rets):
    """Instructions as (code, jt, jf, k), a jump target ("ret", i) or a forward skip; then
    the return instructions rets."""
    base = len(prog)
    out = []
    for i, (code, jt, jf, k) in enumerate(prog):
        def off(t):
            if t is None or isinstance(t, int):
                return t or 0
            o = base + t[1] - (i + 1)
            if not 0 <= o <= 255:
                raise ValueError("BPF jump out of range")
            return o
        out.append(_bpf(code, off(jt), off(jf), k))
    out += [_bpf(BPF_RET_K, 0, 0, r) for r in rets]
    return b"".join(out)


def seccomp_program(machine=None):
    """The BPF program: a foreign syscall ABI (and x32) is killed; the calls above fail with
    their errno; socket() fails unless AF_UNIX; everything else is allowed (QEMU's own filter
    comes after)."""
    m = machine or platform.machine()
    if m not in ARCHES:
        raise Unsupported("no seccomp filter for %s" % m)
    audit, nr = ARCHES[m]
    rets = [RET_KILL_PROCESS, RET_ERRNO | errno.EACCES, RET_ERRNO | errno.EPERM,
            RET_ERRNO | errno.ENOSYS, RET_ALLOW]
    KILL, EACCES, EPERM, ENOSYS, ALLOW = range(5)
    calls = [(nr[c], EACCES) for c in EACCES_CALLS] + \
        [(nr[c], EPERM) for c in EPERM_CALLS if c in nr] + \
        [(nr[c], ENOSYS) for c in ENOSYS_CALLS]
    # Instructions as (code, jt, jf, k), where a jump target is ("ret", i) or ("at", label).
    prog = [(BPF_LD_W_ABS, 0, 0, 4),
            (BPF_JEQ_K, None, ("ret", KILL), audit),
            (BPF_LD_W_ABS, 0, 0, 0),
            (BPF_JGE_K, ("ret", KILL), None, X32_BIT)]
    for n, r in calls:
        prog.append((BPF_JEQ_K, ("ret", r), None, n))
    prog += [(BPF_JEQ_K, None, ("ret", ALLOW), nr["socket"]),
             (BPF_LD_W_ABS, 0, 0, 16),  # args[0], low word (little-endian)
             (BPF_JEQ_K, ("ret", ALLOW), ("ret", EACCES), AF_UNIX)]
    return _assemble(prog, rets)


def strict_program(pid):
    """wamrc's BPF program (the allowlist above), for the process whose pid is given."""
    if platform.machine() != "aarch64":
        raise Unsupported("no strict seccomp filter for %s" % platform.machine())
    if not 0 < pid < X32_BIT:
        raise ValueError("pid")
    nr = STRICT_NR
    rets = [RET_KILL_PROCESS, RET_ERRNO | errno.EPERM, RET_ERRNO | errno.ENOSYS,
            RET_ERRNO | errno.ENOTTY, RET_ALLOW]
    KILL, EPERM, ENOSYS, ENOTTY, ALLOW = range(5)

    def only(n, body):  # body runs for syscall n; others skip it
        return [(BPF_JEQ_K, None, len(body), n)] + body

    def self_only(otherwise):  # args[0] (64 bits) is the process itself
        return [(BPF_LD_W_ABS, 0, 0, 20), (BPF_JEQ_K, None, ("ret", EPERM), 0),
                (BPF_LD_W_ABS, 0, 0, 16), (BPF_JEQ_K, ("ret", ALLOW), otherwise, pid)]
    prog = [(BPF_LD_W_ABS, 0, 0, 4),
            (BPF_JEQ_K, None, ("ret", KILL), STRICT_AUDIT),
            (BPF_LD_W_ABS, 0, 0, 0)]
    prog += [(BPF_JEQ_K, ("ret", ALLOW), None, nr[c]) for c in STRICT_ALLOW]
    prog += [(BPF_JEQ_K, ("ret", ENOSYS), None, nr["clone3"])]
    # madvise: the advice above (args[2], an int).
    prog += only(nr["madvise"], [(BPF_LD_W_ABS, 0, 0, 32)] +
                 [(BPF_JEQ_K, ("ret", ALLOW), None, a) for a in STRICT_MADVISE] +
                 [(BPF_JEQ_K, ("ret", EPERM), ("ret", EPERM), 0)])
    for c in ("kill", "tgkill"):
        prog += only(nr[c], self_only(("ret", EPERM)))
    # prlimit64: new limit NULL (args[2], 64 bits), pid 0 or its own: reads its limits only.
    prog += only(nr["prlimit64"], [(BPF_LD_W_ABS, 0, 0, 32), (BPF_JEQ_K, None, ("ret", EPERM), 0),
                                   (BPF_LD_W_ABS, 0, 0, 36), (BPF_JEQ_K, None, ("ret", EPERM), 0)]
                 + self_only(None) + [(BPF_JEQ_K, ("ret", ALLOW), ("ret", EPERM), 0)])
    # fcntl: the commands above (args[1], an unsigned int).
    prog += only(nr["fcntl"], [(BPF_LD_W_ABS, 0, 0, 24)] +
                 [(BPF_JEQ_K, ("ret", ALLOW), None, c) for c in STRICT_FCNTL] +
                 [(BPF_JEQ_K, ("ret", EPERM), ("ret", EPERM), 0)])
    # ioctl: TCGETS only (args[1]), else ENOTTY; anything else: EPERM.
    prog += only(nr["ioctl"], [(BPF_LD_W_ABS, 0, 0, 24),
                               (BPF_JEQ_K, ("ret", ALLOW), ("ret", ENOTTY), TCGETS)])
    prog += [(BPF_JEQ_K, ("ret", EPERM), ("ret", EPERM), 0)]
    return _assemble(prog, rets)


def run_program(pid):
    """QEMU's BPF program once the guest runs (the allowlist above), for the process whose
    pid is given. Every return is inline: no jump is longer than a rule."""
    if platform.machine() != "aarch64":
        raise Unsupported("no allowlist for QEMU on %s" % platform.machine())
    if not 0 < pid < X32_BIT:
        raise ValueError("pid")
    nr = RUN_NR
    KILL, ALLOW = RET_KILL_PROCESS, RET_ALLOW

    def ret(v):
        return [_bpf(BPF_RET_K, 0, 0, v)]

    def among(i, values):
        """Argument i (64 bits) is one of values, else the process is killed; falls through
        when it is."""
        values = list(values)
        out = [_bpf(BPF_LD_W_ABS, 0, 0, 20 + 8 * i), _bpf(BPF_JEQ_K, 1, 0, 0)] + ret(KILL)
        out.append(_bpf(BPF_LD_W_ABS, 0, 0, 16 + 8 * i))
        for j, v in enumerate(values[:-1]):
            out.append(_bpf(BPF_JEQ_K, len(values) - j, 0, v))  # past the last test's kill
        return out + [_bpf(BPF_JEQ_K, 1, 0, values[-1])] + ret(KILL)

    def only(name, body):  # body runs for that call and always returns
        return [_bpf(BPF_JEQ_K, 0, len(body), nr[name])] + body

    prog = [_bpf(BPF_LD_W_ABS, 0, 0, 4), _bpf(BPF_JEQ_K, 1, 0, STRICT_AUDIT)] + ret(KILL)
    prog.append(_bpf(BPF_LD_W_ABS, 0, 0, 0))
    # ioctl first: most of QEMU's calls. The request is an unsigned int to the kernel.
    reqs = sorted(RUN_IOCTL.values())
    body = [_bpf(BPF_LD_W_ABS, 0, 0, 24)]
    for j, v in enumerate(reqs):
        body.append(_bpf(BPF_JEQ_K, len(reqs) - j, 0, v))
    prog += only("ioctl", body + ret(KILL) + ret(ALLOW))
    for c in RUN_ALLOW + RUN_REASONED:
        prog += only(c, ret(ALLOW))
    prog += only("mmap", among(2, RUN_PROT) + among(3, RUN_MAP) + ret(ALLOW))
    prog += only("mprotect", among(2, RUN_PROT) + ret(ALLOW))
    prog += only("madvise", among(2, RUN_MADVISE) + ret(ALLOW))
    prog += only("fcntl", among(1, RUN_FCNTL) + ret(ALLOW))
    prog += only("clone", among(0, [RUN_CLONE]) + ret(ALLOW))
    prog += only("newfstatat", among(3, [AT_EMPTY_PATH]) + ret(ALLOW))
    prog += only("clone3", ret(RET_ERRNO | errno.ENOSYS))  # glibc falls back to clone
    prog += only("tgkill", among(0, [pid]) + ret(ALLOW))
    prog += only("openat", [_bpf(BPF_LD_W_ABS, 0, 0, 32), _bpf(BPF_AND_K, 0, 0, RUN_OPEN_MASK),
                            _bpf(BPF_JEQ_K, 1, 0, 0)] + ret(KILL) + ret(ALLOW))
    # QEMU unlinks its QMP socket when it closes; Landlock refuses it. Refused here the same.
    prog += only("unlinkat", ret(RET_ERRNO | errno.EACCES))
    return b"".join(prog + ret(KILL))


def filters(pid):
    """How many seccomp filters the process has (Linux 5.9+), or None."""
    try:
        with open("/proc/%d/status" % pid) as f:
            for line in f:
                if line.startswith("Seccomp_filters:"):
                    return int(line.split()[1])
    except (OSError, ValueError):
        pass
    return None


# With the allowlist on, QEMU has three filters more than the process that started it:
# wbjail's denylist, QEMU's own (-sandbox), and the allowlist.
RUN_FILTERS = 3


class Jail:
    """QEMU's confinement for one run: reads (directories or files), the run's directory, and
    devices. setup() goes in the child before exec; close() in the parent after the spawn.

    system=False drops the host's installation, /etc, /sys, /proc and the devices: the jail
    then allows only what `extra` lists, (path, access) pairs (wamrc's jail, wbaot)."""

    def __init__(self, files_ro=(), run_dir=None, devices=("/dev/kvm",), seccomp=True,
                 system=True, extra=(), strict=False, shim=None):
        """seccomp=False: Landlock alone, for tests of that layer (never in the product).
        strict: wamrc's allowlist (strict_program) instead of QEMU's filter, built in the
        child, which alone knows its pid.
        shim: the path of wbshim.so; QEMU then gets its allowlist (run_program) at its first
        KVM_RUN, through LD_PRELOAD and the environment (ADR 0010)."""
        self.shim = None
        if shim is not None:
            run_program(1)  # the arch is supported: fail here, not in the child
            self.shim = os.path.realpath(shim)
            # ld.so splits LD_PRELOAD at spaces and colons, and only warns about what it
            # can't load: QEMU would run without the library.
            if any(c in self.shim for c in " \t\n:"):
                raise Unsupported("QEMU's allowlist: no space or colon in the library's path "
                                  "(%s)" % shim)
            if not os.path.isfile(self.shim):
                raise Unsupported("QEMU's allowlist needs %s (unikernel/build.sh)" % shim)
        self.rules = Ruleset()
        self.system = system
        self.strict = strict and seccomp
        try:
            if self.strict:
                strict_program(1)  # the arch is supported: fail here, not in the child
            self.prog = ctypes.create_string_buffer(seccomp_program()) \
                if seccomp and not self.strict else None
            if system:
                for d in ("/usr", "/lib", "/lib64", "/bin", "/sbin"):
                    self.rules.allow_if_exists(d, READ_EXEC)
                for d in ("/etc", "/sys", "/proc/sys"):
                    self.rules.allow_if_exists(d, READ)
                for f in ("/proc/filesystems", "/proc/meminfo", "/proc/cpuinfo",
                          "/dev/urandom"):
                    self.rules.allow_if_exists(f, FS_READ_FILE)
                for f in ("/dev/null",) + tuple(devices):
                    self.rules.allow_if_exists(f, FS_READ_FILE | FS_WRITE_FILE)
            for f in files_ro:
                self.rules.allow(f, FS_READ_FILE)
            if run_dir is not None:
                self.rules.allow(run_dir, RUN_DIR)
            for path, access in extra:
                self.rules.allow(path, access)
            if self.shim:
                self.rules.allow(self.shim, READ_EXEC)
        except BaseException:
            self.rules.close()
            raise
        if self.prog is not None:
            self._program(self.prog)
        self.fd = self.rules.fd
        self.prctl = _libc.prctl
        self.restrict = _libc.syscall

    def setup(self):
        """In the child, before exec. Exits 126 on any failure: QEMU never runs unconfined."""
        try:  # its own /proc entry: only the child knows its pid
            if self.system:
                self.rules.allow("/proc/self", READ)
        except OSError:
            os._exit(126)
        if self.shim:
            try:  # exec takes the process's environment: Popen was given none of its own
                os.environ["LD_PRELOAD"] = self.shim
                os.environ[SHIM_ENV] = run_program(os.getpid()).hex()
            except BaseException:
                os._exit(126)
        if self.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
            os._exit(126)
        if self.restrict(SYS_RESTRICT_SELF, ctypes.c_int(self.fd), ctypes.c_uint32(0)) != 0:
            os._exit(126)
        if self.strict:
            try:
                self._program(ctypes.create_string_buffer(strict_program(os.getpid())))
            except BaseException:
                os._exit(126)
        if self.prog is not None and \
                self.prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, self.fprog, 0, 0) != 0:
            os._exit(126)

    def _program(self, prog):
        self.prog = prog
        n = len(prog.raw) // 8
        self.fprog = ctypes.create_string_buffer(
            struct.pack("=HxxxxxxQ", n, ctypes.addressof(prog)), 16)

    def close(self):
        self.rules.close()
