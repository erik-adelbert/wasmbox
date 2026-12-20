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
BPF_LD_W_ABS, BPF_JEQ_K, BPF_JGE_K, BPF_JSET_K, BPF_RET_K = 0x20, 0x15, 0x35, 0x45, 0x06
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
# strict (wamrc's jail, wbaot): a compile needs no new process, session or socket, and acts
# only on itself (strace of a compile, #147). So: socket() fails for every family; setsid and
# setpgid fail, so nothing leaves the process group the timeout kills; clone fails without
# CLONE_THREAD (no fork; threads still work) and clone3 with ENOSYS (glibc then uses clone);
# kill and tgkill work only on the process itself, and the other ways to signal fail, fcntl's
# F_SETOWN, F_SETOWN_EX and F_SETSIG included (SIGIO to a chosen process); the calls that
# change another process's limits, priority, CPUs or memory work only on itself (0 or its
# pid), or fail; and no namespace.
STRICT_EPERM_CALLS = ("setsid", "setpgid", "fork", "vfork", "tkill", "rt_sigqueueinfo",
                      "rt_tgsigqueueinfo", "pidfd_send_signal", "pidfd_open", "setpriority",
                      "ioprio_set", "migrate_pages", "move_pages", "unshare", "setns")
STRICT_SELF_CALLS = ("prlimit64", "sched_setaffinity", "sched_setscheduler", "sched_setparam",
                     "sched_setattr")  # args[0]: 0 (itself) or its pid
F_SETOWN, F_SETSIG, F_SETOWN_EX = 8, 10, 15
STRICT_ENOSYS_CALLS = ("clone3",)
CLONE_THREAD = 0x00010000
ARCHES = {
    "aarch64": (0xC00000B7, {
        "socket": 198, "connect": 203, "ptrace": 117, "process_vm_readv": 270,
        "process_vm_writev": 271, "io_uring_setup": 425, "fchmod": 52, "fchmodat": 53,
        "fchmodat2": 452, "fchownat": 54, "fchown": 55, "setxattr": 5, "lsetxattr": 6,
        "fsetxattr": 7, "removexattr": 14, "lremovexattr": 15, "fremovexattr": 16,
        "utimensat": 88, "truncate": 45, "setsid": 157, "setpgid": 154, "clone": 220,
        "clone3": 435, "kill": 129, "tkill": 130, "tgkill": 131, "rt_sigqueueinfo": 138,
        "rt_tgsigqueueinfo": 240, "pidfd_send_signal": 424, "pidfd_open": 434, "fcntl": 25,
        "prlimit64": 261, "setpriority": 140, "sched_setaffinity": 122,
        "sched_setscheduler": 119, "sched_setparam": 118, "sched_setattr": 274,
        "ioprio_set": 30, "migrate_pages": 238, "move_pages": 239, "unshare": 97,
        "setns": 268}),
    "x86_64": (0xC000003E, {
        "socket": 41, "connect": 42, "ptrace": 101, "process_vm_readv": 310,
        "process_vm_writev": 311, "io_uring_setup": 425, "chmod": 90, "fchmod": 91,
        "fchmodat": 268, "fchmodat2": 452, "chown": 92, "fchown": 93, "lchown": 94,
        "fchownat": 260, "setxattr": 188, "lsetxattr": 189, "fsetxattr": 190,
        "removexattr": 197, "lremovexattr": 198, "fremovexattr": 199, "utime": 132,
        "utimes": 235, "futimesat": 261, "utimensat": 280, "truncate": 76, "setsid": 112,
        "setpgid": 109, "clone": 56, "clone3": 435, "fork": 57, "vfork": 58, "kill": 62,
        "tkill": 200, "tgkill": 234, "rt_sigqueueinfo": 129, "rt_tgsigqueueinfo": 297,
        "pidfd_send_signal": 424, "pidfd_open": 434, "fcntl": 72, "prlimit64": 302,
        "setpriority": 141, "sched_setaffinity": 203, "sched_setscheduler": 144,
        "sched_setparam": 142, "sched_setattr": 314, "ioprio_set": 251, "migrate_pages": 256,
        "move_pages": 279, "unshare": 272, "setns": 308}),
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


def seccomp_program(machine=None, strict_pid=None):
    """The BPF program: a foreign syscall ABI (and x32) is killed; the calls above fail with
    their errno; socket() fails unless AF_UNIX; everything else is allowed (QEMU's own filter
    comes after). strict_pid (the process's own pid): wamrc's stricter program, above."""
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
    if strict_pid is not None:
        if not 0 < strict_pid < X32_BIT:
            raise ValueError("strict_pid")
        calls += [(nr[c], EPERM) for c in STRICT_EPERM_CALLS if c in nr] + \
            [(nr[c], ENOSYS) for c in STRICT_ENOSYS_CALLS] + [(nr["socket"], EACCES)]
    # Instructions as (code, jt, jf, k), where a jump target is ("ret", i) or ("at", label).
    prog = [(BPF_LD_W_ABS, 0, 0, 4),
            (BPF_JEQ_K, None, ("ret", KILL), audit),
            (BPF_LD_W_ABS, 0, 0, 0),
            (BPF_JGE_K, ("ret", KILL), None, X32_BIT)]
    for n, r in calls:
        prog.append((BPF_JEQ_K, ("ret", r), None, n))
    if strict_pid is not None:
        # clone: allowed only with CLONE_THREAD in its flags (args[0]).
        prog += [(BPF_JEQ_K, None, 2, nr["clone"]),
                 (BPF_LD_W_ABS, 0, 0, 16),
                 (BPF_JSET_K, ("ret", ALLOW), ("ret", EPERM), CLONE_THREAD)]
        # kill, tgkill: allowed only when args[0] is the process itself (64 bits).
        for c in ("kill", "tgkill"):
            prog += [(BPF_JEQ_K, None, 4, nr[c]),
                     (BPF_LD_W_ABS, 0, 0, 20),  # args[0], high word
                     (BPF_JEQ_K, None, ("ret", EPERM), 0),
                     (BPF_LD_W_ABS, 0, 0, 16),  # args[0], low word
                     (BPF_JEQ_K, ("ret", ALLOW), ("ret", EPERM), strict_pid)]
        # prlimit64 and the sched setters: args[0] 0 (the caller) or its pid.
        for c in STRICT_SELF_CALLS:
            prog += [(BPF_JEQ_K, None, 5, nr[c]),
                     (BPF_LD_W_ABS, 0, 0, 20),
                     (BPF_JEQ_K, None, ("ret", EPERM), 0),
                     (BPF_LD_W_ABS, 0, 0, 16),
                     (BPF_JEQ_K, ("ret", ALLOW), None, strict_pid),
                     (BPF_JEQ_K, ("ret", ALLOW), ("ret", EPERM), 0)]
        # fcntl: no owner or signal for SIGIO (args[1], the command, an int).
        prog += [(BPF_JEQ_K, None, 4, nr["fcntl"]),
                 (BPF_LD_W_ABS, 0, 0, 24),
                 (BPF_JEQ_K, ("ret", EPERM), None, F_SETOWN),
                 (BPF_JEQ_K, ("ret", EPERM), None, F_SETSIG),
                 (BPF_JEQ_K, ("ret", EPERM), ("ret", ALLOW), F_SETOWN_EX)]
    prog += [(BPF_JEQ_K, None, ("ret", ALLOW), nr["socket"]),
             (BPF_LD_W_ABS, 0, 0, 16),  # args[0], low word (little-endian)
             (BPF_JEQ_K, ("ret", ALLOW), ("ret", EACCES), AF_UNIX)]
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


class Jail:
    """QEMU's confinement for one run: reads (directories or files), the run's directory, and
    devices. setup() goes in the child before exec; close() in the parent after the spawn.

    system=False drops the host's installation, /etc, /sys, /proc and the devices: the jail
    then allows only what `extra` lists, (path, access) pairs (wamrc's jail, wbaot)."""

    def __init__(self, files_ro=(), run_dir=None, devices=("/dev/kvm",), seccomp=True,
                 system=True, extra=(), strict=False):
        """seccomp=False: Landlock alone, for tests of that layer (never in the product).
        strict: the seccomp program for wamrc (seccomp_program's strict_pid), built in the
        child, which alone knows its pid."""
        self.rules = Ruleset()
        self.system = system
        self.strict = strict and seccomp
        try:
            if self.strict:
                seccomp_program(strict_pid=1)  # the arch is supported: fail here, not later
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
        if self.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
            os._exit(126)
        if self.restrict(SYS_RESTRICT_SELF, ctypes.c_int(self.fd), ctypes.c_uint32(0)) != 0:
            os._exit(126)
        if self.strict:
            try:
                self._program(ctypes.create_string_buffer(
                    seccomp_program(strict_pid=os.getpid())))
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
