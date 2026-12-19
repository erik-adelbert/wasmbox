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
  serves and never connects to), and io_uring_setup, ptrace and process_vm_readv/writev fail.
  io_uring would run a connect outside seccomp's view; QEMU falls back without it.

Left (tier 2, M3): kill() on the user's other processes below Linux 6.12, a datagram to a
Unix datagram socket QEMU may reach by path (sendto needs no connect), and whatever QEMU's
allowlist itself holds. A kernel without Landlock fails the run rather than running QEMU
unconfined.

Everything that can fail is done in the parent (Ruleset, Filter): the child only calls
landlock_restrict_self and prctl, async-signal-safe enough for a preexec_fn.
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
RUN_DIR = READ | FS_WRITE_FILE | FS_TRUNCATE | FS_MAKE_SOCK | FS_REMOVE_FILE

# seccomp (include/uapi/linux/seccomp.h, filter.h, audit.h)
PR_SET_NO_NEW_PRIVS, PR_SET_SECCOMP, SECCOMP_MODE_FILTER = 38, 22, 2
RET_ALLOW, RET_ERRNO, RET_KILL_PROCESS = 0x7fff0000, 0x00050000, 0x80000000
BPF_LD_W_ABS, BPF_JEQ_K, BPF_RET_K = 0x20, 0x15, 0x06
AF_UNIX = 1
# arch: (AUDIT_ARCH, socket, connect, ptrace, process_vm_readv, process_vm_writev,
# io_uring_setup)
ARCHES = {"aarch64": (0xC00000B7, 198, 203, 117, 270, 271, 425),
          "x86_64": (0xC000003E, 41, 42, 101, 310, 311, 425)}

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
            raise Unsupported("this kernel has no Landlock (Linux 5.13+, 'landlock' in lsm=): "
                              "QEMU isn't run unconfined (threat model G2)")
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


def seccomp_program(machine=None):
    """The BPF program: errno for connect, ptrace, process_vm_*, io_uring_setup and socket()
    other than AF_UNIX; a foreign syscall ABI is killed."""
    arch = ARCHES.get(machine or platform.machine())
    if arch is None:
        raise Unsupported("no seccomp filter for %s" % (machine or platform.machine()))
    audit, nr_socket, nr_connect, nr_ptrace, nr_vmr, nr_vmw, nr_uring = arch
    eacces, eperm, enosys = (RET_ERRNO | errno.EACCES, RET_ERRNO | errno.EPERM,
                             RET_ERRNO | errno.ENOSYS)
    p = [
        _bpf(BPF_LD_W_ABS, 0, 0, 4),            # 0 arch
        _bpf(BPF_JEQ_K, 1, 0, audit),           # 1
        _bpf(BPF_RET_K, 0, 0, RET_KILL_PROCESS),  # 2
        _bpf(BPF_LD_W_ABS, 0, 0, 0),            # 3 nr
        _bpf(BPF_JEQ_K, 7, 0, nr_connect),      # 4 -> 12
        _bpf(BPF_JEQ_K, 7, 0, nr_ptrace),       # 5 -> 13
        _bpf(BPF_JEQ_K, 6, 0, nr_vmr),          # 6 -> 13
        _bpf(BPF_JEQ_K, 5, 0, nr_vmw),          # 7 -> 13
        _bpf(BPF_JEQ_K, 5, 0, nr_uring),        # 8 -> 14
        _bpf(BPF_JEQ_K, 0, 5, nr_socket),       # 9 -> 10, else 15
        _bpf(BPF_LD_W_ABS, 0, 0, 16),           # 10 args[0], low word (little-endian)
        _bpf(BPF_JEQ_K, 3, 0, AF_UNIX),         # 11 -> 15
        _bpf(BPF_RET_K, 0, 0, eacces),          # 12 connect, socket other than AF_UNIX
        _bpf(BPF_RET_K, 0, 0, eperm),           # 13 ptrace, process_vm_*
        _bpf(BPF_RET_K, 0, 0, enosys),          # 14 io_uring_setup
        _bpf(BPF_RET_K, 0, 0, RET_ALLOW),       # 15
    ]
    return b"".join(p)


class Jail:
    """QEMU's confinement for one run: reads (directories or files), the run's directory, and
    devices. setup() goes in the child before exec; close() in the parent after the spawn."""

    def __init__(self, files_ro, run_dir, devices=("/dev/kvm",)):
        self.rules = Ruleset()
        try:
            for d in ("/usr", "/lib", "/lib64", "/bin", "/sbin"):
                self.rules.allow_if_exists(d, READ_EXEC)
            for d in ("/etc", "/sys", "/proc/sys"):
                self.rules.allow_if_exists(d, READ)
            for f in ("/proc/filesystems", "/proc/meminfo", "/proc/cpuinfo", "/dev/urandom"):
                self.rules.allow_if_exists(f, FS_READ_FILE)
            for f in ("/dev/null",) + tuple(devices):
                self.rules.allow_if_exists(f, FS_READ_FILE | FS_WRITE_FILE)
            for f in files_ro:
                self.rules.allow(f, FS_READ_FILE)
            self.rules.allow(run_dir, RUN_DIR)
        except BaseException:
            self.rules.close()
            raise
        self.prog = ctypes.create_string_buffer(seccomp_program())
        n = len(self.prog.raw) // 8
        self.fprog = ctypes.create_string_buffer(
            struct.pack("=HxxxxxxQ", n, ctypes.addressof(self.prog)), 16)
        self.fd = self.rules.fd
        self.prctl = _libc.prctl
        self.restrict = _libc.syscall

    def setup(self):
        """In the child, before exec. Exits 126 on any failure: QEMU never runs unconfined."""
        try:  # its own /proc entry: only the child knows its pid
            self.rules.allow("/proc/self", READ)
        except OSError:
            os._exit(126)
        if self.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
            os._exit(126)
        if self.restrict(SYS_RESTRICT_SELF, ctypes.c_int(self.fd), ctypes.c_uint32(0)) != 0:
            os._exit(126)
        if self.prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, self.fprog, 0, 0) != 0:
            os._exit(126)

    def close(self):
        self.rules.close()
