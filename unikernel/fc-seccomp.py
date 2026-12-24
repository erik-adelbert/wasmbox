#!/usr/bin/env python3
"""WasmBox's seccomp filter for Firecracker, derived from Firecracker's own (ADR 0013
decision 5, #239).

  unikernel/fc-seccomp.py DEFAULT.json OUT.json

DEFAULT.json is the filter source of the pinned release (in its archive). Firecracker's
default allows what all its features need at any time: the API server, vsock, the
asynchronous block engine, snapshots, hotplug. WasmBox starts none of them (one process per
run, --no-api, two synchronous disks), and each thread installs its filter late: a vCPU's
as its thread starts, the main thread's once the machine is built and resumed. So a filter
only has to cover what a thread does with the guest running.

This keeps Firecracker's own rules, argument checks included, for the calls in KEEP, and
drops the rest. It never adds a rule: the result is a subset of the default. SEEN is the
calls the process made with the guest running on the Pi, over the common and rare workloads
(bench/results/m3-surface-fc-*.json); the record isn't split by thread, so each thread
keeps those of them its default allows, less VCPU_NEVER: disk and timer calls, which the
main thread makes (read in the source, not traced). REASONED is calls no run showed that
the same code can make (the allocator growing, a flush from the guest, an interrupted wait,
a clock without the vDSO). `ioctl` is cut to the requests in IOCTL and `mmap` to anonymous
private memory that isn't executable.

Firecracker's libc opens the time zone at its first log line, which can come after the
filter: the CLI starts it with TZ=UTC0, and then it opens nothing (wbcli.FC_ENV).

Gone, against the default: every socket call, io_uring, memfd, opening or creating any
file, new threads, changes of memory protection, signal handlers, prctl and seccomp.

The "api" thread doesn't exist without the API server, but Firecracker wants a filter for
it: it gets one that allows nothing. The block worker's (asynchronous engine only) is left
out. A call outside the filter stops Firecracker (its exit code 148), and the run is a
host-error that says so.

A new Firecracker whose default names a call not sorted here, or lacks one kept here,
fails the build: the lists are reviewed with the pin.
"""
import json
import sys

SEEN = """close epoll_ctl epoll_pwait exit exit_group futex ioctl munmap pread64 pwrite64 read
rt_sigprocmask rt_sigreturn sigaltstack timerfd_settime tkill write""".split()
REASONED = """brk clock_gettime fsync madvise mmap mremap restart_syscall
sched_yield""".split()
KEEP = frozenset(SEEN + REASONED)
# What the default allows and a WasmBox run has no use for once the guest runs.
DROP = frozenset("""accept4 connect recvfrom recvmsg sendmsg sendto socket io_uring_enter
io_uring_register io_uring_setup memfd_create fallocate ftruncate msync mincore readlinkat
preadv readv writev clone openat mprotect eventfd2 epoll_create1 fcntl fstat getrandom gettid
lseek newfstatat prctl rt_sigaction seccomp timerfd_create""".split())
THREADS = ("vmm", "vcpu")
# In the vCPU's default for passthrough devices, the balloon and vsock. The disks and the
# timers are the main thread's.
VCPU_NEVER = frozenset("pread64 pwrite64 timerfd_settime epoll_ctl".split())
# ioctl requests (argument 1), all the Pi saw with the guest running: the main thread asks
# for the console's size at the end; a vCPU runs the guest.
IOCTL = {"vmm": {0x5413: "TIOCGWINSZ"}, "vcpu": {0xAE80: "KVM_RUN"}}
MMAP_FLAGS = 0x22  # MAP_PRIVATE | MAP_ANONYMOUS (argument 3); the rules forbid PROT_EXEC


def arg(rule, index):
    """The value a rule demands of one argument, None if it doesn't demand one exactly."""
    for a in rule.get("args") or ():
        if a["index"] == index and a["op"] == "eq":
            return a["val"]
    return None


def kept(thread, rule):
    name = rule["syscall"]
    if name not in KEEP or (thread == "vcpu" and name in VCPU_NEVER):
        return False
    if name == "ioctl":
        return arg(rule, 1) in IOCTL[thread]
    if name == "mmap":
        return arg(rule, 3) == MMAP_FLAGS and len(rule["args"]) == 2 and \
            any(a["index"] == 2 for a in rule["args"])  # and a rule on the protection
    return True


def derive(default):
    out = {}
    for thread in THREADS:
        src = default[thread]
        if (src["default_action"], src["filter_action"]) != ("trap", "allow"):
            raise SystemExit("%s: not an allowlist that traps" % thread)
        names = {r["syscall"] for r in src["filter"]}
        unsorted = names - KEEP - DROP
        if unsorted:
            raise SystemExit("%s: the default names calls not sorted here: %s"
                             % (thread, " ".join(sorted(unsorted))))
        rules = [r for r in src["filter"] if kept(thread, r)]
        got = {r["syscall"] for r in rules}
        if not {"ioctl", "mmap", "write", "futex", "exit_group"} <= got:
            raise SystemExit("%s: a call every run needs has no rule left" % thread)
        missing = set(IOCTL[thread]) - {arg(r, 1) for r in rules if r["syscall"] == "ioctl"}
        if missing:
            raise SystemExit("%s: the default has no rule for ioctl %s" % (
                thread, " ".join(IOCTL[thread][m] for m in sorted(missing))))
        out[thread] = {"default_action": "trap", "filter_action": "allow", "filter": rules}
    missing = KEEP - {r["syscall"] for t in out.values() for r in t["filter"]}
    if missing:
        raise SystemExit("kept, but in no thread's default: %s" % " ".join(sorted(missing)))
    out["api"] = {"default_action": "trap", "filter_action": "allow", "filter": []}
    return out


def main():
    if len(sys.argv) != 3:
        raise SystemExit(__doc__)
    with open(sys.argv[1]) as f:
        default = json.load(f)
    with open(sys.argv[2], "w") as f:
        json.dump(derive(default), f, indent=1, sort_keys=True)
        f.write("\n")


if __name__ == "__main__":
    main()
