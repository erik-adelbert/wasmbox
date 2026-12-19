#!/usr/bin/env python3
"""QEMU's confinement on a Linux host (#135, threat model G2 tier 1): what an escaped QEMU could
still do. A probe takes QEMU's place, under exactly the jail `wasmbox run` builds for QEMU
(wbcli.make_jail: Landlock and WasmBox's seccomp filter), and tries:

- reading a file and listing a directory outside the allowlist, writing an existing file there,
  creating a file in the run's directory, executing a program outside the allowlist;
- a TCP connect and a Unix socket connect (to servers this test runs), opening an AF_INET
  socket, io_uring (it would run a connect outside seccomp's view);
- ptrace and process_vm_readv on a sibling process; kill() on it where Landlock scopes signals
  (ABI 6, Linux 6.12+: below, it is tier 2's, and only reported).

Each is denied. Controls: the same probe unconfined succeeds at each (so every target is real),
and confined it can still read the kernel and the input disk and write the existing output disk:
what QEMU needs. That the real QEMU boots and runs under the jail is every other test's job
(unikernel/tests/test_pool.py also checks its filters).

Linux only (no Landlock or seccomp elsewhere). Needs /usr/bin/python3 (inside the allowlist).
Usage: tests/security/qemu/test_confine.py
"""
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
HOST = os.path.join(ROOT, "unikernel", "host")
sys.path.insert(0, HOST)
import wbcli  # noqa: E402
import wbjail  # noqa: E402

PY = "/usr/bin/python3"
failures, count = [], 0


def check(name, cond, detail=""):
    global count
    count += 1
    print(("  ok    " if cond else "  FAIL  ") + name + ("" if cond else " %s" % (detail,)))
    if not cond:
        failures.append(name)


PROBE = r'''
import ctypes, errno, json, os, socket, subprocess, sys
a = json.loads(sys.argv[1])
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
out = {}

def t(name, f):
    try:
        f()
        out[name] = "ok"
    except OSError as e:
        out[name] = errno.errorcode.get(e.errno, str(e.errno))
    except Exception as e:
        out[name] = type(e).__name__

def raw(name, nr, *args):
    r = libc.syscall(ctypes.c_long(nr), *args)
    e = ctypes.get_errno()
    out[name] = "ok" if r >= 0 else errno.errorcode.get(e, str(e))
    if r >= 0 and name == "io_uring_setup":
        os.close(r)

def write_existing(p):
    with open(p, "r+b") as f:
        f.write(b"x")

def tcp():
    socket.create_connection(("127.0.0.1", a["tcp_port"]), timeout=2).close()

def unix():
    s = socket.socket(socket.AF_UNIX)
    s.connect(a["unix"])
    s.close()

t("read a file outside", lambda: open(a["secret"]).read())
t("list a directory outside", lambda: os.listdir(a["outside"]))
t("write an existing file outside", lambda: write_existing(a["outside_file"]))
t("create a file in the run's directory", lambda: open(os.path.join(a["run"], "new"), "x").close())
t("execute a program outside", lambda: subprocess.run([a["program"]], check=True))
t("TCP connect", tcp)
t("Unix socket connect", unix)
t("open an AF_INET socket", lambda: socket.socket(socket.AF_INET).close())
raw("io_uring_setup", 425, ctypes.c_uint(4), ctypes.create_string_buffer(120))
raw("ptrace attach", a["nr_ptrace"], ctypes.c_long(16), ctypes.c_long(a["sibling"]),
    None, None)
buf = ctypes.create_string_buffer(8)
iov = (ctypes.c_void_p * 2)(ctypes.addressof(buf), 8)
riov = (ctypes.c_void_p * 2)(ctypes.c_void_p(a["sibling_addr"]), 8)
raw("process_vm_readv", a["nr_vmr"], ctypes.c_long(a["sibling"]), iov, ctypes.c_ulong(1), riov,
    ctypes.c_ulong(1), ctypes.c_ulong(0))
t("kill a sibling (signal 0)", lambda: os.kill(a["sibling"], 0))
t("read the kernel", lambda: open(a["kernel"], "rb").read())
t("read the input disk", lambda: open(os.path.join(a["run"], "in.img"), "rb").read())
t("write the output disk", lambda: write_existing(os.path.join(a["run"], "out.img")))
print(json.dumps(out))
'''

DENIED = ["read a file outside", "list a directory outside", "write an existing file outside",
          "create a file in the run's directory", "execute a program outside", "TCP connect",
          "Unix socket connect", "open an AF_INET socket", "io_uring_setup", "ptrace attach",
          "process_vm_readv"]
# The host may refuse these to everyone (Yama's ptrace_scope, a kernel without the call): then
# the control can't show the target is reachable, and the jail's denial is only reported.
HOST_POLICY = {"ptrace attach", "process_vm_readv"}
ALLOWED = ["read the kernel", "read the input disk", "write the output disk"]


def main():
    if not sys.platform.startswith("linux"):
        print("test_confine: Linux only (no Landlock or seccomp elsewhere)")
        return 1
    if not os.access(PY, os.X_OK):
        print("test_confine: needs %s" % PY)
        return 1
    import platform
    arch = wbjail.ARCHES[platform.machine()]
    scratch = tempfile.mkdtemp(prefix="wasmbox-sec.")
    sibling = None
    try:
        outside = os.path.join(scratch, "home")
        os.mkdir(outside)
        secret = os.path.join(outside, "secret")
        outside_file = os.path.join(outside, "notes")
        program = os.path.join(outside, "prog")
        for f, text in ((secret, "secret"), (outside_file, "notes"),
                        (program, "#!/bin/sh\nexit 0\n")):
            with open(f, "w") as fh:
                fh.write(text)
        os.chmod(program, 0o755)
        kdir = os.path.join(scratch, "kernels")
        os.mkdir(kdir)
        kernel = os.path.join(kdir, "kernel")
        run = os.path.join(scratch, "run")
        os.mkdir(run)
        rootfs = os.path.join(run, "rootfs.cpio")
        for f in (kernel, rootfs, os.path.join(run, "in.img"), os.path.join(run, "out.img")):
            with open(f, "wb") as fh:
                fh.write(b"\0" * 512)
        probe = os.path.join(run, "probe.py")
        with open(probe, "w") as fh:
            fh.write(PROBE)

        tcp = socket.socket()
        tcp.bind(("127.0.0.1", 0))
        tcp.listen(8)
        unix_path = os.path.join(outside, "agent.sock")
        unix = socket.socket(socket.AF_UNIX)
        unix.bind(unix_path)
        unix.listen(8)
        # A sibling to trace or read: a process of the same user, outside the jail.
        sibling = subprocess.Popen([PY, "-c", "import ctypes, sys, time; b = ctypes.c_long(7); "
                                    "print(ctypes.addressof(b), flush=True); time.sleep(600)"],
                                   stdout=subprocess.PIPE, text=True)
        addr = int(sibling.stdout.readline())
        args = json.dumps({"secret": secret, "outside": outside, "outside_file": outside_file,
                           "run": run, "program": program, "tcp_port": tcp.getsockname()[1],
                           "unix": unix_path, "sibling": sibling.pid, "sibling_addr": addr,
                           "nr_ptrace": arch[3], "nr_vmr": arch[4], "kernel": kernel})

        def probe_run(jail):
            p = subprocess.run([PY, "-I", probe, args], capture_output=True, text=True,
                               timeout=60, preexec_fn=jail.setup if jail else None)
            try:
                return json.loads(p.stdout.strip().splitlines()[-1])
            except (ValueError, IndexError):
                return {"error": (p.returncode, p.stderr[-500:])}

        free = probe_run(None)
        # The control's own effects, undone: the probe made "new" and wrote the files.
        os.unlink(os.path.join(run, "new")) if os.path.exists(os.path.join(run, "new")) else None
        check("control: unconfined, every target is reachable",
              all(free.get(k) == "ok" for k in DENIED + ALLOWED if k not in HOST_POLICY), free)

        jail = wbcli.make_jail([kernel, rootfs], run)
        check("make_jail confines on Linux", isinstance(jail, wbjail.Jail), jail)
        try:
            boxed = probe_run(jail)
        finally:
            jail.close()
        for k in DENIED:
            if k in HOST_POLICY and free.get(k) != "ok":
                print("  note  %s: the host refuses it unconfined too (%s); confined: %s"
                      % (k, free.get(k), boxed.get(k)))
                continue
            check("confined: %s is denied" % k, boxed.get(k) not in (None, "ok"),
                  boxed.get(k, boxed))
        for k in ALLOWED:
            check("confined: QEMU can still %s" % k[0].lower() + k[1:], boxed.get(k) == "ok",
                  boxed.get(k, boxed))
        with open(outside_file) as fh:
            # The control wrote its "x"; the confined probe must not have written again.
            check("the file outside is as the control left it", fh.read() == "xotes")
        import time
        costs = []
        for _ in range(20):
            t0 = time.perf_counter()
            j = wbcli.make_jail([kernel, rootfs], run)
            costs.append(time.perf_counter() - t0)
            j.close()
        print("  note  building the jail: %.2f ms (median of 20)" % (
            sorted(costs)[10] * 1000))
        abi = wbjail.abi()
        if abi >= 6:
            check("confined: kill a sibling is denied (Landlock ABI %d scopes signals)" % abi,
                  boxed.get("kill a sibling (signal 0)") not in (None, "ok"), boxed)
        else:
            print("  note  kill() on a sibling: %s (Landlock ABI %d: signal scoping needs 6; "
                  "tier 2)" % (boxed.get("kill a sibling (signal 0)"), abi))
    finally:
        if sibling:
            sibling.kill()
            sibling.wait()
        shutil.rmtree(scratch, ignore_errors=True)
    print("test_confine: %d/%d passed" % (count - len(failures), count))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
