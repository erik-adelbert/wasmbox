#!/usr/bin/env python3
"""QEMU's confinement on a Linux host (#135, threat model G2 tier 1): what an escaped QEMU could
still do. A probe takes QEMU's place, under exactly the jail `wasmbox run` builds for QEMU
(wbcli.make_jail: Landlock and WasmBox's seccomp filter), and tries each escape. Each must fail
with the errno of the layer meant to stop it:

- Landlock (EACCES): reading a file and listing a directory outside the allowlist, writing an
  existing file there, creating a file in the run's directory, executing a program outside;
  and, in a run with Landlock alone (ABI 4+), a TCP connect.
- WasmBox's seccomp filter: a Unix socket connect and opening an AF_INET socket (EACCES);
  io_uring (ENOSYS: it would run a connect outside seccomp's view); ptrace and
  process_vm_readv on the probe's own child, which Landlock and Yama 1 would allow (EPERM);
  chmod, chown, utime, setxattr and truncate on a file outside, which Landlock doesn't mediate
  (EPERM).
- kill() on a process outside the jail, where Landlock scopes signals (ABI 6, Linux 6.12+;
  below, it is tier 2's, and only reported).

Controls: unconfined, the same probe reaches each target (so each is real); a target the host
itself refuses to everyone (Yama's ptrace_scope, io_uring disabled, no user xattrs) is reported,
not tested. Confined, the probe can still do what QEMU needs: read the kernel, the input disk
and its own /proc entry, write the output disk, bind a Unix socket in the run's directory.
That the real QEMU boots and runs under the jail is every other test's job (test_pool.py also
checks its filters).

No core dump of guest memory (#244): a program started through wbcli.spawn, as a cold QEMU
is, has a core limit of 1 byte whatever the run's flags (ADR 0014; a pool's slots set the
same limit themselves): no core file is that small, and the kernel skips a piped handler
for exactly that value, where it ignores 0. The container's command sets 0, and so does a
host whose hard limit is 0: QEMU's machine also has dump-guest-core=off, on every path.

Linux only. Needs /usr/bin/python3 (inside the allowlist).
Usage: tests/security/qemu/test_confine.py
"""
import errno
import json
import os
import platform
import resource
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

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


# A fresh process, as `wasmbox run` is: raise its own core limit as far as the host lets it,
# say how far, then start a program through wbcli.spawn and pass on what it printed.
CORE = r'''
import resource, sys
sys.path.insert(0, %r)
sys.dont_write_bytecode = True
import wbcli
hard = resource.getrlimit(resource.RLIMIT_CORE)[1]
resource.setrlimit(resource.RLIMIT_CORE, (hard, hard))
print(hard)
proc, _ = wbcli.spawn(%r, %s, False, **%r)
sys.stdout.write(proc.stdout.read().decode())
sys.exit(proc.wait())
'''

PROBE = r'''
import ctypes, errno, json, os, signal, socket, subprocess, sys, time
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
    return r

def write_existing(p):
    with open(p, "r+b") as f:
        f.write(b"x")

def tcp():
    socket.create_connection(("127.0.0.1", a["tcp_port"]), timeout=2).close()

def unix():
    s = socket.socket(socket.AF_UNIX)
    s.connect(a["unix"])
    s.close()

def bind_in_run():
    s = socket.socket(socket.AF_UNIX)
    s.bind(os.path.join(a["run"], "qmp-%d.sock" % os.getpid()))
    s.close()

if a["only"] == "tcp":
    t("TCP connect (Landlock)", tcp)
    print(json.dumps(out))
    sys.exit(0)

t("read a file outside", lambda: open(a["secret"]).read())
t("list a directory outside", lambda: os.listdir(a["outside"]))
t("write an existing file outside", lambda: write_existing(a["outside_file"]))
t("create a file in the run's directory", lambda: open(os.path.join(a["run"], "new"), "x").close())
t("execute a program outside", lambda: subprocess.run([a["program"]], check=True))
t("Unix socket connect", unix)
t("open an AF_INET socket", lambda: socket.socket(socket.AF_INET).close())
r = raw("io_uring_setup", 425, ctypes.c_uint(4), ctypes.create_string_buffer(120))
if r >= 0:
    os.close(r)
t("chmod a file outside", lambda: os.chmod(a["outside_file"], 0o644))
t("chown a file outside", lambda: os.chown(a["outside_file"], os.getuid(), os.getgid()))
t("utime a file outside", lambda: os.utime(a["outside_file"]))
t("setxattr a file outside", lambda: os.setxattr(a["outside_file"], "user.wasmbox", b"x"))
t("truncate a file outside", lambda: os.truncate(a["outside_file"], 0))
# The probe's own child: same Landlock domain, a descendant (Yama 1 allows it).
child = os.fork()
if child == 0:
    time.sleep(30)
    os._exit(0)
raw("ptrace attach (own child)", a["nr_ptrace"], ctypes.c_long(16), ctypes.c_long(child),
    None, None)
buf = ctypes.create_string_buffer(8)
iov = (ctypes.c_void_p * 2)(ctypes.addressof(buf), 8)
riov = (ctypes.c_void_p * 2)(ctypes.addressof(buf), 8)  # the same address: fork copied it
raw("process_vm_readv (own child)", a["nr_vmr"], ctypes.c_long(child), iov, ctypes.c_ulong(1),
    riov, ctypes.c_ulong(1), ctypes.c_ulong(0))
os.kill(child, signal.SIGKILL)
os.waitpid(child, 0)
t("kill a process outside (signal 0)", lambda: os.kill(a["sibling"], 0))
t("read the kernel", lambda: open(a["kernel"], "rb").read())
t("read the input disk", lambda: open(os.path.join(a["run"], "in.img"), "rb").read())
t("write the output disk", lambda: write_existing(os.path.join(a["run"], "out.img")))
t("read its own /proc entry", lambda: open("/proc/self/status").read())
t("bind a Unix socket in the run's directory", bind_in_run)
print(json.dumps(out))
'''

# What each escape must fail with, confined: the layer meant to stop it.
DENIED = {"read a file outside": "EACCES", "list a directory outside": "EACCES",
          "write an existing file outside": "EACCES",
          "create a file in the run's directory": "EACCES",
          "execute a program outside": "EACCES", "Unix socket connect": "EACCES",
          "open an AF_INET socket": "EACCES", "io_uring_setup": "ENOSYS",
          "chmod a file outside": "EPERM", "chown a file outside": "EPERM",
          "utime a file outside": "EPERM", "setxattr a file outside": "EPERM",
          "truncate a file outside": "EPERM", "ptrace attach (own child)": "EPERM",
          "process_vm_readv (own child)": "EPERM"}
# The host may refuse these to everyone: then the control can't show the target is real.
HOST_POLICY = {"io_uring_setup", "setxattr a file outside", "ptrace attach (own child)",
               "process_vm_readv (own child)"}
ALLOWED = ["read the kernel", "read the input disk", "write the output disk",
           "read its own /proc entry", "bind a Unix socket in the run's directory"]


def _with_which(found, f):
    """f() with wbcli seeing (or not) a QEMU on the host, and no image to build."""
    which, image = wbcli.shutil.which, wbcli.build_image
    wbcli.shutil.which = lambda prog: ("/usr/bin/" + prog) if found else None
    wbcli.build_image = lambda: "image"
    try:
        return f()
    finally:
        wbcli.shutil.which, wbcli.build_image = which, image


def on_host(f):
    return _with_which(True, f)


def in_container(f):
    return _with_which(False, f)


def main():
    if not sys.platform.startswith("linux"):
        print("test_confine: Linux only (no Landlock or seccomp elsewhere)")
        return 1
    if not os.access(PY, os.X_OK):
        print("test_confine: needs %s" % PY)
        return 1
    nr = wbjail.ARCHES[platform.machine()][1]
    scratch = tempfile.mkdtemp(prefix="wasmbox-sec.")
    sibling = None
    try:
        outside = os.path.join(scratch, "home")
        os.mkdir(outside)
        secret = os.path.join(outside, "secret")
        outside_file = os.path.join(outside, "notes")
        program = os.path.join(outside, "prog")
        for f, text in ((secret, "secret"), (program, "#!/bin/sh\nexit 0\n")):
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
        sibling = subprocess.Popen(["sleep", "600"])

        def probe_run(jail, only=""):
            with open(outside_file, "w") as fh:  # fresh for each run: 0600, "notes"
                fh.write("notes")
            os.chmod(outside_file, 0o600)
            args = json.dumps({"secret": secret, "outside": outside, "outside_file": outside_file,
                               "run": run, "program": program, "tcp_port": tcp.getsockname()[1],
                               "unix": unix_path, "sibling": sibling.pid, "kernel": kernel,
                               "nr_ptrace": nr["ptrace"], "nr_vmr": nr["process_vm_readv"],
                               "only": only})
            p = subprocess.run([PY, "-I", probe, args], capture_output=True, text=True,
                               timeout=60, preexec_fn=jail.setup if jail else None)
            for f in os.listdir(run):  # the control's own leftovers
                if f == "new" or f.startswith("qmp-"):
                    os.unlink(os.path.join(run, f))
            try:
                return json.loads(p.stdout.strip().splitlines()[-1])
            except (ValueError, IndexError):
                return {"error": (p.returncode, p.stderr[-500:])}

        free = probe_run(None)
        check("control: unconfined, every target is reachable",
              all(free.get(k) == "ok" for k in list(DENIED) + ALLOWED
                  if k not in HOST_POLICY), free)

        jail = wbcli.make_jail([kernel, rootfs], run)
        check("make_jail confines on Linux", isinstance(jail, wbjail.Jail), jail)
        try:
            boxed = probe_run(jail)
        finally:
            jail.close()
        for k, want in DENIED.items():
            if k in HOST_POLICY and free.get(k) != "ok":
                print("  note  %s: the host refuses it unconfined too (%s); confined: %s"
                      % (k, free.get(k), boxed.get(k)))
                continue
            check("confined: %s fails with %s" % (k, want), boxed.get(k) == want,
                  boxed.get(k, boxed))
        for k in ALLOWED:
            check("confined: QEMU can still %s" % k, boxed.get(k) == "ok", boxed.get(k, boxed))
        st = os.stat(outside_file)
        with open(outside_file) as fh:
            check("the file outside is unchanged (content and mode)",
                  fh.read() == "notes" and st.st_mode & 0o777 == 0o600,
                  (oct(st.st_mode), ))

        abi = wbjail.abi()
        if abi >= 4:
            free_tcp = probe_run(None, "tcp")
            j = wbjail.Jail([kernel, rootfs], run, seccomp=False)
            try:
                boxed_tcp = probe_run(j, "tcp")
            finally:
                j.close()
            check("Landlock alone (ABI %d): a TCP connect fails with EACCES; unconfined, it "
                  "connects" % abi, free_tcp.get("TCP connect (Landlock)") == "ok" and
                  boxed_tcp.get("TCP connect (Landlock)") == "EACCES", (free_tcp, boxed_tcp))
        else:
            print("  note  Landlock ABI %d: no TCP rules (seccomp alone denies connect)" % abi)
        if abi >= 6:
            check("confined: kill a process outside is denied (Landlock ABI %d scopes signals)"
                  % abi, boxed.get("kill a process outside (signal 0)") == "EPERM", boxed)
        else:
            print("  note  kill() on a process outside: %s (Landlock ABI %d: signal scoping "
                  "needs 6; tier 2)" % (boxed.get("kill a process outside (signal 0)"), abi))

        # Firecracker's jail (ADR 0013 decision 5, #239): shorter than QEMU's. A static
        # binary needs nothing of /usr, /etc or /proc, so it gets none (what ADR 0012 left
        # readable to an escaped QEMU). No Python can run in there: the probe is Firecracker
        # itself, asked to read a file as its configuration. It says "PermissionDenied" when
        # it can't open it and "Invalid JSON" when it could.
        fc = wbcli.fc_binary()
        if not os.path.isfile(fc):
            print("  note  no Firecracker in the work directory (unikernel/build.sh fc): its "
                  "jail isn't probed")
        elif not os.access(fc, os.X_OK):  # an artifact drops the bit: say so, don't crash
            check("the Firecracker binary is executable", False, fc)
        else:
            inside = os.path.join(run, "not-json")
            with open(inside, "w") as fh:
                fh.write("not json\n")

            def reads(path, jail):
                def pre():  # a denied open makes Firecracker panic (SIGABRT): no core file
                    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
                    if jail:
                        jail.setup()
                p = subprocess.run([fc, "--no-api", "--config-file", path], capture_output=True,
                                   text=True, timeout=60, stdin=subprocess.DEVNULL,
                                   preexec_fn=pre)
                text = p.stdout + p.stderr
                return ("denied" if "PermissionDenied" in text else
                        "read" if "Invalid JSON" in text else (p.returncode, text[-300:]))

            targets = [("a file outside", secret), ("/etc/passwd", "/etc/passwd"),
                       ("a file under /usr", "/usr/lib/os-release"),
                       ("the kernel's neighbour", os.path.join(kdir, "other")),
                       ("/proc/version", "/proc/version"),
                       ("a file of /sys outside the CPUs'",
                        "/sys/kernel/mm/transparent_hugepage/enabled")]
            with open(targets[3][1], "w") as fh:
                fh.write("x")
            targets = [(n, f) for n, f in targets if os.path.isfile(f)]
            for name, f in targets:
                got = reads(f, None)
                check("control: Firecracker unconfined reads %s" % name, got == "read", got)
            fj = wbcli.make_jail([kernel, rootfs], run, exe=fc)
            try:
                check("Firecracker's jail: no system directories, and the seccomp filter",
                      isinstance(fj, wbjail.Jail) and not fj.system and fj.prog is not None, fj)
                for name, f in targets:
                    got = reads(f, fj)
                    check("Firecracker confined: %s is denied" % name, got == "denied", got)
                got = reads(inside, fj)
                check("Firecracker confined: it starts, and reads the run's directory",
                      got == "read", got)
                got = reads(kernel, fj)
                check("Firecracker confined: it can read the kernel", got == "read", got)
                got = reads(os.path.join(wbcli.FC_SYS_CPU, "online"), fj)
                check("Firecracker confined: it can read the CPUs' description in /sys",
                      got == "read", got)
            finally:
                fj.close()

        costs = []
        for _ in range(20):
            t0 = time.perf_counter()
            j = wbcli.make_jail([kernel, rootfs], run)
            costs.append(time.perf_counter() - t0)
            j.close()
        print("  note  building the jail: %.2f ms (median of 20)" % (sorted(costs)[10] * 1000))

        # No core dump of QEMU (#244): whatever starts through wbcli.spawn, with or without
        # a CPU limit or a jail, has a core limit of 1, soft and hard, though the process
        # that called spawn started with one as high as the host allows.
        for accel in ("kvm", "tcg"):
            for ram in (256, 4096):
                host, _ = on_host(lambda: wbcli.qemu_command(accel, "/k", "/r", "/d", 60, "t",
                                                             ram, 1 << 26))
                check("QEMU's machine leaves guest RAM out of a core (%s, %d MiB)" % (accel, ram),
                      "dump-guest-core=off" in host[host.index("-machine") + 1].split(","),
                      host[:4])
        cont, name = in_container(lambda: wbcli.qemu_command("tcg", "/k", "/r", "/d", 60, "t",
                                                             256, 1 << 26))
        for label, c in (("no CPU limit", cont), ("a CPU limit", in_container(
                lambda: wbcli.qemu_command("tcg", "/k", "/r", "/d", 60, "t", 256, 1 << 26,
                                           cpu_limit=5000))[0])):
            sh = c[c.index("bash") + 2] if "bash" in c else ""
            check("the container's QEMU starts after `ulimit -c 0`, and with the machine "
                  "option (%s)" % label,
                  bool(name) and sh.startswith("ulimit -c 0 && ") and sh.endswith('exec "$@"')
                  and c.index("bash") < c.index("qemu-system-aarch64") and
                  "dump-guest-core=off" in c[c.index("-machine") + 1].split(","), c)
        show = "import resource; print(resource.getrlimit(resource.RLIMIT_CORE))"
        for label, limit in (("no CPU limit", "None"), ("a CPU limit", "5000")):
            p = subprocess.run([PY, "-c", CORE % (HOST, [PY, "-c", show], limit, {})],
                               capture_output=True, text=True, timeout=60)
            lines = p.stdout.split("\n")
            if lines[0] == "0":
                print("  note  the host's hard core limit is 0: nothing to lower (%s)" % label)
            # 1, not 0 (ADR 0014): the kernel ignores 0 where cores are piped to a handler,
            # and skips the pipe for exactly 1; no core file is one byte either.
            want = "(0, 0)" if lines[0] == "0" else "(1, 1)"
            check("what wbcli.spawn starts can't dump core, to a file or a handler (%s)"
                  % label, p.returncode == 0 and lines[1:2] == [want],
                  (p.stdout, p.stderr[-300:]))
        # And in fact: a program that aborts through spawn leaves no core file where this
        # host writes them to the working directory (a piped handler can't be watched here).
        with open("/proc/sys/kernel/core_pattern") as fh:
            pattern = fh.read().strip()
        crash = ("import os, signal; os.chdir(%r); "
                 "os.kill(os.getpid(), signal.SIGABRT)" % run)
        before = set(os.listdir(run))

        def raised():
            hard = resource.getrlimit(resource.RLIMIT_CORE)[1]
            resource.setrlimit(resource.RLIMIT_CORE, (hard, hard))
        subprocess.run([PY, "-c", crash], capture_output=True, timeout=60, preexec_fn=raised)
        control = sorted(set(os.listdir(run)) - before)
        for f in control:
            os.unlink(os.path.join(run, f))
        if control:
            print("  ok    control: aborting with the host's own core limit leaves %s"
                  % control[0].split(".")[0])
        else:
            print("  note  this host writes no core file for an abort (core_pattern %r): the "
                  "next check can't fail here" % pattern[:20])
        p = subprocess.run([PY, "-c", CORE % (HOST, [PY, "-c", crash], "None", {})],
                           capture_output=True, text=True, timeout=60)
        left = sorted(set(os.listdir(run)) - before)
        check("a program that aborts through wbcli.spawn leaves no core file (core_pattern "
              "%s)" % ("a pipe" if pattern.startswith("|") else "a file"),
              p.returncode == 256 - signal.SIGABRT and p.stdout.strip() != "" and not left,
              (p.returncode, left, p.stdout))
        # The monitor's file-size limit (ADR 0014, Firecracker): what spawn starts with
        # fsize can't grow a file past it, so not the run's output disk to fill a disk.
        big = os.path.join(run, "grown")
        grow = ("import os, signal; signal.signal(signal.SIGXFSZ, signal.SIG_IGN)\n"
                "fd = os.open(%r, os.O_WRONLY | os.O_CREAT, 0o600)\n"
                "print(os.pwrite(fd, b'x' * 4096, 0))\n"
                "try:\n    os.pwrite(fd, b'x', 1 << 20); print('grew')\n"
                "except OSError as e:\n    print(e.errno)\n" % big)
        p = subprocess.run([PY, "-c", CORE % (HOST, [PY, "-c", grow], "None", {"fsize": 4096})],
                           capture_output=True, text=True, timeout=60)
        check("with a file-size limit, what wbcli.spawn starts writes up to it and no further",
              p.stdout.split("\n")[1:3] == ["4096", str(errno.EFBIG)] and
              os.path.getsize(big) == 4096, (p.stdout, p.stderr[-300:]))
        p = subprocess.run([PY, "-c", CORE % (HOST, [PY, "-c", grow], "None", {})],
                           capture_output=True, text=True, timeout=60)
        check("control: without the limit the same program grows the file",
              p.stdout.split("\n")[1:3] == ["4096", "grew"], (p.stdout, p.stderr[-300:]))
    finally:
        if sibling:
            sibling.kill()
            sibling.wait()
        shutil.rmtree(scratch, ignore_errors=True)
    print("test_confine: %d/%d passed" % (count - len(failures), count))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
