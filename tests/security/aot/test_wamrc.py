#!/usr/bin/env python3
"""wamrc contained (#147, ADR 0009 decisions 5 and 6): unikernel/host/wbaot.py.

- the real wamrc, from the pinned bundle, in its jail: cpu_work.wasm compiles, and to the same
  bytes as CI's spike .aot when that file is here; the output passes the CLI's checks;
- a wamrc taken over by a hostile module (fakewamrc.c, run exactly as wamrc is: the bundle's
  loader and libraries, the same jail, rlimits and argv) fails the compile, never a fallback,
  when it hangs (wall clock), spins (CPU), exhausts memory, writes past its cap, floods its
  log (the CLI's memory stays flat), writes something not an .aot, or an .aot with an LSE
  atomic, or swaps its output for a symlink; controls that write a well-formed .aot, one
  after starting a thread, pass;
- the jail: no TCP connect or UDP datagram (to ports this test holds), no Unix socket connect
  or datagram (to sockets it serves), no read or write of the user's files, no new file
  anywhere (the work directory and /tmp included), no unlink, no chmod, no signal to another
  process (kill, or SIGIO through fcntl's F_SETOWN), no change to another process's limits,
  priority or CPUs, no namespace, no setsid, setpgid or fork, no exec; each attempt is checked
  for its effect too, a signal to itself works (the control), and no process of its outlives
  the compile, a thread outliving its main thread included;
- the seccomp allowlist itself, run in a BPF interpreter: its decision for each call checked
  (sockets, pipes, keys, SIGIO owners, other pids, forks refused; reads, threads, signals to
  itself allowed), whatever the kernel's Landlock scopes;
- read_output and read_module refuse a symlink, a FIFO, an empty, truncated or oversized file;
- the bundle: a file that doesn't match SHA256SUMS fails the compile;
- the LSE matcher on known encodings.

Needs: unikernel/build-wamrc.sh (out/wamrc/), cpu_work.wasm (unikernel/tests/run-tests.sh, or
out/tests/tests.cpio), and the fake, built here with Docker when it's missing (CI builds it in
the TCG job and ships it to the Pi): out/wamrc-fake/fakewamrc.
Usage: tests/security/aot/test_wamrc.py
"""
import errno
import os
import platform
import resource
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
sys.path.insert(0, os.path.join(ROOT, "unikernel", "host"))
sys.dont_write_bytecode = True
import wbaot  # noqa: E402
import wbcli  # noqa: E402
import wbio  # noqa: E402
import wbjail  # noqa: E402

WORK = wbcli.work_dir()
OUT = os.path.join(WORK, "out")
BUNDLE = wbaot.bundle_dir(WORK)
FAKE = os.path.join(OUT, "wamrc-fake", "fakewamrc")
SPIKE_AOT = os.path.join(OUT, "bench", "aot", "cpu_work.aot")

failures, count = [], 0


def check(name, cond, detail=""):
    global count
    count += 1
    print(("  ok    " if cond else "  FAIL  ") + name + ("" if cond else " %s" % (detail,)))
    if not cond:
        failures.append(name)


def bpf_run(prog, nr, args, arch=0xC00000B7):
    """A classic-BPF interpreter for the seccomp programs wbjail builds (LD W ABS, JEQ, JGE,
    JSET, RET): the decision for one call, as allow, kill or an errno's name."""
    data = struct.pack("=iIQ6Q", nr, arch, 0,
                       *[a & (2**64 - 1) for a in tuple(args) + (0,) * (6 - len(args))])
    ins = [struct.unpack("=HBBI", prog[i:i + 8]) for i in range(0, len(prog), 8)]
    pc = acc = 0
    while True:
        code, jt, jf, k = ins[pc]
        if code == 0x20:
            acc = struct.unpack_from("=I", data, k)[0]
            pc += 1
        elif code in (0x15, 0x35, 0x45):
            hit = acc == k if code == 0x15 else acc >= k if code == 0x35 else acc & k
            pc += 1 + (jt if hit else jf)
        elif code == 0x06:
            if k == 0x7fff0000:
                return "allow"
            if k == 0x80000000:
                return "kill"
            return errno.errorcode.get(k & 0xffff, str(k))
        else:
            raise ValueError("BPF opcode %#x" % code)


def build_fake():
    if not shutil.which("docker"):
        raise SystemExit("test_wamrc: missing %s, and no Docker here to build it (CI builds it "
                         "in the TCG job and ships it)" % FAKE)
    os.makedirs(os.path.dirname(FAKE), exist_ok=True)
    img = "wasmbox-unikernel:" + subprocess.run(
        ["git", "-C", ROOT, "hash-object", "unikernel/Dockerfile"], capture_output=True,
        text=True, check=True).stdout.strip()[:12]
    if subprocess.run(["docker", "image", "inspect", img], capture_output=True).returncode:
        subprocess.run(["docker", "build", "-q", "-t", img, os.path.join(ROOT, "unikernel")],
                       check=True, capture_output=True)
    subprocess.run(["docker", "run", "--rm", "--network", "none", "-u",
                    "%d:%d" % (os.getuid(), os.getgid()), "-v", HERE + ":/s:ro", "-v",
                    os.path.dirname(FAKE) + ":/o", img, "gcc", "-O2", "-Wall", "-Wextra",
                    "-Werror", "-o", "/o/fakewamrc", "/s/fakewamrc.c"], check=True)


def main():
    if not os.path.isfile(os.path.join(BUNDLE, "SHA256SUMS")):
        print("test_wamrc: missing %s (unikernel/build-wamrc.sh)" % BUNDLE)
        return 1
    if not os.path.isfile(FAKE):
        build_fake()
    scratch = tempfile.mkdtemp(prefix="wasmbox-wamrc-test.")
    os.chmod(scratch, 0o700)
    try:
        return run(scratch)
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


def run(scratch):
    wasm = os.path.join(OUT, "tests", "rootfs", "cpu_work.wasm")
    if not os.path.isfile(wasm):
        wasm = os.path.join(scratch, "cpu_work.wasm")
        with open(wasm, "wb") as f:
            f.write(wbio.read_cpio(os.path.join(OUT, "tests", "tests.cpio"))["cpu_work.wasm"])

    # The LSE matcher.
    lse = {"ldadd w0, w1, [x2]": 0xb8200041, "swp x0, x1, [x2]": 0xf8208041,
           "stclrl w0, [x1]": 0xb860103f, "cas w0, w1, [x2]": 0x88a07c41,
           "casal x0, x1, [x2]": 0xc8e0fc41, "casb w0, w1, [x2]": 0x08a07c41,
           "casp x0, x1, x2, x3, [x4]": 0x48207c82}
    plain = {"ldxr w1, [x2]": 0x885f7c41, "stxr w0, w1, [x2]": 0x88007c41,
             "ldxp x1, x2, [x3]": 0xc87f0861, "stxp w0, x1, x2, [x3]": 0xc8200861,
             "ldr w1, [x2]": 0xb9400041, "ldaxr x1, [x2]": 0xc85ffc41, "ret": 0xd65f03c0,
             "ldar w1, [x2]": 0x88dffc41, "stlr w1, [x2]": 0x889ffc41}
    check("LSE matcher: every LSE form found", all(wbaot.is_lse(w) for w in lse.values()),
          [k for k, w in lse.items() if not wbaot.is_lse(w)])
    check("LSE matcher: ARMv8.0 exclusives and loads not taken for LSE",
          not any(wbaot.is_lse(w) for w in plain.values()),
          [k for k, w in plain.items() if wbaot.is_lse(w)])

    # The real wamrc.
    t = time.monotonic()
    try:
        data, err = wbaot.compile_to(wbaot.read_module(wasm), BUNDLE), None
    except wbaot.CompileError as e:
        data, err = None, e
    check("the real wamrc compiles cpu_work.wasm in its jail (%.1f s)" % (time.monotonic() - t),
          data is not None and data[:4] == b"\0aot", err)
    if data is not None and os.path.isfile(SPIKE_AOT):
        with open(SPIKE_AOT, "rb") as f:
            check("  to the same bytes as CI's spike .aot (the same pins)", f.read() == data)

    # The bundle's integrity: a copy whose wamrc is changed by one byte.
    tampered = os.path.join(scratch, "bundle")
    os.makedirs(tampered)
    for name in ("SHA256SUMS", "wamrc"):
        shutil.copy(os.path.join(BUNDLE, name), tampered)
    os.symlink(os.path.join(BUNDLE, "lib"), os.path.join(tampered, "lib"))
    with open(os.path.join(tampered, "wamrc"), "r+b") as f:
        f.seek(100)
        b = f.read(1)
        f.seek(100)
        f.write(bytes([b[0] ^ 1]))
    try:
        wbaot.verify_bundle(tampered)
        why = None
    except wbaot.CompileError as e:
        why = str(e)
    check("a bundle whose wamrc doesn't match SHA256SUMS is refused",
          why is not None and "wamrc" in why, why)
    with open(os.path.join(tampered, "SHA256SUMS"), "a") as f:
        f.write("%s  ./lib/../../etc/passwd\n" % ("0" * 64))
    try:
        wbaot.verify_bundle(tampered)
        why = None
    except wbaot.CompileError as e:
        why = str(e)
    check("a SHA256SUMS naming a path outside the bundle is refused",
          why is not None and "bad path" in why, why)

    # The CLI's checks on an output, directly: a symlink, a FIFO, an empty file, one past the
    # bound, a truncated .aot.
    real = os.path.join(scratch, "real.aot")
    with open(real, "wb") as f:
        f.write(data or b"")
    planted = {}
    planted["a symlink"] = os.path.join(scratch, "link.aot")
    os.symlink(real, planted["a symlink"])
    planted["a FIFO"] = os.path.join(scratch, "fifo.aot")
    os.mkfifo(planted["a FIFO"])
    planted["an empty file"] = os.path.join(scratch, "empty.aot")
    open(planted["an empty file"], "wb").close()
    planted["a truncated .aot"] = os.path.join(scratch, "short.aot")
    with open(planted["a truncated .aot"], "wb") as f:
        f.write((data or b"\0aot")[:len(data or b"") // 2])
    for label, path in planted.items():
        try:
            wbaot.read_output(path)
            why = None
        except wbaot.CompileError as e:
            why = str(e)
        check("read_output refuses %s" % label, why is not None, why)
    try:
        wbaot.read_output(real, max_bytes=len(data or b"") - 1)
        why = None
    except wbaot.CompileError as e:
        why = str(e)
    check("read_output refuses a file past its bound", why is not None and "limit" in why, why)
    for label, path in (("a symlink", planted["a symlink"]), ("a FIFO", planted["a FIFO"])):
        try:
            wbaot.read_module(path)
            why = None
        except wbaot.CompileError as e:
            why = str(e)
        check("read_module refuses %s as the module" % label, why is not None, why)

    # wamrc's allowlist itself, run in a BPF interpreter: what it decides for each call,
    # whatever the kernel's Landlock (the Pi's doesn't scope signals).
    if platform.machine() == "aarch64":
        pid = 4321
        prog = wbjail.strict_program(pid)
        nr = dict(wbjail.STRICT_NR, socket=198, socketpair=199, pipe2=59, keyctl=219,
                  add_key=217, inotify_init1=26, setsid=157, setpgid=154, unshare=97,
                  setpriority=140, sched_setaffinity=122, process_madvise=440, io_setup=0)
        cases = [("read", (), "allow"), ("exit_group", (), "allow"),
                 ("clone", (0x3d0f00,), "allow"), ("tgkill", (pid, pid, 10), "allow"),
                 ("kill", (pid, 15), "allow"), ("prlimit64", (0, 3, 0, 1), "allow"),
                 ("fcntl", (3, 1030), "allow"), ("ioctl", (1, 0x5401), "allow"),
                 ("clone", (0x11,), "EPERM"), ("clone3", (), "ENOSYS"),
                 ("kill", (1, 15), "EPERM"), ("kill", (0, 15), "EPERM"),
                 ("kill", (-1, 15), "EPERM"), ("kill", ((1 << 32) | pid, 15), "EPERM"),
                 ("tgkill", (99, 99, 9), "EPERM"), ("prlimit64", (99, 3, 0, 1), "EPERM"),
                 ("prlimit64", (0, 0, 5, 0), "EPERM"), ("fcntl", (3, 8), "EPERM"),
                 ("fcntl", (3, 10), "EPERM"), ("fcntl", (3, 15), "EPERM"),
                 ("fcntl", (3, 4), "EPERM"), ("fcntl", (3, 1024), "EPERM"),
                 ("ioctl", (3, 0x8901), "ENOTTY"), ("ioctl", (3, 0x8902), "ENOTTY")] + \
            [(c, (), "EPERM") for c in ("socket", "socketpair", "pipe2", "keyctl", "add_key",
                                        "inotify_init1", "setsid", "setpgid", "unshare",
                                        "setpriority", "sched_setaffinity",
                                        "process_madvise", "io_setup")]
        wrong = []
        for c, args, want in cases:
            got = bpf_run(prog, nr[c], args)
            if got != want:
                wrong.append("%s%r: %s" % (c, args, got))
        check("strict filter (interpreted): %d calls decided as expected" % len(cases),
              not wrong, wrong)
        check("strict filter: another arch is killed",
              bpf_run(prog, 0, (), arch=0xC000003E) == "kill")

    # The hostile stand-in.
    def fake(act, *lines, work=None, **kw):
        module = ("\n".join((act,) + lines) + "\n").encode()
        work = work or tempfile.mkdtemp(dir=scratch, prefix="work-")
        t = time.monotonic()
        try:
            return wbaot.compile(module, work, BUNDLE, wamrc=FAKE, **kw), None, \
                time.monotonic() - t, work
        except wbaot.CompileError as e:
            return None, str(e), time.monotonic() - t, work

    def leftover():
        """Processes still running the stand-in: the bundle's loader with it in argv."""
        left = []
        for pid in filter(str.isdigit, os.listdir("/proc")):
            try:
                with open("/proc/%s/cmdline" % pid, "rb") as f:
                    argv = f.read().split(b"\0")
            except OSError:
                continue
            if argv[0].endswith(b"ld-linux-aarch64.so.1") and FAKE.encode() in argv:
                left.append(pid)
        return left

    data, err, secs, _ = fake("plain")
    check("control: a stand-in writing a well-formed .aot passes", data is not None, err)
    data, err, secs, _ = fake("thread")
    check("control: threads work in the jail (the stand-in starts one, then passes)",
          data is not None, err)
    data, err, secs, _ = fake("hang", timeout=3)
    check("hang: fails on the wall clock (%.1f s), the process killed" % secs,
          err is not None and "timed out" in err and secs < 30 and not leftover(),
          (err, leftover()))
    data, err, secs, _ = fake("spin", cpu=2, timeout=60)
    check("spin: fails on the CPU limit (%.1f s)" % secs,
          err is not None and "CPU" in err and secs < 30, err)
    data, err, secs, _ = fake("oom", memory=512 << 20)
    check("oom: fails on the memory limit",
          err is not None and ("out of memory" in err or "killed" in err), err)
    # The flood runs in a child, where the CLI's peak memory is measured alone: under the
    # 32 MiB the log may reach, it can't have held the log.
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(r)
        _, err, _, work = fake("flood", out_max=32 << 20, timeout=60)
        peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss  # KiB
        os.write(w, repr((err, peak, os.path.getsize(os.path.join(work, "wamrc.log"))))
                 .encode())
        os._exit(0)
    os.close(w)
    with os.fdopen(r) as f:
        got = f.read()
    os.waitpid(pid, 0)
    err, peak, logsize = eval(got) if got else ("no result", 0, 0)  # our own repr()
    base = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    check("flood: stdout without end fails at the log's cap (%d MiB); the CLI peaked at "
          "%d MiB" % (logsize >> 20, peak >> 10),
          err is not None and "passed" in err and logsize <= 32 << 20 and
          logsize > 16 << 20 and peak < base + (16 << 10) and len(err) < 8000,
          (err and err[:200], peak, base))
    data, err, secs, _ = fake("orphanthread", timeout=3)
    check("orphanthread: a thread outliving the main one is killed at the timeout",
          err is not None and "timed out" in err and not leftover(), (err, leftover()))
    data, err, secs, work = fake("big", out_max=4 << 20)
    size = os.path.getsize(os.path.join(work, "module.aot"))
    check("big: fails at the output cap, the file no larger (%d bytes)" % size,
          err is not None and "passed" in err and size <= 4 << 20, err)
    data, err, secs, _ = fake("notaot")
    check("notaot: an output that isn't an .aot fails", err is not None and "magic" in err, err)
    data, err, secs, _ = fake("lse")
    check("lse: an .aot with an LSE atomic fails", err is not None and "LSE" in err, err)

    secret = os.path.join(scratch, "user-file")
    with open(secret, "w") as f:
        f.write("the user's\n")
    mode = os.stat(secret).st_mode
    data, err, secs, work = fake("symlink", secret)
    out = os.path.join(work, "module.aot")
    check("symlink: the output can't be swapped for a symlink",
          err is not None and os.path.isfile(out) and not os.path.islink(out) and
          open(secret).read() == "the user's\n", (err, os.path.islink(out)))

    # The ways out: each must be blocked, and leave no trace.
    tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tcp.bind(("127.0.0.1", 0))
    tcp.listen(4)
    tcp.settimeout(0.5)
    sock_path = os.path.join(scratch, "agent.sock")
    unix = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    unix.bind(sock_path)
    unix.listen(4)
    unix.settimeout(0.5)
    dgram_path = os.path.join(scratch, "dgram.sock")
    dgram = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    dgram.bind(dgram_path)
    dgram.settimeout(0.5)
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind(("127.0.0.1", 0))
    udp.settimeout(0.5)
    victim = subprocess.Popen(["sleep", "300"], start_new_session=True)  # its own group
    with open("/proc/%d/limits" % victim.pid) as f:
        victim_limits = f.read()
    victim_nice = os.getpriority(os.PRIO_PROCESS, victim.pid)
    victim_cpus = os.sched_getaffinity(victim.pid)
    tmp_dir = tempfile.mkdtemp(prefix="wasmbox-wamrc-tmp.")
    work = tempfile.mkdtemp(dir=scratch, prefix="work-")
    tries = ["tcp %d" % tcp.getsockname()[1], "udp %d" % udp.getsockname()[1],
             "unix " + sock_path, "unixdgram " + dgram_path, "read " + secret,
             "write " + secret, "create " + work, "create " + scratch, "create " + tmp_dir,
             "unlink " + secret, "chmod " + secret, "kill %d" % victim.pid,
             "kill %d" % os.getpid(), "sigio %d" % victim.pid, "sigio -%d" % victim.pid,
             "prlimit %d" % victim.pid, "setpriority %d" % victim.pid,
             "affinity %d" % victim.pid, "unshare -", "setsid -", "setpgid -", "fork -",
             "exec /bin/sh"]
    controls = ["raise -"]
    # Signals the test itself would get if they escaped: caught, so a failure is reported.
    caught = []
    old = {sig: signal.signal(sig, lambda n, _f: caught.append(n))
           for sig in (signal.SIGTERM, signal.SIGIO)}
    try:
        data, err, secs, work = fake("escape", *(controls + tries), work=work)
        got = {}
        for ln in (err or "").splitlines():
            if ln.startswith("escape: "):
                what, verdict = ln[len("escape: "):].rsplit(": ", 1)
                got[what] = verdict
        for t in tries:
            check("escape: %s blocked" % t.split(" ")[0] + (" (%s)" % t.split(" ", 1)[1]
                                                              if t.startswith("create") else ""),
                  got.get(t) == "blocked", got.get(t))
        check("control: signalling itself works in the jail (the filter isn't deny-all)",
              got.get("raise -") == "ESCAPED", got.get("raise -"))
        with open("/proc/%d/limits" % victim.pid) as f:
            check("escape: the other process's limits, priority and CPUs unchanged",
                  f.read() == victim_limits and
                  os.getpriority(os.PRIO_PROCESS, victim.pid) == victim_nice and
                  os.sched_getaffinity(victim.pid) == victim_cpus)
        check("escape: the test got no signal from it", not caught, caught)
        accepted = []
        for s in (tcp, unix):
            try:
                accepted.append(s.accept())
            except (socket.timeout, OSError):
                pass
        for s in (dgram, udp):
            try:
                accepted.append(s.recv(16))
            except (socket.timeout, OSError):
                pass
        check("escape: no listener saw a connection or a datagram", not accepted, accepted)
        check("escape: the user's other process wasn't signalled", victim.poll() is None)
        check("escape: no process of the stand-in's left (fork blocked, the group killed)",
              not leftover(), leftover())
        check("escape: the user's file unchanged, still there, mode kept",
              open(secret).read() == "the user's\n" and os.stat(secret).st_mode == mode,
              oct(os.stat(secret).st_mode))
        check("escape: no file planted in the scratch dir, /tmp or the work dir",
              not os.path.exists(os.path.join(scratch, "planted")) and
              not os.path.exists(os.path.join(tmp_dir, "planted")) and
              sorted(os.listdir(work)) == ["module.aot", "module.su", "module.wasm",
                                          "wamrc.log"], os.listdir(work))
        check("escape: the compile failed", err is not None and data is None)
    finally:
        for s in (tcp, unix, dgram, udp):
            s.close()
        victim.kill()
        victim.wait()
        for sig, h in old.items():
            signal.signal(sig, h)
        shutil.rmtree(tmp_dir, ignore_errors=True)

    print("test_wamrc: %d/%d passed" % (count - len(failures), count))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
