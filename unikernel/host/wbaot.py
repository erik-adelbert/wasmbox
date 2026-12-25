"""wamrc, WAMR's AOT compiler, run contained (ADR 0009 decisions 5 and 6, #147).

wamrc parses hostile wasm with LLVM and WAMR's loader, so it runs as QEMU does (wbjail), without
root, from the pinned bundle unikernel/build-wamrc.sh extracts (out/wamrc/): its own dynamic
loader, its libraries and wamrc, checked against SHA256SUMS before each compile.

- The module: the bytes the caller read (read_module: no symlink, a regular file) and hashed,
  copied into the compile's private directory; wamrc reads that copy.
- Landlock, wamrc's own allowlist and nothing else: read and execute on the bundle, read on the
  module's copy, write on two files created empty beforehand: the output and LLVM's
  stack-usage report (--stack-bounds-checks=1 needs one; given with --stack-usage, wamrc makes
  no temporary file). No right to create a file anywhere; no devices, /proc, /etc, /tmp or the
  host's installation. Its stdout and stderr go to a log file, opened by the CLI.
- seccomp, an allowlist (wbjail.strict_program) instead of QEMU's denylist: the couple dozen
  syscalls a compile makes, every other one refused. So no socket, pipe, fork, thread,
  session, namespace or key; signals, SIGIO owners and limits only its own.
- rlimits: the output's and the log's size (RLIMIT_FSIZE), address space, CPU time, open files,
  no core.
- Its own process group, which it can't leave and can't grow: killed whole
  past the wall-clock timeout, and after every compile, before the child is reaped (its pid
  can't be reused yet). It also dies if the CLI does (PR_SET_PDEATHSIG).
- Where the caller has a delegated cgroup, the child joins it first (cgroup_procs).

A failure or a timeout raises CompileError, never a fallback (decision 6). The output is
treated as hostile: opened with O_NOFOLLOW, a regular file, below a size bound, an .aot by its
magic and version, its code free of LSE atomics (decision 5: they hang the Pi's Cortex-A72).
The caller copies the bytes returned; nothing is renamed into place. The log's tail, in an
error, has its control characters replaced.
"""
import errno
import os
import resource
import select
import signal
import stat
import struct
import subprocess
import tempfile
import time

# Decision 5: fixed. Neither the user nor the module changes them.
WAMRC_FLAGS = ("--target=aarch64v8", "--cpu=cortex-a72", "--bounds-checks=1",
               "--stack-bounds-checks=1", "--disable-simd")
LOADER = "lib/ld-linux-aarch64.so.1"
# CPython's 30 MB of wasm took 12 min and 3.1 GiB peak RSS on the Pi (#121): room for it.
TIMEOUT_S = 1800       # wall clock
CPU_S = 1800           # RLIMIT_CPU
MEMORY = 8 << 30       # RLIMIT_AS (address space, above the RSS LLVM reaches)
OUT_MAX = 256 << 20    # RLIMIT_FSIZE (the output and the log), and the output's read bound
WASM_MAX = 256 << 20   # the module (CPython's is 31 MiB)
NOFILE = 64
AOT_MAGIC = b"\0aot"
AOT_VERSION = 5
SECTION_TEXT = 2


def sha256(data=b""):
    """hashlib.sha256, loaded at the first hash: a run that hashes nothing (an interpreted
    run of a wasm no blessed runtime's size matches) doesn't pay for OpenSSL at start (#230)."""
    import hashlib
    return hashlib.sha256(data)


class CompileError(RuntimeError):
    """The compile failed: the run fails with a host error (decision 6)."""


def bundle_dir(work_dir):
    return os.path.join(work_dir, "out", "wamrc")


def verify_bundle(bundle):
    """Every file SHA256SUMS lists matches it, and the loader and wamrc are among them.
    Returns the sha256 of the SHA256SUMS checked (the bundle's identity, in the cache key)."""
    sums = os.path.join(bundle, "SHA256SUMS")
    try:
        with open(sums, "rb") as f:
            raw = f.read()
        lines = [ln.split(None, 1) for ln in raw.decode().splitlines() if ln.strip()]
    except (OSError, UnicodeDecodeError) as e:
        raise CompileError("no wamrc bundle in %s (unikernel/build-wamrc.sh): %s" % (bundle, e))
    listed = {}
    for digest, name in lines:
        name = name.strip().lstrip("*")
        if name.startswith("./"):
            name = name[2:]
        if name == "SHA256SUMS":  # an older bundle listed the file itself
            continue
        if os.path.isabs(name) or ".." in name.split("/"):
            raise CompileError("wamrc bundle: bad path in SHA256SUMS: %r" % name)
        listed[name] = digest
    for need in (LOADER, "wamrc"):
        if need not in listed:
            raise CompileError("wamrc bundle: %s not in SHA256SUMS" % need)
    for name, digest in listed.items():
        h = sha256()
        try:
            fd = os.open(os.path.join(bundle, name), os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        except OSError as e:
            raise CompileError("wamrc bundle: %s: %s" % (name, e))
        with os.fdopen(fd, "rb") as f:
            for block in iter(lambda: f.read(1 << 20), b""):
                h.update(block)
        if h.hexdigest() != digest:
            raise CompileError("wamrc bundle: %s doesn't match SHA256SUMS" % name)
    return sha256(raw).hexdigest()


def is_lse(w):
    """An ARMv8.1 LSE atomic (the Cortex-A72 is ARMv8.0): the atomic memory operations (LDADD,
    LDCLR, LDEOR, LDSET, LD[SU]MAX/MIN, SWP, and their ST aliases), CAS and CASP."""
    return ((w & 0x3f200c00) == 0x38200000 or     # atomic memory operations, SWP
            (w & 0x3fa07c00) == 0x08a07c00 or     # CAS, CASA, CASL, CASAL (B, H, W, X)
            (w & 0xbfa07c00) == 0x08207c00)       # CASP family


def aot_code(data):
    """The code part of an .aot's text section (its layout: a u32 literal size, the literals,
    the code). Raises ValueError on anything that isn't a well-formed section walk."""
    if data[:4] != AOT_MAGIC or len(data) < 8:
        raise ValueError("not an .aot (magic)")
    version, = struct.unpack_from("<I", data, 4)
    if version != AOT_VERSION:
        raise ValueError("unexpected .aot version %d" % version)
    off, text = 8, None
    while off < len(data):
        off = (off + 3) & ~3
        if off + 8 > len(data):
            raise ValueError("truncated section header")
        kind, size = struct.unpack_from("<II", data, off)
        body = off + 8
        if body + size > len(data):
            raise ValueError("section %d runs past the end" % kind)
        if kind == SECTION_TEXT:
            if text is not None:
                raise ValueError("two text sections")
            text = data[body:body + size]
        off = body + size
    if text is None or len(text) < 4:
        raise ValueError("no text section")
    literal, = struct.unpack_from("<I", text, 0)
    if 4 + literal > len(text):
        raise ValueError("literals run past the text section")
    return text[4 + literal:]


def lse_words(code):
    """Offsets of LSE atomics in code (aligned 4-byte words)."""
    return [i for i in range(0, len(code) - 3, 4)
            if is_lse(struct.unpack_from("<I", code, i)[0])]


def read_output(path, max_bytes=OUT_MAX):
    """The output's bytes, treated as hostile: no symlink, a regular file, 0 < size <= max,
    an .aot whose code has no LSE atomics."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    except OSError as e:
        raise CompileError("wamrc's output: %s" % e)
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise CompileError("wamrc's output is not a regular file")
        if not 0 < st.st_size <= max_bytes:
            raise CompileError("wamrc's output is %d bytes (limit %d)" % (st.st_size, max_bytes))
        data = f.read(max_bytes + 1)
    if len(data) != st.st_size:
        raise CompileError("wamrc's output changed size while read")
    try:
        code = aot_code(data)
    except ValueError as e:
        raise CompileError("wamrc's output: %s" % e)
    lse = lse_words(code)
    if lse:
        raise CompileError("wamrc's output has %d LSE atomic(s) (first at code+%#x): it would "
                           "hang a Cortex-A72" % (len(lse), lse[0]))
    return data


def read_module(path, max_bytes=WASM_MAX):
    """A module's bytes, for compile(): no symlink, a regular file, 0 < size <= max. The caller
    hashes these same bytes for the cache key (decision 7)."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    except OSError as e:
        raise CompileError("the module: %s" % e)
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or not 0 < st.st_size <= max_bytes:
            raise CompileError("the module must be a regular file of 1 to %d bytes" % max_bytes)
        data = f.read(max_bytes + 1)
    if len(data) != st.st_size:
        raise CompileError("the module changed size while read")
    return data


PR_SET_PDEATHSIG = 1


def _child(jail, limits, cgroup_procs, parent, prctl):
    """In the child, before exec: its own process group (killed whole on every path; the jail
    then forbids leaving it), death with the CLI (SIGKILL if it dies first), the cgroup,
    rlimits, then the jail (last: its own writes are outside the allowlist). Any failure exits
    126: wamrc never runs unconfined."""
    try:
        os.setpgid(0, 0)
        if prctl(PR_SET_PDEATHSIG, signal.SIGKILL, 0, 0, 0) != 0 or os.getppid() != parent:
            os._exit(126)
        if cgroup_procs is not None:
            with open(cgroup_procs, "w") as f:
                f.write(str(os.getpid()))
        for res, soft, hard in limits:
            resource.setrlimit(res, (soft, hard))
    except BaseException:
        os._exit(126)
    jail.setup()


def _killpg(pgid):
    try:
        os.killpg(pgid, signal.SIGKILL)
    except OSError as e:
        if e.errno not in (errno.ESRCH, errno.EPERM):
            raise


def _tail(path, n=4000):
    """The log's last n bytes, as text without control characters (it's wamrc's, so hostile)."""
    try:
        with open(path, "rb") as f:
            f.seek(0, os.SEEK_END)
            f.seek(max(0, f.tell() - n))
            raw = f.read(n)
    except OSError:
        return ""
    text = raw.decode("utf-8", errors="replace")
    return "".join(c if c in "\n\t" or (c.isprintable()) else "?" for c in text).strip()


def compile(wasm, work, bundle, timeout=TIMEOUT_S, memory=MEMORY, cpu=CPU_S,
            out_max=OUT_MAX, cgroup_procs=None, wamrc=None):
    """Compile wasm (the module's bytes, as read_module gave them) with the bundle's wamrc in
    work (a private, empty directory the caller owns and then removes); return the .aot's
    bytes. wamrc: a test's stand-in for the bundle's wamrc (tests/security/aot/), run the same
    way."""
    # Loaded here, not with the module: every wasmbox run imports this module for its
    # constants and read_module, and only a compile needs the jail and prctl (#230).
    try:
        import ctypes
        import wbjail
    except ImportError as e:
        raise CompileError("wamrc's jail: %s" % e)
    try:
        verify_bundle(bundle)
    except ValueError as e:
        raise CompileError("wamrc bundle: SHA256SUMS: %s" % e)
    work = os.path.abspath(work)
    if not os.path.isdir(work) or os.path.islink(work) or os.listdir(work):
        raise CompileError("wamrc's work directory must exist and be empty")
    mod, out, su, log = (os.path.join(work, n) for n in
                         ("module.wasm", "module.aot", "module.su", "wamrc.log"))
    for p in (mod, out, su, log):  # created here: wamrc gets no right to create files
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                     0o600)
        try:
            view = memoryview(wasm) if p == mod else memoryview(b"")
            while view:
                view = view[os.write(fd, view):]
        finally:
            os.close(fd)
    prog = wamrc or os.path.join(bundle, "wamrc")
    extra = [(bundle, wbjail.READ_EXEC), (mod, wbjail.FS_READ_FILE),
             (out, wbjail.FS_WRITE_FILE | wbjail.FS_TRUNCATE),
             (su, wbjail.FS_READ_FILE | wbjail.FS_WRITE_FILE | wbjail.FS_TRUNCATE)]
    if wamrc:
        extra.append((wamrc, wbjail.FS_READ_FILE | wbjail.FS_EXECUTE))
    try:
        jail = wbjail.Jail(system=False, devices=(), extra=extra, strict=True)
    except (wbjail.Unsupported, OSError) as e:
        raise CompileError("wamrc's jail: %s" % e)
    try:  # in the parent: the child only calls it
        prctl = ctypes.CDLL(None, use_errno=True).prctl
    except (AttributeError, OSError) as e:
        jail.close()
        raise CompileError("wamrc's jail: no prctl: %s" % e)
    # The CPU limit's hard value is 5 s past its soft one: SIGXCPU first, so the error names it
    # (at the hard limit the kernel sends SIGKILL). The output size limit caps the log too.
    hard = resource.getrlimit(resource.RLIMIT_CORE)[1]
    core = min(1, hard) if hard >= 0 else 1  # as wbcli.no_core (ADR 0014)
    limits = [(resource.RLIMIT_FSIZE, out_max, out_max), (resource.RLIMIT_AS, memory, memory),
              (resource.RLIMIT_CPU, cpu, cpu + 5), (resource.RLIMIT_NOFILE, NOFILE, NOFILE),
              (resource.RLIMIT_CORE, core, core)]
    argv = [os.path.join(bundle, LOADER), "--inhibit-cache", "--library-path",
            os.path.join(bundle, "lib"), prog, *WAMRC_FLAGS, "--stack-usage=" + su,
            "-o", out, mod]
    logfd = os.open(log, os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW | os.O_CLOEXEC)
    parent = os.getpid()
    try:
        p = subprocess.Popen(argv, cwd="/", env={}, stdin=subprocess.DEVNULL, stdout=logfd,
                             stderr=logfd, close_fds=True,
                             preexec_fn=lambda: _child(jail, limits, cgroup_procs, parent,
                                                        prctl))
    except OSError as e:
        raise CompileError("wamrc couldn't start: %s" % e)
    finally:
        os.close(logfd)
        jail.close()
    # Wait on a pidfd, then kill the group while the child is still unreaped: its pid, which
    # names the group, can't have been reused by then.
    timed_out = True
    try:
        pidfd = os.pidfd_open(p.pid)
        try:
            poll = select.poll()
            poll.register(pidfd, select.POLLIN)
            deadline = time.monotonic() + timeout
            while True:
                left = deadline - time.monotonic()
                if left <= 0:
                    break
                if poll.poll(left * 1000):
                    timed_out = False
                    break
        finally:
            os.close(pidfd)
    finally:
        _killpg(p.pid)  # every path: nothing of wamrc's outlives the compile
        p.wait()
    tail = _tail(log)
    if timed_out:
        raise CompileError("wamrc timed out after %d s" % timeout)
    if p.returncode == 126:
        raise CompileError("wamrc failed (exit 126: its jail couldn't be set up, or wamrc's "
                           "own)\n%s" % tail)
    if p.returncode < 0:
        why = {signal.SIGXFSZ: "its output or log passed %d bytes" % out_max,
               signal.SIGXCPU: "it used %d s of CPU" % cpu,
               signal.SIGKILL: "killed"}.get(-p.returncode, "signal %d" % -p.returncode)
        raise CompileError("wamrc failed: %s\n%s" % (why, tail))
    if p.returncode != 0:
        raise CompileError("wamrc failed (exit %d)\n%s" % (p.returncode, tail))
    return read_output(out, out_max)


def compile_to(wasm, bundle, **kw):
    """compile() in a fresh private directory, removed after: the .aot's bytes. wasm: the
    module's bytes."""
    with tempfile.TemporaryDirectory(prefix="wasmbox-wamrc.") as work:
        os.chmod(work, 0o700)
        return compile(wasm, work, bundle, **kw)
