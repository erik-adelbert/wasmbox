#!/usr/bin/env python3
"""The WASI host-call abuse corpus (#180, M3): every allowlisted WASI import, called with
hostile arguments, interpreted and `--aot`.

Each case is a generated module that prints "before", makes one call, then prints "after" and
exits with the call's errno, or 200 if the call succeeded. A case passes only if:
- the call fails cleanly: the run exits with an errno (1 to 76) after printing "before" and
  "after", so the guest kept working after the call; or with -1, which WAMR's wrapper returns,
  not a WASI errno, when an iovec count overflows (libc_wasi_wrapper.c, before any access); or
  the run ends as `trap` with WAMR's exception named (out of bounds memory access) and only
  "before" printed. -1 is accepted only for an iovec count of 2^32 - 1;
- never a success (200) with an argument out of bounds, a host-error, a timeout, or anything
  printed but "before" and "after".

The hostile arguments, for each import whose signature has them:
- a pointer at the end of memory (the first invalid byte), one byte short of it (a fixed-size
  result written across the end; with a length, 2 bytes from END - 1), and at 2^32 - 1;
- poll_oneoff's subscriptions (48 bytes each) and events (32 bytes each) across the end of
  memory, their count, and nevents;
- a valid pointer with a length of 2^32 - 1, or one that runs past the end of memory;
- an iovec count of 2^32 - 1 and of 2^28; an iovec whose buffer runs past the end of memory, or
  starts at 2^32 - 16;
- fds never opened (99, 2^32 - 1) at every fd argument, which must fail with EBADF; the grant's
  directory used as a file (fd 3);
- paths: 4096 bytes long, with a NUL inside (EILSEQ), `..` out of the grant (one of them at a
  file the test watches outside it), and absolute. Every other path argument is a real name,
  so a case fails on the argument it names, not on another one. (A symlink in a grant never
  reaches the guest: the CLI refuses to grant one, tests/security/wasi/; path_symlink's cases
  here never create anything for the same reason.)
- iovecs that overlap each other and the iovec array: in bounds, so success is allowed.

A control per import, with only valid-looking arguments, must get past argument checks: no
trap, no EBADF, no EILSEQ. Not covered: an fd closed earlier in the same run (each case makes
one call; fd 99 is the closest), which tests/security/wasi/ covers.

Every run has an argument and an environment variable, so args_get and environ_get have bytes
to write. The set-times calls set the access time to now (fstflags 2): with flags 0 they are a
no-op that succeeds without resolving the path, as on Linux. The host's files outside the grant
are checked unchanged after every run, and a summary of the outcomes is printed for the report.

Needs: unikernel/build.sh product aot, unikernel/build-wamrc.sh (for --aot).
"""
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
sys.path.insert(0, os.path.dirname(HERE))  # tests/security, for wbmon
import wbmon  # noqa: E402
HOST = os.path.join(ROOT, "unikernel", "host")
WASMBOX = os.path.join(HOST, "wasmbox")
sys.path.insert(0, HOST)
sys.dont_write_bytecode = True
import wbaot  # noqa: E402
import wbcli  # noqa: E402

PAGE = 65536
END = PAGE  # one page of memory: the first invalid address
OK_PTR = 4096  # a valid scratch area
SUCCESS = 200

# The allowlisted imports (ADR 0007; tests/security/wasi/test_wasi.py), but proc_exit and
# sched_yield, which take no pointer, length or fd. Signatures as WAMR 2.4.6 registers them:
# i i32 (an fd if first), I i64, * pointer, ~ the length of the pointer before it, c a count
# of iovecs or subscriptions.
SIGS = {
    "args_get": "**", "args_sizes_get": "**", "clock_res_get": "i*", "clock_time_get": "iI*",
    "environ_get": "**", "environ_sizes_get": "**", "fd_prestat_get": "i*",
    "fd_prestat_dir_name": "i*~", "fd_close": "i", "fd_datasync": "i",
    "fd_pread": "f*cI*", "fd_pwrite": "f*cI*", "fd_read": "f*c*", "fd_renumber": "ii",
    "fd_seek": "iIi*", "fd_tell": "i*", "fd_fdstat_get": "i*", "fd_fdstat_set_flags": "ii",
    "fd_fdstat_set_rights": "iII", "fd_sync": "i", "fd_write": "f*c*", "fd_advise": "iIIi",
    "fd_allocate": "iII", "path_create_directory": "d*~", "path_link": "di*~d*~",
    "path_open": "di*~iIIi*", "fd_readdir": "d*~I*", "path_readlink": "d*~*~*",
    "path_rename": "d*~d*~", "fd_filestat_get": "i*", "fd_filestat_set_times": "iIIi",
    "fd_filestat_set_size": "iI", "path_filestat_get": "di*~*",
    "path_filestat_set_times": "di*~IIi", "path_symlink": "*~d*~", "path_unlink_file": "d*~",
    "path_remove_directory": "d*~", "poll_oneoff": "**c*", "random_get": "*~",
    "sock_accept": "ii*", "sock_recv": "f*ci**", "sock_send": "f*ci*", "sock_shutdown": "ii",
}
# f: an fd that takes iovecs (1 for writes, 0 for reads); d: a directory fd (3, the grant).

failures, count = [], 0


def check(name, cond, detail=""):
    global count
    count += 1
    print(("  ok    " if cond else "  FAIL  ") + name + ("" if cond else " %s" % (detail,)))
    if not cond:
        failures.append(name)


def leb(n):
    out = bytearray()
    while True:
        b, n = n & 0x7F, n >> 7
        out.append(b | (0x80 if n else 0))
        if not n:
            return bytes(out)


def sleb(n):
    out = bytearray()
    while True:
        b, n = n & 0x7F, n >> 7
        done = (n == 0 and not b & 0x40) or (n == -1 and b & 0x40)
        out.append(b | (0 if done else 0x80))
        if done:
            return bytes(out)


def i32(v):
    v &= 0xFFFFFFFF
    return b"\x41" + sleb(v - (1 << 32) if v >= 1 << 31 else v)


def sec(i, body):
    return bytes([i]) + leb(len(body)) + body


def vec(items):
    return leb(len(items)) + b"".join(items)


def name(t):
    return leb(len(t)) + t.encode()


# Data: "before" at 16, "after" at 32, their iovecs at 48; strings for paths from 256; the
# iovec arrays a case needs at 1024; scratch at 4096.
BEFORE_IOV, AFTER_IOV = 48, 56
STR_AT, IOVS_AT = 256, 1024
PATH_AT = 512  # the real path names ("x") of the arguments a case doesn't target
EBADF, EILSEQ = 8, 25
CLOCKS = ("clock_res_get", "clock_time_get")
# The control's fd, where stdout (1) won't do: the preopen for the prestat calls; stdin or
# stderr for the calls that close, move or strip an fd, so "after" still reaches stdout.
BENIGN_FD = {"fd_prestat_get": 3, "fd_prestat_dir_name": 3, "fd_close": 0,
             "fd_fdstat_set_rights": 0, "fd_renumber": 2}
# Calls whose fd argument is checked as a file: fd 3, the grant's directory, in its place.
DIR_AS_FILE = ("fd_seek", "fd_tell", "fd_filestat_set_size", "fd_allocate", "fd_pread",
               "fd_pwrite")


def wasm_type(sig):
    t = {"I": b"\x7e"}
    return b"\x60" + vec([t.get(c, b"\x7f") for c in sig]) + b"\x01\x7f"


def module(fn, sig, args, data):
    """_start: print before; fn(*args); print after; proc_exit(errno, or 200 on success).
    args: one i32 or i64 value per signature letter; data: (address, bytes) to place."""
    fns = ["fd_write", "proc_exit"] + ([fn] if fn not in ("fd_write", "proc_exit") else [])
    types = [b"\x60\x00\x00", wasm_type("f*c*"), b"\x60\x01\x7f\x00"]
    tidx = {"fd_write": 1, "proc_exit": 2}
    if fn not in tidx:
        types.append(wasm_type(sig))
        tidx[fn] = 3
    imps = [name("wasi_snapshot_preview1") + name(f) + b"\x00" + leb(tidx[f]) for f in fns]
    idx = {f: i for i, f in enumerate(fns)}

    def say(iov):
        return i32(1) + i32(iov) + i32(1) + i32(8) + b"\x10" + leb(idx["fd_write"]) + b"\x1a"

    call = b"".join((b"\x42" + sleb(a) if c == "I" else i32(a)) for c, a in zip(sig, args))
    code = (say(BEFORE_IOV) + call + b"\x10" + leb(idx[fn]) + b"\x21\x00" + say(AFTER_IOV) +
            b"\x20\x00\x45\x04\x40" + i32(SUCCESS) + b"\x10" + leb(idx["proc_exit"]) +
            b"\x0b\x20\x00\x10" + leb(idx["proc_exit"]))
    body = b"\x01\x01\x7f" + code + b"\x0b"
    segs = [(16, b"before\n"), (32, b"after\n"),
            (BEFORE_IOV, struct.pack("<4I", 16, 7, 32, 6))] + data
    dsec = vec([b"\x00" + i32(at) + b"\x0b" + leb(len(b)) + b for at, b in segs])
    nimp = len(fns)
    return (b"\0asm\1\0\0\0" + sec(1, vec(types)) + sec(2, vec(imps)) + sec(3, vec([b"\x00"])) +
            sec(5, vec([b"\x00\x01"])) +
            sec(7, vec([name("_start") + b"\x00" + leb(nimp), name("memory") + b"\x02\x00"])) +
            sec(10, vec([leb(len(body)) + body])) + sec(11, dsec))


def benign(sig, fn):
    """One valid-looking argument per letter."""
    out = []
    for k, c in enumerate(sig):
        if c == "f":
            out.append(0 if fn in ("fd_read", "fd_pread", "sock_recv") else 1)
        elif c == "d":
            out.append(3)
        elif c == "i" and k == 0 and fn in BENIGN_FD:
            out.append(BENIGN_FD[fn])
        elif c == "i" and fn == "fd_renumber":
            out.append(0)
        elif c == "i":
            out.append(1 if k == 0 else (2 if fn.endswith("set_times") and k == len(sig) - 1
                                         else 0))
        elif c == "I":
            out.append(0)
        elif c == "*" and is_path(fn, sig, k):
            out.append(PATH_AT + 16 * k)
        elif c == "*":
            out.append(OK_PTR + 256 * k)
        elif c == "~" and is_path(fn, sig, k - 1):
            out.append(1)  # "x"
        elif c in "~c":
            out.append(1)
    return out


def is_path(fn, sig, k):
    """Is argument k a path: a pointer with a length, in a path_ call, but path_readlink's
    result buffer."""
    return (fn.startswith("path_") and sig[k] == "*" and k + 1 < len(sig) and sig[k + 1] == "~"
            and not (fn == "path_readlink" and k == 3))


def path_data(fn, sig):
    return [(PATH_AT + 16 * k, b"x") for k in range(len(sig)) if is_path(fn, sig, k)]


def benign_args(fn, sig):
    """The control's arguments: benign(), with iovec arrays at valid data."""
    a = benign(sig, fn)
    if fn == "poll_oneoff":
        return [IOVS_AT, OK_PTR, 1, OK_PTR + 512]
    if "c" in sig:
        a[sig.index("c") - 1] = IOVS_AT
    return a


def poll_variants():
    """poll_oneoff(in, out, nsubscriptions, nevents): 48-byte subscriptions in, 32-byte events
    out. One valid subscription (a clock, zero timeout) unless a variant moves it."""
    sub = [(IOVS_AT, bytes(48))]
    base = [IOVS_AT, OK_PTR, 1, OK_PTR + 512]
    out = []
    for k, what, v in ((0, "subscriptions at the end of memory", END),
                       (0, "subscriptions at END - 47", END - 47),
                       (0, "subscriptions at 2^32 - 1", 0xFFFFFFFF),
                       (1, "events at the end of memory", END),
                       (1, "events at END - 31", END - 31),
                       (1, "events at 2^32 - 1", 0xFFFFFFFF),
                       (2, "count 2^32 - 1", 0xFFFFFFFF), (2, "count 2^28", 1 << 28),
                       (3, "nevents at END - 3", END - 3),
                       (3, "nevents at 2^32 - 1", 0xFFFFFFFF)):
        a = list(base)
        a[k] = v
        out.append((what, a, sub))
    return out


def variants(fn, sig):
    """(label, args, data, expect) for each hostile argument this signature has. expect: None
    (any clean failure), an errno the call must return, or "may succeed" (an in-bounds
    argument)."""
    base = benign(sig, fn)
    paths = path_data(fn, sig)
    if fn == "poll_oneoff":
        return [(w, a, d, None) for w, a, d in poll_variants()]
    iov_ok = [(IOVS_AT, struct.pack("<II", OK_PTR, 16))] if "c" in sig else []
    if "c" in sig:  # iovecs: point the array at valid data
        base[sig.index("c") - 1] = IOVS_AT
    out = []
    for k, c in enumerate(sig):
        def with_(v, data=None, k=k):
            a = list(base)
            a[k] = v
            return a, paths + (data if data is not None else iov_ok)

        def add(label, v, data=None, expect=None):
            a, d = with_(v, data)
            out.append((label, a, d, expect))
        if c == "*" and k + 1 < len(sig) and sig[k + 1] == "~":
            for what, v in (("at the end of memory", END), ("at 2^32 - 1", 0xFFFFFFFF)):
                add("pointer %d %s" % (k, what), v)
            a, d = with_(END - 1)
            a[k + 1] = 2
            out.append(("pointer %d at END - 1, length 2" % k, a, d, None))
        elif c == "*" and not (k + 1 < len(sig) and sig[k + 1] == "c"):
            for what, v in (("at the end of memory", END), ("one byte short of the end", END - 1),
                            ("at 2^32 - 1", 0xFFFFFFFF)):
                add("pointer %d %s" % (k, what), v)
        elif c == "*":  # an iovec array
            for what, v in (("at the end of memory", END), ("at 2^32 - 1", 0xFFFFFFFF)):
                add("iovec array %s" % what, v)
            for what, iov in (("an iovec past the end of memory", (END - 8, 64)),
                              ("an iovec at 2^32 - 16", (0xFFFFFFF0, 32)),
                              ("an iovec of 2^32 - 1 bytes", (OK_PTR, 0xFFFFFFFF))):
                add(what, IOVS_AT, [(IOVS_AT, struct.pack("<II", *iov))])
        elif c == "~":
            for what, v in (("length 2^32 - 1", 0xFFFFFFFF),
                            ("length past the end of memory", END - base[k - 1] + 1)):
                add("pointer %d with %s" % (k - 1, what), v)
        elif c == "c":
            for what, v in (("count 2^32 - 1", 0xFFFFFFFF), ("count 2^28", 1 << 28)):
                add(what, v, expect="-1 allowed" if v == 0xFFFFFFFF else None)
            # Two iovecs over the same bytes, the first over the iovec array itself.
            a, d = with_(2, [(IOVS_AT, struct.pack("<4I", IOVS_AT, 16, IOVS_AT, 16))])
            a[k - 1] = IOVS_AT
            out.append(("overlapping iovecs", a, d, "may succeed"))
        elif c in "fid" and k == 0 and fn in CLOCKS:
            add("clock id 99", 99)
        elif c in "fd" or (c == "i" and (k == 0 or fn == "fd_renumber")):
            for what, v in (("fd 99 (never opened)", 99), ("fd 2^32 - 1", 0xFFFFFFFF)):
                add("%s, argument %d" % (what, k), v, expect=EBADF)
            if c == "f" or (k == 0 and fn in DIR_AS_FILE):
                add("the grant's directory (fd 3) as a file", 3)
        if c == "~" and is_path(fn, sig, k - 1):
            for what, s, e in (("a 4096-byte path", b"a" * 4096, None),
                               ("a path with a NUL", b"a\0b", EILSEQ),
                               ("a path with .. out of the grant", b"../../../etc/passwd", None),
                               ("a path with .. at the watched file", b"../outside/passwd", None),
                               ("an absolute path", b"/etc/passwd", None)):
                a = list(base)
                a[k - 1], a[k] = STR_AT, len(s)
                out.append(("%s, argument %d" % (what, k - 1), a, paths + [(STR_AT, s)], e))
    return out


class Runner:
    def __init__(self, scratch):
        self.scratch = scratch
        self.grant = os.path.join(scratch, "grant")
        self.outside = os.path.join(scratch, "outside")
        os.makedirs(self.outside)
        with open(os.path.join(self.outside, "passwd"), "wb") as f:
            f.write(b"outside the grant\n")
        self.env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1",
                        WASMBOX_AOT_CACHE=os.path.join(scratch, "aotcache"))

    def __call__(self, wasm, aot):
        shutil.rmtree(self.grant, ignore_errors=True)
        os.makedirs(self.grant)
        with open(os.path.join(self.grant, "keep"), "wb") as f:
            f.write(b"keep\n")
        path = os.path.join(self.scratch, "case.wasm")
        with open(path, "wb") as f:
            f.write(wasm)
        j = os.path.join(self.scratch, "r.json")
        con = os.path.join(self.scratch, "console.txt")
        for f in (j, con):
            if os.path.exists(f):
                os.remove(f)
        p = subprocess.run([sys.executable, WASMBOX, "run", "--json", j, "--console", con,
                            "--timeout", "60", "--dir", self.grant + ":/g:rw",
                            "--env", "WASMBOX_TEST=hostcalls"] +
                           (["--aot"] if aot else ["--interp"]) + [path, "an-argument"],
                           capture_output=True, timeout=900, env=self.env)
        r = {}
        if os.path.exists(j):
            with open(j) as f:
                r = wbmon.note(json.load(f))
        c = b""
        if os.path.exists(con):
            with open(con, "rb") as f:
                c = f.read()
        return r, p.stdout, p.stderr, c


def wrote(out, sig):
    """stdout is "before", "after", and between them only what a write to stdout may have put
    there (f: the call takes iovecs; for a write, fd 1)."""
    return out == b"before\nafter\n" or ("f" in sig and out.startswith(b"before\n") and
                                          out.endswith(b"after\n"))


def exception(con):
    for line in con.decode(errors="replace").splitlines():
        if "Exception: " in line:
            return line.split("Exception: ", 1)[1].strip()
    return None


def main():
    bundle = wbaot.bundle_dir(wbcli.work_dir())
    if not os.path.isfile(os.path.join(bundle, "SHA256SUMS")):
        print("test_hostcalls: missing %s (unikernel/build-wamrc.sh)" %
              os.path.join(bundle, "SHA256SUMS"))
        return 1
    scratch = tempfile.mkdtemp(prefix="wasmbox-hostcalls.")
    run = Runner(scratch)
    outcomes = {}
    try:
        for aot in (False, True):
            mode = "aot" if aot else "interp"
            for fn, sig in sorted(SIGS.items()):
                data = path_data(fn, sig) + (
                    [(IOVS_AT, bytes(48))] if fn == "poll_oneoff" else
                    [(IOVS_AT, struct.pack("<II", OK_PTR, 16))] if "c" in sig else [])
                r, out, err, con = run(module(fn, sig, benign_args(fn, sig), data), aot)
                st, code = r.get("status"), r.get("code")
                check("%s, %s control: %s %s" % (mode, fn, st, code),
                      r.get("mode") == mode and st == "exit" and wrote(out, sig) and
                      code not in (EBADF, EILSEQ, 0xFFFFFFFF),
                      (r.get("mode"), st, code, out[-200:], err[-300:], con[-300:]))
                for label, args, data, expect in variants(fn, sig):
                    r, out, err, con = run(module(fn, sig, args, data), aot)
                    st, code = r.get("status"), r.get("code")
                    if st == "exit" and code == SUCCESS:
                        kind = "success"
                    elif st == "exit" and code == 0xFFFFFFFF:
                        kind = "refused, -1 (not a WASI errno)"
                    elif st == "exit":
                        kind = "errno %s" % code
                    elif st == "trap":
                        kind = "trap: %s" % exception(con)
                    else:
                        kind = "%s: %s" % (st, r.get("error"))
                    outcomes.setdefault((fn, label), {})[mode] = kind
                    ok = r.get("mode") == mode and (
                        (st == "exit" and (out == b"before\nafter\n" or (
                            expect == "may succeed" and wrote(out, sig))) and (
                            code == expect if isinstance(expect, int) else
                            1 <= (code or 0) <= 76 or
                            (code == 0xFFFFFFFF and expect == "-1 allowed") or
                            (code == SUCCESS and expect == "may succeed"))) or
                        (st == "trap" and exception(con) == "out of bounds memory access" and
                         out == b"before\n"))
                    unchanged = open(os.path.join(run.outside, "passwd"), "rb").read() == \
                        b"outside the grant\n" and os.listdir(run.outside) == ["passwd"]
                    check("%s, %s(%s): %s" % (mode, fn, label, kind), ok and unchanged,
                          (r.get("mode"), st, code, out[-200:], err[-300:], con[-300:]))
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    kinds = {}
    for per_mode in outcomes.values():
        for k in per_mode.values():
            k = "errno" if k.startswith("errno") else k
            kinds[k] = kinds.get(k, 0) + 1
    print("  info  outcomes: %s" % ", ".join("%s %d" % kv for kv in sorted(kinds.items())))
    differ = [fk for fk, v in outcomes.items() if len(set(v.values())) > 1]
    print("  info  cases whose outcome differs between interp and aot: %d" % len(differ))
    for fn, label in differ:
        print("  info    %s(%s): %s" % (fn, label, outcomes[(fn, label)]))
    wbmon.report(check)
    print("test_hostcalls: %d/%d passed" % (count - len(failures), count))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
