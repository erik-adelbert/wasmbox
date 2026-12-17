#!/usr/bin/env python3
"""Directory grant security tests (#42, ADR 0007 section 2): a module reaches only what it was
granted, read-only, and nothing of the host.

- Escapes from a grant: `..` (to the guest's /dev, and into another grant), absolute paths, with
  and without following symlinks. A control reaches each target through its own grant, so the
  targets exist.
- Writes to a read-only grant: every WASI call that writes fails, and the host directory is
  unchanged afterwards.
- No grant: there is no fd 3.
- The host refuses to grant a symlink or a FIFO, read-write grants (not yet), and nested paths.
- Crafted tree regions (io-format.md): the host's validator and the guest both refuse each,
  before the module runs.

Modules are raw wasm built here; WASI calls take exact paths and flags. Needs the product kernel
(unikernel/build.sh product); QEMU as for unikernel/host/wasmbox.
Usage: tests/security/wasi/test_grants.py
"""
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
HOST = os.path.join(ROOT, "unikernel", "host")
WASMBOX = os.path.join(HOST, "wasmbox")
sys.path.insert(0, HOST)
import wbio  # noqa: E402

SCRATCH = tempfile.mkdtemp(prefix="wasmbox-sec.")
failures, count = [], 0

# WAMR's signatures (libc_wasi_wrapper.c): i i32, I i64, * ~ i32.
SIG = {"proc_exit": ("i", ""), "path_open": ("ii*~iIIi*", "i"), "fd_read": ("i*i*", "i"),
       "fd_write": ("i*i*", "i"), "fd_pwrite": ("i*iI*", "i"), "fd_allocate": ("iII", "i"),
       "fd_filestat_set_size": ("iI", "i"), "fd_filestat_set_times": ("iIIi", "i"),
       "fd_prestat_get": ("i*", "i"), "path_create_directory": ("i*~", "i"),
       "path_unlink_file": ("i*~", "i"), "path_remove_directory": ("i*~", "i"),
       "path_rename": ("i*~i*~", "i"), "path_filestat_set_times": ("ii*~IIi", "i"),
       "path_link": ("ii*~i*~", "i"), "path_symlink": ("*~i*~", "i")}
# WASI rights: fd_read, fd_seek, fd_tell, fd_filestat_get; then those plus what writing a file
# takes (fd_datasync, fd_write, fd_sync, fd_allocate, fd_filestat_set_size and _set_times).
# Not every right: WAMR refuses rights a preopen can't hand on (ENOTCAPABLE) before the read-only
# mount is ever reached, and these tests are about the mount.
R_READ = (1 << 1) | (1 << 2) | (1 << 5) | (1 << 21)
R_WRITE = R_READ | 1 | (1 << 4) | (1 << 6) | (1 << 8) | (1 << 22) | (1 << 23)
O_CREAT, O_DIRECTORY, O_TRUNC = 1, 2, 8
ESUCCESS, EBADF, EROFS = 0, 8, 69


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


def sec(i, body):
    return bytes([i]) + leb(len(body)) + body


def vec(items):
    return leb(len(items)) + b"".join(items)


def name(t):
    b = t.encode()
    return leb(len(b)) + b


def functype(a, r):
    vt = {"i": b"\x7f", "*": b"\x7f", "~": b"\x7f", "I": b"\x7e"}
    return b"\x60" + vec([vt[c] for c in a]) + vec([vt[c] for c in r])


FD = ("fd",)  # the fd the last path_open stored at address 0


def module(path, steps):
    """steps: (function, args); an arg is an int (i32, or i64 where the signature says I), a
    str or bytes (pushed as pointer and length), FD, or ("iov", bytes) (pointer to one iovec, then
    the count 1). path_open's fd goes to address 0; nwritten/nread to 8. A step that fails ends
    the run: the last step's errno is the exit code; an earlier step's is 200 + its index."""
    fns = ["proc_exit"] + sorted({f for f, _ in steps})
    idx = {f: i for i, f in enumerate(fns)}
    data, at = [], 64

    def place(b):
        nonlocal at
        p = at
        data.append(b"\x00\x41" + sleb(p) + b"\x0b" + leb(len(b)) + b)
        at = (at + len(b) + 15) & ~7
        return p

    body = bytearray()
    for n, (f, args) in enumerate(steps):
        sig = SIG[f][0]
        k = 0
        for a in args:
            if a == FD:
                body += b"\x41\x00\x28\x02\x00"  # i32.load (0)
                k += 1
            elif isinstance(a, tuple) and a[0] == "iov":
                p = place(a[1])
                iov = place(struct.pack("<II", p, len(a[1])))
                body += b"\x41" + sleb(iov) + b"\x41\x01"
                k += 2
            elif isinstance(a, (str, bytes)):
                b = a.encode() if isinstance(a, str) else a
                body += b"\x41" + sleb(place(b)) + b"\x41" + sleb(len(b))
                k += 2
            elif sig[k] == "I":
                body += b"\x42" + sleb(a)
                k += 1
            else:
                body += b"\x41" + sleb(a)
                k += 1
        assert k == len(sig), (f, args)
        body += b"\x10" + leb(idx[f]) + b"\x21\x00"  # call; local.set 0
        if n == len(steps) - 1:
            break
        # if (local 0) proc_exit(200 + n)
        body += b"\x20\x00\x04\x40\x41" + sleb(200 + n) + b"\x10\x00\x0b"
    func = b"\x01\x01\x7f" + bytes(body) + b"\x20\x00\x10\x00\x0b"
    types = [b"\x60\x00\x00"] + [functype(*SIG[f]) for f in fns]
    imps = [name("wasi_snapshot_preview1") + name(f) + b"\x00" + leb(i + 1)
            for i, f in enumerate(fns)]
    mod = (b"\0asm\1\0\0\0" + sec(1, vec(types)) + sec(2, vec(imps)) + sec(3, vec([b"\x00"]))
           + sec(5, vec([b"\x00\x01"]))
           + sec(7, vec([name("_start") + b"\x00" + leb(len(fns)), name("memory") + b"\x02\x00"]))
           + sec(10, vec([leb(len(func)) + func])) + sec(11, vec(data)))
    with open(path, "wb") as f:
        f.write(mod)
    return path


def run(mod, *flags):
    j = os.path.join(SCRATCH, "r.json")
    if os.path.exists(j):
        os.remove(j)
    p = subprocess.run([sys.executable, WASMBOX, "run", "--json", j, *flags, mod],
                       capture_output=True, timeout=900)
    r = {"status": "usage"}
    if os.path.exists(j):
        with open(j) as f:
            r = json.load(f)
    return p, r


def tree_hash(d):
    h = hashlib.sha256()
    for dirpath, dirnames, filenames in sorted(os.walk(d)):
        dirnames.sort()
        for n in sorted(dirnames + filenames):
            p = os.path.join(dirpath, n)
            st = os.lstat(p)
            h.update(("%s %o %d\n" % (os.path.relpath(p, d), st.st_mode, st.st_mtime_ns)).encode())
            if os.path.isfile(p):
                with open(p, "rb") as f:
                    h.update(f.read())
    return h.hexdigest()


# Two grants: A (fd 3) with a file and a subdirectory, B (fd 4) with a secret.
A = os.path.join(SCRATCH, "a")
B = os.path.join(SCRATCH, "b")
os.makedirs(os.path.join(A, "sub", "deeper"))
os.makedirs(os.path.join(A, "empty"))
os.makedirs(B)
for p, t in ((os.path.join(A, "f.txt"), b"granted\n"), (os.path.join(A, "sub", "s.txt"), b"s\n"),
             (os.path.join(B, "secret"), b"not for grant A\n")):
    with open(p, "wb") as f:
        f.write(t)
GRANTS = ["--dir", A + ":/a", "--dir", B + ":/b"]
HASH_A = tree_hash(A)


def errno_of(steps, label, flags=GRANTS):
    p, r = run(module(os.path.join(SCRATCH, label + ".wasm"), steps), *flags)
    return (r["code"] if r["status"] == "exit" else None), r


def open_(fd, path, rights=R_READ, oflags=0, follow=0):
    return ("path_open", [fd, follow, path, oflags, rights, rights, 0, 0])


# --- controls: the escape targets exist ---------------------------------------------------------
e, r = errno_of([open_(3, "f.txt"), ("fd_read", [FD, ("iov", bytes(64)), 8])], "ctl_a")
check("control: grant A's file opens and reads through fd 3", e == ESUCCESS, r)
e, r = errno_of([open_(4, "secret")], "ctl_b")
check("control: grant B's secret opens through its own fd 4", e == ESUCCESS, r)
e, r = errno_of([open_(3, "sub/deeper", oflags=O_DIRECTORY)], "ctl_sub")
check("control: a subdirectory of grant A opens", e == ESUCCESS, r)

# --- escapes from grant A -----------------------------------------------------------------------
ESCAPES = ["../b/secret", "../1/secret", "sub/../../1/secret", "sub/deeper/../../../1/secret",
           "../../dev/null", "../../grants/1/secret", "..", "sub/../..", "/grants/1/secret",
           "/dev/null", "/b/secret", "./../1/secret", "empty/../../1/secret"]
for path in ESCAPES:
    for follow in (0, 1):
        e, r = errno_of([open_(3, path, follow=follow)], "esc")
        check("escape refused: path_open(fd 3, %r, %s)" % (path, "follow" if follow else
                                                           "nofollow"),
              e not in (None, ESUCCESS), (e, r.get("status")))

# --- writes to the read-only grant --------------------------------------------------------------
# The read-only mount: opening for writing fails with EROFS, however the write is asked for.
# fd_filestat_set_size alone is the truncate path (vfscore's ftruncate has no read-only check;
# WAMR opens for writing when that right is asked for, and the open is refused).
MOUNT = {
    "create a file (O_CREAT)": open_(3, "new", R_WRITE, O_CREAT),
    "truncate a file (O_TRUNC)": open_(3, "f.txt", R_WRITE, O_TRUNC),
    "open a file with write rights": open_(3, "f.txt", R_WRITE),
    "open with only fd_write": open_(3, "f.txt", R_READ | (1 << 6)),
    "open with only fd_filestat_set_size (truncate)": open_(3, "f.txt", R_READ | (1 << 22)),
}
for label, step in MOUNT.items():
    e, r = errno_of([step], "m")
    check("read-only grant: %s is EROFS" % label, e == EROFS, (e, r.get("status")))
# Writes on an fd opened for reading: WAMR's rights refuse them, a second line.
RO = open_(3, "f.txt", R_READ)
WRITES = {
    "fd_write on a read-only fd": [RO, ("fd_write", [FD, ("iov", b"X"), 8])],
    "fd_pwrite on a read-only fd": [RO, ("fd_pwrite", [FD, ("iov", b"X"), 0, 8])],
    "fd_filestat_set_size on a read-only fd": [RO, ("fd_filestat_set_size", [FD, 0])],
    "fd_allocate on a read-only fd": [RO, ("fd_allocate", [FD, 0, 4096])],
    "fd_filestat_set_times on a read-only fd": [RO, ("fd_filestat_set_times", [FD, 1, 1, 5])],
    "path_create_directory": [("path_create_directory", [3, "d"])],
    "path_unlink_file": [("path_unlink_file", [3, "f.txt"])],
    "path_remove_directory": [("path_remove_directory", [3, "empty"])],
    "path_rename": [("path_rename", [3, "f.txt", 3, "g.txt"])],
    "path_rename into another grant": [("path_rename", [3, "f.txt", 4, "f.txt"])],
    "path_filestat_set_times": [("path_filestat_set_times", [3, 0, "f.txt", 1, 1, 5])],
    "path_link": [("path_link", [3, 0, "f.txt", 3, "h"])],
    "path_symlink": [("path_symlink", ["../../dev", 3, "s"])],
}
for label, steps in WRITES.items():
    e, r = errno_of(steps, "w")
    check("read-only grant: %s fails" % label, e not in (None, ESUCCESS) and
          (len(steps) == 1 or e < 200), (e, r.get("status")))
check("read-only grant: the host directory is unchanged after all of the above",
      tree_hash(A) == HASH_A)

# --- no grant -----------------------------------------------------------------------------------
e, r = errno_of([("fd_prestat_get", [3, 16])], "nogrant", flags=[])
check("no grant: fd_prestat_get(3) is EBADF", e == EBADF, (e, r))
e, r = errno_of([open_(3, "f.txt")], "nogrant2", flags=[])
check("no grant: path_open(fd 3) is EBADF", e == EBADF, (e, r))
e, r = errno_of([open_(3, "../dev/null")], "nogrant3", flags=[])
check("no grant: path_open(fd 3, ../dev/null) is EBADF", e == EBADF, (e, r))

# --- what the host refuses to grant -------------------------------------------------------------
mod = module(os.path.join(SCRATCH, "noop.wasm"), [("fd_prestat_get", [0, 16])])
L = os.path.join(SCRATCH, "withlink")
os.makedirs(L)
os.symlink("/etc", os.path.join(L, "etc"))
p, r = run(mod, "--dir", L + ":/l")
check("host: a grant holding a symlink is a usage error naming it", p.returncode == 2 and
      b"withlink/etc: a symlink" in p.stderr, p.stderr[-200:])
F = os.path.join(SCRATCH, "withfifo")
os.makedirs(F)
os.mkfifo(os.path.join(F, "fifo"))
p, r = run(mod, "--dir", F + ":/f")
check("host: a grant holding a FIFO is a usage error (never opened)", p.returncode == 2 and
      b"fifo: not a file or directory" in p.stderr, p.stderr[-200:])
p, r = run(mod, "--dir", os.path.join(L, "etc") + ":/e")
check("host: a symlink as the granted directory itself is refused", p.returncode == 2,
      p.stderr[-200:])
p, r = run(mod, "--dir", A + ":/a:rw")
check("host: read-write grants are refused (ADR 0007 step 3)", p.returncode == 2, p.stderr[-200:])
p, r = run(mod, "--dir", A + ":/a", "--dir", B + ":/a/b")
check("host: nested guest paths are refused", p.returncode == 2, p.stderr[-200:])
for g in ("rel", "/a/../b", "/a:b", "/a/", "/a//b"):
    p, r = run(mod, "--dir", A + ":" + g)
    check("host: guest path %r is refused" % g, p.returncode == 2, p.stderr[-200:])


# --- crafted tree regions -----------------------------------------------------------------------
def cpio(name_, mode, data=b"", nlink=1, fields=None):
    nb = name_.encode() + b"\0"
    f = [0, mode, 0, 0, nlink, 0, len(data), 0, 0, 0, 0, len(nb), 0]
    hdr = b"070701" + (fields or b"".join(b"%08X" % v for v in f))
    pad = lambda n: b"\0" * (-n % 4)  # noqa: E731
    return hdr + nb + pad(len(hdr) + len(nb)) + data + pad(len(data))


TRAILER = cpio("TRAILER!!!", 0)
GOOD_ARC = cpio("f.txt", 0o100644, b"hi\n") + TRAILER


def tree(entries, paths=None, count=None, pad=None, extra=b""):
    """entries: (flags, archive); paths: guest paths (default /g0, /g1, ...)."""
    paths = [p.encode() for p in (paths or ["/g%d" % i for i in range(len(entries))])]
    names = b"".join(paths)
    t = struct.pack("<II", len(entries) if count is None else count, 0)
    t += b"".join(struct.pack("<IIQ", fl, len(p), len(a)) for (fl, a), p in zip(entries, paths))
    t += names + (pad if pad is not None else b"\0" * (-len(names) % 8))
    return t + b"".join(a for _, a in entries) + extra


GOOD_TREE = tree([(0, GOOD_ARC)])
wbio.check_tree(GOOD_TREE)
TREES = {
    "read-write flag": tree([(1, GOOD_ARC)]),
    "unknown flag": tree([(2, GOOD_ARC)]),
    "9 grants": tree([(0, GOOD_ARC)] * 9),
    "count says 2, one entry": tree([(0, GOOD_ARC)], count=2),
    "relative guest path": tree([(0, GOOD_ARC)], ["g"]),
    "guest path with ..": tree([(0, GOOD_ARC)], ["/a/../b"]),
    "guest path with :": tree([(0, GOOD_ARC)], ["/a::/x"]),
    "guest path with a space": tree([(0, GOOD_ARC)], ["/a b"]),
    "nested guest paths": tree([(0, GOOD_ARC), (0, GOOD_ARC)], ["/a", "/a/b"]),
    "same guest path twice": tree([(0, GOOD_ARC), (0, GOOD_ARC)], ["/a", "/a"]),
    "non-zero padding": tree([(0, GOOD_ARC)], pad=b"\0\0\0\0\0x"),
    "trailing bytes after the archives": tree([(0, GOOD_ARC)], extra=b"\0\0\0\0"),
    "name with ..": tree([(0, cpio("../x", 0o100644, b"x") + TRAILER)]),
    "name with a .. component": tree([(0, cpio("a/../../x", 0o100644, b"x") + TRAILER)]),
    "absolute name": tree([(0, cpio("/etc/x", 0o100644, b"x") + TRAILER)]),
    "empty component": tree([(0, cpio("a//x", 0o100644, b"x") + TRAILER)]),
    "a symlink entry": tree([(0, cpio("l", 0o120777, b"/dev") + TRAILER)]),
    "a device entry": tree([(0, cpio("d", 0o60644) + TRAILER)]),
    "a hard link (nlink 2)": tree([(0, cpio("f", 0o100644, b"x", nlink=2) + TRAILER)]),
    "setuid mode bits": tree([(0, cpio("f", 0o104755, b"x") + TRAILER)]),
    "a directory with data": tree([(0, cpio("d", 0o40755, b"abcd") + TRAILER)]),
    "no trailer": tree([(0, cpio("f.txt", 0o100644, b"hi\n"))]),
    "data after the trailer": tree([(0, GOOD_ARC + cpio("x", 0o100644, b"x"))]),
    "bad magic": tree([(0, b"070702" + GOOD_ARC[6:])]),
    "non-hex header field": tree([(0, cpio("f", 0o100644, fields=b" " * 104) + TRAILER)]),
    "file size past the archive": tree([(0, GOOD_ARC[:54] + b"%08X" % 0x7FFFFFF0 +
                                         GOOD_ARC[62:])]),
}
RAN = b"ran\n"
ranmod = module(os.path.join(SCRATCH, "ran.wasm"), [("fd_write", [1, ("iov", RAN), 8])])
good_disk = os.path.join(SCRATCH, "good.img")
wbio.build_input(good_disk, ranmod, ["ran.wasm"], tree=GOOD_TREE)
p, r = run(ranmod, "--input-disk", good_disk)
check("control: a valid crafted tree runs", r["status"] == "exit" and p.stdout == RAN, r)
for label, t in TREES.items():
    try:
        wbio.check_tree(t)
        sane = False
    except ValueError:
        sane = True
    disk = os.path.join(SCRATCH, "bad.img")
    wbio.build_input(disk, ranmod, ["ran.wasm"], tree=t)
    p, r = run(ranmod, "--input-disk", disk)
    check("tree, %s: the host's validator and the guest both refuse it" % label,
          sane and r["status"] == "refused" and RAN not in p.stdout and
          "--dir: " in r.get("console_tail", ""), (sane, p.stdout[:40], r.get("status")))

print("test_grants: %d/%d passed" % (count - len(failures), count))
sys.exit(1 if failures else 0)
