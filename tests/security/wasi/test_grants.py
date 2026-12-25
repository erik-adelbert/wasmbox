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
WASMBOX_TEST = os.path.join(os.path.dirname(HOST), "tests", "wasmbox-test")  # --input-disk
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
       "path_link": ("ii*~i*~", "i"), "path_symlink": ("*~i*~", "i"),
       "sock_recv": ("i*ii**", "i"), "sock_send": ("i*ii*", "i"), "sock_shutdown": ("ii", "i"),
       "sock_accept": ("ii*", "i")}
# WASI rights: fd_read, fd_seek, fd_tell, fd_filestat_get; then those plus what writing a file
# takes (fd_datasync, fd_write, fd_sync, fd_allocate, fd_filestat_set_size and _set_times).
# Not every right: WAMR refuses rights a preopen can't hand on (ENOTCAPABLE) before the read-only
# mount is ever reached, and these tests are about the mount.
R_READ = (1 << 1) | (1 << 2) | (1 << 5) | (1 << 21)
R_WRITE = R_READ | 1 | (1 << 4) | (1 << 6) | (1 << 8) | (1 << 22) | (1 << 23)
O_CREAT, O_DIRECTORY, O_TRUNC = 1, 2, 8
ESUCCESS, EBADF, ENOENT, EROFS, ENOTCAPABLE = 0, 8, 44, 69, 76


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
BUF = 60000  # ("rbuf",): one iovec on the 64 bytes here, then the count 1; ("wbuf",): on 8
ANY = "any"  # a third element in a step: carry on whatever it returns; an int: expect that errno


def module(path, steps):
    """steps: (function, args); an arg is an int (i32, or i64 where the signature says I), a
    str or bytes (pushed as pointer and length), FD, or ("iov", bytes) (pointer to one iovec, then
    the count 1). path_open's fd goes to address 0; nwritten/nread to 8. A step that fails ends
    the run: the last step's errno is the exit code; an earlier step's is 200 + its index."""
    fns = ["proc_exit"] + sorted({st[0] for st in steps
                                  if st[0] not in ("expect_u32", "trap", "spin")})
    idx = {f: i for i, f in enumerate(fns)}
    data, at = [], 64

    def place(b):
        nonlocal at
        p = at
        data.append(b"\x00\x41" + sleb(p) + b"\x0b" + leb(len(b)) + b)
        at = (at + len(b) + 15) & ~7
        return p

    body = bytearray()
    for n, step in enumerate(steps):
        f, args = step[0], step[1]
        if f == "trap":
            body += b"\x00"  # unreachable
            continue
        if f == "spin":
            body += b"\x03\x40\x0c\x00\x0b"  # loop br 0 end
            continue
        if len(step) > 2 and step[2] == "loop":  # this call, forever
            body += b"\x03\x40"
        if f == "expect_u32":  # (address, value): exit 200 + n unless the u32 there is value
            body += (b"\x41" + sleb(args[0]) + b"\x28\x02\x00\x41" + sleb(args[1]) +
                     b"\x47\x04\x40\x41" + sleb(200 + n) + b"\x10\x00\x0b")
            continue
        sig = SIG[f][0]
        k = 0
        for a in args:
            if a == FD:
                body += b"\x41\x00\x28\x02\x00"  # i32.load (0)
                k += 1
            elif a in (("rbuf",), ("wbuf",)):
                n_ = 64 if a == ("rbuf",) else 8
                body += b"\x41" + sleb(place(struct.pack("<II", BUF, n_))) + b"\x41\x01"
                k += 2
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
        if len(step) > 2 and step[2] == "loop":
            body += b"\x0c\x00\x0b"
            continue
        if n == len(steps) - 1:
            break
        if len(step) > 2 and step[2] == ANY:
            continue
        if len(step) > 2:  # if (local 0 != want) proc_exit(200 + n)
            body += (b"\x20\x00\x41" + sleb(step[2]) + b"\x47\x04\x40\x41" + sleb(200 + n) +
                     b"\x10\x00\x0b")
            continue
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
    cli = WASMBOX_TEST if "--input-disk" in flags else WASMBOX
    p = subprocess.run([sys.executable, cli, "run", "--json", j, *flags, mod],
                       capture_output=True, timeout=900)
    r = {"status": "usage"}
    if os.path.exists(j):
        with open(j) as f:
            r = wbmon.note(json.load(f))
    return p, r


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
        check("escape refused by WAMR (ENOTCAPABLE): path_open(fd 3, %r, %s)"
              % (path, "follow" if follow else "nofollow"), e == ENOTCAPABLE,
              (e, r.get("status")))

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
    "create a file in a subdirectory": open_(3, "sub/new", R_WRITE, O_CREAT),
    "open a subdirectory's file for writing": open_(3, "sub/s.txt", R_WRITE),
}
for label, step in MOUNT.items():
    e, r = errno_of([step], "m")
    check("read-only grant: %s is EROFS" % label, e == EROFS, (e, r.get("status")))
# Writes on an fd opened for reading: WAMR's rights refuse them, a second line.
RO = open_(3, "f.txt", R_READ)
# (steps, the errno): EROFS where vfscore's read-only mount refuses; ENOTCAPABLE where WAMR's
# rights refuse first; EXDEV across grants; ENOSYS for path_link (the kernel has no linkat);
# EBADF for path_symlink (WAMR has no symlinks to make).
EXDEV, ENOSYS = 75, 52
WRITES = {
    "fd_write on a read-only fd": ([RO, ("fd_write", [FD, ("iov", b"X"), 8])], ENOTCAPABLE),
    "fd_pwrite on a read-only fd": ([RO, ("fd_pwrite", [FD, ("iov", b"X"), 0, 8])], ENOTCAPABLE),
    "fd_filestat_set_size on a read-only fd": ([RO, ("fd_filestat_set_size", [FD, 0])],
                                               ENOTCAPABLE),
    "fd_allocate on a read-only fd": ([RO, ("fd_allocate", [FD, 0, 4096])], ENOTCAPABLE),
    "fd_filestat_set_times on a read-only fd": ([RO, ("fd_filestat_set_times", [FD, 1, 1, 5])],
                                                ENOTCAPABLE),
    "path_create_directory": ([("path_create_directory", [3, "d"])], EROFS),
    "path_create_directory in a subdirectory": ([("path_create_directory", [3, "sub/d"])], EROFS),
    "path_unlink_file": ([("path_unlink_file", [3, "f.txt"])], EROFS),
    "path_unlink_file in a subdirectory": ([("path_unlink_file", [3, "sub/s.txt"])], EROFS),
    "path_remove_directory": ([("path_remove_directory", [3, "empty"])], EROFS),
    "path_rename": ([("path_rename", [3, "f.txt", 3, "g.txt"])], EROFS),
    "path_rename into another grant": ([("path_rename", [3, "f.txt", 4, "f.txt"])], EXDEV),
    "path_filestat_set_times": ([("path_filestat_set_times", [3, 0, "f.txt", 1, 1, 5])], EROFS),
    "path_link": ([("path_link", [3, 0, "f.txt", 3, "h"])], ENOSYS),
    "path_symlink": ([("path_symlink", ["../../dev", 3, "s"])], EBADF),
}
for label, (steps, want) in WRITES.items():
    e, r = errno_of(steps, "w")
    check("read-only grant: %s fails (errno %d)" % (label, want), e == want,
          (e, r.get("status")))
# Every write attempted in one run, then read back in the same run: nothing changed.
steps = [(st[0], st[1], ANY) for st, _ in [(MOUNT[m], 0) for m in MOUNT]]
for ws, _ in WRITES.values():
    steps += [(st[0], st[1], ANY) for st in ws]
# f.txt: still exactly its 8 bytes (fd_allocate would have grown it); nothing the writes would
# have made exists, in either grant; what they would have removed is there. (Times: each
# set_times call's errno is checked above.)
steps += [open_(3, "f.txt"), ("fd_read", [FD, ("rbuf",), 8]), ("expect_u32", [8, 8]),
          ("fd_write", [1, ("wbuf",), 12]), open_(3, "sub/s.txt"),
          open_(3, "empty", oflags=O_DIRECTORY)]
steps += [open_(3, n_) + (ENOENT,) for n_ in ("new", "sub/new", "d", "sub/d", "h", "s")]
steps += [open_(4, "f.txt") + (ENOENT,), open_(3, "g.txt")]
p, r = run(module(os.path.join(SCRATCH, "after.wasm"), steps), *GRANTS)
check("read-only grant: after every write above, in the same run, f.txt is its 8 bytes, "
      "sub/s.txt and empty/ are there, and new, sub/new, d, sub/d, h, s, g.txt and the other "
      "grant's f.txt aren't", r.get("status") == "exit" and r.get("code") == ENOENT and
      p.stdout == b"granted\n", (p.stdout, r.get("code")))

# --- socket calls on a granted directory and on a file in it: not sockets -----------------------
SOCKS = {"sock_recv": [FD, ("rbuf",), 0, 8, 16], "sock_send": [FD, ("wbuf",), 0, 8],
         "sock_shutdown": [FD, 3], "sock_accept": [FD, 0, 8]}
# ENOTCAPABLE: WAMR's rights refuse first (a directory has no fd_read; send needs fd_write,
# accept sock_accept). ENOSYS: the call reaches the kernel, which has no socket syscalls.
SOCK_ERRNO = {("sock_recv", "t"): ENOTCAPABLE, ("sock_recv", "a"): ENOSYS,
              ("sock_send", "t"): ENOTCAPABLE, ("sock_send", "a"): ENOTCAPABLE,
              ("sock_shutdown", "t"): ENOSYS, ("sock_shutdown", "a"): ENOSYS,
              ("sock_accept", "t"): ENOTCAPABLE, ("sock_accept", "a"): ENOTCAPABLE}
for f, args in SOCKS.items():
    for what, first in (("the grant's directory", ("path_open", [3, 0, ".", O_DIRECTORY, R_READ |
                                                                (1 << 14), R_READ, 0, 0])),
                        ("a file in the grant", open_(3, "f.txt"))):
        e, r = errno_of([first, (f, args)], "sock")
        want = SOCK_ERRNO[f, what[0]]
        check("%s on %s fails (errno %d)" % (f, what, want), e == want, (e, r.get("status")))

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
for tail in ("/", "/.", "/./", "/./."):
    p, r = run(mod, "--dir", os.path.join(L, "etc") + tail + ":/e")
    check("host: ... also as %r" % ("etc" + tail), p.returncode == 2, p.stderr[-200:])
H = os.path.join(SCRATCH, "withhardlink")
os.makedirs(H)
with open(os.path.join(SCRATCH, "outside"), "w") as f:
    f.write("outside the grant\n")
os.link(os.path.join(SCRATCH, "outside"), os.path.join(H, "inside"))
p, r = run(mod, "--dir", H + ":/h")
check("host: a hard-linked file (another name may be outside the grant) is refused",
      p.returncode == 2 and b"a hard link" in p.stderr, p.stderr[-200:])
N = os.path.join(SCRATCH, "badname")
os.makedirs(N)
try:
    open(os.path.join(os.fsencode(N), b"\xff"), "w").close()
except OSError:  # APFS and others refuse such names: nothing to test there
    print("  skip  a name that isn't UTF-8: this filesystem refuses one")
else:
    p, r = run(mod, "--dir", N + ":/n")
    check("host: a name that isn't UTF-8 is a usage error, not a traceback",
          p.returncode == 2 and b"isn't UTF-8" in p.stderr and b"Traceback" not in p.stderr,
          p.stderr[-200:])
T = os.path.join(SCRATCH, "trailer")
os.makedirs(T)
open(os.path.join(T, "TRAILER!!!"), "w").close()
p, r = run(mod, "--dir", T + ":/t")
check("host: a file named TRAILER!!! is a usage error", p.returncode == 2 and
      b"TRAILER!!!" in p.stderr, p.stderr[-200:])
# Guest RAM: ramfs costs ~16 KiB an entry; the host sizes for that and caps the count.
C = os.path.join(SCRATCH, "cap")
for i in range(64):
    os.makedirs(os.path.join(C, "d%02d" % i))
    for j in range(255):
        with open(os.path.join(C, "d%02d" % i, "f%03d" % j), "w") as f:
            f.write("x")  # not empty: ramfs allocates nothing for an empty file
capmod = module(os.path.join(SCRATCH, "cap.wasm"), [open_(3, "d63/f254")])
p, r = run(capmod, "--dir", C + ":/c")
check("host: 16384 files and directories (the cap) extract and run", r.get("status") == "exit"
      and r.get("code") == ESUCCESS, (r.get("status"), r.get("code")))
os.makedirs(os.path.join(C, "one-more"))
p, r = run(capmod, "--dir", C + ":/c")
check("host: 16385 is a usage error", p.returncode == 2 and b"16384" in p.stderr,
      p.stderr[-200:])
ALIAS = os.path.join(SCRATCH, "alias")
os.symlink(SCRATCH, ALIAS)  # ALIAS/a is A by another path: only the inode says so
for label, flags in (
        ("the same directory twice, one read-write", ["--dir", A + ":/x:rw", "--dir", A + ":/y"]),
        ("a read-write grant inside another grant", ["--dir", A + "/sub:/x:rw", "--dir",
                                                     A + ":/y"]),
        ("a grant inside a read-write grant", ["--dir", A + "/sub:/x", "--dir", A + ":/y:rw"]),
        ("the same directory through a symlinked parent",
         ["--dir", A + ":/x:rw", "--dir", os.path.join(ALIAS, os.path.basename(A)) + ":/y"])):
    p, r = run(mod, *flags)
    check("host: %s is refused (one write-back would undo the other)" % label,
          p.returncode == 2 and b"overlap" in p.stderr, p.stderr[-200:])
LOCKED = os.path.join(SCRATCH, "locked")
os.makedirs(os.path.join(LOCKED, "g"))
os.chmod(LOCKED, 0o555)
try:
    if os.access(LOCKED, os.W_OK):  # root writes anywhere
        print("  skip  a read-write grant in a read-only directory: running as root")
    else:
        p, r = run(mod, "--dir", os.path.join(LOCKED, "g") + ":/g:rw")
        check("host: a read-write grant whose parent isn't writable is refused before the run",
              p.returncode == 2 and b"isn't writable" in p.stderr, p.stderr[-200:])
finally:
    os.chmod(LOCKED, 0o755)
p, r = run(mod, "--dir", A + ":/a:rx")
check("host: an unknown mode (:rx) is refused", p.returncode == 2, p.stderr[-200:])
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
    "unknown flag 4": tree([(4, GOOD_ARC)]),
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

# --- read-write grants (#62, ADR 0007 section 3) ------------------------------------------------
def snapshot(d):
    out = {}
    for dirpath, dirnames, filenames in os.walk(d):
        for n in dirnames:
            out[os.path.relpath(os.path.join(dirpath, n), d)] = "dir"
        for n in filenames:
            with open(os.path.join(dirpath, n), "rb") as f:
                out[os.path.relpath(os.path.join(dirpath, n), d)] = f.read()
    return out


def rw_dir(name):
    d = os.path.join(SCRATCH, name)
    os.makedirs(os.path.join(d, "sub"))
    for n, t in (("f.txt", b"granted\n"), ("sub/s.txt", b"s\n")):
        with open(os.path.join(d, n), "wb") as f:
            f.write(t)
    return d


def leftovers(d):
    parent, base = os.path.split(d)
    return [n for n in os.listdir(parent) if n.startswith("." + base + ".wasmbox-")]


MARK = b"wrote\n"  # printed once the write is done: the stop came after it
WRITE = [open_(3, "new", R_WRITE, O_CREAT), ("fd_write", [FD, ("iov", b"written"), 8]),
         ("fd_write", [1, ("iov", MARK), 8])]
# A module that wrote, then was stopped: the host directory stays as it was.
STOPS = {
    "a trap": (WRITE + [("trap", [])], [], "trap"),
    "the instruction limit": (WRITE + [("spin", [])], ["--fuel", "100000"], "fuel"),
    "the CPU limit": (WRITE + [("spin", [])], ["--cpu-ms", "3000"], "cpu-limit"),
    "the output cap": (WRITE + [("fd_write", [1, ("iov", b"x" * 512), 8], "loop")],
                       ["--max-output", "4096"], "output-limit"),
    "the timeout": (WRITE + [("spin", [])], ["--timeout", "20"], "timeout"),
}
for label, (steps, flags, status) in STOPS.items():
    D = rw_dir("stop")
    before = snapshot(D)
    p, r = run(module(os.path.join(SCRATCH, "stop.wasm"), steps), "--dir", D + ":/w:rw", *flags)
    check("rw grant: stopped by %s after writing, the host directory is as it was" % label,
          r.get("status") == status and p.stdout.startswith(MARK) and
          snapshot(D) == before and not leftovers(D) and
          r.get("grants", [{}])[0].get("written_back") is False,
          (r.get("status"), r.get("grants")))
    shutil.rmtree(D)
D = rw_dir("ctl")
p, r = run(module(os.path.join(SCRATCH, "ctl.wasm"), WRITE), "--dir", D + ":/w:rw")
check("control: the same write, then a clean exit, comes back", r.get("status") == "exit" and
      snapshot(D).get("new") == b"written", (r.get("status"), r.get("grants")))
shutil.rmtree(D)
# The read-write grant is still a grant: no way out of it, and a read-only one beside it stays so.
D = rw_dir("rwesc")
for path in ("../1/secret", "../../dev/null", "/grants/1/secret", "sub/../../1/x"):
    e, r = errno_of([open_(3, path, R_WRITE, O_CREAT)], "rwesc", flags=["--dir", D + ":/w:rw",
                                                                          "--dir", B + ":/b"])
    check("rw grant: path_open(fd 3, %r, create) refused by WAMR (ENOTCAPABLE)" % path,
          e == ENOTCAPABLE, (e, r.get("status")))
e, r = errno_of([open_(4, "new", R_WRITE, O_CREAT)], "rwro", flags=["--dir", D + ":/w:rw",
                                                                   "--dir", B + ":/b"])
check("rw grant beside a ro one: creating in the ro one is EROFS", e == EROFS, e)
# Links: WAMR's path_symlink checks a target only if it exists, and vfscore's open with O_CREAT
# follows a link; the kernel has no symlinkat or linkat, so neither can be made. Pinned: if a
# kernel upgrade adds them, these fail, and path_symlink and path_link must leave the allowlist
# (or be confined) first.
for label, step in (("path_symlink to a dangling absolute target",
                     ("path_symlink", ["/evil", 3, "l"])),
                    ("path_symlink to ../", ("path_symlink", ["../1/secret", 3, "l"])),
                    ("path_link", ("path_link", [3, 0, "f.txt", 3, "h"]))):
    e, r = errno_of([step], "rwlink", flags=["--dir", D + ":/w:rw", "--dir", B + ":/b"])
    check("rw grant: %s is ENOSYS (no links in this kernel)" % label, e == ENOSYS, e)
shutil.rmtree(D)


def out_disk(records, status=True):
    """An output disk: (type, flags, payload) records, then an exit-0 status record."""
    b = b"".join(wbio.OUT_RECORD.pack(t, f, 0, len(pl)) + pl for t, f, pl in records)
    if status:
        b += wbio.OUT_RECORD.pack(wbio.OUT_STATUS, 0, 0, 8) + wbio.STATUS.pack(0, 1)
    size = -(-(len(b) + 16) // 512) * 512
    path = os.path.join(SCRATCH, "out.img")
    with open(path, "wb") as f:
        f.write(b.ljust(size, b"\0"))
    return path, size


def copy_back(archive, limit=1 << 20, split=None, d=None):
    """Feed `archive` to the host's copy-back, as the guest would (in records of `split`
    bytes): the result, or the GrantError."""
    split = split or len(archive)
    recs = [(wbio.OUT_TREE, 0, archive[i:i + split]) for i in range(0, len(archive), split)]
    path, size = out_disk(recs)
    out = wbio.parse_output(path, size)
    try:
        return wbio.copy_back(path, out.trees[0]["spans"], d, limit)
    except wbio.GrantError as e:
        return e


D = rw_dir("cb")
good = (cpio("a", 0o40755) + cpio("a/x", 0o100644, b"hello") + cpio("b", 0o100755, b"#!") +
        TRAILER)
AX = len(cpio("a", 0o40755))  # where a/x's header starts
BIG = bytes(range(256)) * 1200  # 300 KiB: the archive takes two records, split mid-file
got = copy_back(cpio("a", 0o40755) + cpio("a/x", 0o100644, b"hello") + cpio("b", 0o100755, b"#!")
                + cpio("big", 0o100644, BIG) + TRAILER, split=wbio.COPY_OUT_CHUNK, d=D)
check("copy-back: a valid archive in records as the guest writes them replaces the directory",
      got == (4, 7 + len(BIG)) and snapshot(D) == {"a": "dir", "a/x": b"hello", "b": b"#!",
                                                   "big": BIG} and
      os.stat(os.path.join(D, "b")).st_mode & 0o777 == 0o755 and not leftovers(D),
      (got, snapshot(D)))
# (archive, the refusal's own words): each case fails its own check.
HOSTILE = {
    "..": (cpio("../x", 0o100644, b"x") + TRAILER, "bad name"),
    "a .. component": (cpio("a", 0o40755) + cpio("a/../../x", 0o100644, b"x") + TRAILER,
                       "bad name"),
    "an absolute name": (cpio("/tmp/x", 0o100644, b"x") + TRAILER, "bad name"),
    "an empty component": (cpio("a", 0o40755) + cpio("a//x", 0o100644, b"x") + TRAILER,
                           "bad name"),
    "a . component": (cpio("./x", 0o100644, b"x") + TRAILER, "bad name"),
    "a 256-byte component": (cpio("n" * 256, 0o100644, b"x") + TRAILER, "bad name"),
    "a NUL inside a name": (cpio("a\0b", 0o100644, b"x") + TRAILER, "bad name"),
    "a symlink": (cpio("l", 0o120777, b"/etc") + TRAILER, "not a plain file"),
    "a device": (cpio("d", 0o20644) + TRAILER, "not a plain file"),
    "a FIFO": (cpio("p", 0o10644) + TRAILER, "not a plain file"),
    "a hard link": (cpio("h", 0o100644, b"x", nlink=2) + TRAILER, "not a plain file"),
    "setuid": (cpio("s", 0o104755, b"x") + TRAILER, "not a plain file"),
    "a directory with data": (cpio("d", 0o40755, b"abcd") + TRAILER, "a directory with data"),
    "a name twice": (cpio("x", 0o100644, b"1") + cpio("x", 0o100644, b"2") + TRAILER, "twice"),
    "a file then a directory of its name": (cpio("x", 0o100644, b"1") + cpio("x", 0o40755) +
                                            TRAILER, "twice"),
    "a child before its directory": (cpio("a/x", 0o100644, b"x") + cpio("a", 0o40755) + TRAILER,
                                     "before its directory"),
    "a child of a file": (cpio("f", 0o100644, b"x") + cpio("f/x", 0o100644, b"x") + TRAILER,
                          "before its directory"),
    "no trailer": (cpio("x", 0o100644, b"x"), "ends early"),
    "a file past the end": (good[:AX + 54] + b"%08X" % 0x800 + good[AX + 62:], "ends early"),
    "data after the trailer": (cpio("x", 0o100644, b"x") + TRAILER + cpio("y", 0o100644),
                               "data after the trailer"),
    "a file named TRAILER!!!": (cpio("TRAILER!!!", 0o100644, b"x") + TRAILER, "reserves it"),
    "bad magic": (b"070702" + good[6:], "bad entry header"),
    "a non-hex field": (b"070701" + b"G" * 8 + good[14:], "bad entry header"),
    "over the byte limit": (cpio("big", 0o100644, b"x" * 4097) + TRAILER,
                            "more than --dir-out-max"),
    "more than 16384 entries": (b"".join(cpio("d%05d" % i, 0o40755) for i in range(16385)) +
                                TRAILER, "more than 16384"),
}
for label, (arc, why) in HOSTILE.items():
    D = rw_dir("hostile")
    before = snapshot(D)
    got = copy_back(arc, limit=4096, d=D)
    check("copy-back refuses %s (%s); the directory is as it was, nothing left beside it"
          % (label, why), isinstance(got, wbio.GrantError) and why in str(got) and
          snapshot(D) == before and not leftovers(D), (got, snapshot(D) == before, leftovers(D)))
    shutil.rmtree(D)
# Swapped for a symlink while the module ran: refused, and the link's target untouched.
D, T2 = rw_dir("swapped"), rw_dir("target")
shutil.rmtree(D)
os.symlink(T2, D)
before = snapshot(T2)
got = copy_back(good, d=D)
check("copy-back: a grant that became a symlink is refused, its target untouched",
      isinstance(got, wbio.GrantError) and snapshot(T2) == before, got)
# The output parser: a malformed tree record ends the log, so there is no status to act on.
BAD_RECORDS = {
    "grant index 8": [(wbio.OUT_TREE, 8, good)],
    "a skip record of the wrong length": [(wbio.OUT_TREE, 0x80, b"\0" * 8)],
    "an empty tree record": [(wbio.OUT_TREE, 0, b"")],
}
for label, recs in BAD_RECORDS.items():
    path, size = out_disk(recs)
    out = wbio.parse_output(path, size)
    check("output: %s stops the parser (no status, nothing copied back)" % label,
          out.status is None and out.error, out)
path, size = out_disk([(wbio.OUT_TREE, 0, good)], status=False)
out = wbio.parse_output(path, size)
check("output: tree records without a status record (a guest killed mid-copy): no status",
      out.status is None, out)
for label, recs in (
        ("1-byte records (each would cost the host a span)",
         [(wbio.OUT_TREE, 0, good[i:i + 1]) for i in range(len(good))]),
        ("a record after a short one", [(wbio.OUT_TREE, 0, good), (wbio.OUT_TREE, 0, good)])):
    path, size = out_disk(recs)
    out = wbio.parse_output(path, size)
    check("output: tree %s stop the parser" % label, out.status is None and
          "after a grant's last" in (out.error or ""), out)
path, size = out_disk([(wbio.OUT_STDOUT, 0, b"x" * 100)])
out = wbio.parse_output(path, size, stream_cap=64)
check("output: a stdout record past -o stops the parser (the disk's copy-out room isn't for it)",
      out.status is None and "bad stdout record" in (out.error or ""), out)
D = rw_dir("exact")
EXACT = cpio("f", 0o100644, b"e" * (2 * wbio.COPY_OUT_CHUNK - 236)) + TRAILER
got = copy_back(EXACT, limit=1 << 20, split=wbio.COPY_OUT_CHUNK, d=D)
check("copy-back: an archive of exactly 2 x 256 KiB (its last record full) comes back",
      len(EXACT) == 2 * wbio.COPY_OUT_CHUNK and got == (1, len(EXACT) - 236) and
      snapshot(D) == {"f": b"e" * (len(EXACT) - 236)}, got)
shutil.rmtree(D)
# The swap's failures: the directory comes back, or the error says where it is.
real_rename = wbio.os.rename


def failing_rename(fail_at):
    calls = []

    def rename(a, b):
        calls.append(a)
        if len(calls) in fail_at:
            raise OSError(5, "injected")
        return real_rename(a, b)
    return rename


D = rw_dir("swapfail")
before = snapshot(D)
wbio.os.rename = failing_rename({2})
try:
    got = copy_back(good, d=D)
finally:
    wbio.os.rename = real_rename
check("copy-back: the second rename fails: put back, as it was, nothing beside it",
      isinstance(got, wbio.GrantError) and snapshot(D) == before and not leftovers(D),
      (got, leftovers(D)))
wbio.os.rename = failing_rename({2, 3})
try:
    got = copy_back(good, d=D)
finally:
    wbio.os.rename = real_rename
old = [n for n in leftovers(D) if "-old-" in n]
check("copy-back: ... and putting it back fails too: the error names where it is, intact",
      isinstance(got, wbio.GrantError) and len(old) == 1 and old[0] in str(got) and
      "the new tree is at" in str(got) and
      snapshot(os.path.join(os.path.dirname(D), old[0])) == before, (got, leftovers(D)))
path, size = out_disk([(wbio.OUT_TREE, 0, good), (wbio.OUT_TREE, 0x80,
                                                  wbio.COPY_SKIP.pack(2, 5, 0))])
out = wbio.parse_output(path, size)
check("output: a skip record after a grant's records voids them", out.trees[0]["skip"] ==
      (2, 5, 0), out.trees)

wbmon.report(check)
print("test_grants: %d/%d passed" % (count - len(failures), count))
sys.exit(1 if failures else 0)
