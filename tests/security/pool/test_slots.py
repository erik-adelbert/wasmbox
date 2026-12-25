#!/usr/bin/env python3
"""Guest pool security tests (#44; ADR 0006).

A pooled run gets a paused QEMU started before its run was known, with the pool's limits on the
kernel command line. These check that a slot never gives a run more than those limits, that
every limit holds on the pooled path too, and that nothing of one run reaches the next:
- a version 2 header above the slot's ceilings is refused, the module never runs; a version 1
  disk gets the slot's own limits;
- output, CPU and wall-clock limits stop a pooled run;
- a run that needs more than a slot offers goes cold with its own limits, never pooled;
- a read-write grant's writes don't reach the next run; random_get differs between slots;
- each slot runs once: its QEMU and its directory are gone afterwards; a client that drops its
  slot, before or during its run, leaves no QEMU behind;
- the client refuses a socket that someone else could have put there.
Every run here must say path "pooled" (or "cold" where that's the point): a run that silently
fell back would prove nothing about slots.

Modules are raw wasm built here (no compiler needed on the Pi). Needs the product kernel from
unikernel/build.sh and a host qemu-system-aarch64 (the pool runs it directly). The pool's
cgroup: WASMBOX_POOL_CGROUP if set (the Pi's kvm job), else none, which fails when
WASMBOX_POOL_REQUIRE_CGROUP is set.
Usage: tests/security/pool/test_slots.py
"""
import io
import json
import os
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time

# QEMU's own suite: wasmbox's default monitor is auto (ADR 0013), and under it a run that
# names a pool goes cold under Firecracker (ADR 0015).
os.environ["WASMBOX_MONITOR"] = "qemu"

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
HOST = os.path.join(ROOT, "unikernel", "host")
WASMBOX = os.path.join(HOST, "wasmbox")
WASMBOX_TEST = os.path.join(os.path.dirname(HOST), "tests", "wasmbox-test")  # --input-disk
sys.path.insert(0, HOST)
sys.dont_write_bytecode = True
import wbio  # noqa: E402
import wbpool  # noqa: E402

SCRATCH = tempfile.mkdtemp(prefix="wasmbox-sec.")
POOL = os.path.join(SCRATCH, "pool")
SOCK = os.path.join(POOL, "pool.sock")
LOG = os.path.join(SCRATCH, "pool.log")
KiB, MiB = 1 << 10, 1 << 20
SIZE = 2
# The guest's words for a refusal (unikernel/app/main.c), so each check names its real cause.
FUEL_REASON = "this kernel has no metering"
MEM_REASON = "limit 4096 KiB"
# The slots' ceilings: small, so a header can ask for more.
SLOT = ["--memory", "4M", "--max-output", str(64 * KiB), "--dir-out-max", "64K"]
failures, count = [], 0


def check(name, cond, detail=""):
    global count
    count += 1
    print(("  ok    " if cond else "  FAIL  ") + name + ("" if cond else " %s" % (detail,)))
    if not cond:
        failures.append(name)


# --- raw wasm -------------------------------------------------------------------------------
# WAMR's signatures (libc_wasi_wrapper.c): i i32, I i64, * ~ i32.
SIG = {"proc_exit": ("i", ""), "path_open": ("ii*~iIIi*", "i"), "fd_read": ("i*i*", "i"),
       "fd_write": ("i*i*", "i"), "random_get": ("*~", "i")}
R_READ = (1 << 1) | (1 << 2) | (1 << 5) | (1 << 21)
R_WRITE = R_READ | 1 | (1 << 4) | (1 << 6) | (1 << 8) | (1 << 22) | (1 << 23)
O_CREAT = 1
ENOENT = 44
FD = ("fd",)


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


def module(path, steps, pages=1):
    """steps: (function, args[, "loop"]); an arg is an int (i32, or i64 where the signature
    says I), a str or bytes (pointer and length), FD (the fd path_open stored at address 0),
    ("iov", bytes) (one iovec, then the count 1), ("iovat", address, length) (the same, on bytes
    already there), or ("at", n) (the address n itself).
    ("spin", ()) loops forever. A failing step ends the run with exit 200 + its index; the
    last step's result is the exit code."""
    fns = ["proc_exit"] + sorted({st[0] for st in steps if st[0] != "spin"})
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
        if f == "spin":
            body += b"\x03\x40\x0c\x00\x0b"  # loop br 0 end
            continue
        looped = len(step) > 2 and step[2] == "loop"
        if looped:
            body += b"\x03\x40"
        sig, k = SIG[f][0], 0
        for a in args:
            if a == FD:
                body += b"\x41\x00\x28\x02\x00"  # i32.load (0)
                k += 1
            elif isinstance(a, tuple) and a[0] == "iov":
                p = place(a[1])
                body += b"\x41" + sleb(place(struct.pack("<II", p, len(a[1])))) + b"\x41\x01"
                k += 2
            elif isinstance(a, tuple) and a[0] == "iovat":
                body += b"\x41" + sleb(place(struct.pack("<II", a[1], a[2]))) + b"\x41\x01"
                k += 2
            elif isinstance(a, tuple) and a[0] == "at":
                body += b"\x41" + sleb(a[1])
                k += 1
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
        body += b"\x10" + leb(idx[f]) + (b"\x21\x00" if SIG[f][1] else b"")
        if looped:
            body += b"\x0c\x00\x0b"
            continue
        if n < len(steps) - 1 and SIG[f][1]:  # if (local 0) proc_exit(200 + n)
            body += b"\x20\x00\x04\x40\x41" + sleb(200 + n) + b"\x10\x00\x0b"
    func = b"\x01\x01\x7f" + bytes(body) + b"\x20\x00\x10\x00\x0b"
    types = [b"\x60\x00\x00"] + [functype(*SIG[f]) for f in fns]
    imps = [name("wasi_snapshot_preview1") + name(f) + b"\x00" + leb(i + 1)
            for i, f in enumerate(fns)]
    mod = (b"\0asm\1\0\0\0" + sec(1, vec(types)) + sec(2, vec(imps)) + sec(3, vec([b"\x00"]))
           + sec(5, vec([b"\x00" + leb(pages)]))
           + sec(7, vec([name("_start") + b"\x00" + leb(len(fns)), name("memory") + b"\x02\x00"]))
           + sec(10, vec([leb(len(func)) + func])) + sec(11, vec(data)))
    with open(path, "wb") as f:
        f.write(mod)
    return path


def mod(label, steps, pages=1):
    return module(os.path.join(SCRATCH, label + ".wasm"), steps, pages)


# Each writes its line, then exits 3: one fd_write, then proc_exit(3) as the last step.
RAN = b"module ran\n"
ran = mod("ran", [("fd_write", [1, ("iov", RAN), ("at", 8)]), ("proc_exit", [3])])
big = mod("big", [("fd_write", [1, ("iov", RAN), ("at", 8)]), ("proc_exit", [3])], pages=128)
# 32 bytes from random_get at 1024, then written to stdout.
rnd = mod("random", [("random_get", [("at", 1024), 32]),
                     ("fd_write", [1, ("iovat", 1024, 32), ("at", 8)]), ("proc_exit", [0])])
flood = mod("flood", [("fd_write", [1, ("iov", b"x" * 4096), ("at", 8)], "loop")])
spin = mod("spin", [("spin", ())])
secret_w = mod("secret_w", [("path_open", [3, 0, "secret.txt", O_CREAT, R_WRITE, R_WRITE, 0,
                                           ("at", 0)]),
                            ("fd_write", [FD, ("iov", b"pooled secret\n"), ("at", 8)]),
                            ("proc_exit", [0])])
secret_r = mod("secret_r", [("path_open", [3, 0, "secret.txt", 0, R_READ, R_READ, 0,
                                           ("at", 0)])])


# --- the pool -------------------------------------------------------------------------------
def qemus():
    """pids of this pool's QEMUs: their command lines name its slot directories."""
    out = []
    for p in os.listdir("/proc"):
        if p.isdigit():
            try:
                with open("/proc/%s/cmdline" % p, "rb") as f:
                    if (POOL + "/slot-").encode() in f.read():
                        out.append(int(p))
            except OSError:
                pass
    return out


def status():
    c = wbpool.PoolClient(SOCK)
    try:
        return c.status()
    finally:
        c.close()


def wait_paused(n, timeout=180):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            if status().get("paused", 0) >= n:
                return True
        except OSError:
            pass
        if pool.poll() is not None:
            return False
        time.sleep(0.2)
    return False


if not shutil.which("qemu-system-aarch64"):
    print("  FAIL  no qemu-system-aarch64 on this host: the pool runs one")
    sys.exit(1)
CGROUP = os.environ.get("WASMBOX_POOL_CGROUP") or "none"
if CGROUP == "none" and os.environ.get("WASMBOX_POOL_REQUIRE_CGROUP"):
    print("  FAIL  a delegated cgroup is required here (WASMBOX_POOL_REQUIRE_CGROUP), and "
          "WASMBOX_POOL_CGROUP names none")
    sys.exit(1)
with open(LOG, "ab") as log:
    pool = subprocess.Popen([sys.executable, WASMBOX, "pool", "--dir", POOL, "--size", str(SIZE),
                             "--cgroup", CGROUP, *SLOT], stdout=subprocess.DEVNULL, stderr=log)


def run(m, *flags, pooled=True):
    j = os.path.join(SCRATCH, "r.json")
    if os.path.exists(j):
        os.remove(j)
    cli = WASMBOX_TEST if "--input-disk" in flags else WASMBOX
    p = subprocess.run([sys.executable, cli, "run", "--json", j, *flags,
                        *(["--pool", SOCK] if pooled else []), m],
                       capture_output=True, timeout=900)
    r = {"status": "usage", "stderr": p.stderr[-500:]}
    if os.path.exists(j):
        with open(j) as f:
            r = json.load(f)
    return p, r


def pooled(r):
    return r.get("path") == "pooled"


used = []  # slot ids of the pooled runs


def prun(m, *flags):
    wait_paused(1)  # else the run would go cold, and prove nothing about slots
    p, r = run(m, *SLOT[:4], *flags)  # the slot's memory and output cap: never more
    if pooled(r):
        used.append(r["slot"])
    return p, r


try:
    if not wait_paused(SIZE):
        check("the pool starts and pauses %d slots" % SIZE, False)  # the log follows
        sys.exit(1)

    def slot_qemus():
        """{slot id: pid} of the live slot QEMUs, from their command lines."""
        out = {}
        for q in qemus():
            try:
                with open("/proc/%d/cmdline" % q, "rb") as f:
                    c = f.read().decode("utf-8", "replace")
            except OSError:
                continue
            i = c.find(POOL + "/slot-")
            if i >= 0:
                out[c[i + len(POOL) + 6:].split("/")[0].split("\0")[0]] = q
        return out

    paused_dirs = {n[5:] for n in os.listdir(POOL) if n.startswith("slot-")}
    found = slot_qemus()
    check("control: each slot directory has its QEMU, found by command line", len(found) >= SIZE
          and set(found) <= paused_dirs, (found, paused_dirs))

    # --- control ------------------------------------------------------------------------------
    con = os.path.join(SCRATCH, "console.txt")
    p, r = prun(ran, "--console", con)
    with open(con, "rb") as f:
        console = f.read()
    check("control: a pooled run (path pooled, stdout, exit 3), in the slot it names (its QEMU's "
          "boot tag on the console)", pooled(r) and r["status"] == "exit" and r["code"] == 3
          and p.stdout == RAN and ("wamr[%s]:" % r.get("slot")).encode() in console, r)
    if CGROUP != "none":
        check("control: the run's slot had its cgroup (memory peak reported)",
              r.get("slot_cgroup") is True and (r.get("slot_memory_peak_kib") or 0) > 0, r)

    # --- the header's parameters against the slot's ceilings ----------------------------------
    # A crafted disk is written as is into the slot's input device: it must be that device's
    # size, or the guest refuses it for that before it reads any parameter.
    IN_SIZE = status()["limits"]["in_size"]

    def slot_sized(path):  # build_input(size=) writes into a file of that size
        with open(path, "wb") as f:
            f.truncate(IN_SIZE)
        return path

    def v2(label, **changes):
        params = dict(tag="c0ffee", memory=4 * MiB, out_cap=64 * KiB, tree_cap=64 * KiB, fuel=0)
        params.update(changes)
        d = slot_sized(os.path.join(SCRATCH, label + ".img"))
        wbio.build_input(d, ran, ["ran.wasm"], [], stdin=io.BytesIO(b""), size=IN_SIZE,
                         params=wbio.pack_params(**params))
        return d

    def why(r):
        return r.get("console_tail") or ""

    p, r = prun(ran, "--input-disk", v2("ok"))
    check("control: a crafted v2 disk at all the slot's ceilings runs in it", pooled(r) and
          r["status"] == "exit" and r["code"] == 3 and RAN in p.stdout, r)
    for label, changes, reason in (
            ("memory over the slot's (8 MiB > 4 MiB)", dict(memory=8 * MiB),
             "memory above the kernel's limit"),
            ("output cap over the slot's", dict(out_cap=128 * KiB),
             "output cap above the kernel's limit"),
            ("tree cap over the slot's", dict(tree_cap=128 * KiB),
             "tree cap above the kernel's limit"),
            ("fuel on the product kernel (no metering)", dict(fuel=1000), FUEL_REASON)):
        p, r = prun(ran, "--input-disk", v2(label.split()[0], **changes))
        check("v2 header, %s: refused in the slot for that, the module never runs" % label,
              pooled(r) and r["status"] == "refused" and RAN not in p.stdout and
              reason in why(r) and r.get("input_disk_unchanged") is True, r)

    # A version 1 disk takes the kernel command line's parameters: the slot's own.
    d1 = slot_sized(os.path.join(SCRATCH, "v1.img"))
    wbio.build_input(d1, ran, ["ran.wasm"], [], stdin=io.BytesIO(b""), size=IN_SIZE)
    p, r = prun(ran, "--input-disk", d1)
    check("v1 disk in a slot: runs under the slot's parameters", pooled(r) and
          r["status"] == "exit" and r["code"] == 3 and RAN in p.stdout, r)
    wbio.build_input(d1, big, ["big.wasm"], [], stdin=io.BytesIO(b""), size=IN_SIZE)
    p, r = prun(ran, "--input-disk", d1)
    check("v1 disk in a slot, 8 MiB initial memory: refused under the slot's 4 MiB",
          pooled(r) and r["status"] == "refused" and RAN not in p.stdout and
          MEM_REASON in why(r), r)

    # --- limits on the pooled path ----------------------------------------------------------
    p, r = prun(flood)
    check("pooled: a flood stops at the output cap (output-limit)", pooled(r) and
          r["status"] == "output-limit", r)
    p, r = prun(ran, "--cpu-ms", "500")
    check("control: a short run under the same --cpu-ms exits (the slot's CPU before it ran "
          "isn't counted)", pooled(r) and r["status"] == "exit" and r["code"] == 3, r)
    p, r = prun(spin, "--cpu-ms", "500", "--timeout", "60")
    check("pooled: a spin stops at --cpu-ms (cpu-limit), well before --timeout", pooled(r) and
          r["status"] == "cpu-limit" and r["seconds"] < 30, r)
    p, r = prun(spin, "--timeout", "3")
    check("pooled: a spin stops at --timeout (timeout)", pooled(r) and
          r["status"] == "timeout" and r["seconds"] < 20, r)

    # More than a slot offers: never pooled with less, cold with what the run asked for.
    p, r = run(big, "--memory", "8M", "--max-output", str(64 * KiB))
    check("a run needing more memory than a slot goes cold, with its own limit", r.get("path")
          == "cold" and r.get("pool_fallback") == "needs more than a slot: memory" and
          r["status"] == "exit" and RAN in p.stdout, r)

    # --- nothing of one run reaches the next ------------------------------------------------
    A, B = os.path.join(SCRATCH, "a"), os.path.join(SCRATCH, "b")
    os.makedirs(A)
    os.makedirs(B)
    p, r = prun(secret_w, "--dir", A + ":/data:rw", "--dir-out-max", "64K")
    wrote = b""
    if os.path.exists(os.path.join(A, "secret.txt")):
        with open(os.path.join(A, "secret.txt"), "rb") as f:
            wrote = f.read()
    check("control: a pooled run writes through a read-write grant, copied out", pooled(r) and
          r["status"] == "exit" and r["code"] == 0 and wrote == b"pooled secret\n", (r, wrote))
    p, r = prun(secret_r, "--dir", B + ":/data")
    check("the next pooled run, another grant at the same guest path: no trace of that file",
          pooled(r) and r["status"] == "exit" and r["code"] == ENOENT, r)

    outs = []
    for _ in range(3):
        p, r = prun(rnd)
        outs.append(p.stdout if pooled(r) and r["status"] == "exit" else None)
    check("random_get: 32 bytes in each of 3 pooled runs, all different", all(
        o is not None and len(o) == 32 for o in outs) and len(set(outs)) == 3,
        [o.hex() if o else o for o in outs])

    # --- each slot runs once ----------------------------------------------------------------
    time.sleep(1)
    live = set()
    for q in qemus():
        try:
            with open("/proc/%d/cmdline" % q, "rb") as f:
                live.add(f.read())
        except OSError:
            pass
    reused = [s for s in used if any(("slot-" + s).encode() in c for c in live)]
    left = [s for s in used if os.path.exists(os.path.join(POOL, "slot-" + s))]
    check("each pooled run had its own slot (%d runs, %d slots)" % (len(used), len(set(used))),
          len(used) >= 16 and len(set(used)) == len(used), used)
    check("a used slot's QEMU and directory are gone; the pool keeps its paused slots",
          not reused and not left and wait_paused(SIZE), (reused, left))

    # --- a client that drops its slot leaves no QEMU --------------------------------------------
    # The descriptors a take gives are its own slot's disks, and two takes get two slots.
    a, b = wbpool.PoolClient(SOCK), wbpool.PoolClient(SOCK)
    try:
        wait_paused(SIZE)
        small = {"memory": 4 * MiB, "out_cap": 0, "tree_cap": 0, "in_size": MiB,
                 "out_size": 64 * KiB}
        ga, why_a = a.take(small)
        gb, why_b = b.take(small)
        mine = []
        for g in (ga, gb):
            if g:
                sid = g[0]["slot"]
                st_in = os.fstat(g[1])
                own = os.stat(os.path.join(POOL, "slot-" + sid, "in.img"))
                mine.append((sid, (st_in.st_dev, st_in.st_ino) == (own.st_dev, own.st_ino)))
                os.close(g[1])
                os.close(g[2])
        check("two takes: two slots, each given its own slot's input disk", len(mine) == 2 and
              mine[0][0] != mine[1][0] and all(ok for _, ok in mine), (why_a, why_b, mine))
    finally:
        a.close()
        b.close()
    # Wait for what the check asserts, QEMU and directory alike: a killed QEMU leaves /proc's
    # command lines when it exits, and its directory goes when the pool reaps it, a tick later.
    end = time.monotonic() + 30
    while time.monotonic() < end and any(
            sid in slot_qemus() or os.path.exists(os.path.join(POOL, "slot-" + sid))
            for sid, _ in mine):
        time.sleep(0.05)
    check("taken slots whose clients disconnect: their QEMUs are gone, never handed out again",
          mine and not any(sid in slot_qemus() or os.path.exists(os.path.join(POOL, "slot-" + sid))
                           for sid, _ in mine), (mine, slot_qemus()))

    wait_paused(SIZE)
    j = os.path.join(SCRATCH, "killed.json")
    c = subprocess.Popen([sys.executable, WASMBOX, "run", "--json", j, *SLOT[:4], "--pool", SOCK,
                          "--timeout", "120", spin], stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL)
    end = time.monotonic() + 60
    while time.monotonic() < end and status().get("running", 0) < 1:
        time.sleep(0.2)
    was_running = status().get("running", 0) >= 1
    c.kill()
    c.wait()
    end = time.monotonic() + 30
    while time.monotonic() < end and (status().get("running", 0) or
                                      len(slot_qemus()) > status().get("paused", 0) +
                                      status().get("spawned", 0)):
        time.sleep(0.2)
    st = status()
    check("a client killed mid-run: its spinning guest's QEMU is stopped, none left running",
          was_running and st.get("running", 0) == 0 and
          len(slot_qemus()) <= st.get("paused", 0) + st.get("spawned", 0), st)

    # --- the client trusts only its own user's pool -----------------------------------------
    d = os.path.join(SCRATCH, "own")
    os.mkdir(d, 0o700)
    s0 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s0.bind(os.path.join(d, "pool.sock"))
    s0.listen(1)
    try:
        wbpool.PoolClient(os.path.join(d, "pool.sock")).close()
        accepted = True
    except OSError:
        accepted = False
    s0.close()
    check("control: the client accepts a socket of this user's in a 0700 directory", accepted)
    for mode in (0o777, 0o770):
        d = os.path.join(SCRATCH, "open-%o" % mode)
        os.mkdir(d)
        os.chmod(d, mode)
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.bind(os.path.join(d, "pool.sock"))
        s.listen(1)
        try:
            wbpool.PoolClient(os.path.join(d, "pool.sock")).close()
            refused = False
        except OSError as e:
            refused = "only it can write" in str(e)
        s.close()
        check("the client refuses a pool socket in a directory others can write (%o)" % mode,
              refused)
finally:
    pool.send_signal(signal.SIGTERM)
    try:
        pool.wait(60)
    except subprocess.TimeoutExpired:
        pool.kill()
        pool.wait()
    if failures:
        with open(LOG, "rb") as f:
            sys.stdout.write("  pool log (tail):\n" + f.read()[-3000:].decode("utf-8", "replace"))
    shutil.rmtree(SCRATCH, ignore_errors=True)

print("test_slots: %d/%d passed" % (count - len(failures), count))
sys.exit(1 if failures else 0)
