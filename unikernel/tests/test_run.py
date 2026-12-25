#!/usr/bin/env python3
"""End-to-end tests for `wasmbox run` (#38): each test boots a fresh guest from run disks.

Usage: unikernel/tests/test_run.py MODULE_DIR [TESTS_CPIO]
MODULE_DIR holds the test modules (run-tests.sh builds them); if it doesn't, they are extracted
from TESTS_CPIO (the CI artifact on the Pi carries only the cpio).
Accel as for wasmbox (kvm when /dev/kvm is usable, else tcg). Standard library only.
"""
import importlib.machinery
import importlib.util
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
WASMBOX = os.path.join(os.path.dirname(HERE), "host", "wasmbox")
MODS = sys.argv[1] if len(sys.argv) > 1 else ""
if not os.path.isfile(os.path.join(MODS, "io_args.wasm")) and len(sys.argv) > 2:
    sys.path.insert(0, os.path.join(os.path.dirname(HERE), "host"))
    sys.dont_write_bytecode = True
    import wbio  # noqa: E402
    MODS = tempfile.mkdtemp(prefix="wasmbox-mods.")
    for name, data in wbio.read_cpio(sys.argv[2]).items():
        with open(os.path.join(MODS, os.path.basename(name)), "wb") as f:
            f.write(data)
failures = []
count = 0


def run(module, *args, stdin=b"", flags=()):
    with tempfile.TemporaryDirectory() as d:
        j = os.path.join(d, "r.json")
        p = subprocess.run([sys.executable, WASMBOX, "run", "--json", j, *flags,
                            os.path.join(MODS, module), *args],
                           input=stdin, capture_output=True, timeout=900)
        with open(j) as f:
            res = json.load(f)
    return p, res


def check(name, cond, detail=""):
    global count
    count += 1
    if cond:
        print("  ok    %s" % name)
    else:
        print("  FAIL  %s %s" % (name, detail))
        failures.append(name)


SCRATCH = tempfile.mkdtemp(prefix="wasmbox-test.")


def stdin_flag(data):
    path = os.path.join(SCRATCH, "stdin-%d" % count)
    with open(path, "wb") as f:
        f.write(data)
    return ["--stdin", path]


def letters(start, n):
    return bytes(ord("a") + (start + i) % 26 for i in range(n))


p, r = run("io_args.wasm", "a b", "", "é", flags=["--env", "A=1", "--env", "EMPTY="])
check("argv and env round trip", p.stdout == "argc=4\nargv[0]=io_args.wasm\nargv[1]=a b\n"
      "argv[2]=\nargv[3]=é\nenv=A=1\nenv=EMPTY=\n".encode() and r["status"] == "exit"
      and p.returncode == 0, (p.stdout, r))

# Which monitor (ADR 0013): the suite runs as WASMBOX_MONITOR says, like wasmbox itself. Under
# auto or firecracker, on a host where Firecracker can run, a plain run must be its: else
# the whole suite would pass on QEMU while claiming the other.
MONITOR = os.environ.get("WASMBOX_MONITOR") or "auto"  # wasmbox's default (ADR 0013)
print("monitor asked: %s; this run's: %s%s" % (
    MONITOR, r.get("monitor"), " (%s)" % r["monitor_fallback"] if r.get("monitor_fallback") else ""))
check("the result names its monitor", r.get("monitor") in ("qemu", "firecracker"), r)
if MONITOR == "qemu":
    check("qemu asked: QEMU ran, no fallback noted",
          r["monitor"] == "qemu" and "monitor_fallback" not in r, r)
else:
    check("%s asked: Firecracker ran, or the result says why not" % MONITOR,
          r["monitor"] == "firecracker" or (MONITOR == "auto" and r.get("monitor_fallback")), r)
    if os.environ.get("WASMBOX_EXPECT_MONITOR"):  # the Pi's job: no silent fallback there
        check("this host must run it under %s" % os.environ["WASMBOX_EXPECT_MONITOR"],
              r["monitor"] == os.environ["WASMBOX_EXPECT_MONITOR"], r)

p, r = run("io_args.wasm")
check("no env by default", b"env=" not in p.stdout and b"argc=1" in p.stdout, p.stdout)

for label, data in (("empty", b""), ("1 byte", b"x"), ("1 MiB binary", bytes(range(256)) * 4096)):
    p, r = run("io_echo.wasm", flags=stdin_flag(data) + ["--max-output", str(2 << 20)])
    check("stdin echo, %s" % label, p.stdout == data and
          p.stderr == b"echo: %d bytes\n" % len(data) and p.returncode == 0,
          (len(p.stdout), p.stderr[-200:], r))

p, r = run("io_echo.wasm")
check("stdin empty by default", p.stdout == b"" and p.stderr == b"echo: 0 bytes\n", p.stderr)

p, r = run("io_binary.wasm")
check("binary output unmangled", p.stdout == bytes(range(256)) * 4 and
      p.stderr == b"\xff\x00", (p.stdout[:16], p.stderr))

p, r = run("io_interleave.wasm")
check("stdout and stderr separate, exit 7", p.stdout == b"out1\nout2\n" and
      p.stderr == b"err1\nerr2\n" and p.returncode == 7 and r["code"] == 7, (p.stdout, p.stderr, r))

p, r = run("exit3.wasm")
check("exit 3", p.returncode == 3 and r["status"] == "exit" and r["code"] == 3, r)

p, r = run("exit256.wasm")
check("exit 256: json 256, status 255", p.returncode == 255 and r["code"] == 256, r)

p, r = run("oob.wasm")
check("trap: 125, status trap", p.returncode == 125 and r["status"] == "trap", r)

with tempfile.NamedTemporaryFile(suffix=".wasm", delete=False) as bad:
    bad.write(b"\0asm\1\0\0\0\xff\xff garbage")
p = subprocess.run([sys.executable, WASMBOX, "run", "--json", "-", bad.name], capture_output=True)
check("refused: 126, status refused", p.returncode == 126 and b'"refused"' in p.stderr, p.stderr[-300:])

p, r = run("loop.wasm", flags=["--timeout", "8"])
check("timeout: 124, status timeout", p.returncode == 124 and r["status"] == "timeout", r)

p, r = run("io_flood.wasm", "100000", flags=["--max-output", "1000"])
# #41: a write past the cap keeps what fits (cap - 8 header bytes here) and stops the module.
check("output cap: a stdout flood keeps cap - 8 bytes and stops (output-limit, 124)",
      p.stdout == b"A" * 992 and r["truncated"] and r["status"] == "output-limit" and
      p.returncode == 124, (len(p.stdout), r))

p, r = run("io_flood.wasm", "3000", "both", flags=["--max-output", "4096"])
# 3000 + 8, then the stderr flood gets 4096 - 3008 - 8 = 1080 bytes.
check("output cap: shared by stdout and stderr, exactly to the byte",
      p.stdout == b"A" * 3000 and r["stderr_bytes"] == 1080 and
      p.stderr.startswith(b"B" * 1080 + b"wasmbox: output-limit") and
      r["status"] == "output-limit", (len(p.stdout), len(p.stderr), r))
p, r = run("io_writes.wasm", "2:5000", flags=["--max-output", "1000"])
check("output cap: a stderr flood alone stops too", r["status"] == "output-limit" and
      r["stderr_bytes"] == 992 and p.stdout == b"", r)

# Small writes across sector boundaries, both streams: every byte in order.
sizes = [1, 7, 504, 505, 1, 511, 512, 513, 3, 1500, 2, 2000]
args = ["%d:%d" % (1 + i % 2, n) for i, n in enumerate(sizes)]
p, r = run("io_writes.wasm", *args)
want, k = {1: b"", 2: b""}, 0
for i, n in enumerate(sizes):
    want[1 + i % 2] += letters(k, n)
    k += n
check("small writes across sectors, both streams", p.stdout == want[1] and p.stderr == want[2]
      and r["status"] == "exit" and not r["truncated"], (len(p.stdout), len(p.stderr), r))

# Cap 1008: after a 995-byte write (a 1003-byte record) 5 bytes remain, too few for any
# record: the next write is dropped whole, and the module stops.
p, r = run("io_writes.wasm", "1:995", "1:3", flags=["--max-output", "1008"])
check("under 9 bytes left: next write dropped, output-limit", p.stdout == letters(0, 995) and
      r["truncated"] and r["status"] == "output-limit", (len(p.stdout), r))

p, r = run("io_spin.wasm", flags=["--timeout", "8"])
check("timeout keeps the output written before it", p.returncode == 124 and
      p.stdout == b"started\n" and r["stderr_bytes"] == 9 and
      p.stderr.startswith(b"spinning\nwasmbox: timeout"), (p.stdout, p.stderr, r))


# ADR 0011: the machine has no PCIe window above 4 GiB, unless the guest's RAM needs the room.
# The argv wasmbox builds (host QEMU assumed, so nothing runs), then real boots at the edge.
loader = importlib.machinery.SourceFileLoader("wasmbox_cli", WASMBOX)
spec = importlib.util.spec_from_loader("wasmbox_cli", loader)
cli = importlib.util.module_from_spec(spec)
loader.exec_module(cli)
cli.shutil.which = lambda prog: "/usr/bin/" + prog
for accel in ("kvm", "tcg"):
    got = {}
    for ram in (256, 3072, 3073):
        argv, _ = cli.qemu_command(accel, "/k", "/r", "/d", 60, "t", ram, 1 << 26)
        got[ram] = argv[argv.index("-machine") + 1].split(",")
    check("%s: the machine is virt with highmem=off up to 3 GiB of guest RAM, and without "
          "it above (the RAM wouldn't fit)" % accel,
          all(m[0] == "virt" for m in got.values()) and "highmem=off" in got[256] and
          "highmem=off" in got[3072] and "highmem=off" not in got[3073], got)
try:
    with open("/proc/meminfo") as f:
        host_ram = int(f.read().split("MemTotal:")[1].split()[0]) // 1024
except OSError:  # macOS
    host_ram = 0
for ram in ("3072", "3073"):
    if host_ram < 4096:
        print("  skip  a guest with %s MiB of RAM boots: host RAM unknown or too small" % ram)
        continue
    p, r = run("hello.wasm", flags=["--guest-ram", ram])
    check("a guest with %s MiB of RAM boots and runs" % ram,
          r["status"] == "exit" and p.stdout == b"hello from wasm\n", (p.stdout, r))

p, r = run("io_reactor.wasm")
check("no _start: refused", p.returncode == 126 and r["status"] == "refused", r)

work = os.environ.get("WASMBOX_WORK") or os.path.join(
    os.environ.get("XDG_CACHE_HOME") or os.path.expanduser("~/.cache"), "wasmbox", "unikernel")
wx = os.path.join(work, "out", "wxprobe", "wasmbox_qemu-arm64")
if os.path.isfile(wx):
    # The W^X probe kernel ignores the disks: the guest boots and stops with no status record.
    p, r = run("exit3.wasm", flags=["--kernel", wx])
    check("no status record: crash, 125", p.returncode == 125 and r["status"] == "crash", r)
else:
    print("  skip  crash test: no wxprobe kernel at %s" % wx)

p = subprocess.run([sys.executable, WASMBOX, "run", "--json", "-",
                    os.path.join(SCRATCH, "missing.wasm")], capture_output=True)
check("missing module: host-error, 126", p.returncode == 126 and b'"host-error"' in p.stderr,
      p.stderr[-300:])

p, r = run("io_flood.wasm", "1000", flags=["--max-output", "1008"])
check("output exactly at the cap (1000 + 8 = 1008): exit 0, not truncated",
      p.stdout == b"A" * 1000 and not r["truncated"] and r["status"] == "exit", (len(p.stdout), r))
p, r = run("io_flood.wasm", "999", flags=["--max-output", "1008"])
check("output just under the cap: exit 0, not truncated", len(p.stdout) == 999 and
      not r["truncated"] and r["status"] == "exit", (len(p.stdout), r))
p, r = run("io_flood.wasm", "1001", flags=["--max-output", "1008"])
check("output one byte over the cap: output-limit, the 1000 that fit returned",
      p.stdout == b"A" * 1000 and r["truncated"] and r["status"] == "output-limit", r)

# #41: the wall clock covers sleeping, not just computing.
p, r = run("io_sleep.wasm", "30", flags=["--timeout", "5"])
check("timeout: a module sleeping past the deadline (timeout, 124), output kept",
      r["status"] == "timeout" and p.returncode == 124 and p.stdout == b"io_sleep: 30 s\n" and
      r["seconds"] < 15, (p.stdout, r))
p, r = run("io_sleep.wasm", "1", flags=["--timeout", "60"])
check("timeout: a short sleep within the deadline exits", r["status"] == "exit" and
      b"slept" in p.stdout, (p.stdout, r))

# #41: host memory follows the cap, not what the module tries to write. Control first: the
# measure must see output it holds (a 32 MiB cap, filled), else the comparison proves nothing.
MiB = 1 << 20  # io_flood writes 4 KiB at a time: 8 bytes of header each
# The comparison's control fills the cap too (255 writes, the last that fit): wasmbox then
# holds as much output in both runs, and the difference is the flood's alone. (It used to
# hold a quarter of the cap. wasmbox holds output twice at its peak, the mapped disk and the
# copy, so 1.5 MiB of the 2 MiB bound was the control's own: the Pi measured 2056 KiB once.)
# What a full cap costs over a quarter of one is bounded apart, below.
FILL = 255 * 4096
p, quarter = run("io_flood.wasm", str(MiB // 4), flags=["--max-output", str(MiB)])
p, small = run("io_flood.wasm", str(FILL), flags=["--max-output", str(MiB)])
p, big = run("io_flood.wasm", str(256 * MiB), flags=["--max-output", str(MiB)])
p, held = run("io_flood.wasm", str(24 * MiB), flags=["--max-output", str(32 * MiB)])
rss = [x.get("host_peak_rss_kib", 0) for x in (small, big, held)]
check("output: control: wasmbox's peak RSS grows with output it holds (24 MiB)",
      held["status"] == "exit" and held["stdout_bytes"] == 24 * MiB and
      rss[2] - rss[0] > 16 * 1024, (rss, held["status"]))
check("output: a 256 MiB flood at a 1 MiB cap costs wasmbox no more than the cap",
      small["status"] == "exit" and small["stdout_bytes"] == FILL and
      big["status"] == "output-limit" and
      MiB - 4096 < big["stdout_bytes"] < MiB and abs(rss[1] - rss[0]) < 2048,
      (rss, big["status"], big["stdout_bytes"]))
check("output: a filled 1 MiB cap costs wasmbox under 4 MiB more than a quarter of it",
      quarter["status"] == "exit" and
      small.get("host_peak_rss_kib", 1 << 30) - quarter.get("host_peak_rss_kib", 0) < 4096,
      (quarter.get("host_peak_rss_kib"), rss))
if "qemu_peak_rss_kib" in big:  # host QEMU (Linux) only
    q = [small["qemu_peak_rss_kib"], big["qemu_peak_rss_kib"]]
    check("output: QEMU's peak RSS is the same for both", abs(q[1] - q[0]) < 8192, q)

# --- #39: per-run memory limit ---------------------------------------------------------
MiB = 1 << 20


def leb(n):
    out = bytearray()
    while True:
        b, n = n & 0x7F, n >> 7
        out.append(b | (0x80 if n else 0))
        if not n:
            return bytes(out)


def wasm(path, table=None, memory=True, code=b"", pages=1):
    """A minimal module: _start runs `code`; optional funcref table (min entries), one page of
    exported memory unless memory=False."""
    def sec(i, body):
        return bytes([i]) + leb(len(body)) + body

    def vec(items):
        return leb(len(items)) + b"".join(items)

    def name(t):
        return leb(len(t)) + t.encode()

    exports = [name("_start") + b"\0\0"]
    secs = sec(1, vec([b"\x60\0\0"])) + sec(3, vec([b"\0"]))
    if table is not None:
        secs += sec(4, vec([b"\x70\0" + leb(table)]))
    if memory:
        secs += sec(5, vec([b"\0" + leb(pages)]))
        exports.append(name("memory") + b"\2\0")
    body = b"\0" + code + b"\x0b"
    secs += sec(7, vec(exports)) + sec(10, vec([leb(len(body)) + body]))
    with open(path, "wb") as f:
        f.write(b"\0asm\1\0\0\0" + secs)
    return path

for lim in (1, 16, 64, 256):
    p, r = run("mem_limit.wasm", str(lim * MiB), flags=["--memory", "%dM" % lim])
    check("memory %d MiB: grows to exactly the limit, not one page more; host allocations "
          "past RAM fail cleanly" % lim,
          r["status"] == "exit" and r["code"] == 0 and b"mem_limit: survived" in p.stdout,
          (p.stdout[-300:], r))

p, r = run("mem_limit.wasm", str(16 * MiB), flags=["--memory", "16M"])
rss16 = r.get("qemu_peak_rss_kib")
p, r = run("mem_limit.wasm", str(256 * MiB), flags=["--memory", "256M"])
rss256 = r.get("qemu_peak_rss_kib")
if rss16 and rss256:
    # A grow reallocates: at 256 MiB the guest touches about 2 x 240 MiB more than at 16 MiB.
    print("  info  QEMU peak RSS (%s): limit 16 MiB %d KiB, limit 256 MiB %d KiB" %
          (r["accel"], rss16, rss256))
    check("memory: QEMU peak RSS grows with the limit", rss256 - rss16 >= 240 * 1024,
          (rss16, rss256))
else:
    print("  skip  QEMU peak RSS: QEMU runs in a container here")

p, r = run("mem_limit.wasm", str(64 * MiB))
check("memory: 64 MiB by default", r["code"] == 0 and r["memory"] == 64 * MiB, (p.stdout[-200:], r))

p, r = run("mem_limit.wasm", str(1 * MiB), flags=["--memory", "1088K"])
check("memory: limit just over 1 MiB (17 pages)", r["code"] == 1 and b"expected 1048576" in
      p.stdout and b"17 pages" in p.stdout, (p.stdout[-200:], r))

p, r = run("mem_init8m.wasm", "0", flags=["--memory", "4M"])
check("memory: initial memory over the limit: refused by the guest's check", r["status"] ==
      "refused" and p.returncode == 126 and "8192 KiB initial, 8192 KiB maximum, limit 4096 KiB" in
      r.get("console_tail", ""), r)
p, r = run("mem_init8m.wasm", str(8 * MiB), flags=["--memory", "8M"])
check("memory: initial memory at the limit: runs", r["code"] == 0 and
      b"survived" in p.stdout, (p.stdout[-200:], r))
p, r = run("mem_max2m.wasm", "0", flags=["--memory", "64M"])
check("memory: the module's own smaller maximum still applies", r["code"] == 0 and
      b"mem_limit: 32 pages" in p.stdout, (p.stdout[-200:], r))

for lim in (16, 64, 256):
    p, r = run("heapoom.wasm", flags=["--memory", "%dM" % lim])
    check("memory %d MiB: heapoom (#28) ends with an exit, no crash" % lim,
          r["status"] == "exit", (p.stdout[-300:], r))
p, r = run("grow.wasm", flags=["--memory", "64M"])
check("memory 64 MiB: unbounded grow (16 MiB steps) refused, clean exit", r["code"] == 0 and
      b"refused after 768 more pages" in p.stdout, (p.stdout[-200:], r))

# Too little guest RAM for the limit (the formula is not used): grow is refused early, and the
# module sees it. Never a crash.
p, r = run("mem_limit.wasm", str(64 * MiB), flags=["--memory", "64M", "--guest-ram", "100"])
check("memory: guest RAM short of the limit: clean refusal, no crash", r["status"] == "exit"
      and r["code"] == 1, (p.stdout[-200:], r))

# No memory.grow in the module: WAMR folds its initial pages into one big page. The limit
# still holds, in bytes.
p, r = run(wasm(os.path.join(SCRATCH, "bigpage.wasm"), pages=128), flags=["--memory", "4M"])
check("memory: no memory.grow, 8 MiB initial (one 8 MiB WAMR page) over a 4 MiB limit: "
      "refused", r["status"] == "refused" and "8192 KiB initial" in r.get("console_tail", ""), r)
p, r = run(wasm(os.path.join(SCRATCH, "bigpage_ok.wasm"), pages=64), flags=["--memory", "4M"])
check("memory: no memory.grow, 4 MiB initial at a 4 MiB limit: runs", r["status"] == "exit", r)

# Module-controlled allocations outside linear memory: bounded by guest RAM, failing cleanly.
p, r = run(wasm(os.path.join(SCRATCH, "table.wasm"), table=1 << 25), flags=["--memory", "1M"])
check("memory: a 2^25-entry table (256 MiB) in a small guest: clean refusal, no crash",
      r["status"] in ("refused", "exit"), r)
p, r = run(wasm(os.path.join(SCRATCH, "table_ok.wasm"), table=4096), flags=["--memory", "1M"])
check("memory: a modest table runs", r["status"] == "exit" and r["code"] == 0, r)
p, r = run(wasm(os.path.join(SCRATCH, "nomem.wasm"), memory=False), flags=["--memory", "1M"])
check("memory: a module without memory: no crash", r["status"] in ("refused", "exit"), r)
dense = b"\x41\0" + b"\x41\1\x6a" * ((4 * MiB) // 3) + b"\x1a"
p, r = run(wasm(os.path.join(SCRATCH, "dense.wasm"), code=dense), flags=["--memory", "64K"])
check("memory: 4 MiB of dense code runs in the RAM sized for it", r["status"] == "exit" and
      r["code"] == 0, r)
p, r = run(wasm(os.path.join(SCRATCH, "dense2.wasm"), code=dense),
           flags=["--memory", "64K", "--guest-ram", "40"])
check("memory: dense code in too little RAM: refused, no crash", r["status"] == "refused", r)

try:
    with open("/proc/meminfo") as f:
        host_mib = int(f.readline().split()[1]) >> 10
except OSError:  # macOS
    host_mib = 1 << 30
if host_mib < 8 * 1024:
    p, r = run("exit3.wasm", flags=["--memory", "4G"])
    check("memory: guest RAM over this machine's RAM: host-error before boot",
          r["status"] == "host-error" and p.returncode == 126 and "more than this machine" in
          r["error"], r)
else:
    print("  skip  host RAM check: this machine has %d MiB" % host_mib)

p = subprocess.run([sys.executable, WASMBOX, "run", "--memory", "100K",
                    os.path.join(MODS, "exit3.wasm")], capture_output=True)
check("memory: not a multiple of 64 KiB: usage error", p.returncode == 2 and
      b"--memory" in p.stderr, p.stderr[-200:])

# --- #40: CPU limits -------------------------------------------------------------------
p, r = run("loop.wasm", flags=["--fuel", "1000000"])
check("fuel: an infinite loop runs out of fuel (status fuel, 124)", r["status"] == "fuel" and
      p.returncode == 124, r)


def fuel_ok(f):
    p, r = run("cpu_work.wasm", "3", flags=["--fuel", str(f)])
    if r["status"] == "exit" and b"checksum" in p.stdout:
        return True
    if r["status"] == "fuel":
        return False
    raise AssertionError(r)


lo, hi = 1, 1 << 21  # fuel lo runs out, hi is enough (about 1.33 M needed)
if fuel_ok(hi):
    while hi - lo > 1:
        mid = (lo + hi) // 2
        if fuel_ok(mid):
            hi = mid
        else:
            lo = mid
    print("  info  cpu_work.wasm 3 needs exactly %d fuel" % hi)
    check("fuel: a loop that ends just under the limit exits; one less runs out (and again: "
          "deterministic)", fuel_ok(hi) and not fuel_ok(hi - 1) and fuel_ok(hi), hi)
else:
    check("fuel: cpu_work.wasm 3 within 2^21 fuel", False)

p, r = run("loop.wasm", flags=["--cpu-ms", "1000"])
check("cpu-ms: an infinite loop hits the CPU limit (status cpu-limit, 124)",
      r["status"] == "cpu-limit" and p.returncode == 124, r)
p, r = run("cpu_random.wasm", flags=["--fuel", str((1 << 31) - 1), "--cpu-ms", "2000"])
check("cpu-ms: a random_get loop barely uses fuel; the CPU limit stops it", r["status"] ==
      "cpu-limit" and p.stdout == b"cpu_random: start\n", (p.stdout, r))
p, r = run("cpu_work.wasm", "3", flags=["--cpu-ms", "30000", "--fuel", str(1 << 30)])
check("cpu-ms and fuel above what the work needs: exit 0", r["status"] == "exit" and
      r["code"] == 0, r)
p, r = run("loop.wasm", flags=["--fuel", "1000"])
# (under Firecracker the fuel kernel's code is fcfuel, where the build made it: #240)
check("fuel: runs on the fuel kernel by default", r.get("kernel") == (
    "fcfuel" if r.get("monitor") == "firecracker" else "fuel") and r["status"] == "fuel", r)
# The product kernel, found as wasmbox finds it (run-tests.sh requires it: no skip).
WORK = os.environ.get("WASMBOX_WORK") or os.path.join(
    os.environ.get("XDG_CACHE_HOME") or os.path.join(os.path.expanduser("~"), ".cache"),
    "wasmbox", "unikernel")
product = os.path.join(WORK, "out", "product", "wasmbox_qemu-arm64")
p, r = run("loop.wasm", flags=["--fuel", "1000", "--kernel", product])
check("fuel: the product kernel (no metering) refuses --fuel", r["status"] == "refused" and
      "has no metering" in r.get("console_tail", ""), r)
p, r = run("exit3.wasm")
# (under Firecracker the product's code is the fc kernel: the same build without metering)
check("no --fuel: the product kernel", r.get("kernel") == (
    "fc" if r.get("monitor") == "firecracker" else "product") and r["code"] == 3, r)
for bad in (["--fuel", "0"], ["--fuel", str(1 << 31)], ["--cpu-ms", "0"]):
    p = subprocess.run([sys.executable, WASMBOX, "run", *bad, os.path.join(MODS, "exit3.wasm")],
                       capture_output=True)
    check("bad %s: usage error" % " ".join(bad), p.returncode == 2, p.stderr[-200:])

# --- #42: directory grants (ADR 0007), read-only ---------------------------------------------
G = tempfile.mkdtemp(prefix="wasmbox-grant.")
os.makedirs(os.path.join(G, "a", "sub"))
os.makedirs(os.path.join(G, "b"))
with open(os.path.join(G, "a", "f.txt"), "w") as f:
    f.write("granted\n")
with open(os.path.join(G, "a", "sub", "g.txt"), "w") as f:
    f.write("deep\n")
with open(os.path.join(G, "b", "other"), "w") as f:
    f.write("second\n")
A, B = os.path.join(G, "a"), os.path.join(G, "b")
p, r = run("fs_probe.wasm", "ls", "/data", "cat", "/data/f.txt", "cat", "/data/sub/g.txt",
           "cat", "/other/other", flags=["--dir", A + ":/data", "--dir", B + ":/other"])
check("grant: two read-only grants list and read, in place", r["status"] == "exit" and
      p.stdout == (b"  f.txt\n  sub\nls /data: ok\ngranted\ncat /data/f.txt: ok\n"
                   b"deep\ncat /data/sub/g.txt: ok\nsecond\ncat /other/other: ok\n") and
      r["tree_bytes"] > 0, (p.stdout, r))
p, r = run("fs_probe.wasm", "write", "/data/new", "x", "write", "/data/f.txt", "x", "mkdir",
           "/data/d", "rm", "/data/f.txt", "cat", "/data/f.txt", flags=["--dir", A + ":/data"])
check("grant: writes to a read-only grant fail (EROFS), the file is intact",
      p.stdout == (b"write /data/new: Read-only file system\nwrite /data/f.txt: Read-only file "
                   b"system\nmkdir /data/d: Read-only file system\nrm /data/f.txt: Read-only "
                   b"file system\ngranted\ncat /data/f.txt: ok\n"), p.stdout)
with open(os.path.join(A, "f.txt")) as f:
    check("grant: the host file is unchanged", f.read() == "granted\n")
p, r = run("fs_probe.wasm", "ls", "/", "cat", "/data/f.txt")
check("no grant: no files at all", r["status"] == "exit" and b"ls /: ok" not in p.stdout and
      b"cat /data/f.txt: ok" not in p.stdout, p.stdout)
p, r = run("fs_probe.wasm", "cat", "/data/../other/other", "cat", "/data/../../dev/null",
           flags=["--dir", A + ":/data", "--dir", B + ":/other"])
check("grant: .. out of a grant is refused", r["status"] == "exit" and b": ok" not in p.stdout,
      p.stdout)
# vfscore joined "sub" + ".env" as "sub.env" (patches/unikraft-vfscore-path-conv.patch).
D = os.path.join(G, "dot")
os.makedirs(os.path.join(D, "sub"))
for n, t in (("sub/.env", "right\n"), ("sub.env", "decoy\n"), ("sub/..x", "dots\n")):
    with open(os.path.join(D, n), "w") as f:
        f.write(t)
p, r = run("fs_probe.wasm", "cat", "/d/sub/.env", "cat", "/d/sub/..x", flags=["--dir", D + ":/d"])
check("grant: a dotfile in a subdirectory is that file, not its sibling",
      p.stdout == b"right\ncat /d/sub/.env: ok\ndots\ncat /d/sub/..x: ok\n", p.stdout)
# A large grant: 24 MiB of data, the guest RAM sized for it (wasmbox grants_ram).
big = os.path.join(G, "big")
os.makedirs(big)
data = bytes(range(256)) * (24 * 4096)
with open(os.path.join(big, "blob"), "wb") as f:
    f.write(data)
want = 0
for b in data:
    want = (want * 31 + b) & ((1 << 64) - 1)
p, r = run("fs_probe.wasm", "sum", "/big/blob", flags=["--dir", big + ":/big"])
check("grant: a 24 MiB file arrives whole (size and checksum)", r["status"] == "exit" and
      p.stdout.startswith(b"/big/blob: %d bytes, sum %d\n" % (len(data), want)), (p.stdout, r))
p = subprocess.run([sys.executable, WASMBOX, "run", "--dir", big + ":/big", "--dir-max", "16M",
                    os.path.join(MODS, "fs_probe.wasm")], capture_output=True)
check("grant: over --dir-max is a usage error", p.returncode == 2 and b"--dir-max" in p.stderr,
      p.stderr[-200:])

# --- #62: read-write grants, copied back after the module exits (ADR 0007 section 3) -----------
def snapshot(d):
    """{relative path: bytes, or "dir"} for everything under d."""
    out = {}
    for dirpath, dirnames, filenames in os.walk(d):
        for n in dirnames:
            out[os.path.relpath(os.path.join(dirpath, n), d)] = "dir"
        for n in filenames:
            with open(os.path.join(dirpath, n), "rb") as f:
                out[os.path.relpath(os.path.join(dirpath, n), d)] = f.read()
    return out


def rw_tree(name):
    d = os.path.join(G, name)
    os.makedirs(os.path.join(d, "sub", "empty"))
    for n, t in (("keep.txt", b"keep\n"), ("edit.txt", b"before\n"), ("sub/del.txt", b"x"),
                 ("sub/move.txt", b"moving\n")):
        with open(os.path.join(d, n), "wb") as f:
            f.write(t)
    return d


W = rw_tree("rw")
p, r = run("fs_probe.wasm", "write", "/w/new.txt", "new", "write", "/w/edit.txt", "after",
           "mkdir", "/w/d", "write", "/w/d/.hidden", "dot", "rm", "/w/sub/del.txt",
           "mv", "/w/sub/move.txt", "/w/moved.txt", "rmdir", "/w/sub/empty",
           flags=["--dir", W + ":/w:rw"])
want = {"keep.txt": b"keep\n", "edit.txt": b"after", "new.txt": b"new", "d": "dir",
        "d/.hidden": b"dot", "sub": "dir", "moved.txt": b"moving\n"}
check("rw grant: creates, edits, renames, deletes and directories come back exactly",
      r["status"] == "exit" and snapshot(W) == want and
      r.get("grants") == [{"guest": "/w", "written_back": True, "error": None,
                           "entries": 7, "bytes": 23}], (snapshot(W), r.get("grants")))
check("rw grant: nothing left beside it (staging, old tree)",
      sorted(n for n in os.listdir(G) if n.startswith(".rw.")) == [], os.listdir(G))
W = rw_tree("rw-exit")
p, r = run("fs_probe.wasm", "write", "/w/new.txt", "x", "exit", "3", flags=["--dir", W + ":/w:rw"])
check("rw grant: written back after a non-zero exit too (exit 3)", r["status"] == "exit" and
      r["code"] == 3 and p.returncode == 3 and snapshot(W).get("new.txt") == b"x", r)
W = rw_tree("rw-over")
before = snapshot(W)
p, r = run("fs_probe.wasm", "big", "/w/big", "2", flags=["--dir", W + ":/w:rw", "--dir-out-max",
                                                          "1M"])
check("rw grant: over --dir-out-max, left as it was; exit 126, the JSON says why",
      r["status"] == "exit" and p.returncode == 126 and snapshot(W) == before and
      not r["grants"][0]["written_back"] and "over --dir-out-max" in r["grants"][0]["error"],
      (p.returncode, r.get("grants")))
W = rw_tree("rw-trap")
before = snapshot(W)
p, r = run("fs_probe.wasm", "write", "/w/new.txt", "x", "trap", "-", flags=["--dir", W + ":/w:rw"])
check("rw grant: after a trap, left as it was", r["status"] == "trap" and snapshot(W) == before
      and r["grants"][0]["written_back"] is False, (r["status"], r.get("grants")))
W1, W2 = rw_tree("rw-one"), rw_tree("rw-two")
before = snapshot(W2)
p, r = run("fs_probe.wasm", "big", "/one/f", "1", "big", "/two/f", "1",
           flags=["--dir", W1 + ":/one:rw", "--dir", W2 + ":/two:rw", "--dir-out-max", "1536K"])
check("rw grants share --dir-out-max: the first fits and comes back, the second is left as it "
      "was", p.returncode == 126 and len(snapshot(W1).get("f", b"")) == 1 << 20 and
      snapshot(W2) == before and [g["written_back"] for g in r["grants"]] == [True, False],
      (p.returncode, r.get("grants")))
W = rw_tree("rw-oom")
before = snapshot(W)
p, r = run("fs_probe.wasm", "big", "/w/a", "400", "big", "/w/b", "400",
           flags=["--dir", W + ":/w:rw"])
check("rw grant: a module that fills guest RAM in it (800 MiB) exits; nothing comes back, 126",
      r["status"] == "exit" and b"big /w/a: " in p.stdout and b"big /w/b: " in p.stdout and
      (b"big /w/a: ok" not in p.stdout or b"big /w/b: ok" not in p.stdout),
      (p.stdout[-200:], r.get("status")))
check("... and over --dir-out-max, the host directory is as it was, 126", snapshot(W) == before
      and r.get("grants", [{}])[0].get("written_back") is False and
      "over --dir-out-max" in (r["grants"][0]["error"] or "") and p.returncode == 126,
      (p.returncode, r.get("grants")))
W, RO = rw_tree("rw-mixed"), rw_tree("ro-mixed")
before = snapshot(RO)
p, r = run("fs_probe.wasm", "write", "/w/new.txt", "x", "write", "/r/new.txt", "x",
           flags=["--dir", W + ":/w:rw", "--dir", RO + ":/r"])
check("rw and ro grants together: only the rw one comes back",
      b"write /r/new.txt: Read-only file system" in p.stdout and snapshot(RO) == before and
      snapshot(W).get("new.txt") == b"x" and len(r["grants"]) == 1, (p.stdout, r.get("grants")))

print("test_run: %d/%d passed" % (count - len(failures), count))
sys.exit(1 if failures else 0)
