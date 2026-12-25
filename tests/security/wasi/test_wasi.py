#!/usr/bin/env python3
"""WASI surface security tests (#42, ADR 0007): a module gets preview1 and nothing more.

- A module importing every allowed function runs (control).
- Each refused import is refused at load, by name: every function of WAMR's socket extension
  (the only way to create a socket), proc_raise, the same functions under wasi_unstable, other
  module names, and non-function imports.
- Preview1's four socket functions, which wasi-libc imports into ordinary programs, reach musl
  socket syscalls the kernel doesn't implement: they fail on stdio and on fds that don't exist.
- No network: the built kernel has no socket syscalls (its symbols) and no network stack (its
  effective config), and QEMU's command line has no NIC.

Modules are raw wasm built here, each import with WAMR's own signature (so a refusal can't come
from a signature mismatch). Needs the product kernel (unikernel/build.sh product); QEMU as for
unikernel/host/wasmbox. Usage: tests/security/wasi/test_wasi.py
"""
import importlib.machinery
import importlib.util
import json
import os
import struct
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
sys.path.insert(0, os.path.dirname(HERE))  # tests/security, for wbmon
import wbmon  # noqa: E402
WASMBOX = os.path.join(ROOT, "unikernel", "host", "wasmbox")
SCRATCH = tempfile.mkdtemp(prefix="wasmbox-sec.")
failures, count = [], 0

# Every function WAMR 2.4.6 registers under wasi_snapshot_preview1 (libc_wasi_wrapper.c), with
# its signature: i i32, I i64, * pointer, ~ length, $ string (all three i32); result i or none.
SIGS = [("args_get", "**", "i"), ("args_sizes_get", "**", "i"), ("clock_res_get", "i*", "i"),
        ("clock_time_get", "iI*", "i"), ("environ_get", "**", "i"),
        ("environ_sizes_get", "**", "i"), ("fd_prestat_get", "i*", "i"),
        ("fd_prestat_dir_name", "i*~", "i"), ("fd_close", "i", "i"), ("fd_datasync", "i", "i"),
        ("fd_pread", "i*iI*", "i"), ("fd_pwrite", "i*iI*", "i"), ("fd_read", "i*i*", "i"),
        ("fd_renumber", "ii", "i"), ("fd_seek", "iIi*", "i"), ("fd_tell", "i*", "i"),
        ("fd_fdstat_get", "i*", "i"), ("fd_fdstat_set_flags", "ii", "i"),
        ("fd_fdstat_set_rights", "iII", "i"), ("fd_sync", "i", "i"), ("fd_write", "i*i*", "i"),
        ("fd_advise", "iIIi", "i"), ("fd_allocate", "iII", "i"),
        ("path_create_directory", "i*~", "i"), ("path_link", "ii*~i*~", "i"),
        ("path_open", "ii*~iIIi*", "i"), ("fd_readdir", "i*~I*", "i"),
        ("path_readlink", "i*~*~*", "i"), ("path_rename", "i*~i*~", "i"),
        ("fd_filestat_get", "i*", "i"), ("fd_filestat_set_times", "iIIi", "i"),
        ("fd_filestat_set_size", "iI", "i"), ("path_filestat_get", "ii*~*", "i"),
        ("path_filestat_set_times", "ii*~IIi", "i"), ("path_symlink", "*~i*~", "i"),
        ("path_unlink_file", "i*~", "i"), ("path_remove_directory", "i*~", "i"),
        ("poll_oneoff", "**i*", "i"), ("proc_exit", "i", ""), ("proc_raise", "i", "i"),
        ("random_get", "*~", "i"), ("sock_accept", "ii*", "i"), ("sock_addr_local", "i*", "i"),
        ("sock_addr_remote", "i*", "i"), ("sock_addr_resolve", "$$**i*", "i"),
        ("sock_bind", "i*", "i"), ("sock_close", "i", "i"), ("sock_connect", "i*", "i"),
        ("sock_get_broadcast", "i*", "i"), ("sock_get_keep_alive", "i*", "i"),
        ("sock_get_linger", "i**", "i"), ("sock_get_recv_buf_size", "i*", "i"),
        ("sock_get_recv_timeout", "i*", "i"), ("sock_get_reuse_addr", "i*", "i"),
        ("sock_get_reuse_port", "i*", "i"), ("sock_get_send_buf_size", "i*", "i"),
        ("sock_get_send_timeout", "i*", "i"), ("sock_get_tcp_fastopen_connect", "i*", "i"),
        ("sock_get_tcp_keep_idle", "i*", "i"), ("sock_get_tcp_keep_intvl", "i*", "i"),
        ("sock_get_tcp_no_delay", "i*", "i"), ("sock_get_tcp_quick_ack", "i*", "i"),
        ("sock_get_ip_multicast_loop", "ii*", "i"), ("sock_get_ip_multicast_ttl", "i*", "i"),
        ("sock_get_ip_ttl", "i*", "i"), ("sock_get_ipv6_only", "i*", "i"),
        ("sock_listen", "ii", "i"), ("sock_open", "iii*", "i"), ("sock_recv", "i*ii**", "i"),
        ("sock_recv_from", "i*ii**", "i"), ("sock_send", "i*ii*", "i"),
        ("sock_send_to", "i*ii**", "i"), ("sock_set_broadcast", "ii", "i"),
        ("sock_set_keep_alive", "ii", "i"), ("sock_set_linger", "iii", "i"),
        ("sock_set_recv_buf_size", "ii", "i"), ("sock_set_recv_timeout", "iI", "i"),
        ("sock_set_reuse_addr", "ii", "i"), ("sock_set_reuse_port", "ii", "i"),
        ("sock_set_send_buf_size", "ii", "i"), ("sock_set_send_timeout", "iI", "i"),
        ("sock_set_tcp_fastopen_connect", "ii", "i"), ("sock_set_tcp_keep_idle", "ii", "i"),
        ("sock_set_tcp_keep_intvl", "ii", "i"), ("sock_set_tcp_no_delay", "ii", "i"),
        ("sock_set_tcp_quick_ack", "ii", "i"), ("sock_set_ip_multicast_loop", "iii", "i"),
        ("sock_set_ip_multicast_ttl", "ii", "i"), ("sock_set_ip_add_membership", "i*i", "i"),
        ("sock_set_ip_drop_membership", "i*i", "i"), ("sock_set_ip_ttl", "ii", "i"),
        ("sock_set_ipv6_only", "ii", "i"), ("sock_shutdown", "ii", "i"), ("sched_yield", "", "i")]

# The policy (ADR 0007), written out independently of the guest's list: preview1 without
# proc_raise. Everything else WAMR registers is its socket extension, or proc_raise.
ALLOWED = set("""args_get args_sizes_get clock_res_get clock_time_get environ_get environ_sizes_get
fd_advise fd_allocate fd_close fd_datasync fd_fdstat_get fd_fdstat_set_flags fd_fdstat_set_rights
fd_filestat_get fd_filestat_set_size fd_filestat_set_times fd_pread fd_prestat_dir_name
fd_prestat_get fd_pwrite fd_read fd_readdir fd_renumber fd_seek fd_sync fd_tell fd_write
path_create_directory path_filestat_get path_filestat_set_times path_link path_open path_readlink
path_remove_directory path_rename path_symlink path_unlink_file poll_oneoff proc_exit random_get
sched_yield sock_accept sock_recv sock_send sock_shutdown""".split())
SIG = {n: (a, r) for n, a, r in SIGS}
REFUSED = sorted(n for n in SIG if n not in ALLOWED)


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
    vt = {"i": b"\x7f", "*": b"\x7f", "~": b"\x7f", "$": b"\x7f", "I": b"\x7e"}
    return b"\x60" + vec([vt[c] for c in a]) + vec([vt[c] for c in r])


def module(path, imports, body=b"", extra_imports=(), memory=True, extra_funcs=0):
    """imports: WASI function names (wasi_snapshot_preview1 unless given as (module, name)),
    each with WAMR's signature; proc_exit is always import 0. _start runs body with one i32
    local (local 0), then proc_exit(local 0). extra_imports: raw import entries, appended
    (extra_funcs of them functions). memory=False: no memory of its own; "memory" then exports
    memory 0, an imported one."""
    names = [("wasi_snapshot_preview1", "proc_exit")] + [
        i if isinstance(i, tuple) else ("wasi_snapshot_preview1", i) for i in imports]
    types = [b"\x60\x00\x00"]
    imps = []
    for m, n in names:
        types.append(functype(*SIG[n]))
        imps.append(name(m) + name(n) + b"\x00" + leb(len(types) - 1))
    imps += list(extra_imports)
    func = b"\x01\x01\x7f" + body + b"\x20\x00\x10\x00\x0b"
    nf = len(names) + extra_funcs  # _start follows every imported function
    mod = (b"\0asm\1\0\0\0" + sec(1, vec(types)) + sec(2, vec(imps)) + sec(3, vec([b"\x00"]))
           + (sec(5, vec([b"\x00\x01"])) if memory else b"")
           + sec(7, vec([name("_start") + b"\x00" + leb(nf), name("memory") + b"\x02\x00"]))
           + sec(10, vec([leb(len(func)) + func])))
    with open(path, "wb") as f:
        f.write(mod)
    return path


def run(mod, *flags):
    j = os.path.join(SCRATCH, "r.json")
    if os.path.exists(j):  # a run that writes no result must not be read as the last one
        os.remove(j)
    p = subprocess.run([sys.executable, WASMBOX, "run", "--json", j, *flags, mod],
                       capture_output=True, timeout=900)
    with open(j) as f:
        return p, wbmon.note(json.load(f))


def refused(p, r, what):
    return (r["status"] == "refused" and p.returncode == 126 and p.stdout == b"" and
            ("import not allowed (ADR 0007): " + what) in r.get("console_tail", ""))


# A check of this file's own tables, not of WAMR: the guest is default-deny, so a function a
# newer WAMR adds is refused anyway (until the allowlist names it).
assert len(SIGS) == 94 and len(ALLOWED) == 45 and ALLOWED <= set(SIG), "the tables are wrong"

# Control: every allowed function at once.
p, r = run(module(os.path.join(SCRATCH, "allowed.wasm"), sorted(ALLOWED - {"proc_exit"})))
check("control: a module importing all 45 allowed functions runs (exit 0)",
      r["status"] == "exit" and r["code"] == 0, r)

for n in REFUSED:
    p, r = run(module(os.path.join(SCRATCH, n + ".wasm"), [n]))
    check("refused at load: wasi_snapshot_preview1.%s" % n,
          refused(p, r, "wasi_snapshot_preview1." + n), (p.stdout, r))

p, r = run(module(os.path.join(SCRATCH, "unstable.wasm"), [("wasi_unstable", "fd_write")]))
check("refused at load: wasi_unstable.fd_write (WAMR registers preview0 too)",
      refused(p, r, "wasi_unstable.fd_write"), r)
p, r = run(module(os.path.join(SCRATCH, "env.wasm"), [("env", "fd_write")]))
check("refused at load: an import from another module (env.fd_write)",
      refused(p, r, "env.fd_write"), r)
# WAMR retries an unresolved name without its leading underscore: _sock_open would link to
# sock_open. The allowlist matches exactly.
p, r = run(module(os.path.join(SCRATCH, "under.wasm"), [], extra_imports=[
    name("wasi_snapshot_preview1") + name("_sock_open") + b"\x00\x01"], extra_funcs=1))
check("refused at load: _sock_open (WAMR would link it to sock_open)",
      refused(p, r, "wasi_snapshot_preview1._sock_open"), r)
p, r = run(module(os.path.join(SCRATCH, "table.wasm"), [],
                  extra_imports=[name("env") + name("tab") + b"\x01\x70\x00\x01"]))
check("refused at load: a table import (env.tab)", refused(p, r, "env.tab"), r)
p, r = run(module(os.path.join(SCRATCH, "global.wasm"), [],
                  extra_imports=[name("env") + name("g") + b"\x03\x7f\x00"]))
check("refused at load: a global import (env.g)", refused(p, r, "env.g"), r)
mem_import = name("env") + name("mem") + b"\x02\x00\x01"
p, r = run(module(os.path.join(SCRATCH, "envmem.wasm"), [], extra_imports=[mem_import],
                  memory=False))
check("refused at load: a non-function import (env.mem, a memory)", refused(p, r, "env.mem"), r)
# A terminal escape sequence and 100 more bytes: the console must get neither.
odd = name("wasi_snapshot_preview1") + name("sock_open\x1b[2J" + "x" * 100) + b"\x00\x01"
p, r = run(module(os.path.join(SCRATCH, "odd.wasm"), [], extra_imports=[odd], extra_funcs=1))
check("refused at load: a long name with control bytes is printed safely (no raw bytes)",
      refused(p, r, "wasi_snapshot_preview1.sock_open?[2J") and "\x1b" not in r["console_tail"]
      and "x" * 65 not in r["console_tail"], r)

# Preview1's socket functions on fds 0..15: stdio (0..2, files on the run disks, which WAMR
# hands to musl's recv/send/shutdown: ENOSYS here) and fds that don't exist (EBADF). Every call
# must fail. (Once grants land, their fds join this list.) local 0 counts successes; it is the exit code. Buffers at 0..64, an iovec at 64.
body = bytearray()
CALLS = {"sock_accept": [None, 0, 128], "sock_recv": [None, 64, 1, 0, 128, 132],
         "sock_send": [None, 64, 1, 0, 128], "sock_shutdown": [None, 2]}
imports = list(CALLS)
for i, (fn, args) in enumerate(CALLS.items()):
    for fd in range(16):
        for a in args:
            body += b"\x41" + sleb(fd if a is None else a)
        body += b"\x10" + leb(i + 1) + b"\x45\x20\x00\x6a\x21\x00"  # eqz; local0 += it
data = b"\x00\x41\xc0\x00\x0b" + leb(8) + bytes([0, 0, 0, 0, 16, 0, 0, 0])  # iovec at 64
mod = module(os.path.join(SCRATCH, "sockfd.wasm"), imports, bytes(body))
with open(mod, "ab") as f:
    f.write(sec(11, vec([data])))
stdin = os.path.join(SCRATCH, "stdin")
with open(stdin, "wb") as f:
    f.write(b"secret input\n")
p, r = run(mod, "--stdin", stdin)
check("preview1 sock_accept/recv/send/shutdown fail on every fd 0..15 (64 calls, 0 succeed)",
      r["status"] == "exit" and r["code"] == 0 and p.stdout == b"" and p.stderr == b"", (p.stdout, r))

# No network. QEMU: the argv wasmbox builds (host QEMU assumed, so nothing runs).
loader = importlib.machinery.SourceFileLoader("wasmbox_cli", WASMBOX)
spec = importlib.util.spec_from_loader("wasmbox_cli", loader)
cli = importlib.util.module_from_spec(spec)
loader.exec_module(cli)
cli.shutil.which = lambda prog: "/usr/bin/" + prog
for accel in ("kvm", "tcg"):
    argv, _ = cli.qemu_command(accel, "/k", "/r", "/d", 60, "t", 64, 1 << 26)
    joined = " ".join(argv)
    nics = [argv[i + 1] for i, a in enumerate(argv) if a == "-nic"]
    check("QEMU (%s): -nodefaults, one -nic and it is none, no -net/-netdev/virtio-net" % accel,
          "-nodefaults" in argv and nics == ["none"] and "-net" not in argv and
          "-netdev" not in argv and "virtio-net" not in joined, argv)
# Firecracker (ADR 0013): its whole configuration is the kernel, two drives and the machine.
# No network interface, vsock, balloon or metadata service: a device not named isn't made.
fcdir = os.path.join(SCRATCH, "fc-conf")
os.mkdir(fcdir)
cli.fc_command("/k", "/r", fcdir, "t", 64, 1 << 26)
with open(os.path.join(fcdir, "fc.json")) as f:
    conf = json.load(f)
check("Firecracker: the configuration names a kernel, two drives and the machine, no more",
      sorted(conf) == ["boot-source", "drives", "machine-config"] and
      [d["drive_id"] for d in conf["drives"]] == ["in", "out"], conf)

# The kernel, where it was built (CI's TCG job builds it; the KVM job gets the stripped image
# only): its effective config, and its symbols (the .dbg file next to the image).
WORK = os.environ.get("WASMBOX_WORK") or os.path.join(
    os.environ.get("XDG_CACHE_HOME") or os.path.join(os.path.expanduser("~"), ".cache"),
    "wasmbox", "unikernel")
config = os.path.join(WORK, "app-product", ".config")
dbg = os.path.join(WORK, "out", "product", "wasmbox_qemu-arm64.dbg")


def elf_symbols(path):
    d = open(path, "rb").read()
    shoff, = struct.unpack_from("<Q", d, 0x28)
    shentsize, shnum = struct.unpack_from("<HH", d, 0x3A)
    secs = [struct.unpack_from("<IIQQQQIIQQ", d, shoff + i * shentsize) for i in range(shnum)]
    out = set()
    for s in secs:
        if s[1] == 2:  # SHT_SYMTAB
            so = secs[s[6]][4]
            for j in range(s[5] // 24):
                nm, = struct.unpack_from("<I", d, s[4] + j * 24)
                out.add(d[so + nm:d.index(b"\0", so + nm)].decode())
    return out


if os.path.isfile(config) and os.path.isfile(dbg):
    with open(config) as f:
        on = [ln.strip() for ln in f if ln.rstrip().endswith("=y")]
    net = [c for c in on if any(k in c for k in ("LWIP", "NETDEV", "VIRTIO_NET", "SOCKET"))]
    check("the product kernel's effective config has no network stack or sockets", not net, net)
    syms = elf_symbols(dbg)
    calls = ["socket", "socketpair", "connect", "bind", "listen", "accept", "accept4", "sendto",
             "sendmsg", "recvfrom", "recvmsg", "shutdown", "getsockopt", "setsockopt"]
    have = [c for c in calls if "uk_syscall_r_" + c in syms]
    check("the product kernel implements no socket syscall (no uk_syscall_r_socket, ...)",
          "uk_syscall_r_openat" in syms and not have, have)
else:
    print("  skip  kernel config and symbols: the kernel wasn't built on this machine")

wbmon.report(check)
print("test_wasi: %d/%d passed" % (count - len(failures), count))
sys.exit(1 if failures else 0)
