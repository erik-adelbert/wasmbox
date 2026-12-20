"""Run I/O disks for the WasmBox guest (ADR 0004, unikernel/io-format.md).

build_input() writes the input disk and check_input() is the reference for the rules the guest
enforces on it. make_output() creates the output disk; parse_output() reads what the guest wrote.
The output disk is untrusted: parse_output() checks every length against what remains, keeps
its memory within a small constant of the disk size, and turns anything malformed into "no
status" with the output found up to that point.

Python standard library only (it runs as is on the Pi and on macOS).
"""
import mmap
import os
import re
import shutil
import signal
import stat
import struct
import sys
import tempfile

SECTOR = 512
IN_MAGIC = b"WBXIN\0\0\1"
IN_VERSION = 1  # without run parameters: the kernel command line gives them
IN_VERSION_PARAMS = 2  # with them (ADR 0006): the command line's are then ceilings
IN_VERSION_AOT = 3  # version 2 plus the AOT mark (ADR 0009 decision 3): only the aot kernel
IN_HEADER = struct.Struct("<8sIIQ40x")  # magic, version, count, disk_size
IN_PARAMS_AT = 256  # version 2: after the region table (64 + 8 * 24 = 256)
IN_PARAMS = struct.Struct("<16sQQQI")  # tag, memory, out_cap, tree_cap, fuel (0: no limit)
IN_PARAMS_AOT = struct.Struct("<16sQQQII")  # version 3: the same, then aot (1)
IN_REGION = struct.Struct("<IIQQ")  # type, flags, offset, length
MAX_REGIONS = 8
ARGV, ENV, STDIN, MODULE, TREE = 1, 2, 3, 4, 5
MAX_TREE = 1 << 30  # the tree region (directory grants, ADR 0007)
MAX_GRANT_ENTRIES = 16384  # files and directories, all grants together: ~16 KiB of guest RAM each


def buddy(n):
    """The heap block a malloc of n bytes needs in the guest: the kernel's binary buddy allocator
    adds a small header and takes a block of a power-of-two number of pages (handing back the
    spare pages later, but the block has to be found first). An upper bound: a whole page for
    the header."""
    pages = -(-n // 4096) + 1
    return 4096 << (pages - 1).bit_length()


def cpio_region(archive_len):
    """ukcpio_extract's inode-list allocation for an archive (cpio.c), held while it extracts."""
    return 4096 + archive_len // 110 * 16

TREE_ENTRY = struct.Struct("<IIQ")  # flags, path_len, archive_len
GRANTS_MAX, GRANT_PATH_MAX, GRANT_RW = 8, 255, 1

OUT_RECORD = struct.Struct("<BBHI")  # type, flags, zero, length
OUT_END, OUT_STDOUT, OUT_STDERR, OUT_STATUS, OUT_TREE = 0, 1, 2, 3, 4
TREE_SKIP = 0x80  # tree record flag: this grant isn't copied out; the payload is COPY_SKIP
COPY_SKIP = struct.Struct("<IIQ")  # reason (1 over the budget, 2 error), errno, size
COPY_OUT_CHUNK = 256 << 10  # the guest's tree records are at most this long
STATUS_TRUNCATED = 1  # status record flag: output beyond the cap was dropped
STATUS = struct.Struct("<II")  # code, kind
MAX_STRINGS = 64 * 1024  # argv and env regions, each
MAX_MODULE = (1 << 32) - 1
MAX_RECORD = 1 << 30
STATUS_RESERVE = OUT_RECORD.size + STATUS.size  # 16: the end of the disk, kept for the status
KIND_EXIT, KIND_TRAP, KIND_REFUSED, KIND_FUEL, KIND_OUTPUT = 1, 2, 3, 4, 5
KINDS = {KIND_EXIT: "exit", KIND_TRAP: "trap", KIND_REFUSED: "refused", KIND_FUEL: "fuel",
         KIND_OUTPUT: "output-limit"}


def _up(n):
    return -(-n // SECTOR) * SECTOR


def _bytes(s):
    return s.encode() if isinstance(s, str) else bytes(s)


def _strings(items):
    return b"".join(b + b"\0" for b in items)


class GrantError(ValueError):
    """A --dir grant that can't be packed; the message names the path."""


_GUEST_PATH = re.compile(r"^/$|^(/[\x21-\x2e\x30-\x7e]+)+$")  # segments hold no "/"


def guest_path_ok(p):
    """io-format.md: absolute, normalised, printable ASCII without ':', at most 255 bytes."""
    return (isinstance(p, str) and 1 <= len(p.encode()) <= GRANT_PATH_MAX and
            bool(_GUEST_PATH.match(p)) and ":" not in p and
            not any(c in (".", "..") for c in p.split("/")[1:]) and "//" not in p)


def _nests(a, b):
    return b == "/" or a == b or a.startswith(b + "/")


def _raise(e):
    raise e


def pack_dir(host_dir, limit, stats=None, one_fs=False):
    """A newc archive of host_dir: its directories and regular files, never following a symlink
    (os.fwalk with directory fds; each file opened O_NOFOLLOW and checked by fstat). Anything
    else (a symlink, device, socket, FIFO, a hard-linked file, a name that isn't UTF-8 or is
    TRAILER!!!, an unreadable directory) raises GrantError naming it. limit: the most bytes the
    archive may take. stats: a dict whose "entries", "data" (heap blocks for the files' contents,
    see buddy), "largest" (the largest of them) and "names" counts this updates. one_fs: refuse
    anything on another filesystem (a mount inside a read-write grant: copy-back would empty
    it)."""
    stats = stats if stats is not None else {}
    out, size = [], 0

    def add(b):
        nonlocal size
        size += len(b)
        if size > limit:
            raise GrantError("%s: grants are larger than --dir-max (%d bytes)" % (host_dir, limit))
        out.append(b)

    top = os.open(host_dir, os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0))
    dev = os.fstat(top).st_dev
    try:
        for dirpath, dirnames, filenames, dfd in os.fwalk(".", dir_fd=top, follow_symlinks=False,
                                                          onerror=_raise):
            rel = os.path.normpath(dirpath)
            dirnames.sort()
            for name in sorted(dirnames + filenames):
                path = name if rel == "." else rel + "/" + name
                try:
                    path.encode()
                except UnicodeEncodeError:
                    raise GrantError("%s: a name that isn't UTF-8"
                                     % os.path.join(host_dir, os.fsdecode(path)))
                if path == "TRAILER!!!":
                    raise GrantError("%s/TRAILER!!!: the archive format reserves that name"
                                     % host_dir)
                stats["entries"] = stats.get("entries", 0) + 1
                stats["names"] = stats.get("names", 0) + len(path.encode()) + 1
                if stats["entries"] > MAX_GRANT_ENTRIES:
                    raise GrantError("%s: more than %d files and directories in all grants"
                                     % (host_dir, MAX_GRANT_ENTRIES))
                st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
                if one_fs and st.st_dev != dev:
                    raise GrantError("%s/%s: another filesystem (a mount) in a read-write grant"
                                     % (host_dir, path))
                if stat.S_ISDIR(st.st_mode):
                    add(_cpio_entry(path, 0o40755))
                elif stat.S_ISREG(st.st_mode):
                    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dfd)
                    try:
                        fst = os.fstat(fd)
                        if not stat.S_ISREG(fst.st_mode):
                            raise GrantError("%s/%s: changed while packing" % (host_dir, path))
                        if fst.st_nlink != 1:
                            # Another name for it may lie outside the grant, written by whoever
                            # can write here, readable by the caller: not granted silently.
                            raise GrantError("%s/%s: a hard link (%d names)"
                                             % (host_dir, path, fst.st_nlink))
                        if fst.st_size > limit:
                            raise GrantError("%s: grants are larger than --dir-max (%d bytes)"
                                             % (host_dir, limit))
                        with os.fdopen(fd, "rb", closefd=False) as f:
                            data = f.read(limit + 1)
                    finally:
                        os.close(fd)
                    # ramfs holds a file in one page-aligned buffer (ramfs_vnops.c).
                    blk = buddy(-(-len(data) // 4096) * 4096)
                    stats["data"] = stats.get("data", 0) + blk
                    stats["largest"] = max(stats.get("largest", 0), blk)
                    add(_cpio_entry(path, 0o100755 if fst.st_mode & 0o111 else 0o100644, data))
                else:
                    kind = "a symlink" if stat.S_ISLNK(st.st_mode) else "not a file or directory"
                    raise GrantError("%s/%s: %s (only files and directories can be granted)"
                                     % (host_dir, path, kind))
    finally:
        os.close(top)
    add(_cpio_entry("TRAILER!!!", 0))
    return b"".join(out)


def build_tree(grants, limit, stats=None):
    """The tree region (io-format.md) for grants: (host_dir, guest_path, rw) tuples. limit: the
    most bytes the whole region may take (--dir-max). stats: as for pack_dir, over all
    grants."""
    stats = stats if stats is not None else {}
    if not 1 <= len(grants) <= GRANTS_MAX:
        raise GrantError("between 1 and %d grants" % GRANTS_MAX)
    for _, g, _ in grants:
        if not guest_path_ok(g):
            raise GrantError("%r: a guest path is absolute and normalised, printable ASCII "
                             "without ':', at most %d bytes" % (g, GRANT_PATH_MAX))
    for i, (_, a, _) in enumerate(grants):
        for j, (_, b, _) in enumerate(grants):
            if i != j and _nests(a, b):
                raise GrantError("%s and %s: guest paths nest" % (a, b))
    paths = [g.encode() for _, g, _ in grants]
    archives = []
    left = limit - (8 + TREE_ENTRY.size * len(grants) + _up8(sum(len(p) for p in paths)))
    if left < 0:
        raise GrantError("--dir-max is smaller than the grant table")
    for host, _, rw in grants:
        a = pack_dir(host, left, stats, one_fs=rw)
        blk = buddy(cpio_region(len(a)))
        stats["regions"] = stats.get("regions", 0) + blk
        stats["largest"] = max(stats.get("largest", 0), blk)
        left -= len(a)
        archives.append(a)
    table = b"".join(TREE_ENTRY.pack(GRANT_RW if rw else 0, len(p), len(a))
                     for (_, _, rw), p, a in zip(grants, paths, archives))
    names = b"".join(paths)
    return (struct.pack("<II", len(grants), 0) + table + names + b"\0" * (-len(names) % 8)
            + b"".join(archives))


def check_tree(t):
    """Validate a tree region (bytes) against io-format.md: the rules the guest enforces."""
    if len(t) < 8:
        raise ValueError("tree too short")
    n, zero = struct.unpack_from("<II", t, 0)
    if not 1 <= n <= GRANTS_MAX or zero:
        raise ValueError("tree: grant count %d" % n)
    if len(t) < 8 + n * TREE_ENTRY.size:
        raise ValueError("tree too short")
    ents = [TREE_ENTRY.unpack_from(t, 8 + i * TREE_ENTRY.size) for i in range(n)]
    for i, (flags, plen, alen) in enumerate(ents):
        if flags & ~GRANT_RW:
            raise ValueError("grant %d: flags" % i)
        if not 1 <= plen <= GRANT_PATH_MAX:
            raise ValueError("grant %d: path length" % i)
        if alen % 4 or alen > len(t):
            raise ValueError("grant %d: archive length" % i)
    pos = 8 + n * TREE_ENTRY.size
    plens = sum(e[1] for e in ents)
    if pos + _up8(plens) + sum(e[2] for e in ents) != len(t):
        raise ValueError("tree: lengths don't add up")
    paths = []
    for i, (_, plen, _) in enumerate(ents):
        try:
            p = t[pos:pos + plen].decode("ascii")
        except UnicodeDecodeError:
            p = None
        if p is None or not guest_path_ok(p):
            raise ValueError("grant %d: bad guest path" % i)
        paths.append(p)
        pos += plen
    if any(t[pos:pos + (-plens % 8)]):
        raise ValueError("tree: padding")
    pos += -plens % 8
    for i, a in enumerate(paths):
        for j, b in enumerate(paths):
            if i != j and _nests(a, b):
                raise ValueError("grants %d and %d: paths nest" % (i, j))
    for i, (_, _, alen) in enumerate(ents):
        _check_archive(t[pos:pos + alen], i)
        pos += alen


def _up8(n):
    return -(-n // 8) * 8


def _check_archive(a, g):
    pos = 0
    while True:
        if len(a) - pos < 110 or a[pos:pos + 6] != b"070701":
            raise ValueError("grant %d: bad header at %d" % (g, pos))
        try:
            f = [int(a[pos + 6 + 8 * i:pos + 14 + 8 * i], 16) for i in range(13)]
        except ValueError:
            raise ValueError("grant %d: bad header at %d" % (g, pos))
        if any(not re.match(rb"^[0-9A-Fa-f]{8}$", a[pos + 6 + 8 * i:pos + 14 + 8 * i])
               for i in range(13)):
            raise ValueError("grant %d: bad header at %d" % (g, pos))
        mode, nlink, filesize, namesize = f[1], f[4], f[6], f[11]
        if namesize < 2 or namesize > len(a) - pos - 110:
            raise ValueError("grant %d: bad name size" % g)
        name = a[pos + 110:pos + 110 + namesize]
        if name[-1] != 0 or 0 in name[:-1]:
            raise ValueError("grant %d: bad name" % g)
        pos = (pos + 110 + namesize + 3) & ~3
        if name[:-1] == b"TRAILER!!!":
            if mode or filesize or pos != len(a):
                raise ValueError("grant %d: data after the trailer" % g)
            return
        parts = name[:-1].split(b"/")
        if name[0] == ord("/") or any(c in (b"", b".", b"..") for c in parts):
            raise ValueError("grant %d: bad path in archive" % g)
        typ = mode & 0o170000
        if typ not in (0o100000, 0o40000):
            raise ValueError("grant %d: not a file or directory" % g)
        if mode & ~(0o170000 | 0o777):
            raise ValueError("grant %d: bad mode" % g)
        if nlink != 1:
            raise ValueError("grant %d: a hard link" % g)
        if typ == 0o40000 and filesize:
            raise ValueError("grant %d: directory data" % g)
        if pos > len(a) or filesize > len(a) - pos:
            raise ValueError("grant %d: past the end" % g)
        pos = (pos + filesize + 3) & ~3
        if pos > len(a):
            raise ValueError("grant %d: past the end" % g)


def pack_params(tag, memory, out_cap, tree_cap=0, fuel=0, aot=False):
    """A version 2 header's parameter block, or with aot a version 3 one (the AOT mark: no
    fuel, WAMR meters only the interpreter). Raises ValueError on what the guest refuses."""
    t = _bytes(tag)
    if not 1 <= len(t) <= 16 or any(c not in b"0123456789abcdef" for c in t):
        raise ValueError("tag must be 1..16 lowercase hex digits")
    if not 65536 <= memory <= 1 << 32 or memory % 65536:
        raise ValueError("memory must be a multiple of 64 KiB, 64 KiB..4 GiB")
    if not 0 <= fuel <= (1 << 31) - 1:
        raise ValueError("fuel must be 0 (no limit) or 1..2^31-1")
    if not (0 <= out_cap < 1 << 64 and 0 <= tree_cap < 1 << 64):
        raise ValueError("caps must fit in 64 bits")
    if aot:
        if fuel:
            raise ValueError("an AOT run takes no fuel")
        return IN_PARAMS_AOT.pack(t, memory, out_cap, tree_cap, 0, 1)
    return IN_PARAMS.pack(t, memory, out_cap, tree_cap, fuel)


def unpack_params(data, aot=False):
    """The parameter block of a version 2 header, or with aot a version 3 one (bytes of the
    header sector), checked as the guest checks it: {"tag", "memory", "out_cap", "tree_cap",
    "fuel"}, and "aot" for version 3."""
    if aot:
        t, memory, out_cap, tree_cap, fuel, mark = IN_PARAMS_AOT.unpack_from(data, IN_PARAMS_AT)
        if mark != 1:
            raise ValueError("params: aot")
        if fuel:
            raise ValueError("params: fuel in an AOT run")
    else:
        t, memory, out_cap, tree_cap, fuel = IN_PARAMS.unpack_from(data, IN_PARAMS_AT)
    tag = t.rstrip(b"\0")
    if not tag or b"\0" in tag or any(c not in b"0123456789abcdef" for c in tag):
        raise ValueError("params: tag")
    if not 65536 <= memory <= 1 << 32 or memory % 65536:
        raise ValueError("params: memory")
    if fuel > (1 << 31) - 1:
        raise ValueError("params: fuel")
    r = {"tag": tag.decode(), "memory": memory, "out_cap": out_cap, "tree_cap": tree_cap,
         "fuel": fuel}
    if aot:
        r["aot"] = 1
    return r


def _check_args(argv, env):
    argv = [_bytes(a) for a in argv]
    env = [_bytes(e) for e in env]
    if not argv:
        raise ValueError("argv needs at least argv[0]")
    for a in argv + env:
        if b"\0" in a:
            raise ValueError("argv/env entry contains a NUL byte: %r" % (a,))
    for e in env:
        if e.find(b"=") < 1:
            raise ValueError("env entry is not NAME=value: %r" % (e,))
    if len(_strings(argv)) > MAX_STRINGS or len(_strings(env)) > MAX_STRINGS:
        raise ValueError("argv or env larger than %d bytes" % MAX_STRINGS)
    return argv, env


def input_size(module, argv, env=(), stdin_size=0, tree=None):
    """The size build_input gives this input's disk; raises as build_input would for argv,
    env, the module and the tree."""
    argv, env = _check_args(argv, env)
    if os.path.getsize(module) > MAX_MODULE:
        raise ValueError("module of 4 GiB or more")
    if tree is not None and len(tree) > MAX_TREE:
        raise ValueError("tree region of more than %d bytes" % MAX_TREE)
    return (SECTOR + _up(len(_strings(argv))) + _up(len(_strings(env))) + _up(stdin_size)
            + _up(os.path.getsize(module)) + (_up(len(tree)) if tree is not None else 0))


def build_input(path, module, argv, env=(), stdin=None, tree=None, params=None, size=None):
    """Write the input disk to `path`. module: path of the .wasm; argv: argv[0] first (at least
    one entry); env: "NAME=value" strings; stdin: a binary file object (copied in chunks) or
    None; tree: a tree region (bytes, from build_tree) or None; params: a parameter block
    (pack_params) for a version 2 header, or version 3 if it carries the AOT mark, or None for
    version 1. size: write in place into an
    existing disk of exactly this many bytes (a pooled slot's, ADR 0006: QEMU already has it
    open, so its size can't change), all zero; else the disk is created at the size it needs.
    Returns the disk size."""
    argv, env = _check_args(argv, env)
    if os.path.getsize(module) > MAX_MODULE:
        raise ValueError("module of 4 GiB or more")
    if size is not None and (os.path.getsize(path) != size or size % SECTOR):
        raise ValueError("the disk is not %d bytes" % size)
    if params is not None and len(params) not in (IN_PARAMS.size, IN_PARAMS_AOT.size):
        raise ValueError("params: not a parameter block")
    if tree is not None and len(tree) > MAX_TREE:
        raise ValueError("tree region of more than %d bytes" % MAX_TREE)
    room = size if size is not None else None  # a fixed disk: never write past its end

    def fits(at, n):
        if room is not None and n > room - at:
            raise ValueError("the input needs more than the disk's %d bytes" % room)

    with open(path, "r+b" if size is not None else "wb") as f:
        if size is None:
            f.truncate(0)
        off = SECTOR
        regions = []
        for typ, data in ((ARGV, _strings(argv)), (ENV, _strings(env))):
            fits(off, len(data))
            f.seek(off)
            f.write(data)
            regions.append((typ, off, len(data)))
            off = _up(off + len(data))
        fits(off, 0)
        f.seek(off)
        n = _copy(stdin, f, None if room is None else room - off) if stdin is not None else 0
        regions.append((STDIN, off, n))
        off = _up(off + n)
        fits(off, os.path.getsize(module))
        f.seek(off)
        with open(module, "rb") as m:
            n = _copy(m, f, None if room is None else room - off)
        regions.append((MODULE, off, n))
        off = _up(off + n)
        if tree is not None:
            fits(off, len(tree))
            f.seek(off)
            f.write(tree)
            regions.append((TREE, off, len(tree)))
            off = _up(off + len(tree))
        if size is None:
            size = off
            f.truncate(size)
        fits(off, 0)
        # The whole header sector in one write, last: every byte of it is ours, zero padded.
        h = bytearray(SECTOR)
        version = IN_VERSION if params is None else \
            IN_VERSION_AOT if len(params) == IN_PARAMS_AOT.size else IN_VERSION_PARAMS
        IN_HEADER.pack_into(h, 0, IN_MAGIC, version, len(regions), size)
        for i, (typ, o, ln) in enumerate(regions):
            IN_REGION.pack_into(h, IN_HEADER.size + i * IN_REGION.size, typ, 0, o, ln)
        if params is not None:
            # Its own length: a slice of another length would resize h (version 3's block is
            # 4 bytes longer than version 2's) and spill over argv, the next region.
            h[IN_PARAMS_AT:IN_PARAMS_AT + len(params)] = params
        if len(h) != SECTOR:
            raise ValueError("the header sector: %d bytes" % len(h))
        f.seek(0)
        f.write(h)
    return size


def _copy(src, dst, limit=None):
    """Copy src to dst in chunks; with a limit, raise ValueError before writing past it."""
    n = 0
    while True:
        b = src.read(1 << 20)
        if not b:
            return n
        if limit is not None and len(b) > limit - n:
            raise ValueError("the input needs more than the disk's room")
        dst.write(b)
        n += len(b)


def header_version(data):
    """The input disk's header version, or None if it doesn't start with the magic."""
    if len(data) < IN_HEADER.size:
        return None
    magic, version, _, _ = IN_HEADER.unpack_from(data, 0)
    return version if magic == IN_MAGIC else None


def check_input(data, aot=False):
    """Validate an input disk image (bytes) against io-format.md: the rules the guest enforces.
    aot: as the aot kernel does (version 3 only, ADR 0009 decision 3); else as the product and
    fuel kernels do (versions 1 and 2). Returns {type: (offset, length)}; raises ValueError
    naming the first rule broken."""
    if len(data) < SECTOR or len(data) % SECTOR:
        raise ValueError("disk size %d is not a positive multiple of %d" % (len(data), SECTOR))
    magic, version, count, size = IN_HEADER.unpack_from(data, 0)
    if magic != IN_MAGIC:
        raise ValueError("bad magic")
    if version not in ((IN_VERSION_AOT,) if aot else (IN_VERSION, IN_VERSION_PARAMS)):
        raise ValueError("unsupported version %d" % version)
    if not 1 <= count <= MAX_REGIONS:
        raise ValueError("region count %d out of 1..%d" % (count, MAX_REGIONS))
    if size != len(data):
        raise ValueError("disk_size %d is not the device size %d" % (size, len(data)))
    table_end = IN_HEADER.size + count * IN_REGION.size
    p_end = IN_PARAMS_AT + (IN_PARAMS_AOT if aot else IN_PARAMS).size
    if version in (IN_VERSION_PARAMS, IN_VERSION_AOT):
        rest = data[table_end:IN_PARAMS_AT] + data[p_end:SECTOR]
    else:
        rest = data[table_end:SECTOR]
    if any(data[24:IN_HEADER.size]) or any(rest):
        raise ValueError("reserved header bytes not zero")
    if version in (IN_VERSION_PARAMS, IN_VERSION_AOT):
        unpack_params(data, aot)
    regions, prev_end = {}, SECTOR
    for i in range(count):
        typ, flags, off, length = IN_REGION.unpack_from(data, IN_HEADER.size + i * IN_REGION.size)
        if typ not in (ARGV, ENV, STDIN, MODULE, TREE) or typ in regions:
            raise ValueError("region %d: bad or repeated type %d" % (i, typ))
        if flags:
            raise ValueError("region %d: flags not zero" % i)
        if off % SECTOR or off < prev_end:
            raise ValueError("region %d: offset %d misaligned or out of order" % (i, off))
        if length > size or off > size - length:
            raise ValueError("region %d: past the end of the disk" % i)
        regions[typ] = (off, length)
        prev_end = off + length
    for typ in (MODULE, ARGV):
        if typ not in regions:
            raise ValueError("required region type %d missing" % typ)
    if regions[ARGV][1] > MAX_STRINGS or regions.get(ENV, (0, 0))[1] > MAX_STRINGS:
        raise ValueError("argv or env region too large")
    if regions[MODULE][1] > MAX_MODULE:
        raise ValueError("module too large")
    if TREE in regions:
        if regions[TREE][1] > MAX_TREE:
            raise ValueError("tree too large")
        off, length = regions[TREE]
        check_tree(data[off:off + length])
    off, length = regions[ARGV]
    if not length or data[off + length - 1] != 0:
        raise ValueError("argv empty or not NUL-terminated")
    if ENV in regions:
        off, length = regions[ENV]
        if length and data[off + length - 1] != 0:
            raise ValueError("env not NUL-terminated")
        for e in data[off:off + length].split(b"\0")[:-1]:
            if e.find(b"=") < 1:
                raise ValueError("env entry is not NAME=value")
    return regions


def _cpio_entry(name, mode, data=b""):
    name = name.encode() + b"\0"
    hdr = b"070701" + b"".join(b"%08X" % v for v in (
        0, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(name), 0))
    pad = lambda n: b"\0" * (-n % 4)  # noqa: E731
    return hdr + name + pad(len(hdr) + len(name)) + data + pad(len(data))


def write_rootfs(path):
    """The guest's root for run-disk boots: a newc cpio holding only the mount points /dev
    (devfs, for WASI random_get) and /tmp. The module comes on the input disk."""
    with open(path, "wb") as f:
        f.write(_cpio_entry("dev", 0o40755) + _cpio_entry("tmp", 0o41777)
                + _cpio_entry("TRAILER!!!", 0))


def read_cpio(path):
    """{name: bytes} for the regular files of a newc cpio (test helper; trusted input)."""
    files = {}
    with open(path, "rb") as f:
        data = f.read()
    pos = 0
    while pos + 110 <= len(data):
        fields = [int(data[pos + 6 + 8 * i:pos + 14 + 8 * i], 16) for i in range(13)]
        mode, size, namesize = fields[1], fields[6], fields[11]
        name_at = pos + 110
        name = data[name_at:name_at + namesize - 1].decode()
        body = name_at + namesize + (-(110 + namesize) % 4)
        if name == "TRAILER!!!":
            break
        if mode & 0o170000 == 0o100000:
            files[name.lstrip("./")] = data[body:body + size]
        pos = body + size + (-size % 4)
    return files


def make_output(path, cap):
    """Create a zeroed output disk whose cap (disk size - 16) is at least `cap` bytes of stdout
    and stderr records, headers included. Returns the disk size."""
    if cap < 0:
        raise ValueError("negative output cap")
    size = _up(cap + STATUS_RESERVE)
    with open(path, "wb") as f:
        f.truncate(size)
    return size


class Output:
    """What parse_output found. status is None when the guest left no valid status record;
    error then says why parsing stopped."""

    def __init__(self):
        self.stdout = bytearray()
        self.stderr = bytearray()
        self.truncated = False
        self.status = None  # (kind name, code)
        self.error = None
        self.trees = {}  # grant index: {"spans": [(offset, length)], "skip": COPY_SKIP or None}

    def __repr__(self):
        return "Output(status=%r, stdout=%d B, stderr=%d B, truncated=%r, error=%r)" % (
            self.status, len(self.stdout), len(self.stderr), self.truncated, self.error)


def parse_output(path, size, stream_cap=None):
    """Parse the output disk at `path`, of the size the host created (`size`, a multiple of
    512): bytes beyond it are ignored. Raises only for a bad `size` (a host bug), never for
    malformed content."""
    if not isinstance(size, int) or size < SECTOR or size % SECTOR:
        raise ValueError("output disk size must be a positive multiple of %d" % SECTOR)
    res = Output()
    with open(path, "rb") as f:
        # Mapped, not read: the copy-out records may take up to --dir-out-max (#62).
        data = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) if os.fstat(
            f.fileno()).st_size else b""
    end = min(len(data), size)
    cap = max(end - STATUS_RESERVE, 0)  # records end at or before this
    # stdout/stderr records end at or before this: the guest's -o, when given (the disk is
    # larger by the copy-out room).
    scap = cap if stream_cap is None else min(cap, stream_cap)
    pos = 0
    while True:
        if end - pos < OUT_RECORD.size:
            res.error = "no status record: disk ends at %d" % pos
            return res
        at = pos
        typ, flags, zero, length = OUT_RECORD.unpack_from(data, pos)
        pos += OUT_RECORD.size
        if typ == OUT_END:
            res.error = "no status record: end at %d" % at
            return res
        if zero:
            res.error = "malformed record header at %d" % at
            return res
        if typ in (OUT_STDOUT, OUT_STDERR):
            if flags or length == 0 or length > MAX_RECORD or length > scap - min(pos, scap):
                res.error = "bad %s record at %d" % ("stdout" if typ == 1 else "stderr", at)
                return res
            (res.stdout if typ == OUT_STDOUT else res.stderr).extend(data[pos:pos + length])
            pos += length
            continue
        if typ == OUT_TREE:
            g = flags & ~TREE_SKIP
            if g >= GRANTS_MAX or length == 0 or length > MAX_RECORD or length > cap - min(
                    pos, cap) or (flags & TREE_SKIP and length != COPY_SKIP.size):
                res.error = "bad tree record at %d" % at
                return res
            t = res.trees.setdefault(g, {"spans": [], "skip": None})
            if flags & TREE_SKIP:
                t["skip"] = COPY_SKIP.unpack_from(data, pos)
            else:
                # The guest's records are whole chunks but a grant's last: no more after a
                # short one (a compromised guest's 1-byte records would cost the host a span
                # each).
                if t["spans"] and t["spans"][-1][1] != COPY_OUT_CHUNK:
                    res.error = "tree record after a grant's last at %d" % at
                    return res
                t["spans"].append((pos, length))
            pos += length
            continue
        if typ == OUT_STATUS:
            if length != STATUS.size or flags & ~STATUS_TRUNCATED or end - pos < length:
                res.error = "malformed status record at %d" % at
                return res
            code, kind = STATUS.unpack_from(data, pos)
            if kind not in KINDS or (kind != KIND_EXIT and code != 0):
                res.error = "bad status kind %d / code %d" % (kind, code)
                return res
            res.status = (KINDS[kind], code)
            res.truncated = bool(flags & STATUS_TRUNCATED)
            return res
        res.error = "unexpected record type %d at %d" % (typ, at)
        return res


class _Spans:
    """The bytes of a grant's tree records, in order, read from the output disk."""

    def __init__(self, f, spans):
        self.f, self.spans, self.i, self.off = f, list(spans), 0, 0
        self.left = sum(n for _, n in spans)

    def read(self, n):
        if n > self.left:
            raise GrantError("the archive ends early")
        out = bytearray()
        while len(out) < n:
            at, length = self.spans[self.i]
            k = min(n - len(out), length - self.off)
            self.f.seek(at + self.off)
            b = self.f.read(k)
            if len(b) != k:
                raise GrantError("the output disk ends early")
            out += b
            self.off += k
            if self.off == length:
                self.i, self.off = self.i + 1, 0
        self.left -= n
        return bytes(out)


_HEX8 = re.compile(rb"^[0-9A-Fa-f]{8}$")


def _extract(rd, top, limit):
    """Extract the newc archive `rd` reads into the empty directory fd `top`, refusing anything
    a hostile guest could put there (ADR 0007 section 3): names other than relative paths of
    plain components, entries other than files (0644 or 0755) and directories, hard links,
    repeats, a parent that isn't an earlier directory, more than `limit` bytes of data or
    MAX_GRANT_ENTRIES entries, anything after the trailer. Returns (entries, bytes)."""
    dirs, seen, entries, total = {b""}, set(), 0, 0
    while True:
        h = rd.read(110)
        if h[:6] != b"070701" or any(not _HEX8.match(h[6 + 8 * i:14 + 8 * i]) for i in range(13)):
            raise GrantError("bad entry header")
        f = [int(h[6 + 8 * i:14 + 8 * i], 16) for i in range(13)]
        mode, nlink, size, namesize = f[1], f[4], f[6], f[11]
        if not 2 <= namesize <= 4096:
            raise GrantError("bad name size")
        name = rd.read(namesize)
        rd.read(-(110 + namesize) % 4)
        if name[-1] != 0 or 0 in name[:-1]:
            raise GrantError("bad name")
        name = name[:-1]
        if name == b"TRAILER!!!":
            if mode:
                raise GrantError("a file named TRAILER!!! (the archive format reserves it)")
            if size or rd.left:
                raise GrantError("data after the trailer")
            return entries, total
        parts = name.split(b"/")
        if any(p in (b"", b".", b"..") or len(p) > 255 for p in parts):
            raise GrantError("bad name %r" % name[:80])
        if name in seen:
            raise GrantError("%r twice" % name[:80])
        if b"/".join(parts[:-1]) not in dirs:
            raise GrantError("%r before its directory" % name[:80])
        typ = mode & 0o170000
        if typ not in (0o100000, 0o40000) or mode & ~(0o170000 | 0o777) or nlink != 1:
            raise GrantError("%r: not a plain file or directory" % name[:80])
        entries += 1
        total += size
        if entries > MAX_GRANT_ENTRIES:
            raise GrantError("more than %d files and directories" % MAX_GRANT_ENTRIES)
        if total > limit:
            raise GrantError("more than --dir-out-max")
        seen.add(name)
        if typ == 0o40000:
            if size:
                raise GrantError("%r: a directory with data" % name[:80])
            os.mkdir(name, 0o755, dir_fd=top)
            dirs.add(name)
            continue
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                     0o755 if mode & 0o111 else 0o644, dir_fd=top)
        try:
            left = size
            while left:
                b = memoryview(rd.read(min(left, 1 << 20)))
                left -= len(b)
                while b:
                    b = b[os.write(fd, b):]
        finally:
            os.close(fd)
        rd.read(-size % 4)


def _rmtree(path):
    """Remove a tree we moved aside, also where it has read-only directories (copy-in accepts
    them; they are made writable through descriptors opened O_NOFOLLOW), and never across a
    filesystem boundary: if anything under it is a mount, nothing is removed. Returns True if
    it is gone."""
    dev = os.lstat(path).st_dev
    for dirpath, dirnames, _ in os.walk(path):
        for n in dirnames:
            try:
                if os.lstat(os.path.join(dirpath, n)).st_dev != dev:
                    return False
            except OSError:
                return False
    try:
        shutil.rmtree(path)
    except OSError:
        for dirpath, dirnames, _ in os.walk(path):
            for d in [dirpath] + [os.path.join(dirpath, n) for n in dirnames]:
                try:
                    fd = os.open(d, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                except OSError:
                    continue
                try:
                    os.fchmod(fd, 0o700)
                except OSError:
                    pass
                finally:
                    os.close(fd)
        shutil.rmtree(path, ignore_errors=True)
    return not os.path.lexists(path)


def swap_ok(host_dir):
    """Why copy_back couldn't swap host_dir in, checked before the run (None if it can): its
    parent must be writable, the same filesystem (a mount point can't be renamed), and the
    staging names must fit."""
    host_dir = os.path.abspath(host_dir)
    parent, base = os.path.split(host_dir)
    if not base:
        return "/ can't be a read-write grant"
    if len(os.fsencode(base)) > 200:
        return "a name over 200 bytes (the staging names wouldn't fit)"
    if not os.access(parent, os.W_OK | os.X_OK):
        return "%s isn't writable (the grant is swapped in from beside it)" % parent
    if os.stat(parent).st_dev != os.stat(host_dir).st_dev:
        return "a mount point (it can't be swapped)"
    return None


def copy_back(disk, spans, host_dir, limit):
    """Replace host_dir's contents with the grant's archive (its tree records' spans on the
    output disk at `disk`): extracted and checked in a fresh sibling directory first; then two
    renames put it in place, and the old tree goes. Raises GrantError, leaving host_dir as it
    was, if anything is refused; if host_dir can't be put back after a failed swap, the error
    names where it is. Returns (entries, bytes)."""
    host_dir = os.path.abspath(host_dir)
    st = os.lstat(host_dir)
    if not stat.S_ISDIR(st.st_mode):
        raise GrantError("%s is no longer a directory" % host_dir)
    parent, base = os.path.split(host_dir)
    try:
        staging = tempfile.mkdtemp(prefix=".%s.wasmbox-new-" % base, dir=parent)
    except OSError as e:
        raise GrantError("cannot stage beside %s: %s" % (host_dir, e.strerror))
    import secrets  # here only: wasmbox run's start-up doesn't pay for it (#83)
    old = os.path.join(parent, ".%s.wasmbox-old-%s" % (base, secrets.token_hex(8)))
    try:
        top = os.open(staging, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            with open(disk, "rb") as f:
                got = _extract(_Spans(f, spans), top, limit)
        except OSError as e:
            raise GrantError("cannot extract: %s" % e)
        finally:
            os.close(top)
        os.chmod(staging, stat.S_IMODE(st.st_mode))
    except BaseException:  # refused, or Ctrl-C while extracting
        _rmtree(staging)
        raise
    # The swap: two renames, not one atomic step (io-format.md). No signal may land between
    # them and the bookkeeping, so they are blocked meanwhile.
    sigs = {signal.SIGINT, signal.SIGTERM, signal.SIGHUP}
    was = signal.pthread_sigmask(signal.SIG_BLOCK, sigs)
    try:
        try:
            os.rename(host_dir, old)
        except OSError as e:
            _rmtree(staging)
            raise GrantError("left as it was: %s" % e)
        try:
            os.rename(staging, host_dir)
        except OSError as e:
            try:
                os.rename(old, host_dir)
            except OSError as e2:
                raise GrantError("the swap failed (%s) and %s couldn't be put back (%s): it is "
                                 "at %s, as it was; the new tree is at %s"
                                 % (e.strerror, host_dir, e2.strerror, old, staging))
            _rmtree(staging)
            raise GrantError("left as it was: %s" % e)
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, was)
    if not _rmtree(old):
        sys.stderr.write("wasmbox: %s: the previous contents are left (in whole or part) at %s\n"
                         % (host_dir, old))
    return got
