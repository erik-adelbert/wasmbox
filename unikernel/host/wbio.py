"""Run I/O disks for the WasmBox guest (ADR 0004, unikernel/io-format.md).

build_input() writes the input disk and check_input() is the reference for the rules the guest
enforces on it. make_output() creates the output disk; parse_output() reads what the guest wrote.
The output disk is untrusted: parse_output() checks every length against what remains, keeps
its memory within a small constant of the disk size, and turns anything malformed into "no
status" with the output found up to that point.

Python standard library only (it runs as is on the Pi and on macOS).
"""
import os
import struct

SECTOR = 512
IN_MAGIC = b"WBXIN\0\0\1"
IN_VERSION = 1
IN_HEADER = struct.Struct("<8sIIQ40x")  # magic, version, count, disk_size
IN_REGION = struct.Struct("<IIQQ")  # type, flags, offset, length
MAX_REGIONS = 8
ARGV, ENV, STDIN, MODULE = 1, 2, 3, 4

OUT_RECORD = struct.Struct("<BBHI")  # type, flags, zero, length
OUT_END, OUT_STDOUT, OUT_STDERR, OUT_STATUS = 0, 1, 2, 3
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


def build_input(path, module, argv, env=(), stdin=None):
    """Write the input disk to `path`. module: path of the .wasm; argv: argv[0] first (at least
    one entry); env: "NAME=value" strings; stdin: a binary file object (copied in chunks) or
    None. Returns the disk size."""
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
    if os.path.getsize(module) > MAX_MODULE:
        raise ValueError("module of 4 GiB or more")
    with open(path, "wb") as f:
        f.truncate(0)
        off = SECTOR
        regions = []
        for typ, data in ((ARGV, _strings(argv)), (ENV, _strings(env))):
            f.seek(off)
            f.write(data)
            regions.append((typ, off, len(data)))
            off = _up(off + len(data))
        f.seek(off)
        n = _copy(stdin, f) if stdin is not None else 0
        regions.append((STDIN, off, n))
        off = _up(off + n)
        f.seek(off)
        with open(module, "rb") as m:
            n = _copy(m, f)
        regions.append((MODULE, off, n))
        size = max(_up(off + n), off)
        f.truncate(size)
        f.seek(0)
        f.write(IN_HEADER.pack(IN_MAGIC, IN_VERSION, len(regions), size))
        for typ, o, ln in regions:
            f.write(IN_REGION.pack(typ, 0, o, ln))
    return size


def _copy(src, dst):
    n = 0
    while True:
        b = src.read(1 << 20)
        if not b:
            return n
        dst.write(b)
        n += len(b)


def check_input(data):
    """Validate an input disk image (bytes) against io-format.md: the rules the guest enforces.
    Returns {type: (offset, length)}; raises ValueError naming the first rule broken."""
    if len(data) < SECTOR or len(data) % SECTOR:
        raise ValueError("disk size %d is not a positive multiple of %d" % (len(data), SECTOR))
    magic, version, count, size = IN_HEADER.unpack_from(data, 0)
    if magic != IN_MAGIC:
        raise ValueError("bad magic")
    if version != IN_VERSION:
        raise ValueError("unsupported version %d" % version)
    if not 1 <= count <= MAX_REGIONS:
        raise ValueError("region count %d out of 1..%d" % (count, MAX_REGIONS))
    if size != len(data):
        raise ValueError("disk_size %d is not the device size %d" % (size, len(data)))
    table_end = IN_HEADER.size + count * IN_REGION.size
    if any(data[24:IN_HEADER.size]) or any(data[table_end:SECTOR]):
        raise ValueError("reserved header bytes not zero")
    regions, prev_end = {}, SECTOR
    for i in range(count):
        typ, flags, off, length = IN_REGION.unpack_from(data, IN_HEADER.size + i * IN_REGION.size)
        if typ not in (ARGV, ENV, STDIN, MODULE) or typ in regions:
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

    def __repr__(self):
        return "Output(status=%r, stdout=%d B, stderr=%d B, truncated=%r, error=%r)" % (
            self.status, len(self.stdout), len(self.stderr), self.truncated, self.error)


def parse_output(path, size):
    """Parse the output disk at `path`, of the size the host created (`size`, a multiple of
    512): bytes beyond it are ignored. Raises only for a bad `size` (a host bug), never for
    malformed content."""
    if not isinstance(size, int) or size < SECTOR or size % SECTOR:
        raise ValueError("output disk size must be a positive multiple of %d" % SECTOR)
    res = Output()
    with open(path, "rb") as f:
        data = f.read(size)
    end = len(data)
    cap = max(end - STATUS_RESERVE, 0)  # stdout/stderr records end at or before this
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
            if flags or length == 0 or length > MAX_RECORD or length > cap - min(pos, cap):
                res.error = "bad %s record at %d" % ("stdout" if typ == 1 else "stderr", at)
                return res
            (res.stdout if typ == OUT_STDOUT else res.stderr).extend(data[pos:pos + length])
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
