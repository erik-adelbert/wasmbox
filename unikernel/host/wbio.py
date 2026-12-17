"""Run I/O disks for the WasmBox guest (ADR 0004, unikernel/io-format.md).

build_input() writes the input disk; parse_output() reads the output disk the guest wrote.
The output disk is untrusted: parse_output() never trusts a length it hasn't checked against
what remains, never allocates a size taken from the disk, and turns anything malformed into
"no status" with the output found up to that point.

Python standard library only (it runs as is on the Pi and on macOS).
"""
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
OUT_TRUNCATED = 1
STATUS = struct.Struct("<iI")  # code, kind
STATUS_RESERVE = OUT_RECORD.size + STATUS.size  # 16: kept free for the status record
KIND_EXIT, KIND_TRAP, KIND_REFUSED = 1, 2, 3
KINDS = {KIND_EXIT: "exit", KIND_TRAP: "trap", KIND_REFUSED: "refused"}


def _up(n):
    return -(-n // SECTOR) * SECTOR


def _strings(items, what):
    out = bytearray()
    for s in items:
        b = s.encode() if isinstance(s, str) else bytes(s)
        if b"\0" in b:
            raise ValueError("%s entry contains a NUL byte" % what)
        out += b + b"\0"
    return bytes(out)


def build_input(path, module, argv, env=(), stdin=None):
    """Write the input disk to `path`. module: path of the .wasm; argv: argv[0] first;
    env: "NAME=value" strings; stdin: a binary file object (copied in chunks) or None.
    Returns the disk size."""
    for e in env:
        if b"=" not in (e.encode() if isinstance(e, str) else bytes(e)):
            raise ValueError("env entry without '=': %r" % (e,))
    blobs = [(ARGV, _strings(argv, "argv")), (ENV, _strings(env, "env"))]
    with open(path, "wb") as f:
        f.truncate(0)
        off = SECTOR
        regions = []
        for typ, data in blobs:
            f.seek(off)
            f.write(data)
            regions.append((typ, off, len(data)))
            off = _up(off + len(data))
        f.seek(off)
        n = 0
        if stdin is not None:
            n = _copy(stdin, f)
        regions.append((STDIN, off, n))
        off = _up(off + n)
        f.seek(off)
        with open(module, "rb") as m:
            n = _copy(m, f)
        regions.append((MODULE, off, n))
        size = _up(off + n) or SECTOR
        f.truncate(size)
        f.seek(0)
        f.write(IN_HEADER.pack(IN_MAGIC, IN_VERSION, len(regions), size))
        for typ, o, ln in regions:
            f.write(IN_REGION.pack(typ, 0, o, ln))
    return size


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
        raise ValueError("disk_size %d != actual %d" % (size, len(data)))
    if any(data[24:IN_HEADER.size]):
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
    if MODULE not in regions:
        raise ValueError("no module region")
    for typ in (ARGV, ENV):
        if typ in regions:
            off, length = regions[typ]
            if length and data[off + length - 1] != 0:
                raise ValueError("region type %d: strings not NUL-terminated" % typ)
    return regions


def _copy(src, dst):
    n = 0
    while True:
        b = src.read(1 << 20)
        if not b:
            return n
        dst.write(b)
        n += len(b)


def make_output(path, cap):
    """Create a zeroed output disk with room for `cap` bytes of stdout+stderr records (record
    headers included) plus the status record. Returns the disk size."""
    if cap < 0:
        raise ValueError("negative output cap")
    size = _up(cap + STATUS_RESERVE)
    with open(path, "wb") as f:
        f.truncate(size)
    return size


class Output:
    """What parse_output found. status is None when the guest left no valid status record."""

    def __init__(self):
        self.stdout = bytearray()
        self.stderr = bytearray()
        self.records = []  # (stream, bytes) in order, stream 1 or 2
        self.truncated = False
        self.status = None  # (kind name, code)
        self.error = None  # why parsing stopped early, if it did

    def __repr__(self):
        return "Output(status=%r, stdout=%d B, stderr=%d B, truncated=%r, error=%r)" % (
            self.status, len(self.stdout), len(self.stderr), self.truncated, self.error)


def parse_output(path, size):
    """Parse the output disk at `path`, of the size the host created (`size`): bytes beyond it
    are ignored. Never raises on malformed content."""
    res = Output()
    with open(path, "rb") as f:
        data = f.read(size)
    end = len(data)
    pos = 0
    while True:
        if end - pos < OUT_RECORD.size:
            res.error = "no status record: disk ends at %d" % pos
            return res
        typ, flags, zero, length = OUT_RECORD.unpack_from(data, pos)
        pos += OUT_RECORD.size
        if typ == OUT_END and flags == 0 and zero == 0 and length == 0:
            res.error = "no status record: end marker at %d" % (pos - OUT_RECORD.size)
            return res
        if zero != 0 or flags & ~OUT_TRUNCATED:
            res.error = "malformed record header at %d" % (pos - OUT_RECORD.size)
            return res
        if length > end - pos:
            res.error = "record at %d overruns the disk" % (pos - OUT_RECORD.size)
            return res
        if typ in (OUT_STDOUT, OUT_STDERR):
            chunk = data[pos:pos + length]
            (res.stdout if typ == OUT_STDOUT else res.stderr).extend(chunk)
            res.records.append((typ, chunk))
            pos += length
            if flags & OUT_TRUNCATED:
                res.truncated = True
            continue
        if typ == OUT_STATUS and length == STATUS.size and flags == 0:
            code, kind = STATUS.unpack_from(data, pos)
            if kind in KINDS:
                res.status = (KINDS[kind], code)
            else:
                res.error = "unknown status kind %d" % kind
            return res
        res.error = "unexpected record type %d at %d" % (typ, pos - OUT_RECORD.size)
        return res

