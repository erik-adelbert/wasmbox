#!/usr/bin/env python3
"""The host's output-disk parser, then copy-back (unikernel/host/wbio.py): one input is the
output disk a guest left, which the host treats as hostile (io-format.md, Trust).

parse_output must never raise, whatever the disk holds, and must return what model() below
reads from the same bytes: the streams' bytes, each grant's spans and skip record, the
status, with and without a small --max-output. Each grant's
spans then go through copy_back as the CLI calls it (hostfuzz.copy_back has the checks), here
whatever the status says; the CLI copies back only after an exit."""
import os
import struct

import hostfuzz
from hostfuzz import Finding, wbio

CAP = 256  # --max-output for the second parse
# The guest's tree records are 256 KiB chunks but a grant's last, more than an input holds:
# here a chunk is 64 bytes, so a grant's second and later records are in reach.
wbio.COPY_OUT_CHUNK = CHUNK = 64
KINDS = {1: "exit", 2: "trap", 3: "refused", 4: "fuel", 5: "output-limit"}


def model(d, cap, scap):
    """What io-format.md lets the records in `d` (the disk's bytes) mean, written here from
    the format and not from wbio's code. Records end at or before `cap`, stream records at or
    before `scap`. Returns (stdout, stderr, {grant: spans}, {grant: skip}, status, truncated);
    status is None where the host must report an error."""
    out, err, spans, skips, pos = b"", b"", {}, {}, 0
    bad = (out, err, spans, skips, None, False)
    while len(d) - pos >= 8:
        typ, flags, zero, n = struct.unpack_from("<BBHI", d, pos)
        pos += 8
        if zero or typ not in (1, 2, 3, 4):
            break
        if typ == 3:  # status: code and kind; a code only with an exit
            if n != 8 or flags & ~1 or len(d) - pos < 8:
                break
            code, kind = struct.unpack_from("<II", d, pos)
            if kind not in KINDS or (code and KINDS[kind] != "exit"):
                break
            return out, err, spans, skips, (KINDS[kind], code), bool(flags & 1)
        if n == 0 or n > 1 << 30 or pos + n > (cap if typ == 4 else scap):
            break
        if typ == 4:  # tree: the grant in the low bits, 0x80 for a skip record
            g = flags & 0x7f
            if g >= 8 or (flags & 0x80 and n != 16):
                break
            if flags & 0x80:
                spans.setdefault(g, [])
                skips[g] = struct.unpack_from("<IIQ", d, pos)
            elif spans.get(g) and spans[g][-1][1] != CHUNK:
                break  # only a grant's last record is shorter than a chunk
            else:
                spans.setdefault(g, []).append((pos, n))
        elif flags:
            break
        elif typ == 1:
            out += d[pos:pos + n]
        else:
            err += d[pos:pos + n]
        bad = (out, err, spans, skips, None, False)
        pos += n
    return bad


def test_one_input(data):
    work = hostfuzz.scratch()
    size = max(wbio.SECTOR, -(-len(data) // wbio.SECTOR) * wbio.SECTOR)
    disk = os.path.join(work, "out.img")
    with open(disk, "wb") as f:
        f.write(data)
        f.truncate(size)  # the host made the disk: its size is the host's
    padded = data + bytes(size - len(data))
    first = None
    for cap in (None, CAP):
        res = wbio.parse_output(disk, size, cap)
        first = first or res
        if (res.status is None) == (res.error is None):
            raise Finding("parse_output: a status and an error, or neither")
        room = size - wbio.STATUS_RESERVE
        want = model(padded, room, room if cap is None else min(cap, room))
        got = (bytes(res.stdout), bytes(res.stderr),
               {g: t["spans"] for g, t in res.trees.items()},
               {g: t["skip"] for g, t in res.trees.items() if t["skip"] is not None},
               res.status, res.truncated)
        if got != want:
            raise Finding("parse_output isn't the format's reading of the disk (cap %r): "
                          "%r, not %r" % (cap, got[2:], want[2:]))
    for g in sorted(first.trees):  # the parse without --max-output: the most records
        parent = os.path.join(work, "g%d" % g)
        os.mkdir(parent)
        hostfuzz.copy_back(disk, first.trees[g]["spans"], parent)


if __name__ == "__main__":
    hostfuzz.main(test_one_input)
