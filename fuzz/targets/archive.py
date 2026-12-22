#!/usr/bin/env python3
"""The host's copy-back extractor alone (unikernel/host/wbio.py: copy_back, _Spans and
_extract): one input is the newc archive a guest wrote back for a read-write grant, as tree
records' spans on an output disk. The input's first two bytes give the spans' length (0: one
span), so the reader's crossing from one record to the next is covered without archives of
the guest's chunk size (256 KiB). hostfuzz.copy_back has the checks."""
import os

import hostfuzz
from hostfuzz import wbio

GAP = wbio.OUT_RECORD.size  # between spans, as the records' headers are


def test_one_input(data):
    if len(data) < 2:
        return
    step, data = int.from_bytes(data[:2], "little") or len(data), data[2:]
    work = hostfuzz.scratch()
    disk, spans = os.path.join(work, "out.img"), []
    with open(disk, "wb") as f:
        for i in range(0, len(data), step):
            f.write(bytes(GAP))
            spans.append((f.tell(), len(data[i:i + step])))
            f.write(data[i:i + step])
    parent = os.path.join(work, "g")
    os.mkdir(parent)
    hostfuzz.copy_back(disk, spans, parent)


if __name__ == "__main__":
    hostfuzz.main(test_one_input)
