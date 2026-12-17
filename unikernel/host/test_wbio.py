#!/usr/bin/env python3
"""Unit tests for wbio.py: the input disk round-trips through the reference validator, and the
output parser survives hostile disks. Standard library only:
    python3 unikernel/host/test_wbio.py
"""
import io
import os
import random
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import wbio  # noqa: E402

REC = wbio.OUT_RECORD


def rec(typ, payload=b"", flags=0, zero=0, length=None):
    return REC.pack(typ, flags, zero, len(payload) if length is None else length) + payload


def status(code, kind=wbio.KIND_EXIT):
    return rec(wbio.OUT_STATUS, wbio.STATUS.pack(code, kind))


class Tmp(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.TemporaryDirectory()
        self.addCleanup(self.d.cleanup)

    def path(self, name):
        return os.path.join(self.d.name, name)

    def module(self, data=b"\0asm\1\0\0\0"):
        p = self.path("m.wasm")
        with open(p, "wb") as f:
            f.write(data)
        return p

    def disk(self, data, size=None):
        p = self.path("out.img")
        size = wbio._up(len(data) + 1) if size is None else size
        with open(p, "wb") as f:
            f.write(data)
            f.truncate(size)
        return p, size


class InputDisk(Tmp):
    def build(self, argv=("m.wasm",), env=(), stdin=None, module=b"\0asm\1\0\0\0"):
        p = self.path("in.img")
        size = wbio.build_input(p, self.module(module), argv, env, stdin)
        with open(p, "rb") as f:
            data = f.read()
        self.assertEqual(size, len(data))
        return data, wbio.check_input(data)

    def region(self, data, regions, typ):
        off, n = regions[typ]
        return data[off:off + n]

    def test_round_trip(self):
        stdin = bytes(range(256)) * 4097
        data, r = self.build(["m.wasm", "a b", "", "é"], ["A=1", "EMPTY="], io.BytesIO(stdin),
                             module=b"M" * 1000)
        self.assertEqual(self.region(data, r, wbio.ARGV), "m.wasm\0a b\0\0é\0".encode())
        self.assertEqual(self.region(data, r, wbio.ENV), b"A=1\0EMPTY=\0")
        self.assertEqual(self.region(data, r, wbio.STDIN), stdin)
        self.assertEqual(self.region(data, r, wbio.MODULE), b"M" * 1000)

    def test_empty_stdin_and_env(self):
        data, r = self.build(env=(), stdin=io.BytesIO(b""))
        self.assertEqual(r[wbio.ENV][1], 0)
        self.assertEqual(r[wbio.STDIN][1], 0)

    def test_no_stdin(self):
        data, r = self.build(stdin=None)
        self.assertEqual(r[wbio.STDIN][1], 0)

    def test_one_byte_stdin(self):
        data, r = self.build(stdin=io.BytesIO(b"x"))
        self.assertEqual(self.region(data, r, wbio.STDIN), b"x")

    def test_sector_aligned_regions(self):
        data, r = self.build(stdin=io.BytesIO(b"y" * 512))
        for off, _ in r.values():
            self.assertEqual(off % wbio.SECTOR, 0)

    def test_refuses_nul_and_bad_env(self):
        with self.assertRaises(ValueError):
            self.build(argv=["a\0b"])
        with self.assertRaises(ValueError):
            self.build(env=["NOEQUALS"])

    def test_validator_rejects_each_broken_rule(self):
        good, _ = self.build(stdin=io.BytesIO(b"z" * 600))

        def broken(mutate):
            b = bytearray(good)
            mutate(b)
            with self.assertRaises(ValueError):
                wbio.check_input(bytes(b))

        def region(b, i, **kw):
            typ, flags, off, n = wbio.IN_REGION.unpack_from(b, 64 + 24 * i)
            v = dict(typ=typ, flags=flags, off=off, n=n)
            v.update(kw)
            wbio.IN_REGION.pack_into(b, 64 + 24 * i, v["typ"], v["flags"], v["off"], v["n"])

        broken(lambda b: b.__setitem__(slice(0, 1), b"X"))                  # magic
        broken(lambda b: struct.pack_into("<I", b, 8, 2))                   # version
        broken(lambda b: struct.pack_into("<I", b, 12, 0))                  # count 0
        broken(lambda b: struct.pack_into("<I", b, 12, 9))                  # count > 8
        broken(lambda b: struct.pack_into("<Q", b, 16, len(good) + 512))    # disk_size
        broken(lambda b: b.__setitem__(30, 1))                              # reserved
        broken(lambda b: region(b, 0, typ=9))                               # unknown type
        broken(lambda b: region(b, 1, typ=wbio.ARGV))                       # repeated type
        broken(lambda b: region(b, 0, flags=1))                             # flags
        broken(lambda b: region(b, 0, off=513))                             # misaligned
        broken(lambda b: region(b, 0, off=0))                               # inside the header
        broken(lambda b: region(b, 3, off=512))                             # out of order
        broken(lambda b: region(b, 3, n=len(good)))                         # past the end
        broken(lambda b: region(b, 3, n=2**64 - 1))                         # overflow
        broken(lambda b: region(b, 3, off=2**64 - 512, n=1024))             # overflow
        broken(lambda b: struct.pack_into("<I", b, 12, 3))                  # no module (last)
        broken(lambda b: b.__setitem__(slice(512 + 6, 512 + 7), b"x"))      # argv not NUL-ended
        broken(lambda b: b.__setitem__(slice(0, len(b)), b[:-512]) or None)  # size mismatch


class OutputDisk(Tmp):
    def parse(self, data, size=None):
        p, size = self.disk(data, size)
        return wbio.parse_output(p, size)

    def test_make_output_reserves_status(self):
        p = self.path("o.img")
        size = wbio.make_output(p, 100)
        self.assertEqual(size, 512)
        self.assertEqual(os.path.getsize(p), 512)
        self.assertEqual(wbio.make_output(p, 497), 1024)  # 497 + 16 > 512

    def test_normal_run(self):
        r = self.parse(rec(1, b"out1 ") + rec(2, b"err") + rec(1, b"out2") + status(3))
        self.assertEqual(r.stdout, b"out1 out2")
        self.assertEqual(r.stderr, b"err")
        self.assertEqual(r.records, [(1, b"out1 "), (2, b"err"), (1, b"out2")])
        self.assertEqual(r.status, ("exit", 3))
        self.assertFalse(r.truncated)
        self.assertIsNone(r.error)

    def test_binary_output_unchanged(self):
        blob = bytes(range(256)) * 10
        r = self.parse(rec(1, blob) + status(0))
        self.assertEqual(r.stdout, blob)

    def test_kinds(self):
        self.assertEqual(self.parse(status(-1, wbio.KIND_TRAP)).status, ("trap", -1))
        self.assertEqual(self.parse(status(0, wbio.KIND_REFUSED)).status, ("refused", 0))

    def test_truncated(self):
        r = self.parse(rec(1, b"abc", flags=wbio.OUT_TRUNCATED) + status(0))
        self.assertTrue(r.truncated)
        self.assertEqual(r.status, ("exit", 0))

    def test_zeroed_disk_is_no_status(self):
        r = self.parse(b"")
        self.assertIsNone(r.status)
        self.assertIn("no status", r.error)

    def test_output_kept_when_killed(self):
        r = self.parse(rec(1, b"partial") + rec(2, b"too"))
        self.assertEqual((r.stdout, r.stderr, r.status), (b"partial", b"too", None))

    def test_hostile_headers(self):
        cases = {
            "overrun": rec(1, length=10**6),
            "max length": rec(1, length=2**32 - 1),
            "unknown type": rec(7, b"x") + status(0),
            "bad flags": rec(1, b"x", flags=2) + status(0),
            "nonzero pad": rec(1, b"x", zero=1) + status(0),
            "status too short": rec(3, b"\0\0\0\0"),
            "status too long": rec(3, b"\0" * 12),
            "status flagged": rec(3, wbio.STATUS.pack(0, 1), flags=1),
            "unknown kind": status(0, kind=9),
            "type 0 with length": rec(0, length=5),
        }
        for name, data in cases.items():
            with self.subTest(name):
                r = self.parse(data)
                self.assertIsNone(r.status, name)
                self.assertIsNotNone(r.error, name)

    def test_record_up_to_the_last_byte(self):
        size = 512
        payload = b"x" * (size - REC.size)
        r = self.parse(rec(1, payload), size)
        self.assertEqual(r.stdout, payload)
        self.assertIsNone(r.status)

    def test_header_split_by_end_of_disk(self):
        size = 512
        data = rec(1, b"x" * (size - 2 * REC.size - 4)) + b"\1\0\0\0"
        r = self.parse(data, size)
        self.assertIn("no status", r.error)

    def test_bytes_past_size_ignored(self):
        p = self.path("big.img")
        with open(p, "wb") as f:
            f.write(rec(1, b"x" * 600))  # the record runs past the 512 bytes we created
        r = wbio.parse_output(p, 512)
        self.assertIsNone(r.status)
        self.assertIn("overruns", r.error)

    def test_random_disks_never_raise(self):
        rnd = random.Random(0x37)
        for i in range(3000):
            n = rnd.choice([0, 7, 8, 16, 100, 512, 4096])
            data = bytes(rnd.getrandbits(8) for _ in range(n))
            if i % 3 == 0:  # plausible prefixes reach deeper
                data = rec(rnd.choice([1, 2]), data[:rnd.randrange(n + 1)]) + data
            r = self.parse(data, wbio._up(len(data) + 1))
            self.assertLessEqual(len(r.stdout) + len(r.stderr), len(data))
            self.assertTrue(r.status is None or r.status[0] in wbio.KINDS.values())


if __name__ == "__main__":
    unittest.main(verbosity=1)
