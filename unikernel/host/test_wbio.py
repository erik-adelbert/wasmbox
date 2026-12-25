#!/usr/bin/env python3
"""Unit tests for wbio.py: the input disk round-trips through the reference validator, and the
output parser survives hostile disks. Standard library only:
    python3 unikernel/host/test_wbio.py
"""
import io
import os
import random
import shutil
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
        size = wbio._up(len(data) + wbio.STATUS_RESERVE + 1) if size is None else size
        with open(p, "wb") as f:
            f.write(data)
            f.truncate(size)
        return p, size


class InputDisk(Tmp):
    def build(self, argv=("m.wasm",), env=(), stdin=None, module=b"\0asm\1\0\0\0",
              params=None, aot=False):
        p = self.path("in.img")
        size = wbio.build_input(p, self.module(module), argv, env, stdin, params=params)
        with open(p, "rb") as f:
            data = f.read()
        self.assertEqual(size, len(data))
        return data, wbio.check_input(data, aot=aot)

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

    def test_refuses_bad_argv_and_env(self):
        for argv, env in ((["a\0b"], ()), ([], ()), (["m"], ["NOEQUALS"]), (["m"], ["=v"]),
                          (["m", "x" * 65536], ()), (["m"], ["A=" + "x" * 65536])):
            with self.subTest(argv=argv, env=env), self.assertRaises(ValueError):
                self.build(argv=argv, env=env)

    def test_iterators_are_not_consumed_twice(self):
        data, r = self.build(argv=(a for a in ["m.wasm", "x"]), env=(e for e in ["A=1"]))
        self.assertEqual(self.region(data, r, wbio.ENV), b"A=1\0")
        self.assertEqual(self.region(data, r, wbio.ARGV), b"m.wasm\0x\0")

    def test_validator_rejects_each_broken_rule(self):  # each case names the rule it breaks
        good, _ = self.build(stdin=io.BytesIO(b"z" * 600))

        def broken(mutate, rule):
            b = bytearray(good)
            mutate(b)
            with self.assertRaisesRegex(ValueError, rule):
                wbio.check_input(bytes(b))

        def region(b, i, **kw):
            typ, flags, off, n = wbio.IN_REGION.unpack_from(b, 64 + 24 * i)
            v = dict(typ=typ, flags=flags, off=off, n=n)
            v.update(kw)
            wbio.IN_REGION.pack_into(b, 64 + 24 * i, v["typ"], v["flags"], v["off"], v["n"])

        broken(lambda b: b.__setitem__(slice(0, 1), b"X"), 'bad magic')                  # magic
        broken(lambda b: struct.pack_into("<I", b, 8, 3), 'unsupported version')                   # version
        broken(lambda b: struct.pack_into("<I", b, 8, 2), 'params: tag')     # v2 needs its params
        broken(lambda b: struct.pack_into("<I", b, 12, 0), 'region count')                  # count 0
        broken(lambda b: struct.pack_into("<I", b, 12, 9), 'region count')                  # count > 8
        broken(lambda b: struct.pack_into("<Q", b, 16, len(good) + 512), 'disk_size')    # disk_size
        broken(lambda b: b.__setitem__(30, 1), 'reserved header')                              # reserved
        broken(lambda b: region(b, 0, typ=9), 'bad or repeated type')                               # unknown type
        broken(lambda b: region(b, 1, typ=wbio.ARGV), 'bad or repeated type')                       # repeated type
        broken(lambda b: region(b, 0, flags=1), 'flags not zero')                             # flags
        broken(lambda b: region(b, 0, off=513), 'misaligned')                             # misaligned
        broken(lambda b: region(b, 0, off=0), 'misaligned')                               # inside the header
        broken(lambda b: region(b, 3, off=512), 'misaligned or out of order')                             # out of order
        broken(lambda b: region(b, 3, n=len(good)), 'past the end')                         # past the end
        broken(lambda b: region(b, 3, n=2**64 - 1), 'past the end')                         # overflow
        broken(lambda b: region(b, 3, off=2**64 - 512, n=1024), 'past the end')             # overflow
        broken(lambda b: struct.pack_into("<I", b, 12, 3)
               or b.__setitem__(slice(64 + 72, 64 + 96), bytes(24)),
               'required region type 4')                  # no module (last)
        broken(lambda b: b.__setitem__(slice(512 + 6, 512 + 7), b"x"), 'argv empty or not NUL')
        broken(lambda b: b.__setitem__(slice(200, 201), b"x"), 'reserved header')  # table padding
        broken(lambda b: region(b, 0, n=0), 'argv empty')                   # empty argv      # argv not NUL-ended
        broken(lambda b: b.__setitem__(slice(0, len(b)), b[:-512]) or None, 'disk_size')  # size mismatch


    PARAMS = dict(tag="0123456789abcdef", memory=1 << 20, out_cap=4096, tree_cap=0, fuel=0)

    def test_version_2_round_trip(self):
        data, _ = self.build(params=wbio.pack_params(**self.PARAMS))
        self.assertEqual(struct.unpack_from("<I", data, 8)[0], wbio.IN_VERSION_PARAMS)
        self.assertEqual(wbio.unpack_params(data), self.PARAMS)
        p = dict(self.PARAMS, tag="7", tree_cap=1 << 40, fuel=(1 << 31) - 1)
        data, _ = self.build(params=wbio.pack_params(**p))
        self.assertEqual(wbio.unpack_params(data), p)

    def test_version_1_has_no_params(self):
        data, _ = self.build()
        self.assertEqual(struct.unpack_from("<I", data, 8)[0], wbio.IN_VERSION)
        self.assertFalse(any(data[64 + 4 * 24:512]))

    def test_pack_params_refuses_what_the_guest_refuses(self):
        for k, v in (("tag", ""), ("tag", "0" * 17), ("tag", "ABC"), ("tag", "g"),
                     ("memory", 0), ("memory", 65535), ("memory", 65536 + 1),
                     ("memory", (1 << 32) + 65536), ("fuel", 1 << 31), ("fuel", -1),
                     ("out_cap", -1), ("tree_cap", 1 << 64)):
            with self.subTest(**{k: v}), self.assertRaises(ValueError):
                wbio.pack_params(**dict(self.PARAMS, **{k: v}))

    def test_in_place_into_a_fixed_disk(self):  # a pooled slot's in.img (ADR 0006)
        p = self.path("slot.img")
        with open(p, "wb") as f:
            f.truncate(64 * 1024)
        mod = self.module(b"\0asm\1\0\0\0")
        n = wbio.build_input(p, mod, ["m.wasm", "x"], ["A=1"], io.BytesIO(b"in"),
                             params=wbio.pack_params(**self.PARAMS), size=64 * 1024)
        self.assertEqual(n, 64 * 1024)
        with open(p, "rb") as f:
            data = f.read()
        self.assertEqual(len(data), 64 * 1024)
        r = wbio.check_input(data)
        self.assertEqual(self.region(data, r, wbio.STDIN), b"in")
        self.assertEqual(self.region(data, r, wbio.ARGV), b"m.wasm\0x\0")

    def test_in_place_never_grows_the_disk(self):
        mod = self.module(b"\0asm\1\0\0\0")
        big = self.module(b"\0asm\1\0\0\0" + bytes(8192))
        for label, kw in (("stdin", dict(stdin=io.BytesIO(b"s" * 5000))),
                          ("module", dict(module=big)),
                          ("argv", dict(argv=["m", "a" * 5000]))):
            with self.subTest(label):
                p = self.path("small.img")
                with open(p, "wb") as f:
                    f.truncate(4096)
                with self.assertRaisesRegex(ValueError, "more than the disk"):
                    wbio.build_input(p, kw.get("module", mod), kw.get("argv", ["m"]),
                                     stdin=kw.get("stdin"), size=4096)
                self.assertEqual(os.path.getsize(p), 4096)
        p = self.path("odd.img")
        with open(p, "wb") as f:
            f.truncate(4096)
        with self.assertRaisesRegex(ValueError, "not 8192 bytes"):
            wbio.build_input(p, mod, ["m"], size=8192)

    def fixed(self, name, size, fill=b"\0"):
        p = self.path(name)
        with open(p, "wb") as f:
            f.write(fill * size)
        return p

    def test_in_place_more_overflows(self):
        mod = self.module(b"\0asm\1\0\0\0")
        for label, kw in (("env", dict(env=["A=" + "e" * 5000])),
                          ("tree", dict(tree=b"t" * 5000))):
            with self.subTest(label):
                p = self.fixed("ov.img", 4096)
                with self.assertRaisesRegex(ValueError, "more than the disk"):
                    wbio.build_input(p, mod, ["m"], size=4096, **kw)
                self.assertEqual(os.path.getsize(p), 4096)
        p = self.fixed("thousand.img", 1000)
        with self.assertRaisesRegex(ValueError, "not 1000 bytes"):
            wbio.build_input(p, mod, ["m"], size=1000)

    def test_in_place_exact_fit_and_zero_past_the_regions(self):
        mod = self.module(b"\0asm\1\0\0\0")  # 8 bytes
        # header sector, argv "m\0" (one sector), env empty, stdin empty, the module: 3 sectors
        p = self.fixed("exact.img", 1536)
        wbio.build_input(p, mod, ["m"], size=1536)
        with open(p, "rb") as f:
            data = f.read()
        r = wbio.check_input(data)
        end = max(o + n for o, n in r.values())
        self.assertEqual(end, 1024 + 8)
        self.assertFalse(any(data[end:]))
        with self.assertRaisesRegex(ValueError, "more than the disk"):
            wbio.build_input(self.fixed("short.img", 1024), mod, ["m"], size=1024)

    def test_in_place_refuses_before_writing(self):
        mod = self.module(b"\0asm\1\0\0\0")
        for label, kw in (("params", dict(params=b"x" * 5)),
                          ("tree", dict(tree=_Huge(wbio.MAX_TREE + 1)))):
            with self.subTest(label):
                p = self.fixed("untouched.img", 8192)
                with self.assertRaises(ValueError):
                    wbio.build_input(p, mod, ["m"], size=8192, **kw)
                with open(p, "rb") as f:
                    self.assertFalse(any(f.read()))

    def test_in_place_over_a_stale_v2_header(self):  # the whole sector is rewritten
        mod = self.module(b"\0asm\1\0\0\0")
        p = self.fixed("stale.img", 8192)
        wbio.build_input(p, mod, ["m"], params=wbio.pack_params(**self.PARAMS), size=8192)
        wbio.build_input(p, mod, ["m"], size=8192)
        with open(p, "rb") as f:
            data = f.read()
        wbio.check_input(data)
        self.assertEqual(struct.unpack_from("<I", data, 8)[0], wbio.IN_VERSION)

    def test_validator_rejects_each_broken_param(self):
        good, _ = self.build(params=wbio.pack_params(**self.PARAMS))
        at = wbio.IN_PARAMS_AT

        def broken(mutate, rule):
            b = bytearray(good)
            mutate(b)
            with self.assertRaisesRegex(ValueError, rule):
                wbio.check_input(bytes(b))

        broken(lambda b: b.__setitem__(slice(at, at + 16), bytes(16)), 'params: tag')  # empty
        broken(lambda b: b.__setitem__(slice(at, at + 1), b"G"), 'params: tag')  # not hex
        broken(lambda b: b.__setitem__(slice(at + 1, at + 2), b"\0"), 'params: tag')  # NUL inside
        broken(lambda b: struct.pack_into("<Q", b, at + 16, 0), 'params: memory')
        broken(lambda b: struct.pack_into("<Q", b, at + 16, 65536 + 512), 'params: memory')
        broken(lambda b: struct.pack_into("<Q", b, at + 16, (1 << 32) + 65536), 'params: memory')
        broken(lambda b: struct.pack_into("<I", b, at + 40, 1 << 31), 'params: fuel')
        broken(lambda b: b.__setitem__(at + 44, 1), 'reserved header')  # after the block
        broken(lambda b: b.__setitem__(511, 1), 'reserved header')
        broken(lambda b: b.__setitem__(at - 1, 1), 'reserved header')  # between table and block
        # The same bytes in a version 1 header are reserved.
        v1, _ = self.build()
        b = bytearray(v1)
        b[at] = ord("a")
        with self.assertRaisesRegex(ValueError, 'reserved header'):
            wbio.check_input(bytes(b))

    # Version 3, the AOT mark (ADR 0009 decision 3).

    def test_version_3_round_trip(self):
        data, _ = self.build(params=wbio.pack_params(**self.PARAMS, aot=True), aot=True)
        self.assertEqual(struct.unpack_from("<I", data, 8)[0], wbio.IN_VERSION_AOT)
        self.assertEqual(wbio.header_version(data), 3)
        self.assertEqual(wbio.unpack_params(data, aot=True), dict(self.PARAMS, aot=1))
        self.assertEqual(struct.unpack_from("<I", data, wbio.IN_PARAMS_AT + 44)[0], 1)

    def test_version_3_keeps_every_region_intact(self):
        # The version 3 block is 4 bytes longer than version 2's: the header sector must still
        # be one sector, and argv (the region right after it) untouched.
        for aot in (False, True):
            data, r = self.build(["io_args.wasm", "one", "two"], ["A=b"],
                                 params=wbio.pack_params(**self.PARAMS, aot=aot), aot=aot)
            self.assertEqual(self.region(data, r, wbio.ARGV), b"io_args.wasm\0one\0two\0")
            self.assertEqual(self.region(data, r, wbio.ENV), b"A=b\0")
            self.assertEqual(self.region(data, r, wbio.MODULE), b"\0asm\1\0\0\0")
            # In place, as the pool writes a slot's disk.
            p = self.path("fixed.img")
            with open(p, "wb") as f:
                f.truncate(1 << 20)
            wbio.build_input(p, self.module(), ["io_args.wasm", "one"], params=wbio.pack_params(
                **self.PARAMS, aot=aot), size=1 << 20)
            with open(p, "rb") as f:
                fixed = f.read()
            self.assertEqual(len(fixed), 1 << 20)
            rf = wbio.check_input(fixed, aot=aot)
            self.assertEqual(self.region(fixed, rf, wbio.ARGV), b"io_args.wasm\0one\0")

    def test_each_kernel_takes_only_its_versions(self):
        v3, _ = self.build(params=wbio.pack_params(**self.PARAMS, aot=True), aot=True)
        v2, _ = self.build(params=wbio.pack_params(**self.PARAMS))
        v1, _ = self.build()
        with self.assertRaisesRegex(ValueError, 'unsupported version 3'):
            wbio.check_input(v3)  # the product and fuel kernels
        for old, n in ((v1, 1), (v2, 2)):
            with self.assertRaisesRegex(ValueError, 'unsupported version %d' % n):
                wbio.check_input(old, aot=True)  # the aot kernel

    def test_an_aot_run_takes_no_fuel(self):
        with self.assertRaisesRegex(ValueError, 'no fuel'):
            wbio.pack_params(**dict(self.PARAMS, fuel=1), aot=True)

    def test_validator_rejects_each_broken_aot_param(self):
        good, _ = self.build(params=wbio.pack_params(**self.PARAMS, aot=True), aot=True)
        at = wbio.IN_PARAMS_AT

        def broken(mutate, rule):
            b = bytearray(good)
            mutate(b)
            with self.assertRaisesRegex(ValueError, rule):
                wbio.check_input(bytes(b), aot=True)

        broken(lambda b: struct.pack_into("<I", b, at + 44, 0), 'params: aot')
        broken(lambda b: struct.pack_into("<I", b, at + 44, 2), 'params: aot')
        broken(lambda b: struct.pack_into("<I", b, at + 40, 1), 'params: fuel in an AOT run')
        broken(lambda b: b.__setitem__(at + 48, 1), 'reserved header')  # after the block
        broken(lambda b: b.__setitem__(at - 1, 1), 'reserved header')  # between table and block
        broken(lambda b: struct.pack_into("<Q", b, at + 16, 0), 'params: memory')
        # A version 2 header with the mark's bytes set: they are reserved there.
        v2, _ = self.build(params=wbio.pack_params(**self.PARAMS))
        b = bytearray(v2)
        struct.pack_into("<I", b, at + 44, 1)
        with self.assertRaisesRegex(ValueError, 'reserved header'):
            wbio.check_input(bytes(b))


class _Huge:
    """Stands in for a region larger than a limit without allocating it: only its length is
    read before build_input refuses it."""

    def __init__(self, n):
        self.n = n

    def __len__(self):
        return self.n


class Rootfs(Tmp):
    def test_rootfs_is_mount_points_only(self):
        p = self.path("r.cpio")
        wbio.write_rootfs(p)
        with open(p, "rb") as f:
            data = f.read()
        self.assertEqual(data[:6], b"070701")
        self.assertIn(b"dev\0", data)
        self.assertIn(b"tmp\0", data)
        self.assertEqual(wbio.read_cpio(p), {})  # directories only
        self.assertEqual(len(data) % 4, 0)


class OutputDisk(Tmp):
    def parse(self, data, size=None):
        p, size = self.disk(data, size)  # noqa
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
        self.assertEqual(r.status, ("exit", 3))
        self.assertFalse(r.truncated)
        self.assertIsNone(r.error)

    def test_binary_output_unchanged(self):
        blob = bytes(range(256)) * 10
        r = self.parse(rec(1, blob) + status(0))
        self.assertEqual(r.stdout, blob)

    def test_kinds(self):
        self.assertEqual(self.parse(status(0, wbio.KIND_TRAP)).status, ("trap", 0))
        self.assertEqual(self.parse(status(2**32 - 1)).status, ("exit", 2**32 - 1))
        self.assertEqual(self.parse(status(0, kind=wbio.KIND_FUEL)).status, ("fuel", 0))
        self.assertEqual(self.parse(status(0, wbio.KIND_REFUSED)).status, ("refused", 0))

    def test_truncated_flag_on_status(self):
        r = self.parse(rec(1, b"abc") + rec(wbio.OUT_STATUS, wbio.STATUS.pack(0, 1),
                                            flags=wbio.STATUS_TRUNCATED))
        self.assertTrue(r.truncated)
        self.assertEqual((r.status, r.stdout), (("exit", 0), b"abc"))

    def test_output_at_the_cap_then_status(self):
        size = 512
        payload = b"x" * (size - wbio.STATUS_RESERVE - REC.size)  # ends exactly at the cap
        r = self.parse(rec(1, payload) + status(7), size)
        self.assertEqual((r.status, len(r.stdout)), (("exit", 7), len(payload)))

    def test_output_into_the_reserve_is_refused(self):
        size = 512
        payload = b"x" * (size - wbio.STATUS_RESERVE - REC.size + 1)
        r = self.parse(rec(1, payload), size)
        self.assertIsNone(r.status)
        self.assertEqual(r.stdout, b"")

    def test_bad_size_argument(self):
        p, _ = self.disk(status(0))
        for size in (-1, 0, None, 100, 512.0):
            with self.subTest(size=size), self.assertRaises(ValueError):
                wbio.parse_output(p, size)

    def test_memory_bounded_by_disk(self):
        # 1-byte records alternating streams: output kept is the payload only.
        size = 64 * 1024
        data = b"".join(rec(1 + i % 2, b"z") for i in range((size - 16) // 9)) + status(0)
        r = self.parse(data[:size], size)
        self.assertLessEqual(len(r.stdout) + len(r.stderr), size // 9 + 1)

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
            "stream flags": rec(1, b"x", flags=1) + status(0),
            "empty stream record": rec(1) + status(0),
            "status bad flags": rec(3, wbio.STATUS.pack(0, 1), flags=2),
            "trap with code": status(5, kind=wbio.KIND_TRAP),
            "refused with code": status(1, kind=wbio.KIND_REFUSED),
            "fuel with code": status(1, kind=wbio.KIND_FUEL),
            "nonzero pad": rec(1, b"x", zero=1) + status(0),
            "status too short": rec(3, b"\0\0\0\0"),
            "status too long": rec(3, b"\0" * 12),
            "unknown kind": status(0, kind=9),
            "type 0 with length": rec(0, length=5),
        }
        for name, data in cases.items():
            with self.subTest(name):
                r = self.parse(data)
                self.assertIsNone(r.status, name)
                self.assertIsNotNone(r.error, name)


    def test_header_split_by_end_of_disk(self):
        size = 512
        data = rec(1, b"x" * (size - wbio.STATUS_RESERVE - REC.size)) + b"\3\0\0\0"
        r = self.parse(data, size)  # a status header cut short: no status, output kept
        self.assertIsNone(r.status)
        self.assertEqual(len(r.stdout), size - wbio.STATUS_RESERVE - REC.size)

    def test_bytes_past_size_ignored(self):
        p = self.path("big.img")
        with open(p, "wb") as f:
            f.write(rec(1, b"x" * 600))  # the record runs past the 512 bytes we created
        r = wbio.parse_output(p, 512)
        self.assertIsNone(r.status)
        self.assertIn("bad stdout record", r.error)

    def test_random_disks_never_raise(self):
        rnd = random.Random(0x37)
        for i in range(3000):
            n = rnd.choice([0, 7, 8, 16, 100, 512, 4096])
            data = bytes(rnd.getrandbits(8) for _ in range(n))
            if i % 3 == 0:  # plausible prefixes reach deeper
                data = rec(rnd.choice([1, 2]), data[:rnd.randrange(n + 1)]) + data
            r = self.parse(data)
            self.assertLessEqual(len(r.stdout) + len(r.stderr), len(data))
            self.assertTrue(r.status is None or r.status[0] in wbio.KINDS.values())


class Tree(unittest.TestCase):
    """Directory grants (ADR 0007): build_tree packs, check_tree validates like the guest."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.a = os.path.join(self.tmp, "a")
        os.makedirs(os.path.join(self.a, "sub"))
        with open(os.path.join(self.a, "sub", "f"), "wb") as f:
            f.write(b"data")

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def test_round_trip(self):
        t = wbio.build_tree([(self.a, "/a", False)], 1 << 20)
        wbio.check_tree(t)
        self.assertIn(b"sub/f\0", t)
        self.assertIn(b"TRAILER!!!", t)

    def test_build_input_carries_it(self):
        t = wbio.build_tree([(self.a, "/a", False)], 1 << 20)
        disk = os.path.join(self.tmp, "in.img")
        mod = os.path.join(self.tmp, "m.wasm")
        with open(mod, "wb") as f:
            f.write(b"\0asm\1\0\0\0")
        wbio.build_input(disk, mod, ["m"], tree=t)
        with open(disk, "rb") as f:
            regions = wbio.check_input(f.read())
        self.assertEqual(regions[wbio.TREE][1], len(t))

    def test_refusals(self):
        os.symlink("/etc", os.path.join(self.a, "l"))
        with self.assertRaises(wbio.GrantError):
            wbio.build_tree([(self.a, "/a", False)], 1 << 20)
        os.remove(os.path.join(self.a, "l"))
        for grants in ([(self.a, "/a", False), (self.a, "/a/b", False)],
                       [(self.a, "rel", False)], [(self.a, "/a:b", False)],
                       [(self.a, "/a", False)] * 9):
            with self.assertRaises(wbio.GrantError):
                wbio.build_tree(grants, 1 << 20)
        with self.assertRaises(wbio.GrantError):
            wbio.build_tree([(self.a, "/a", False)], 100)  # over the limit

    def test_rw_refuses_another_filesystem(self):
        """A mount inside a read-write grant: copy-back would empty it. Faked: the device of
        "sub" differs."""
        real = os.stat

        def fake(name, *a, **k):
            st = real(name, *a, **k)
            if name == "sub":
                v = list(st)
                v[2] += 1  # st_dev
                return os.stat_result(v)
            return st
        wbio.os.stat = fake
        try:
            wbio.build_tree([(self.a, "/a", False)], 1 << 20)  # read-only: fine
            with self.assertRaises(wbio.GrantError) as e:
                wbio.build_tree([(self.a, "/a", True)], 1 << 20)
            self.assertIn("another filesystem", str(e.exception))
        finally:
            wbio.os.stat = real

    def test_check_tree_mutations(self):
        t = bytearray(wbio.build_tree([(self.a, "/a", False)], 1 << 20))
        # 8: the flags (1, read-write, is valid since #62; 2 and 4 are not).
        for off, val in ((0, 0), (0, 9), (4, 1), (8, 4), (8, 2), (12, 0)):
            bad = bytearray(t)
            bad[off] = val
            with self.assertRaises(ValueError):
                wbio.check_tree(bytes(bad))
        with self.assertRaises(ValueError):
            wbio.check_tree(bytes(t) + b"\0\0\0\0")


class InputSize(Tmp):
    def test_matches_build_input(self):
        mod = self.module(b"\0asm\1\0\0\0" + b"x" * 700)
        for argv, env, stdin, tree in ((["m"], [], b"", None),
                                       (["m", "é" * 300], ["A=1"], b"s" * 513, None),
                                       (["m"], [], b"", b"t" * 1000)):
            with self.subTest(argv=len(argv), stdin=len(stdin)):
                p = self.path("size.img")
                got = wbio.build_input(p, mod, argv, env, io.BytesIO(stdin), tree)
                self.assertEqual(wbio.input_size(mod, argv, env, len(stdin), tree), got)
                self.assertEqual(os.path.getsize(p), got)


class Reap(unittest.TestCase):
    """wasmbox's reap(): each QEMU's own rusage (wait4), not the sum of every child reaped so
    far, which a long-lived pool would report for every run (ADR 0006)."""

    @classmethod
    def setUpClass(cls):
        import wbcli
        cls.wb = wbcli

    def child(self, code):
        import subprocess
        return subprocess.Popen([sys.executable, "-c", code])

    def test_each_child_its_own_cpu_time(self):
        burn = "import time\nt = time.process_time()\nwhile time.process_time() - t < 0.4: pass"
        big = self.child(burn)
        self.wb.reap(big, True)
        small = self.child("pass")
        ru = self.wb.reap(small, True)
        self.assertEqual(small.returncode, 0)
        self.assertLess(ru.ru_utime + ru.ru_stime, 0.3, "the earlier child's CPU time leaked")
        self.assertGreaterEqual(big.rusage.ru_utime + big.rusage.ru_stime, 0.3)

    def test_not_blocking_and_signals(self):
        import signal
        p = self.child("import time; time.sleep(30)")
        self.addCleanup(lambda: p.returncode is None and (p.kill(), p.wait()))
        self.assertIsNone(self.wb.reap(p, False))
        self.assertIsNone(p.returncode)
        os.kill(p.pid, signal.SIGKILL)
        self.assertIsNotNone(self.wb.reap(p, True))
        self.assertEqual(p.returncode, -signal.SIGKILL)
        self.assertIs(self.wb.reap(p, True), p.rusage)  # reaped once; asking again is safe

    def test_stop_kills_and_reaps(self):
        import subprocess
        p = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"],
                             start_new_session=True)
        self.addCleanup(lambda: p.returncode is None and (p.kill(), p.wait()))
        self.wb.stop(p, None)
        self.assertEqual(p.returncode, -9)
        self.assertIsNotNone(p.rusage)

    def test_sigchld_ignored(self):  # inherited SIG_IGN: the kernel reaps; no crash, no spin
        import signal
        old = signal.signal(signal.SIGCHLD, signal.SIG_IGN)
        self.addCleanup(signal.signal, signal.SIGCHLD, old)
        p = self.child("pass")
        self.addCleanup(lambda: p.returncode is None and (p.kill(), p.wait()))
        self.assertIsNone(self.wb.reap(p, True))
        self.assertEqual(p.returncode, 0)
        self.wb.stop(p, None)  # already gone: nothing to kill


class TestImports(unittest.TestCase):
    """What every wasmbox run pays before it starts: the CLI's imports (#83, #230)."""

    def test_the_cli_loads_no_jail_at_import(self):
        import subprocess
        # Against what the bare interpreter already holds (a site hook may load some).
        code = ("import sys; sys.path.insert(0, %r); had = set(sys.modules); import wbcli; "
                "print(' '.join(m for m in ('ctypes', 'wbjail', 'platform', 'secrets', 'hashlib', '_hashlib') "
                "if m in sys.modules and m not in had))"
                % os.path.dirname(os.path.abspath(__file__)))
        r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip(), "", "loaded with the CLI, before any run needs it")


class TestMonitor(Tmp):
    """Which monitor runs the guest (ADR 0013, decision 1), and what Firecracker is given.
    Nothing here starts one: Firecracker needs KVM (unikernel/tests/test_run.py, on the Pi)."""

    def setUp(self):
        super().setUp()
        import argparse
        import wbcli
        self.wb = wbcli
        self.work = self.path("work")
        for d, f in (("firecracker", "firecracker"), ("firecracker", "seccomp.bpf"),
                     ("fc", "wasmbox_fc-arm64")):
            os.makedirs(os.path.join(self.work, "out", d), exist_ok=True)
            open(os.path.join(self.work, "out", d, f), "w").close()
        self.saved = (os.environ.get("WASMBOX_WORK"), wbcli.kvm_usable, wbcli.sys.platform,
                      wbcli.os.uname)
        os.environ["WASMBOX_WORK"] = self.work
        wbcli.kvm_usable = lambda: True
        wbcli.sys.platform = "linux"
        self.addCleanup(self.restore)
        self.fresh = lambda: argparse.Namespace(monitor="auto", accel=None, kernel=None,
                                                pool=None, fuel=None, aot=False)
        self.opts = self.fresh()

    def restore(self):
        work, self.wb.kvm_usable, self.wb.sys.platform, _ = self.saved
        if work is None:
            del os.environ["WASMBOX_WORK"]
        else:
            os.environ["WASMBOX_WORK"] = work

    def pick(self, **kw):
        for k, v in kw.items():
            setattr(self.opts, k, v)
        return self.wb.pick_monitor(self.opts)

    def test_qemu_is_qemu(self):
        self.assertEqual(self.pick(monitor="qemu"), ("qemu", None))

    @unittest.skipUnless(os.uname().machine == "aarch64", "arm64 only")
    def test_auto_takes_firecracker_where_it_can_run(self):
        self.assertEqual(self.pick(), ("firecracker", None))
        self.assertEqual(self.pick(monitor="firecracker"), ("firecracker", None))

    @unittest.skipUnless(os.uname().machine == "aarch64", "arm64 only")
    def test_each_missing_condition_falls_back_with_its_reason(self):
        cases = [(dict(accel="tcg"), "no emulation"), (dict(kernel="k"), "--kernel"),
                 (dict(fuel=5), "the fcfuel kernel isn't built (unikernel/build.sh fcfuel)"),
                 (dict(aot=True), "the fcaot kernel isn't built (unikernel/build.sh fcaot)")]
        for kw, word in cases:
            with self.subTest(word):
                self.opts = self.fresh()
                got = self.pick(**kw)
                self.assertEqual(got[0], "qemu")
                self.assertIn(word, got[1])
                with self.assertRaisesRegex(RuntimeError, "--monitor firecracker: "):
                    self.pick(monitor="firecracker")

    @unittest.skipUnless(os.uname().machine == "aarch64", "arm64 only")
    def test_auto_prefers_cold_firecracker_to_a_pool(self):
        """ADR 0015: the pool is QEMU's. auto leaves it unused where Firecracker runs, and
        says so; firecracker with a pool is an error; qemu uses the pool; and where
        Firecracker can't run, auto keeps the pool."""
        self.assertEqual(self.pick(pool="p"), ("firecracker", None))
        self.assertEqual((self.opts.pool, self.opts.pool_skipped), (None, "p"))
        self.opts = self.fresh()
        with self.assertRaisesRegex(RuntimeError, "--monitor firecracker: --pool: a QEMU pool"):
            self.pick(monitor="firecracker", pool="p")
        self.opts = self.fresh()
        self.assertEqual(self.pick(monitor="qemu", pool="p"), ("qemu", None))
        self.assertEqual((self.opts.pool, self.opts.pool_skipped), ("p", None))
        self.opts = self.fresh()
        got = self.pick(pool="p", accel="tcg")
        self.assertEqual((got[0], self.opts.pool, self.opts.pool_skipped), ("qemu", "p", None))
        self.assertIn("no emulation", got[1])

    @unittest.skipUnless(os.uname().machine == "aarch64", "arm64 only")
    def test_an_unused_pools_directory_is_still_state(self):
        """G3: a grant over the directory of a pool that auto left unused is refused as
        before (other runs' disks are there)."""
        d = self.path("pooldir")
        os.makedirs(d)
        self.pick(pool=os.path.join(d, "pool.sock"))
        self.opts.rootfs = None
        self.assertEqual(self.opts.pool, None)
        self.assertIn(("the pool's directory", os.path.realpath(d), "pool"),
                      [(w, os.path.realpath(p), k) for w, p, k in self.wb.state_dirs(self.opts)])

    def test_the_default_is_auto(self):
        """ADR 0013 decision 1, decided 2026-12-25: auto unless $WASMBOX_MONITOR says."""
        import subprocess
        exe = os.path.join(os.path.dirname(os.path.abspath(__file__)), "wasmbox")
        env = {k: v for k, v in os.environ.items() if k != "WASMBOX_MONITOR"}
        r = subprocess.run([sys.executable, exe, "run", "--help"], capture_output=True,
                           text=True, env=env)
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(os.path.join(os.path.dirname(exe), "wbcli.py")) as f:
            src = f.read()
        self.assertIn('default=os.environ.get("WASMBOX_MONITOR") or "auto"', src)

    @unittest.skipUnless(os.uname().machine == "aarch64", "arm64 only")
    def test_fuel_and_compiled_runs_take_their_own_kernels(self):
        """--fuel and AOT under Firecracker (#240): the fuel and aot kernels' code built for
        it, never the product's (no metering, no AOT loader)."""
        for kw, variant in ((dict(), "fc"), (dict(fuel=5), "fcfuel"), (dict(aot=True), "fcaot")):
            with self.subTest(variant):
                self.opts = self.fresh()
                d = os.path.join(self.work, "out", variant)
                os.makedirs(d, exist_ok=True)
                open(os.path.join(d, "wasmbox_fc-arm64"), "w").close()
                self.assertEqual(self.pick(**kw), ("firecracker", None))
                self.assertEqual(self.wb.fc_kernel(self.opts),
                                 os.path.join(d, "wasmbox_fc-arm64"))
        self.assertEqual(self.wb.fc_kernel(),
                         os.path.join(self.work, "out", "fc", "wasmbox_fc-arm64"))
        # A link in the kernel's place is not the build's file.
        self.opts = self.fresh()
        k = os.path.join(self.work, "out", "fcaot", "wasmbox_fc-arm64")
        os.remove(k)
        os.symlink(os.path.join(self.work, "out", "fc", "wasmbox_fc-arm64"), k)
        self.assertIn("the fcaot kernel isn't built", self.pick(aot=True)[1])

    def test_marked_disks_and_firecrackers_kernels(self):
        """The test launcher's rule (ADR 0009 decision 4): fc and fcfuel refuse the AOT mark
        themselves and may be handed a marked disk; fcaot, which would run it, never."""
        out = os.path.realpath(os.path.join(self.work, "out"))
        v = self.wb.kernel_variant
        self.assertEqual(v(os.path.join(out, "fc", "wasmbox_fc-arm64")), "fc")
        self.assertEqual(v(os.path.join(out, "product", "wasmbox_qemu-arm64")), "product")
        self.assertIsNone(v(os.path.join(out, "fc", "wasmbox_qemu-arm64")))
        self.assertIsNone(v(os.path.join(out, "product", "wasmbox_fc-arm64")))
        self.assertIsNone(v(os.path.join(out, "elsewhere", "fc", "wasmbox_fc-arm64")))
        self.assertEqual(v(os.path.join(out, "fcaot", "wasmbox_fc-arm64")), "fcaot")
        for k in ("fc", "fcfuel"):
            self.assertIn(k, self.wb.MARK_KERNELS)
        for k in ("aot", "fcaot"):
            self.assertNotIn(k, self.wb.MARK_KERNELS)

    def test_fuel_reaches_the_guests_command_line(self):
        import json
        run = self.path("run-fuel")
        os.mkdir(run)
        self.wb.fc_command("/k/kernel", "/r/rootfs.cpio", run, "ab" * 8, 161, 64 << 20, fuel=77)
        with open(os.path.join(run, "fc.json")) as f:
            args = json.load(f)["boot-source"]["boot_args"]
        self.assertRegex(args, r" -f 77( |$)")
        self.assertIn(" console=ttyS0 ", args.split(" -- ")[0] + " ")

    @unittest.skipUnless(os.uname().machine == "aarch64", "arm64 only")
    def test_no_kvm_no_binary_no_kernel(self):
        self.wb.kvm_usable = lambda: False
        self.assertIn("KVM", self.pick()[1])
        self.wb.kvm_usable = lambda: True
        os.remove(os.path.join(self.work, "out", "firecracker", "seccomp.bpf"))
        self.assertIn("Firecracker's filter isn't built", self.pick()[1])
        os.remove(os.path.join(self.work, "out", "fc", "wasmbox_fc-arm64"))
        self.assertIn("the fc kernel isn't built", self.pick()[1])
        os.remove(os.path.join(self.work, "out", "firecracker", "firecracker"))
        self.assertIn("the Firecracker binary isn't built", self.pick()[1])
        with self.assertRaises(RuntimeError):
            self.pick(monitor="firecracker")

    def test_not_linux(self):
        self.wb.sys.platform = "darwin"
        self.assertEqual(self.pick()[0], "qemu")
        self.assertIn("arm64 Linux", self.pick()[1])

    def test_the_binary_is_the_work_directorys_never_the_paths(self):
        self.assertEqual(self.wb.fc_binary(),
                         os.path.join(self.work, "out", "firecracker", "firecracker"))

    def test_command_and_configuration(self):
        import json
        import stat
        run = self.path("run")
        os.mkdir(run, 0o700)
        cmd = self.wb.fc_command("/k/kernel", "/r/rootfs.cpio", run, "ab" * 8, 161, 64 << 20,
                                 1 << 20, 4096)
        cfg = os.path.join(run, "fc.json")
        self.assertEqual(cmd, [self.wb.fc_binary(), "--no-api", "--config-file", cfg,
                               "--level", "Warning", "--seccomp-filter",
                               os.path.join(self.work, "out", "firecracker", "seccomp.bpf")])
        self.assertNotIn("--no-seccomp", cmd)
        self.assertEqual(stat.S_IMODE(os.stat(cfg).st_mode), 0o600)
        with open(cfg) as f:
            conf = json.load(f)
        self.assertEqual(sorted(conf), ["boot-source", "drives", "machine-config"])
        self.assertEqual(conf["machine-config"], {"vcpu_count": 1, "mem_size_mib": 161})
        self.assertEqual([(d["drive_id"], d["path_on_host"], d["is_read_only"],
                           d["is_root_device"]) for d in conf["drives"]],
                         [("in", os.path.join(run, "in.img"), True, False),
                          ("out", os.path.join(run, "out.img"), False, False)])
        args = conf["boot-source"]["boot_args"]
        self.assertEqual(args, "wasmbox %s console=ttyS0 ns16550.base=0x40002000 -- -t %s "
                         "-m %d -o %d -T 4096" % (self.wb.FSTAB, "ab" * 8, 64 << 20, 1 << 20))

    def test_qemus_guest_command_line_is_unchanged(self):
        self.assertEqual(self.wb.guest_args("t", 65536, 10, 7, 0),
                         'wasmbox vfs.fstab=[ "none:/:ramfs" "initrd0:/:extract" '
                         '"none:/dev:devfs" ] -- -t t -m 65536 -o 10 -f 7')

    @unittest.skipUnless(os.uname().machine == "aarch64", "arm64 only")
    def test_qemus_filter_asked_for_and_a_blessed_runtime(self):
        got = self.pick(qemu_filter="on")
        self.assertEqual(got[0], "qemu")
        self.assertIn("--qemu-filter on", got[1])
        self.opts = self.fresh()
        # A blessed runtime is a compiled run like another: the fcaot kernel or the reason.
        got = self.pick(aot=True, blessed={"name": "x"})
        self.assertEqual(got[0], "qemu")
        self.assertIn("the fcaot kernel isn't built", got[1])

    @unittest.skipUnless(os.uname().machine == "aarch64", "arm64 only")
    def test_a_link_in_place_of_the_binary_is_not_the_binary(self):
        f = os.path.join(self.work, "out", "firecracker", "firecracker")
        os.remove(f)
        os.symlink("/bin/true", f)
        self.assertIn("the Firecracker binary isn't built", self.pick()[1])

    def finish(self, rc, cpu_ms=None, stopped=None, booted=True):
        """finish() on an output disk the guest never wrote."""
        import argparse
        import types
        out = self.path("out-%d.img" % rc)
        size = wbio.make_output(out, 4096)
        opts = argparse.Namespace(rw=[], max_output=4096, cpu_ms=cpu_ms, timeout=1)
        console = types.SimpleNamespace(booted=booted, text=lambda: "tail")
        result = {"monitor": "firecracker", "confined": True}
        return self.wb.finish(opts, result, out, size, self.wb._Gone(rc), None, stopped,
                              console, 2 if cpu_ms else None)[0]

    def test_firecrackers_exit_codes(self):
        r = self.finish(148)
        self.assertEqual((r["status"], r["error"], r.get("monitor_filter_kill")),
                         ("host-error", self.wb.FC_FILTER_KILL, True))
        for rc in (151, -25):  # its SIGXFSZ handler's exit code, or the signal itself
            r = self.finish(rc)
            self.assertEqual((r["status"], r["error"]), ("host-error", self.wb.FC_FSIZE_KILL))
        r = self.finish(154, cpu_ms=1000)
        self.assertEqual(r["status"], "cpu-limit")
        self.assertIn("Firecracker used more", r["error"])
        self.assertEqual(self.finish(154)["status"], "crash")   # no CPU limit was set
        self.assertEqual(self.finish(0)["status"], "crash")     # it ended without a result
        r = self.finish(1, booted=False)
        self.assertEqual(r["status"], "host-error")
        self.assertIn("Firecracker exit 1", r["error"])

    def test_a_forced_firecracker_that_cannot_run_is_a_usage_error(self):
        import subprocess
        self.module()
        env = dict(os.environ, WASMBOX_WORK=self.path("empty"))
        r = subprocess.run([sys.executable, os.path.join(os.path.dirname(
            os.path.abspath(__file__)), "wasmbox"), "run", "--monitor", "firecracker",
            self.path("m.wasm")], capture_output=True, text=True, env=env)
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertIn("--monitor firecracker: ", r.stderr)


class TestFcSeccomp(unittest.TestCase):
    """fc-seccomp.py: Firecracker's filter cut down. It only ever drops rules."""

    def setUp(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("fc_seccomp", os.path.join(
            os.path.dirname(os.path.abspath(__file__)), "..", "fc-seccomp.py"))
        self.m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.m)

    def default(self):
        def rule(name, *args):
            r = {"syscall": name}
            if args:
                r["args"] = [{"index": i, "type": "dword", "op": "eq", "val": v} for i, v in args]
            return r
        every = [rule(n) for n in sorted(self.m.KEEP - {"ioctl", "mmap"})]
        mmap = [rule("mmap", (3, 0x22), (2, 3)), rule("mmap", (3, 1), (2, 1))]
        vmm = every + mmap + [rule("ioctl", (1, 0x5413)), rule("ioctl", (1, 0xAE01)),
                              rule("socket"), rule("openat"), rule("clone")]
        vcpu = every + mmap + [rule("ioctl", (1, r)) for r in self.m.IOCTL["vcpu"]] + \
            [rule("ioctl", (1, 0x4020AE46)), rule("ioctl", (1, 0xAE03), (2, 131)),
             rule("sendmsg")]
        return {t: {"default_action": "trap", "filter_action": "allow", "filter": f}
                for t, f in (("vmm", vmm), ("vcpu", vcpu), ("api", every), ("blk_worker", every))}

    def test_a_subset_and_no_more(self):
        d = self.default()
        out = self.m.derive(d)
        self.assertEqual(sorted(out), ["api", "vcpu", "vmm"])
        self.assertEqual(out["api"]["filter"], [])
        for t in ("vmm", "vcpu"):
            self.assertEqual((out[t]["default_action"], out[t]["filter_action"]),
                             ("trap", "allow"))
            for r in out[t]["filter"]:
                self.assertIn(r, d[t]["filter"])
            names = {r["syscall"] for r in out[t]["filter"]}
            self.assertFalse(names & self.m.DROP)
            self.assertEqual(names, set(self.m.KEEP) - (self.m.VCPU_NEVER if t == "vcpu"
                                                        else set()))
            self.assertEqual([r["args"][0]["val"] for r in out[t]["filter"]
                              if r["syscall"] == "mmap"], [0x22])
        ioctls = {t: sorted(r["args"][0]["val"] for r in out[t]["filter"]
                            if r["syscall"] == "ioctl") for t in ("vmm", "vcpu")}
        self.assertEqual(ioctls, {"vmm": [0x5413], "vcpu": sorted(self.m.IOCTL["vcpu"])})
        self.assertFalse(self.m.KEEP & self.m.DROP)

    def test_the_monitors_environment(self):
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        import wbcli
        self.assertEqual(wbcli.FC_ENV, {"TZ": "UTC0"})

    def test_a_default_it_doesnt_know_fails(self):
        d = self.default()
        d["vmm"]["filter"].append({"syscall": "pidfd_open"})
        with self.assertRaisesRegex(SystemExit, "not sorted here: pidfd_open"):
            self.m.derive(d)
        d = self.default()
        d["vcpu"]["filter"] = [r for r in d["vcpu"]["filter"]
                               if (r.get("args") or [{}])[0].get("val") != 0xAE80]
        with self.assertRaisesRegex(SystemExit, "vcpu: .*no rule"):
            self.m.derive(d)
        d = self.default()
        d["vmm"]["default_action"] = "allow"
        with self.assertRaisesRegex(SystemExit, "not an allowlist"):
            self.m.derive(d)


if __name__ == "__main__":
    unittest.main(verbosity=1)
