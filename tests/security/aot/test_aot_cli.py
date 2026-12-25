#!/usr/bin/env python3
"""The CLI's opt-in --aot and its per-user cache (#148, ADR 0009 decisions 1, 4 and 7).

Through `wasmbox run`, as a user runs it, on the aot kernel (out/aot/), with wamrc from the
pinned bundle (out/wamrc/), each run with a cache of its own ($WASMBOX_AOT_CACHE):
- the modes: a plain run and --interp report mode interp on the product kernel; --aot reports
  mode aot on the aot kernel, the module's output as interpreted, a cache miss then a hit;
- --aot --fuel and --aot --interp are refused before anything runs;
- a compile that fails (a module wamrc rejects) fails the run as a host error with mode aot:
  never a fallback to the interpreter;
- the cache directory: one with group or other bits, a symlink to a good one, or one of
  another uid is refused (host error, nothing compiled into it); a missing one is created 0700;
- a damaged entry is never booted: a flipped byte in the .aot, a .json that doesn't parse, the
  .aot swapped for a symlink, an .aot rewritten with an LSE atomic and its .json made to match
  (a same-uid writer, decision 4: the LSE check still stands); each is removed, the module
  compiled again, the run as before;
- :rw grants over the cache, or over a directory holding it, are refused (decision 4); a
  read-only one isn't (it can't change what boots);
- eviction: past the cap, the least recently used entries go first, never the one just
  inserted; a hit counts as a use;
- a cache under a directory others can write (not sticky) is refused; a bad cache cap fails the
  run before any compile; an entry path the CLI can't remove fails the run, naming it; a store
  that fails still runs the checked compile, the JSON saying it wasn't stored;
- a module given through a symlink runs with --aot as without; a failed compile's JSON still
  names the module's sha256;
- --aot with a --pool that isn't there runs cold, saying why.

With --pool (#149, ADR 0009 decision 2) the same checks run through an --aot pool of the
test's own (`wasmbox pool --aot`, its cgroup WASMBOX_POOL_CGROUP or none): every --aot run that
boots must say path "pooled", and a plain run at that pool goes cold, its kernel not the pool's.
"""
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
sys.path.insert(0, os.path.dirname(HERE))  # tests/security, for wbmon
import wbmon  # noqa: E402
K = wbmon.kernel  # the kernel a result names, for the monitor that ran it
sys.path.insert(0, os.path.join(ROOT, "unikernel", "host"))
sys.dont_write_bytecode = True
import wbaot  # noqa: E402
import wbcache  # noqa: E402
import wbcli  # noqa: E402
import wbpool  # noqa: E402

WORK = wbcli.work_dir()
OUT = os.path.join(WORK, "out")
BUNDLE = wbaot.bundle_dir(WORK)
WASMBOX = os.path.join(ROOT, "unikernel", "host", "wasmbox")
HELLO = os.path.join(OUT, "hello.wasm")
AOT_KERNEL = os.path.join(OUT, "aot", "wasmbox_qemu-arm64")
GREETING = b"hello from wasm"

failures, count = [], 0


def check(name, cond, detail=""):
    global count
    count += 1
    print(("  ok    " if cond else "  FAIL  ") + name + ("" if cond else " %s" % (detail,)))
    if not cond:
        failures.append(name)


# The pooled mode (--pool, #149): an --aot pool of this test's; every --aot run without a
# --pool of its own goes through it, and each that boots must say path "pooled".
POOL = {"sock": None, "proc": None, "paths": []}


def wait_paused(timeout=300):
    end = time.monotonic() + timeout
    while time.monotonic() < end and POOL["proc"].poll() is None:
        try:
            c = wbpool.PoolClient(POOL["sock"])
            try:
                if c.status().get("paused", 0) >= 1:
                    return True
            finally:
                c.close()
        except OSError:
            pass
        time.sleep(0.2)
    return False


def wasmbox(cache, *args, env=None):
    """(exit code, JSON result or None, stdout, stderr) of a `wasmbox run`."""
    args = list(args)
    pooled = POOL["sock"] and "--aot" in args and "--pool" not in args
    if pooled:
        if not wait_paused():
            raise SystemExit("test_aot_cli: the pool has no paused slot")
        args = ["--pool", POOL["sock"]] + args
    e = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", **(env or {}))
    if cache is not None:
        e["WASMBOX_AOT_CACHE"] = cache
    with tempfile.NamedTemporaryFile(suffix=".json") as j:
        p = subprocess.run([sys.executable, WASMBOX, "run", "--json", j.name] + list(args),
                           capture_output=True, env=e, timeout=1200)
        try:
            with open(j.name) as f:
                result = wbmon.note(json.load(f), pinned="--monitor" in args)
        except (OSError, ValueError):
            result = None
    if pooled and result and result.get("kernel"):  # it booted
        POOL["paths"].append((result.get("path"), result.get("kernel"),
                              result.get("pool_fallback")))
    return p.returncode, result, p.stdout, p.stderr


def entries(cache):
    return sorted(n[:-5] for n in os.listdir(cache) if n.endswith(".json"))


def main():
    for f, how in ((os.path.join(BUNDLE, "SHA256SUMS"), "unikernel/build-wamrc.sh"),
                   (AOT_KERNEL, "unikernel/build.sh aot"), (HELLO, "unikernel/build.sh")):
        if not os.path.isfile(f):
            print("test_aot_cli: missing %s (%s)" % (f, how))
            return 1
    scratch = tempfile.mkdtemp(prefix="wasmbox-aot-cli-test.")
    os.chmod(scratch, 0o700)
    log = None
    try:
        if "--pool" in sys.argv[1:]:
            cgroup = os.environ.get("WASMBOX_POOL_CGROUP") or "none"
            POOL["sock"] = os.path.join(scratch, "pool", "pool.sock")
            os.environ["WASMBOX_MONITOR"] = "qemu"  # the pool is QEMU's (ADR 0015)
            log = open(os.path.join(scratch, "pool.log"), "wb")
            POOL["proc"] = subprocess.Popen(
                [sys.executable, WASMBOX, "pool", "--aot", "--dir", os.path.dirname(POOL["sock"]),
                 "--size", "1", "--cgroup", cgroup], stdout=subprocess.DEVNULL, stderr=log)
        return run(scratch)
    finally:
        if POOL["proc"]:
            POOL["proc"].terminate()
            try:
                POOL["proc"].wait(60)
            except subprocess.TimeoutExpired:
                POOL["proc"].kill()
            log.close()
        shutil.rmtree(scratch, ignore_errors=True)


def leftovers():
    """The CLI's private .aot copies (wasmbox-aot.*) in the temporary directory."""
    t = tempfile.gettempdir()
    return {n for n in os.listdir(t) if n.startswith("wasmbox-aot.")}


def run(scratch):
    before = leftovers()

    def fresh(name):
        return os.path.join(scratch, name)  # missing: the CLI creates it

    # The modes.
    cache = fresh("cache")
    rc, r, out, err = wasmbox(cache, HELLO)
    check("a plain run: mode interp, the product kernel",
          rc == 0 and r and r["mode"] == "interp" and r["kernel"] == K(r, "product") and
          GREETING in out and not os.path.exists(cache), (rc, r and r.get("mode"), err[-300:]))
    rc, r, out, err = wasmbox(cache, "--interp", HELLO)
    check("--interp: mode interp, the product kernel",
          rc == 0 and r and r["mode"] == "interp" and r["kernel"] == K(r, "product"), (rc, err[-300:]))
    rc, r, out, err = wasmbox(cache, "--aot", HELLO)
    first = r
    check("--aot: mode aot, the aot kernel, the module's output, compiled (cache miss)",
          rc == 0 and r and r["mode"] == "aot" and r["kernel"] == K(r, "aot") and
          r["aot_cache"] == "miss" and GREETING in out, (rc, r, err[-400:]))
    st = os.lstat(cache)
    check("--aot: the cache created, this user's, mode 0700, one entry",
          st.st_uid == os.getuid() and st.st_mode & 0o777 == 0o700 and len(entries(cache)) == 1,
          (oct(st.st_mode), entries(cache)))
    rc, r, out, err = wasmbox(cache, "--aot", HELLO)
    check("--aot again: a cache hit, the same .aot, the same output",
          rc == 0 and r and r["aot_cache"] == "hit" and GREETING in out and first and
          r["aot_sha256"] == first["aot_sha256"], (rc, r and r.get("aot_cache"), err[-300:]))
    k = entries(cache)[0]
    aot, meta = os.path.join(cache, k + ".aot"), os.path.join(cache, k + ".json")
    check("the entry's .json records the .aot's sha256 and size",
          json.load(open(meta)) == {"v": 1, "sha256": first["aot_sha256"],
                                    "size": os.path.getsize(aot)})

    # Refused before anything runs.
    for extra in (["--fuel", "1000"], ["--interp"]):
        rc, r, out, err = wasmbox(cache, "--aot", *extra, HELLO)
        check("--aot %s refused" % extra[0], rc == 2 and b"--aot" in err and r is None,
              (rc, err[-300:]))

    # No fallback.
    junk = os.path.join(scratch, "junk.wasm")
    with open(junk, "wb") as f:
        f.write(b"\0asm\1\0\0\0" + b"\xff" * 64)
    rc, r, out, err = wasmbox(cache, "--aot", junk)
    check("a module wamrc rejects: host error, mode aot, nothing run, nothing cached; the "
          "JSON still names the module's sha256",
          rc == 126 and r and r["status"] == "host-error" and r["mode"] == "aot" and
          "wamrc" in (r.get("error") or "") and "kernel" not in r and
          r.get("module_sha256") == hashlib.sha256(open(junk, "rb").read()).hexdigest() and
          len(entries(cache)) == 1, (rc, r, err[-300:]))
    alias = os.path.join(scratch, "alias.wasm")
    os.symlink(HELLO, alias)
    rc, r, out, err = wasmbox(cache, "--aot", alias)
    check("--aot on a module given through a symlink: runs, as the interpreter does (a hit)",
          rc == 0 and r and r["aot_cache"] == "hit" and GREETING in out, (rc, err[-300:]))

    # The cache directory.
    loose = fresh("loose")
    os.mkdir(loose, 0o700)
    os.chmod(loose, 0o750)
    rc, r, out, err = wasmbox(loose, "--aot", HELLO)
    check("a cache directory with group bits (0750) refused, nothing written",
          rc == 126 and r and r["status"] == "host-error" and "0700" in r["error"] and
          os.listdir(loose) == [], (rc, r and r.get("error")))
    link = fresh("link")
    os.symlink(cache, link)
    rc, r, out, err = wasmbox(link, "--aot", HELLO)
    check("a cache path that is a symlink (to a good cache) refused",
          rc == 126 and r and "symlink" in (r.get("error") or ""), (rc, r and r.get("error")))
    real_getuid = os.getuid
    try:
        os.getuid = lambda: real_getuid() + 1
        wbcache.open_dir(cache)
        why = None
    except wbcache.CacheError as e:
        why = str(e)
    finally:
        os.getuid = real_getuid
    check("a cache directory of another uid refused (as that uid would see it)",
          why is not None and ("this user's" in why or "another user's" in why), why)
    shared = fresh("shared")
    os.mkdir(shared, 0o700)
    os.chmod(shared, 0o777)  # writable by others, not sticky: the cache could be moved away
    rc, r, out, err = wasmbox(os.path.join(shared, "aot"), "--aot", HELLO)
    check("a cache under a directory others can write (not sticky) refused",
          rc == 126 and r and "writable by others" in (r.get("error") or ""),
          (rc, r and r.get("error")))
    rc, r, out, err = wasmbox(cache, "--aot", HELLO, env={"WASMBOX_AOT_CACHE_MAX": "lots"})
    check("a bad WASMBOX_AOT_CACHE_MAX fails the run before any compile",
          rc == 126 and r and "WASMBOX_AOT_CACHE_MAX" in (r.get("error") or ""),
          (rc, r and r.get("error")))

    # Damaged entries: removed, recompiled, never booted.
    def damaged(label, damage):
        damage()
        rc, r, out, err = wasmbox(cache, "--aot", HELLO)
        check("%s: removed, compiled again, the run as before" % label,
              rc == 0 and r and (r["aot_cache"] or "").startswith("bad entry") and
              r["aot_sha256"] == first["aot_sha256"] and GREETING in out and
              hashlib.sha256(open(aot, "rb").read()).hexdigest() == first["aot_sha256"],
              (rc, r and r.get("aot_cache"), err[-300:]))

    def flip():
        with open(aot, "r+b") as f:
            f.seek(os.path.getsize(aot) // 2)
            b = f.read(1)
            f.seek(-1, 1)
            f.write(bytes([b[0] ^ 0x40]))

    def bad_json():
        with open(meta, "w") as f:
            f.write("{not json")

    def symlinked():
        decoy = os.path.join(scratch, "decoy.aot")
        shutil.copy(aot, decoy)
        os.unlink(aot)
        os.symlink(decoy, aot)

    def lse_matching():
        data = bytearray(open(aot, "rb").read())
        code = wbaot.aot_code(bytes(data))
        start = bytes(data).find(code)  # the code's first word, in the file
        word = struct.unpack_from("<I", data, start)[0]
        struct.pack_into("<I", data, start, 0xb8200041)  # ldadd w0, w1, [x2]
        check("(the LSE plant replaced a real code word)", word != 0xb8200041)
        with open(aot, "wb") as f:
            f.write(data)
        with open(meta, "w") as f:
            json.dump({"v": 1, "sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}, f)

    damaged("a flipped byte in the .aot", flip)
    damaged("a .json that doesn't parse", bad_json)
    damaged("the .aot swapped for a symlink", symlinked)
    damaged("an LSE atomic planted, the .json made to match", lse_matching)

    good = open(aot, "rb").read()
    os.unlink(meta)
    os.mkdir(meta)  # a directory where the .json goes: the CLI can't remove it
    rc, r, out, err = wasmbox(cache, "--aot", HELLO)
    check("an entry path that is a directory: a host error naming it, nothing booted",
          rc == 126 and r and "remove it by hand" in (r.get("error") or "") and
          "kernel" not in r, (rc, r and r.get("error")))
    os.rmdir(meta)

    # A store that fails (a full disk, say): the checked compile still runs, the JSON says so.
    real_write = wbcache._write_atomic
    info = {}
    try:
        wbcache._write_atomic = lambda *a: (_ for _ in ()).throw(OSError(28, "No space left"))
        data = wbcache.compiled(open(HELLO, "rb").read(), BUNDLE, cache=fresh("full"),
                                info=info)
    finally:
        wbcache._write_atomic = real_write
    check("a failed store: the compile's bytes returned, aot_cache says not stored",
          data == good and "not stored" in info.get("aot_cache", ""), info)

    # Grants over the cache.
    for host, label in ((cache, "the cache"), (scratch, "a directory holding the cache")):
        rc, r, out, err = wasmbox(cache, "--aot", "--dir", host + ":/c:rw", HELLO)
        check(":rw grant of %s refused" % label,
              rc == 2 and b"AOT cache" in err, (rc, err[-300:]))
    rc, r, out, err = wasmbox(cache, "--aot", "--dir", cache + ":/c", HELLO)
    check("a read-only grant of the cache runs", rc == 0 and GREETING in out, (rc, err[-300:]))

    # Eviction, in-process, on small stand-in entries.
    ev = fresh("evict")
    wbcache.open_dir(ev)
    for i, name in enumerate(("a", "b", "c")):
        wbcache.put(ev, name * 64, b"x" * 1000, limit=1 << 20)
        os.utime(os.path.join(ev, name * 64 + ".json"), (time.time() - 100 + i,) * 2)
    with open(os.path.join(ev, "a" * 64 + ".aot"), "wb") as f:
        f.write(good)  # a real .aot, so that get() takes it: a hit, a use
    with open(os.path.join(ev, "a" * 64 + ".json"), "w") as f:
        json.dump({"v": 1, "sha256": hashlib.sha256(good).hexdigest(), "size": len(good)}, f)
    os.utime(os.path.join(ev, "a" * 64 + ".json"), (time.time() - 200,) * 2)
    check("(the stand-in entry a is a hit)", wbcache.get(ev, "a" * 64)[0] == good)
    wbcache.put(ev, "d" * 64, b"x" * 1000, limit=len(good) + 1500)
    check("eviction: past the cap the least recently used go (b, c), not a used one or the "
          "new one", entries(ev) == ["a" * 64, "d" * 64], entries(ev))
    wbcache.put(ev, "e" * 64, b"x" * 1000, limit=500)
    check("eviction: the entry just inserted stays, even alone over the cap",
          entries(ev) == ["e" * 64], entries(ev))

    # The pool.
    # The pool is QEMU's (ADR 0015): its cases name QEMU, whatever the suite's monitor.
    rc, r, out, err = wasmbox(cache, "--monitor", "qemu", "--aot", "--pool",
                              os.path.join(scratch, "no.sock"), HELLO)
    check("--aot with a --pool that isn't there: cold, the reason given",
          rc == 0 and r and r["path"] == "cold" and "no pool" in (r.get("pool_fallback") or "")
          and r["mode"] == "aot", (rc, r and r.get("pool_fallback"), err[-300:]))
    if wbmon.ASKED == "auto" and not POOL["sock"]:
        # auto prefers a cold Firecracker run to the pool and says so; where Firecracker
        # can't run it keeps the pool (here: none there, so the same fallback as above).
        rc, r, out, err = wasmbox(cache, "--aot", "--pool", os.path.join(scratch, "no.sock"),
                                  HELLO)
        fc = bool(r) and r.get("monitor") == "firecracker"
        check("auto with a --pool: cold under Firecracker, the pool unused and said so; or "
              "QEMU, which looks for the pool",
              rc == 0 and r and r["path"] == "cold" and r["mode"] == "aot" and (
                  "ADR 0015" in (r.get("pool_skipped") or "") and "pool_fallback" not in r
                  if fc else "no pool" in (r.get("pool_fallback") or "")
                  and "pool_skipped" not in r),
              (rc, r and {k: r.get(k) for k in ("monitor", "pool_skipped", "pool_fallback")},
               err[-300:]))
    if POOL["sock"]:
        wait_paused()
        rc, r, out, err = wasmbox(cache, "--pool", POOL["sock"], HELLO)
        check("pooled: a plain run at the --aot pool goes cold (its kernel isn't the pool's)",
              rc == 0 and r and r["path"] == "cold" and r["mode"] == "interp" and
              r["kernel"] == K(r, "product") and "of that kernel" in (r.get("pool_fallback") or ""),
              (rc, r and r.get("pool_fallback")))
        check("pooled: every --aot run that booted ran in the pool's slots (%d runs)"
              % len(POOL["paths"]), len(POOL["paths"]) >= 8 and
              all(p == "pooled" and k == "aot" for p, k, _ in POOL["paths"]), POOL["paths"])
        wait_paused()
        rc, r, out, err = wasmbox(cache, "--kernel", AOT_KERNEL, "--pool", POOL["sock"], HELLO)
        check("pooled: the aot kernel named without --aot at the --aot pool: cold, refused by "
              "the aot kernel (a wasm, no AOT mark)",
              r and r["path"] == "cold" and r["status"] == "refused" and
              "its own kernel" in (r.get("pool_fallback") or ""),
              (rc, r and (r.get("status"), r.get("pool_fallback"))))

    check("no private .aot copy left in %s" % tempfile.gettempdir(),
          leftovers() <= before, leftovers() - before)
    wbmon.report(check)
    print("test_aot_cli: %d/%d passed" % (count - len(failures), count))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
