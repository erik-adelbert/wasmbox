"""The blessed runtimes (ADR 0009 decision 11, #150): unikernel/blessed.json, and the build of
their .aot files.

build: for each runtime, fetch its wasm by URL (or reuse a download), check the download's and
the wasm's sha256 (a zip's member extracted first), then compile it with the pinned wamrc
bundle through wbaot (its jail, its output checks: magic, version, no LSE atomic). The bundle
must be the one the list pins (its SHA256SUMS' sha256) and wbaot's flags the list's. An .aot
whose sha256 isn't the pinned one is refused: nothing is written for it, and the build fails.
Output: <work>/out/blessed/<name>.aot (0644) and blessed.txt (what is there, from what, and
what was refused). Before anything else, the build removes the .aot of each runtime it builds
and any .aot the list doesn't name: a refusal leaves no file, never an older one.

Usage: python3 unikernel/host/wbblessed.py build [--only NAME] [--modules DIR]
  --modules DIR  where downloads are kept and reused (default <work>/out/blessed/src)
"""
import hashlib
import json
import os
import stat
import sys

HERE = os.path.dirname(os.path.realpath(__file__))
sys.path.insert(0, HERE)
import wbaot  # noqa: E402

LIST = os.path.join(os.path.dirname(HERE), "blessed.json")
DOWNLOAD_MAX = 1 << 30
HEX64 = set("0123456789abcdef")


class BlessedError(RuntimeError):
    pass


def _hex(v):
    return isinstance(v, str) and len(v) == 64 and set(v) <= HEX64


def load(path=LIST):
    """The list, checked for shape: every pin a sha256, names unique and plain."""
    with open(path) as f:
        data = json.load(f)
    if data.get("version") != 1:
        raise BlessedError("%s: unknown version" % path)
    w = data.get("wamrc") or {}
    if not _hex(w.get("bundle_sha256sums")) or not isinstance(w.get("flags"), list):
        raise BlessedError("%s: wamrc pins" % path)
    if not all(isinstance(f, str) and f.startswith("--") for f in w["flags"]):
        raise BlessedError("%s: wamrc flags" % path)
    names, wasms = set(), set()
    runtimes = data.get("runtimes")
    if not isinstance(runtimes, list) or not runtimes:
        raise BlessedError("%s: no runtimes" % path)
    for r in runtimes:
        if not isinstance(r, dict):
            raise BlessedError("%s: a runtime that isn't an object" % path)
        n = r.get("name")
        if not (isinstance(n, str) and n.isascii() and n.isalnum() and n.islower()) or \
                n in names:
            raise BlessedError("%s: bad or repeated name %r" % (path, n))
        names.add(n)
        # #151 picks a runtime by its wasm's sha256: one wasm, one runtime.
        if r.get("wasm_sha256") in wasms:
            raise BlessedError("%s: %s: a wasm_sha256 another runtime has" % (path, n))
        wasms.add(r.get("wasm_sha256"))
        m = r.get("member")
        if m is not None and not (isinstance(m, str) and m and not m.startswith("/") and
                                  ".." not in m.split("/")):
            raise BlessedError("%s: %s: member" % (path, n))
        for k in ("url_sha256", "wasm_sha256", "aot_sha256"):
            if not _hex(r.get(k)):
                raise BlessedError("%s: %s: %s is not a sha256" % (path, n, k))
        if not str(r.get("url", "")).startswith("https://"):
            raise BlessedError("%s: %s: url must be https" % (path, n))
        for k, top in (("wasm_size", wbaot.WASM_MAX), ("aot_size", wbaot.OUT_MAX)):
            v = r.get(k)
            if type(v) is not int or not 0 < v <= top:
                raise BlessedError("%s: %s: %s" % (path, n, k))
    return data


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def match(path, blessed=None):
    """The runtime whose wasm the file at path is, byte for byte, or None (#151). Size first, a
    stat, so most modules are never read; then the bytes read once (wbaot.read_module: no
    symlink, a regular file) and their sha256. The digest only selects the .aot: the wasm itself
    isn't packed on the blessed path."""
    blessed = blessed or load()
    try:
        size = os.stat(path).st_size
    except OSError:
        return None
    candidates = [r for r in blessed["runtimes"] if r["wasm_size"] == size]
    if not candidates:
        return None
    try:
        data = wbaot.read_module(path)
    except (wbaot.CompileError, OSError):
        return None  # not readable as a module: not blessed (the run then says why)
    digest = sha256(data)
    for r in candidates:
        if len(data) == r["wasm_size"] and digest == r["wasm_sha256"]:
            return r
    return None


def aot_file(work, r):
    return os.path.join(work, "out", "blessed", r["name"] + ".aot")


def read_aot(path, r):
    """The blessed .aot's bytes, checked before every boot (decision 11): opened with O_NOFOLLOW,
    a regular file, read once, exactly the pinned sha256 and size; no stat shortcut. The caller
    packs these bytes. Raises BlessedError, which refuses the run."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    except OSError as e:
        raise BlessedError("the blessed %s.aot: %s" % (r["name"], e))
    with os.fdopen(fd, "rb") as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            raise BlessedError("the blessed %s.aot is not a regular file" % r["name"])
        data = f.read(r["aot_size"] + 1)
    got = sha256(data)
    if len(data) != r["aot_size"] or got != r["aot_sha256"]:
        raise BlessedError("the blessed %s.aot is not the pinned one (sha256 %s, %d bytes; "
                           "pinned %s, %d): refused" % (r["name"], got, len(data),
                                                        r["aot_sha256"], r["aot_size"]))
    return data


def fetch(r, cache):
    """The runtime's download, from cache if its sha256 matches, else by curl (pinned)."""
    import subprocess
    import tempfile
    name = os.path.basename(r["url"])
    path = os.path.join(cache, name)
    if os.path.isfile(path):
        with open(path, "rb") as f:
            data = f.read()
        if sha256(data) == r["url_sha256"]:
            return data
    os.makedirs(cache, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=cache, prefix=".part-", delete=False) as t:
        part = t.name
    try:
        subprocess.run(["curl", "-sSfL", "--proto", "=https", "--proto-redir", "=https",
                        "--max-filesize", str(DOWNLOAD_MAX), "--retry", "3", "-o", part,
                        r["url"]], check=True)
        with open(part, "rb") as f:
            data = f.read()
        if sha256(data) != r["url_sha256"]:
            raise BlessedError("%s: download sha256 %s, pinned %s" % (
                r["name"], sha256(data), r["url_sha256"]))
        os.rename(part, path)
    finally:
        if os.path.exists(part):
            os.unlink(part)
    return data


def wasm_of(r, download):
    """The runtime's wasm: the download itself, or its zip member; checked against the pin."""
    import io
    import zipfile
    data = download
    if r.get("member"):
        with zipfile.ZipFile(io.BytesIO(download)) as z:
            data = z.read(r["member"])
    if len(data) != r["wasm_size"] or sha256(data) != r["wasm_sha256"]:
        raise BlessedError("%s: wasm sha256 %s (%d bytes), pinned %s (%d)" % (
            r["name"], sha256(data), len(data), r["wasm_sha256"], r["wasm_size"]))
    return data


def check_bundle(blessed, bundle):
    """The bundle is the pinned one (verified file by file), and wbaot's flags the list's."""
    got = wbaot.verify_bundle(bundle)
    want = blessed["wamrc"]["bundle_sha256sums"]
    if got != want:
        raise BlessedError("the wamrc bundle's SHA256SUMS is %s, the list pins %s" % (got, want))
    if list(wbaot.WAMRC_FLAGS) != blessed["wamrc"]["flags"]:
        raise BlessedError("wbaot's wamrc flags %s aren't the list's %s" % (
            list(wbaot.WAMRC_FLAGS), blessed["wamrc"]["flags"]))
    return got


def build(work, only=None, modules=None, log=sys.stdout, blessed=None, out=None,
          compile_kw=None, fetcher=None):
    """blessed (a loaded list), out, compile_kw (wbaot.compile's, e.g. a stand-in wamrc) and
    fetcher (r, modules -> bytes): for tests."""
    import tempfile
    blessed = blessed or load()
    bundle = wbaot.bundle_dir(work)
    out = out or os.path.join(work, "out", "blessed")
    os.makedirs(out, exist_ok=True)
    # Before anything can fail: no .aot of a runtime being built, and none the list doesn't
    # name, stays from an earlier build. Only a file this build checks gets written back.
    listed = {r["name"] for r in blessed["runtimes"]}
    for name in os.listdir(out):
        base, ext = os.path.splitext(name)
        if ext == ".aot" and (base not in listed or not only or base == only) or \
                name.startswith(".part-"):
            os.unlink(os.path.join(out, name))
    sums = check_bundle(blessed, bundle)
    modules = modules or os.path.join(out, "src")
    lines, bad = ["bundle SHA256SUMS: %s" % sums, "flags: %s" % " ".join(wbaot.WAMRC_FLAGS)], []
    for r in blessed["runtimes"]:
        if only and r["name"] != only:
            continue
        wasm = wasm_of(r, (fetcher or fetch)(r, modules))
        target = os.path.join(out, r["name"] + ".aot")
        # the jail; magic, version and LSE checked
        aot = wbaot.compile_to(wasm, bundle, **(compile_kw or {}))
        got = sha256(aot)
        if got != r["aot_sha256"] or len(aot) != r["aot_size"]:
            bad.append("%s: .aot sha256 %s (%d bytes), pinned %s (%d)" % (
                r["name"], got, len(aot), r["aot_sha256"], r["aot_size"]))
            continue
        t = tempfile.NamedTemporaryFile(dir=out, prefix=".part-", delete=False)
        try:
            with t:
                t.write(aot)
                t.flush()
                os.fsync(t.fileno())
            os.chmod(t.name, 0o644)
            os.rename(t.name, target)
        finally:
            if os.path.exists(t.name):
                os.unlink(t.name)
        log.write("blessed: %s ok (%s)\n" % (r["name"], got))
    # What is there now, each file hashed again (an --only build keeps the others).
    for r in blessed["runtimes"]:
        p = os.path.join(out, r["name"] + ".aot")
        try:
            with open(p, "rb") as f:
                got = sha256(f.read())
        except FileNotFoundError:
            continue
        if got == r["aot_sha256"]:
            lines.append("%s: %s, wasm %s, .aot %s (%d bytes)" % (
                r["name"], r["version"], r["wasm_sha256"], got, r["aot_size"]))
    with open(os.path.join(out, "blessed.txt"), "w") as f:
        f.write("\n".join(lines + bad) + "\n")
    if bad:
        raise BlessedError("refused, not the pinned bytes:\n  " + "\n  ".join(bad))


def main():
    import argparse
    import subprocess
    import zipfile
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build")
    b.add_argument("--only")
    b.add_argument("--modules")
    a = ap.parse_args()
    import wbcli
    try:
        build(wbcli.work_dir(), a.only, a.modules)
    except (BlessedError, wbaot.CompileError, OSError, ValueError,
            subprocess.CalledProcessError, KeyError, zipfile.BadZipFile) as e:
        sys.stderr.write("wbblessed: %s\n" % e)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
