"""The per-user AOT cache (ADR 0009 decision 7, #148): the .aot files the jailed wamrc made
(wbaot), so that a module is compiled once per user, not once per run.

- The key is the sha256 of the module's sha256, the bundle's SHA256SUMS (which covers wamrc,
  libLLVM and wamrc.txt, where the image's digest is recorded), the image digest itself, and
  wamrc's fixed flags (target and CPU among them). A new bundle or new flags: new keys.
- The directory is the user's, mode 0700, checked as the pool checks its root: this user's,
  a real directory (no symlink), no group or other bits at all. Anything else is refused,
  never repaired.
- An entry is KEY.aot and KEY.json ({"v": 1, "sha256", "size"}), each written to a temporary
  name in the directory and renamed into place: the .aot first, then the .json, which makes
  the entry. Only after a successful compile and the output's checks (wbaot.read_output).
- A read opens both with O_NOFOLLOW, requires regular files, re-checks the .aot as wbaot
  checks a fresh output (size bound, magic, version, no LSE atomic) and its sha256 against the
  .json. A mismatch removes the entry: the caller compiles again. This catches corruption, not
  a writer with the user's uid (decision 4): that one could change the CLI too.
- Bounded (MAX_BYTES, $WASMBOX_AOT_CACHE_MAX): after an insert, the least recently used
  entries go first (a hit touches its .json). Concurrent compiles of one key race harmlessly:
  the last rename wins, with the same bytes.
"""
import hashlib
import json
import os
import stat
import tempfile
import time

import wbaot

VERSION = 1
MAX_BYTES = 1 << 30
TMP_PREFIX = ".tmp-"
TMP_STALE_S = 3600  # a temporary file older than this was left by a dead CLI


class CacheError(RuntimeError):
    """The cache can't be used: the run fails (a host error), never silently uncached."""


def cache_home():
    """$XDG_CACHE_HOME if absolute (the XDG spec ignores a relative one), else ~/.cache."""
    base = os.environ.get("XDG_CACHE_HOME", "")
    return base if os.path.isabs(base) else os.path.join(os.path.expanduser("~"), ".cache")


def default_dir():
    """$WASMBOX_AOT_CACHE, else $XDG_CACHE_HOME/wasmbox/aot, else ~/.cache/wasmbox/aot."""
    if os.environ.get("WASMBOX_AOT_CACHE"):
        return os.path.abspath(os.environ["WASMBOX_AOT_CACHE"])
    return os.path.join(cache_home(), "wasmbox", "aot")


def max_bytes():
    v = os.environ.get("WASMBOX_AOT_CACHE_MAX")
    if not v:
        return MAX_BYTES
    try:
        n = int(v)
    except ValueError:
        raise CacheError("WASMBOX_AOT_CACHE_MAX: not a number of bytes: %r" % v)
    if n < 0:
        raise CacheError("WASMBOX_AOT_CACHE_MAX: negative")
    return n


def _check_parents(path):
    """Each directory above the cache: root's or this user's, and writable by no one else
    unless sticky (as /tmp is). Else another user could move the cache away after its check
    and put a directory of theirs in its place."""
    p = os.path.dirname(path)
    while True:
        st = os.stat(p)
        if st.st_uid not in (0, os.getuid()) or \
                (st.st_mode & 0o022 and not st.st_mode & stat.S_ISVTX):
            raise CacheError("the AOT cache %s: %s is another user's or writable by others "
                             "(uid %d, mode %o); refused" % (path, p, st.st_uid,
                                                             stat.S_IMODE(st.st_mode)))
        if p == os.path.dirname(p):
            return
        p = os.path.dirname(p)


def open_dir(path):
    """The cache directory, created 0700 if missing, then checked: this user's, a directory
    and not a symlink, mode 0700 exactly (no group or other bits); its parents as
    _check_parents says."""
    old = os.umask(0o077)
    try:
        os.makedirs(path, 0o700, exist_ok=True)
    except OSError as e:
        raise CacheError("the AOT cache %s: %s" % (path, e))
    finally:
        os.umask(old)
    _check_parents(path)
    st = os.lstat(path)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or \
            stat.S_IMODE(st.st_mode) != 0o700:
        raise CacheError("the AOT cache %s must be a directory of this user's, mode 0700 "
                         "(it is %s, uid %d, mode %o); refused" % (
                             path, "a directory" if stat.S_ISDIR(st.st_mode) else
                             "a symlink" if stat.S_ISLNK(st.st_mode) else "not a directory",
                             st.st_uid, stat.S_IMODE(st.st_mode)))
    return path


def bundle_identity(bundle):
    """What of the bundle goes in the key: its SHA256SUMS' sha256 and the image digest that
    wamrc.txt records. A compile checks the files against SHA256SUMS first (verify_bundle)."""
    try:
        with open(os.path.join(bundle, "SHA256SUMS"), "rb") as f:
            sums = hashlib.sha256(f.read()).hexdigest()
        with open(os.path.join(bundle, "wamrc.txt")) as f:
            image = [ln.split()[-1] for ln in f.read().splitlines() if ln.startswith("image:")]
    except OSError as e:
        raise CacheError("the wamrc bundle: %s" % e)
    if len(image) != 1 or not image[0].startswith("sha256:"):
        raise CacheError("the wamrc bundle: no image digest in wamrc.txt")
    return sums, image[0]


def key(module_sha256, bundle_sums, image_digest, flags=wbaot.WAMRC_FLAGS):
    h = hashlib.sha256()
    for part in ("wasmbox-aot-cache", str(VERSION), module_sha256, bundle_sums, image_digest) \
            + tuple(flags):
        h.update(part.encode() + b"\0")
    return h.hexdigest()


def _paths(cache, k):
    return os.path.join(cache, k + ".aot"), os.path.join(cache, k + ".json")


def _read_small(path, limit=4096):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError("not a regular file")
        data = os.read(fd, limit + 1)
    finally:
        os.close(fd)
    if len(data) > limit:
        raise OSError("too large")
    return data


def remove(cache, k):
    for p in _paths(cache, k):
        try:
            os.unlink(p)
        except FileNotFoundError:
            pass
        except OSError as e:  # a directory planted there, say: not this CLI's to fix
            raise CacheError("the AOT cache: can't remove the bad entry %s (%s); remove it "
                             "by hand" % (p, e))


def get(cache, k):
    """(bytes of the cached .aot, None), or (None, why) on a miss: no entry, or one that
    failed a check (then removed)."""
    aot, meta = _paths(cache, k)
    try:
        m = json.loads(_read_small(meta))
    except FileNotFoundError:
        return None, "miss"
    except (OSError, ValueError) as e:
        remove(cache, k)
        return None, "bad entry (%s), removed" % e
    try:
        if not isinstance(m, dict) or m.get("v") != VERSION:
            raise wbaot.CompileError("metadata of another version")
        data = wbaot.read_output(aot)
        if len(data) != m.get("size") or hashlib.sha256(data).hexdigest() != m.get("sha256"):
            raise wbaot.CompileError("the .aot doesn't match its recorded sha256")
    except FileNotFoundError:
        remove(cache, k)
        return None, "bad entry (no .aot), removed"
    except (wbaot.CompileError, OSError) as e:
        remove(cache, k)
        return None, "bad entry (%s), removed" % e
    try:
        os.utime(meta, follow_symlinks=False)  # the LRU order
    except OSError:
        pass
    return data, None


def _write_atomic(cache, path, data):
    fd, tmp = tempfile.mkstemp(dir=cache, prefix=TMP_PREFIX)  # 0600
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.rename(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def put(cache, k, data, limit=None):
    """Insert an entry: data is a checked .aot (wbaot.compile's result). Then evict."""
    aot, meta = _paths(cache, k)
    _write_atomic(cache, aot, data)
    _write_atomic(cache, meta, json.dumps(
        {"v": VERSION, "sha256": hashlib.sha256(data).hexdigest(), "size": len(data)},
        sort_keys=True).encode())
    evict(cache, max_bytes() if limit is None else limit, keep=k)


def evict(cache, limit, keep=None):
    """Remove the least recently used entries until the .aot files total at most limit bytes,
    never keep (the entry just inserted, which the run is about to boot), and stale
    temporaries and orphans."""
    entries, now = [], time.time()
    try:
        names = os.listdir(cache)
    except OSError:
        return
    for name in names:
        p = os.path.join(cache, name)
        try:
            st = os.lstat(p)
        except OSError:
            continue
        if name.startswith(TMP_PREFIX):
            if now - st.st_mtime > TMP_STALE_S:
                _unlink(p)
            continue
        base, ext = os.path.splitext(name)
        if ext == ".aot" and not os.path.exists(os.path.join(cache, base + ".json")) and \
                now - st.st_mtime > TMP_STALE_S:
            _unlink(p)  # a .aot whose .json never came
        elif ext == ".json":
            try:
                size = os.lstat(os.path.join(cache, base + ".aot")).st_size
            except OSError:
                size = 0
            entries.append((st.st_mtime, base, size))
    total = sum(e[2] for e in entries)
    for _, base, size in sorted(entries):
        if total <= limit:
            break
        if base == keep:
            continue
        remove(cache, base)
        total -= size


def _unlink(p):
    try:
        os.unlink(p)
    except OSError:
        pass


def compiled(module_bytes, bundle, cache=None, compile_kw=None, info=None):
    """The .aot for a module's bytes: from the cache, or compiled by the jailed wamrc and
    inserted. Returns the bytes, and fills info (a dict, also on failure as far as it got):
    "module_sha256", "aot_cache" ("hit", "miss", "bad entry ...", or "... (not stored: why)"
    when the insert failed: the checked compile is used all the same), "aot_sha256". Raises
    wbaot.CompileError or CacheError: no fallback. The bundle is hashed whole
    (verify_bundle) only before a compile: a hit runs none of it, and its key already names
    the bundle's SHA256SUMS."""
    info = {} if info is None else info
    limit = max_bytes()  # a bad value fails before any compile
    cache = open_dir(cache or default_dir())
    module_sha = hashlib.sha256(module_bytes).hexdigest()
    info["module_sha256"] = module_sha
    sums, image = bundle_identity(bundle)
    k = key(module_sha, sums, image)
    data, why = get(cache, k)
    info["aot_cache"] = "hit" if data is not None else why
    if data is None:
        checked = wbaot.verify_bundle(bundle)
        if checked != sums:  # the bundle changed since: key the bundle compiling
            sums, image = bundle_identity(bundle)
            if sums != checked:
                raise wbaot.CompileError("the wamrc bundle changed during the run")
            k = key(module_sha, sums, image)
        data = wbaot.compile_to(module_bytes, bundle, **(compile_kw or {}))
        try:
            put(cache, k, data, limit)
        except (OSError, CacheError) as e:
            info["aot_cache"] = "%s (not stored: %s)" % (why, e)
    info["aot_sha256"] = hashlib.sha256(data).hexdigest()
    return data
