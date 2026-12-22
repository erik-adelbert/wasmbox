"""What the host-parser fuzz targets share (fuzz/README.md): the host's own module
(unikernel/host/wbio.py), instrumented, a scratch directory per process, a second reading of
the archive format to compare the extractor with, and the checks on what copy-back leaves
behind."""
import os
import shutil
import stat
import sys
import tempfile

import atheris

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "unikernel", "host"))
sys.dont_write_bytecode = True
with atheris.instrument_imports():
    import wbio  # noqa: E402

LIMIT = 4096  # --dir-out-max for the targets: small, so the budget check is in reach
KEEP = b"as it was\n"
_scratch = None


class Finding(Exception):
    """A check of the target's own failed."""


def scratch():
    """This process's scratch directory, emptied."""
    global _scratch
    if _scratch is None:
        _scratch = tempfile.mkdtemp(prefix="wbfz-host.")
    for n in os.listdir(_scratch):
        p = os.path.join(_scratch, n)
        if os.path.isdir(p) and not os.path.islink(p):
            shutil.rmtree(p)
        else:
            os.remove(p)
    return _scratch


def grant(parent):
    """A read-write grant's host directory as it stands before a run, with one file."""
    d = os.path.join(parent, "grant")
    os.mkdir(d, 0o750)
    with open(os.path.join(d, "keep"), "wb") as f:
        f.write(KEEP)
    os.chmod(os.path.join(d, "keep"), 0o640)
    return d


def untouched(d):
    try:
        with open(os.path.join(d, "keep"), "rb") as f:
            return (os.listdir(d) == ["keep"] and f.read() == KEEP
                    and stat.S_IMODE(os.lstat(d).st_mode) == 0o750
                    and stat.S_IMODE(os.fstat(f.fileno()).st_mode) == 0o640)
    except OSError:
        return False


def model(a):
    """What ADR 0007 section 3 lets a grant's archive `a` (bytes) put on the host, written
    here from the rules and not from wbio's code: {name: None for a directory, or (data,
    executable)}; None if the archive must be refused."""
    pos, tree, total = 0, {}, 0

    def take(n):
        nonlocal pos
        if n > len(a) - pos:
            raise EOFError
        pos += n
        return a[pos - n:pos]

    try:
        while True:
            h = take(110)
            fields = [h[6 + 8 * i:14 + 8 * i] for i in range(13)]
            if h[:6] != b"070701" or any(c not in b"0123456789abcdefABCDEF"
                                         for x in fields for c in x):
                return None
            mode, nlink, size, namesize = (int(fields[i], 16) for i in (1, 4, 6, 11))
            if not 2 <= namesize <= 4096:
                return None
            name = take(namesize)
            take(-(110 + namesize) % 4)
            if name[-1] or 0 in name[:-1]:
                return None
            name = name[:-1]
            if name == b"TRAILER!!!":
                return tree if mode == 0 and size == 0 and pos == len(a) else None
            parts = name.split(b"/")
            if any(p in (b"", b".", b"..") or len(p) > 255 for p in parts) or name in tree:
                return None
            if len(parts) > 1 and tree.get(b"/".join(parts[:-1]), 0) is not None:
                return None  # the parent isn't an earlier directory
            kind = mode & 0o170000
            if kind not in (0o100000, 0o40000) or mode & ~0o170777 or nlink != 1:
                return None
            total += size
            if len(tree) >= wbio.MAX_GRANT_ENTRIES or total > LIMIT:
                return None
            if kind == 0o40000:
                if size:
                    return None
                tree[name] = None
                continue
            tree[name] = (take(size), bool(mode & 0o111))
            take(-size % 4)
    except EOFError:
        return None


def copy_back(disk, spans, parent):
    """wbio.copy_back of one grant's spans into a fresh grant under `parent`, and what must
    hold after it. It refuses exactly the archives model() refuses, and a refusal leaves the
    grant as it was. A success leaves exactly model()'s tree: its directories (0755), its
    files (0644 or 0755, one link) with their bytes, the old tree gone, the counts returned
    being the tree's. Either way nothing else appears in the grant's parent directory."""
    with open(disk, "rb") as f:
        whole = f.read()
    want = model(b"".join(whole[at:at + n] for at, n in spans))
    d = grant(parent)
    try:
        entries, total = wbio.copy_back(disk, spans, d, LIMIT)
    except wbio.GrantError as e:  # anything else is a finding, an OSError included
        if not untouched(d):
            raise Finding("copy-back refused the archive but changed the grant")
        if want is not None:
            raise Finding("copy-back refused an archive the rules allow: %s" % e)
    else:
        if want is None:
            raise Finding("copy-back took an archive the rules refuse")
        if total > LIMIT or entries > wbio.MAX_GRANT_ENTRIES:
            raise Finding("copy-back went over its limits")
        if stat.S_IMODE(os.lstat(d).st_mode) != 0o750:
            raise Finding("the grant's own mode changed")
        seen = size = 0
        # By directory descriptor, as the extractor works: a legal archive's paths can be
        # longer than PATH_MAX once the grant's own path is in front.
        for dirpath, dirnames, filenames, dirfd in os.fwalk(os.fsencode(d)):
            for n in dirnames + filenames:
                st = os.lstat(n, dir_fd=dirfd)
                name = os.path.relpath(os.path.join(dirpath, n), os.fsencode(d))
                seen += 1
                if name not in want:
                    raise Finding("copy-back left %r, which the archive doesn't hold" % name)
                if stat.S_ISDIR(st.st_mode):
                    ok = want[name] is None and stat.S_IMODE(st.st_mode) == 0o755
                elif stat.S_ISREG(st.st_mode) and want[name] is not None:
                    data, executable = want[name]
                    ok = (st.st_nlink == 1
                          and stat.S_IMODE(st.st_mode) == (0o755 if executable else 0o644))
                    if ok:
                        with open(os.open(n, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=dirfd),
                                  "rb") as f:
                            ok = f.read() == data
                    size += st.st_size
                else:
                    ok = False
                if not ok:
                    raise Finding("copy-back left %r, not as the archive has it" % name)
        if seen != len(want) or seen != entries or size != total:
            raise Finding("copy-back's tree or counts aren't the archive's")
    if os.listdir(parent) != ["grant"]:
        raise Finding("copy-back left something beside the grant: %r" % os.listdir(parent))
    shutil.rmtree(d)


def main(test_one_input):
    atheris.Setup(sys.argv, test_one_input)
    atheris.Fuzz()
