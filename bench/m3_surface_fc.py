#!/usr/bin/env python3
"""Firecracker's system calls under WasmBox, measured (#239, ADR 0013 decision 5).

With `wasmbox run --monitor firecracker`, what hostile code in the guest can reach on the
host is Firecracker: through it the host kernel's system calls and KVM. This traces the same
workloads as m3_surface.py (cold, interpreted: what Firecracker runs today), each under
`strace -f`, and reads Firecracker's own calls out of the trace with m3_surface's parser:
before its first ioctl(KVM_RUN) and with the guest running, with counts, the ioctl requests,
the arguments an allowlist would test, the calls refused, and the files it opened before any
guest code (what a jail must allow, and no more).

Then the comparison ADR 0013 asks for: the calls and ioctl requests Firecracker made with
the guest running that QEMU's allowlist (ADR 0010, wbjail.RUN_NR) does not hold, and the ones
in that list Firecracker never made. Firecracker ran under its own default filter and
WasmBox's jail and pre-exec filter throughout; a call outside them would have ended the run.

Not measured: devices and KVM exit counters (m3_surface.py asks QEMU's monitor for them;
Firecracker runs here without its API), pooled runs and AOT (not under Firecracker yet).
What is seen is what these workloads make Firecracker do: a lower bound.

Needs KVM, strace, the fc kernel and Firecracker (unikernel/build.sh fc) and the test modules.

Usage: bench/m3_surface_fc.py [--out FILE]
"""
import argparse
import datetime
import json
import os
import platform
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "unikernel", "host"))
sys.path.insert(0, HERE)
sys.dont_write_bytecode = True
import m1  # noqa: E402
import m3_surface as surface  # noqa: E402
import wbcli  # noqa: E402
import wbio  # noqa: E402
import wbjail  # noqa: E402


def compare(t):
    """A trace summary against QEMU's allowlist: what a list for Firecracker would add to it
    and what it would not need."""
    phase = "guest_running" if t["split_at_kvm_run"] else "before_guest"
    made = set(t[phase])
    reqs = set(t["arguments"].get("ioctl", {}))
    return {"phase": phase,
            "calls_not_in_qemus_list": sorted(made - set(wbjail.RUN_NR)),
            "qemus_list_calls_not_made": sorted(set(wbjail.RUN_NR) - made),
            "ioctl_requests_not_in_qemus_list": sorted(reqs - set(wbjail.RUN_IOCTL)),
            "qemus_list_ioctl_requests_not_made": sorted(set(wbjail.RUN_IOCTL) - reqs)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out")
    a = ap.parse_args()
    work = wbcli.work_dir()
    m1.scrub(work, "$WASMBOX_WORK")
    m1.scrub(ROOT, "$REPO")
    for v, n in ((os.environ.get("RUNNER_TEMP"), "$RUNNER_TEMP"), (os.path.expanduser("~"), "~")):
        if v:
            m1.scrub(v, n)
    if not shutil.which("strace"):
        m1.die("needs strace on the host")
    if not os.access("/dev/kvm", os.R_OK | os.W_OK):
        m1.die("no usable /dev/kvm: Firecracker has no emulation")
    for f in (wbcli.fc_binary(), wbcli.fc_kernel()):
        if not os.path.isfile(f):
            m1.die("missing %s (unikernel/build.sh fc)" % m1.public(f))
    out = os.path.join(work, "out")
    try:
        mods = wbio.read_cpio(os.path.join(out, "tests", "tests.cpio"))
    except (OSError, ValueError) as e:
        m1.die("the test modules (unikernel/tests/run-tests.sh): %s" % e)
    surface.EXE = wbcli.fc_binary()  # the execve that starts the monitor traced
    scratch = tempfile.mkdtemp(prefix="wasmbox-surface.")
    m1.scrub(scratch, "$TMP")
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", WASMBOX_MONITOR="firecracker")
    res = {}
    try:
        for label, table in (("common", surface.WORKLOADS), ("rare", surface.RARE)):
            t = surface.cold(scratch, mods, "interp", env, table)
            if not t["split_at_kvm_run"]:
                m1.die("%s: no KVM_RUN in Firecracker's trace" % label)
            t["against_qemus_list"] = compare(t)
            res[label] = t
            print("bench: %-6s %d syscalls with the guest running (%d before); not in QEMU's "
                  "list: %s" % (label, len(t["guest_running"]), len(t["before_guest"]),
                                ", ".join(t["against_qemus_list"]["calls_not_in_qemus_list"])
                                or "none"), file=sys.stderr)
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    if m1.MONITORS != {"firecracker"}:
        m1.die("not every traced run was Firecracker's: %s" % sorted(m1.MONITORS))

    commit = m1.sh(["git", "-C", ROOT, "rev-parse", "HEAD"]) or os.environ.get("GITHUB_SHA")
    now = datetime.datetime.now(datetime.timezone.utc)
    result = m1.public({
        "benchmark": "m3-surface-fc",
        "date": now.isoformat(timespec="seconds"),
        "commit": commit,
        "script_sha256": m1.sha256(os.path.abspath(__file__)),
        "parser_sha256": m1.sha256(os.path.join(HERE, "m3_surface.py")),
        "kvm": True,
        "machine": m1.machine(),
        "kernel": platform.release(),
        "toolchain": {
            "firecracker": m1.read(os.path.join(out, "firecracker", "VERSION")),
            "firecracker_sha256": m1.sha256(wbcli.fc_binary()),
            "strace": ((m1.sh(["strace", "-V"]) or "") + "\n").splitlines()[0],
            "unikernel": m1.read(os.path.join(out, "versions.txt")),
            "python": platform.python_version(),
        },
        "method": __doc__,
        "workloads": {k: {"module": v[0], "flags": v[1], "args": v[2], "status": v[3],
                          "rw_grant": v[4]} for k, v in surface.WORKLOADS.items()},
        "rare_workloads": {k: {"module": v[0], "flags": v[1], "args": v[2], "status": v[3],
                               "rw_grant": v[4], "stdin_bytes": len(v[5]) if len(v) > 5 else 0}
                           for k, v in surface.RARE.items()},
        "policy": {
            "monitor": "firecracker",
            "firecracker_filter": "its default, built in (never --no-seccomp)",
            "jail_seccomp": {"EACCES": list(wbjail.EACCES_CALLS),
                             "ENOSYS": list(wbjail.ENOSYS_CALLS),
                             "socket": "AF_UNIX only", "foreign_abi": "killed"},
            "qemus_list": {"calls": sorted(wbjail.RUN_NR),
                           "ioctl_requests": sorted(wbjail.RUN_IOCTL)},
        },
        "results": res,
    })
    path = a.out or os.path.join(
        ROOT, "bench", "results",
        f"m3-surface-fc-{now:%Y%m%dT%H%M%SZ}-{(commit or 'nocommit')[:12]}.json")
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w") as f:
        json.dump(result, f, indent=2)
        f.write("\n")
    print(m1.public(f"bench: wrote {path}"), file=sys.stderr)


if __name__ == "__main__":
    main()
