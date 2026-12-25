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
in that list Firecracker never made. Firecracker ran under WasmBox's filter for it
(unikernel/fc-seccomp.py, since #260; its default before) and WasmBox's jail and pre-exec
filter throughout; a call outside them would have ended the run.

Then two things m3_surface.py asks QEMU's monitor for, which Firecracker (run here without
its API) has no monitor to answer:

- **Exits.** Each common workload runs once more, untraced, with Firecracker's own metrics
  file (`--metrics-path`, a file in the run's directory, added to the launcher's command by
  a wrapper this script writes: the product never passes it). Firecracker counts the exits
  its vCPU thread handles (MMIO reads and writes: the ones that reach its device emulation)
  and each device's activity; every counter that isn't zero is kept. Exits KVM handles in
  the kernel (the GIC) aren't in it. Firecracker flushes when it ends by itself; a run the
  launcher stops (a limit) has only earlier flushes or none (`ended_by_itself`, `missing`).
- **Devices.** Not measured: read from Firecracker's source at the pinned version
  (`devices`, with the files), for the configuration WasmBox gives it. The metrics show
  which of them a run touched.

Also recorded: the filter in force, per thread kind (`policy.firecracker_filter`, from the
build's seccomp.json).

Not measured: pooled runs (none under Firecracker) and AOT (the same monitor; the guest's
kernel differs). What is seen is what these workloads make Firecracker do: a lower bound.

Needs KVM, strace, the fc kernel and Firecracker (unikernel/build.sh fc) and the test modules.

Usage: bench/m3_surface_fc.py [--out FILE]
"""
import argparse
import datetime
import json
import os
import platform
import shutil
import subprocess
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


# Read from Firecracker's source at v1.19.0, not measured: what the guest is given when the
# configuration has two drives, no network, balloon, vsock, entropy, pmem or passthrough
# device, PCI off (the default) and console= on the kernel's command line (wbcli.fc_command).
DEVICES = {
    "source": "read from Firecracker v1.19.0's source, not asked of a running Firecracker",
    "files": ["src/vmm/src/builder.rs (build_microvm_for_boot)",
              "src/vmm/src/device_manager/mod.rs (attach_legacy_devices_aarch64)",
              "src/vmm/src/arch/aarch64/fdt.rs", "src/vmm/src/arch/aarch64/layout.rs"],
    "emulated_in_firecracker": [
        "virtio-mmio transport, block (the input disk, read-only)",
        "virtio-mmio transport, block (the output disk)",
        "serial port (ns16550a), because the command line has console=",
        "PL031 clock",
        "PL061 GPIO, with a gpio-keys node",
    ],
    "in_the_kernel": ["the GIC (KVM's, v2 on a Pi 4)", "the timer", "PSCI"],
    "guest_memory_and_an_interrupt": ["VMGenID", "VMClock"],
    "absent": ["PCI (pci=off is added to the command line)", "fw_cfg", "flash",
               "empty virtio-mmio transports", "network", "balloon", "vsock", "entropy"],
}

WRAPPER = """\
import os, shutil, sys
sys.path.insert(0, %r)
sys.dont_write_bytecode = True
import wbcli
_command, _finish, _path = wbcli.fc_command, wbcli.finish, []


def fc_command(kernel, rootfs, tmp, *a, **k):
    cmd = _command(kernel, rootfs, tmp, *a, **k)
    p = os.path.join(tmp, "fc-metrics")
    os.close(os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600))
    _path.append(p)
    return cmd + ["--metrics-path", p]


def finish(*a, **k):  # called while the run's directory still exists
    try:
        shutil.copyfile(_path[-1], os.environ["WASMBOX_BENCH_METRICS"])
    except (OSError, IndexError, KeyError):
        pass
    return _finish(*a, **k)


wbcli.fc_command, wbcli.finish = fc_command, finish
wbcli.main()
"""


def flatten(d, pre=""):
    for k, v in d.items():
        if isinstance(v, dict):
            yield from flatten(v, pre + k + ".")
        elif isinstance(v, int) and not isinstance(v, bool):
            yield pre + k, v


def read_metrics(path):
    """Firecracker's metrics file: one JSON object per flush. Its counters are since the
    flush before, so `nonzero` is their sum over the flushes; a few values are absolute
    (start-up times, the *_agg minima and maxima) and are to be read from
    `last_flush_nonzero`. Only what isn't zero is kept."""
    total, last, flushes = {}, {}, 0
    try:
        with open(path) as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    d = json.loads(line)
                except ValueError:
                    continue
                flushes += 1
                last = {k: v for k, v in flatten(d) if k != "utc_timestamp_ms"}
                for k, v in last.items():
                    total[k] = total.get(k, 0) + v
    except OSError as e:
        return {"missing": "no metrics file: %s" % e.strerror}
    if not flushes:
        return {"missing": "Firecracker wrote no metrics before it ended"}
    return {"flushes": flushes, "nonzero": {k: v for k, v in sorted(total.items()) if v},
            "last_flush_nonzero": {k: v for k, v in sorted(last.items()) if v}}


def metrics(scratch, mods, env):
    """Each common workload once more, untraced, with Firecracker's metrics file."""
    wrapper = os.path.join(scratch, "wasmbox-metrics.py")
    with open(wrapper, "w") as f:
        f.write(WRAPPER % os.path.join(ROOT, "unikernel", "host"))
    out = {}
    for name in surface.WORKLOADS:
        cmd, j = surface.run_args(scratch, name, mods, "interp", ["--thp", "off"])
        cmd[1] = wrapper
        dest = os.path.join(scratch, "metrics.json")
        if os.path.exists(dest):
            os.remove(dest)
        p = subprocess.run(cmd, capture_output=True, timeout=1200,
                           env=dict(env, WASMBOX_BENCH_METRICS=dest))
        try:  # one workload's failure keeps the others' metrics
            r = surface.check(name, "interp", j, p)
            if r.get("monitor") != "firecracker" or not r.get("confined"):
                m1.die("not a confined Firecracker run: %s" % r)
        except SystemExit as e:  # m1.die
            out[name] = {"error": m1.public(str(e))}
            continue
        m = read_metrics(dest)
        # Firecracker flushes when it ends by itself; stopped by the launcher (a limit), it
        # leaves only earlier flushes, if any.
        m.update(status=r.get("status"), ended_by_itself=r.get("status") in ("exit", "trap"))
        out[name] = m
    return out


def filter_in_force(out):
    """The filter Firecracker is started under: the calls per thread kind, from the JSON the
    build compiled it from, and the compiled file's hash."""
    d = os.path.join(out, "firecracker")
    try:
        with open(os.path.join(d, "seccomp.json")) as f:
            src = json.load(f)
    except (OSError, ValueError) as e:
        return {"error": "seccomp.json: %s" % e}
    kinds = {}
    for kind, v in src.items():
        calls = sorted({r["syscall"] for r in v.get("filter", [])})
        ioctl = sorted({c.get("comment") or hex(c["val"]) for r in v.get("filter", [])
                        if r["syscall"] == "ioctl" for c in (r.get("args") or [])
                        if c.get("index") == 1})
        kinds[kind] = {"default_action": v.get("default_action"), "calls": calls,
                       "count": len(calls), "ioctl_requests": ioctl}
    return {"what": "WasmBox's allowlist for Firecracker (unikernel/fc-seccomp.py), given "
                    "with --seccomp-filter; never --no-seccomp",
            "sha256": m1.sha256(wbcli.fc_filter()), "threads": kinds}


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
        try:  # never at the cost of the trace above
            res["metrics"] = metrics(scratch, mods, env)
        except (SystemExit, Exception) as e:  # m1.die exits
            res["metrics"] = {"error": m1.public(str(e) or type(e).__name__)}
            print("bench: metrics: %s" % res["metrics"]["error"], file=sys.stderr)
        for name, m in res["metrics"].items():
            if not isinstance(m, dict):
                continue
            nz = m.get("nonzero", {})
            print("bench: metrics %-13s %s" % (
                name, m.get("missing") or m.get("error") or "MMIO exits %d read, %d written" % (
                    nz.get("vcpu.exit_mmio_read", 0), nz.get("vcpu.exit_mmio_write", 0))),
                file=sys.stderr)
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
            "firecracker_filter": filter_in_force(out),
            "jail_seccomp": {"EACCES": list(wbjail.EACCES_CALLS),
                             "ENOSYS": list(wbjail.ENOSYS_CALLS),
                             "socket": "AF_UNIX only", "foreign_abi": "killed"},
            "qemus_list": {"calls": sorted(wbjail.RUN_NR),
                           "ioctl_requests": sorted(wbjail.RUN_IOCTL)},
        },
        "devices": DEVICES,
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
