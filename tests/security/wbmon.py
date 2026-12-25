"""Which monitor ran each of a suite's cases (ADR 0013, issue 240).

A suite starts its guests through `wasmbox run`, which takes the monitor from
$WASMBOX_MONITOR. Under `auto` a run that can't go under Firecracker goes under QEMU and
says why, so a suite could pass on QEMU while the job claims Firecracker. Where
$WASMBOX_EXPECT_MONITOR is set (the Pi's job), every result that names another monitor
must give a reason from QEMU_ONLY, something the run itself named that only QEMU does,
and at least one run must have been the expected monitor's.

A case about what only QEMU has (its pool) names it with --monitor qemu: note(r, pinned=True)
counts it apart, since it is no fallback.

Use: note(r) on every result read, report(check) before the suite's count.
"""
import os

ASKED = os.environ.get("WASMBOX_MONITOR") or "auto"  # wasmbox's default (ADR 0013)
EXPECT = os.environ.get("WASMBOX_EXPECT_MONITOR")
# wbcli.fc_missing's reasons that the run's own flags bring, word for word at the start.
QEMU_ONLY = ("--kernel: ", "--qemu-filter on ")  # not --pool: auto leaves it unused (ADR 0015)
# The build variant that holds a QEMU kernel's code for Firecracker (unikernel/build.sh).
FC_VARIANT = {"product": "fc", "fuel": "fcfuel", "aot": "fcaot"}

ran = {}
booted = {}
named = [0]
pinned_runs = [0]
silent = []


def note(r, pinned=False):
    """Count one result (a dict, or anything else for a run that left none). Returns it.
    pinned: the case itself gave --monitor."""
    m = r.get("monitor") if isinstance(r, dict) else None
    if m is None:
        return r
    if pinned:
        pinned_runs[0] += 1
        return r
    ran[m] = ran.get(m, 0) + 1
    if "kernel" in r:  # a guest was started: results of runs refused before that have none
        booted[m] = booted.get(m, 0) + 1
    if EXPECT and m != EXPECT:
        why = r.get("monitor_fallback") or ""
        if EXPECT == "firecracker" and why.startswith(QEMU_ONLY):
            named[0] += 1
        else:
            silent.append(why or "no reason given")
    return r


def kernel(r, name):
    """The result's "kernel" for a run on `name`'s code (product, fuel, aot) under the
    monitor that ran it."""
    return FC_VARIANT[name] if r.get("monitor") == "firecracker" else name


def report(check):
    print("  info  monitor asked: %s; results: %s; cases naming their own monitor: %d" % (
        ASKED, ", ".join("%s %d" % kv for kv in sorted(ran.items())) or "none", pinned_runs[0]))
    if EXPECT:
        check("every run that could ran under %s (%d guests started under it; %d runs named "
              "what only QEMU does)" % (EXPECT, booted.get(EXPECT, 0), named[0]),
              not silent and booted.get(EXPECT, 0) > 0, sorted(set(silent))[:5])
