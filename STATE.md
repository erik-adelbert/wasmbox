# STATE

Last updated: 2026-12-17 by Claude.

## Now

**Milestone 0 (harness): complete.** Erika signed off all six items on 2026-12-16
(`design/erika.md`, end of file). Follow-ups are open issues under the GitHub milestone "M0: Harness".
**M1 (Unikraft + WAMR "hello") accepted by Erika on 2026-12-17**, as written in
`design/milestones/README.md`. Issues #13–#17. Spike (#13), day 1 done: unmodified WAMR
prints `hello from wasm` on Unikraft 0.21 (elfloader, Cortex-A72, QEMU TCG), but the guest crashes
on exit. Findings and a reproducible script: `design/research/m1-spike/`.

- `main` is pushed and Erika's signing key is the trusted signer. The repo is **public**, with the
  `main` ruleset (Terraform), fork-PR approval required, and a fine-grained, repo-scoped token in
  the sandbox (expires in March 2027).
- The Pi 4B runner `wasmbox-pi` is registered, hardened (`pi-check admin` 22/22 after the #3 fix and a reboot), and green on `kvm-smoke`.
- Merged PRs: #1 Terraform provider pin; #3 Pi IPv6 kept off across boots, no site IPs in CI
  output; #4 local hooks only warn on a stale lock (closes #2); #5 and #6 docs (#6 is the
  first agent PR shown auto-merged through the full pipeline); #7 he/him in protected files, the sign-off
  demo of `gate` (red unsigned, green after Erika's signed commit).

## Blocked on Erika (see design/erika.md)

- Sign the `harness` PRs for the follow-ups below, as they come.
- Network approvals for any new M1 host, listed in `design/erika.md` §6 when it gets blocked
  (2026-12-17: kraftkit and unikraft.io hosts denied, `www.musl-libc.org` approved,
  `sourceware.org` and `fossies.org` denied).
- Accept or edit M2–M4 when M1 nears completion.

## Next (agent)

1. M0 follow-ups (milestone "M0: Harness"), all `harness` PRs:
   - #8 the stop hook should only warn on a stale lock;
   - #9 the bash guard blocks commands that only *mention* protected actions;
   - #10 move off the deprecated `vulnerability_alerts` argument;
   - #11 run `pi-check` inside `kvm-smoke`.
2. M1 spike (#13), approach 2: the native WAMR port to Unikraft (time-boxed to ~3 days), then the
   ADRs comparing it with the elfloader baseline (#14, plus one for the approach).

## Known facts / gotchas

- The sandbox has **no /dev/kvm**: QEMU TCG only. Performance numbers come from the Pi only.
- KVM works on the Pi (`kvm-ok`) and on Erika's Mac through colima (`--vm-type vz --nested-virtualization`).
- The Pi 4B has **GICv2**: guests need `gic-version=2` (or `host`).
- The Pi 4's Cortex-A72 is **ARMv8.0**: no LSE atomics, no `RNDR`. Unikraft's defaults build for
  v8.5 (via `LIBUKRANDOM_LCPU`). Build with `MCPU_ARM64_CORTEX_A72` and test under TCG with
  `-cpu cortex-a72`, never `-cpu max` (see `design/research/m1-spike/`).
- Unikraft's kernel command line: the first word is `argv[0]` and is never parsed as a parameter.
- Claude Code project hooks are live in the agent's session as soon as `.claude/settings.json`
  exists. The guards also apply to the agent's own work.
- Docker in the sandbox runs the toolchain container as root (uid mapping), so `make check` writes nothing to the tree.
- The repo is public: **no site-specific network details** (IPs, router models, ISP, usernames) in
  committed files, issues, PRs or CI output (Actions logs are public too). They live in
  `infra/pi/site.env` on Erika's Mac (gitignored).
- Harness changes (since #4): the agent commits and pushes with a stale lock (the hooks warn),
  `check` and `gate` stay red, and Erika adds a signed commit with the updated lock.
- The agent commits only in the shared working tree, where the git hooks are installed, never in
  a scratch clone (a clone has no hooks, which amounts to bypassing them).
- Ubuntu 24.04 Pi images can lack the `noble-updates` apt source, and Raspberry Pi Imager
  pre-fills `~/.ssh/id_rsa.pub`: see `design/pi-setup.md` §1–2.
- systemd-networkd re-enables IPv6 on the links it manages, despite `sysctl all.disable_ipv6=1`:
  netplan needs `link-local: []` and `accept-ra: false` (done by `harden.sh`).

## Decisions log

- 2026-12-15: devcontainer for the toolchain; GitHub issues for tasks; auto-merge allowed for non-protected PRs; Pi 4B as KVM runner; repo **public** (rulesets unavailable on private Free); license **Apache-2.0**.
- 2026-12-16: Pi runner on the ISP-box side of the double NAT, IPv6 off; Pi docs kept generic, site values in gitignored `infra/pi/site.env`.
- 2026-12-16: `infra/pi/*` is protected. Local hooks only warn on a stale lock (#2, option 2); the server-side checks are unchanged.
- 2026-12-16: Milestone 0 signed off by Erika (all six items).
- 2026-12-17: M1 accepted by Erika as written. Plan for #13: elfloader baseline first, then the
  native port time-boxed to ~3 days, then an ADR on measured results. Sources from GitHub at pinned
  commits, not kraftkit's index.
