# STATE

Last updated: 2026-12-16 by Claude.

## Now

**Milestone 0 (harness)**: in place on GitHub, finishing touches and sign-off.

- `main` is pushed and Erika's signing key is the trusted signer. The repo is **public**, with the
  `main` ruleset (Terraform), fork-PR approval required, and a fine-grained, repo-scoped token in
  the sandbox (expires in March 2027).
- The Pi 4B runner `wasmbox-pi` is registered, hardened, and green on `kvm-smoke`.
- Merged PRs: #1 Terraform provider pin; #3 Pi IPv6 kept off across boots, no site IPs in CI
  output; #4 local hooks only warn on a stale lock (closes #2).

## Blocked on Erika (see design/erika.md)

- §4: re-apply `infra/pi/harden.sh` from #3 on the Pi, reboot, and confirm `pi-check` all green.
- §6: deny the pending `unikraft.io` and `registry.terraform.io` network requests.
- Milestone 0 sign-off items (`design/erika.md`, end of file).

## Next (agent)

1. Milestones on GitHub, plus M0 follow-up issues:
   - he/him for Erika in protected files (`.claude/hooks/guard-edit.sh`, `.github/CODEOWNERS`, `infra/github/`);
   - the stop hook should treat a stale lock as a warning, like the git hooks (#4);
   - the bash guard matches text, so it also blocks commands that only *mention* the lock or the hooks path;
   - `vulnerability_alerts` is deprecated in the GitHub provider: move to `github_repository_vulnerability_alerts`;
   - run `pi-check` inside `kvm-smoke`, so CI re-verifies the runner's hardening on every run.
2. Demonstrate the remaining M0 sign-off items (commit-msg rejection, gitleaks rejection, guard log).
3. M1 research spike: Unikraft (kraftkit) + WAMR on arm64 under QEMU TCG in the sandbox.
   `unikraft.org` is approved; expect more hosts (kraftkit downloads).

## Known facts / gotchas

- The sandbox has **no /dev/kvm**: QEMU TCG only. Performance numbers come from the Pi only.
- KVM works on the Pi (`kvm-ok`) and on Erika's Mac through colima (`--vm-type vz --nested-virtualization`).
- The Pi 4B has **GICv2**: guests need `gic-version=2` (or `host`).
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
