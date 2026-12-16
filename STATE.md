# STATE

Last updated: 2026-12-16 by Claude.

## Now

**Milestone 0 (harness)**: built locally and waiting for Erika's bootstrap review.
Nothing is pushed yet. `main` exists only locally in the shared working tree: the bootstrap commit,
the license, then the Pi runner guide (`design/pi-setup.md`, `infra/pi/harden.sh`, `infra/pi/pi-check.sh`).

## Blocked on Erika (see design/erika.md)

- §1 SSH commit signing, then §2: review the local bootstrap commit, register her key as the trusted signer, sign, push `main`.
- §3 Terraform apply (repo becomes public, ruleset), fork-PR approval setting, token swap to a fine-grained PAT.
- §4 Pi 4B setup (`design/pi-setup.md`) and the `KVM_RUNNER=true` repo variable.
- §6 `unikraft.org` network approval (M1).

## Next (agent)

1. Once `main` exists: create GitHub labels and milestones, plus M0 follow-up issues.
2. First agent PR through the full pipeline (proves auto-merge plus the gate on a non-protected change).
3. M1 research spike: Unikraft (kraftkit) + WAMR build on arm64 under QEMU TCG in the sandbox.
   Needs `unikraft.org` network approval.

## Known facts / gotchas

- The sandbox has **no /dev/kvm**: QEMU TCG only. Performance numbers come from the Pi only.
- The Pi 4B has **GICv2**: guests need `gic-version=2` (or `host`).
- Claude Code project hooks are live in the agent's session as soon as `.claude/settings.json`
  exists. The guards also apply to the agent's own bootstrap work.
- Docker in the sandbox runs the toolchain container as root (uid mapping), so `make check` writes nothing to the tree.
- The repo is public: **no site-specific network details** (IPs, router models, ISP, usernames) in
  committed files, issues, PRs or CI output (Actions logs are public too). They live in `infra/pi/site.env` on Erika's Mac (gitignored).

## Decisions log

- 2026-12-15: devcontainer for the toolchain; GitHub issues for tasks; auto-merge allowed for non-protected PRs; Pi 4B as KVM runner; repo **public** (rulesets unavailable on private Free); license **Apache-2.0**.
- 2026-12-16: Pi runner on the ISP-box side of the double NAT, IPv6 off; Pi docs kept generic, site values in gitignored `infra/pi/site.env`.
