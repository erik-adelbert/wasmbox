# What Erika needs to do

Actions only a human can take, **in order**. Claude does everything else.
Tick items as you go: Claude watches this file and picks up from your ticks and answers.

Sandbox name for every `sbx` command: `claude-wasmbox`.
The repo directory is shared between your Mac and the sandbox (direct mode), so you see Claude's
local commits immediately: `cd ~/go/src/github.com/erik-adelbert/wasmbox`.

---

## 0. Decisions

- [X] **Remote**: https://github.com/erik-adelbert/wasmbox
- [X] **Pi as self-hosted CI runner**: yes
- [X] **Toolchain pinning**: devcontainer
- [X] **Task tracking**: GitHub issues
- [X] **Merge authority**: Claude may auto-merge green PRs that touch no protected path
- [X] **Pi**: 4B, Ubuntu Server 24.04 recommended (see `design/pi-setup.md`)
- [X] **Visibility** (GitHub Free refuses rulesets on private repos): **B, public**
- [X] **License**: the repo goes public, and without a license it's "all rights reserved".
  Apache-2.0 is recommended: it matches WAMR (Apache-2.0 with LLVM exception), is compatible with
  Unikraft (BSD-3), and includes a patent grant. Alternatives: MIT, BSD-3-Clause.
  > answer: Apache-2.0

## 1. Commit signing (your authority over the harness)

Changes to protected paths (`harness/protected.txt`) are merged only when the PR's head
commit carries **your** SSH signature. The key never enters the sandbox.

- [X] On the Mac:
  ```bash
  git config --global gpg.format ssh
  git config --global user.signingkey ~/.ssh/id_ed25519.pub   # or a dedicated key
  git config --global commit.gpgsign true
  ```
- [X] Add that public key to GitHub as a **Signing key** (Settings → SSH and GPG keys → New, type *Signing key*).

## 2. Review and publish the bootstrap (the only commit that skips the PR flow)

Claude has made **local commits on `main`**: the whole harness, then the license. It isn't pushed.
Since the agent wrote the guardrails, they're trusted only once you have reviewed them.

- [X] Review it: `git log --stat`, then read at least
  `design/adr/0001-harness-trust-model.md`, `harness/gate.sh`, `.github/workflows/ci.yml`,
  `.claude/hooks/guard-bash.sh` and `CLAUDE.md`.
  (Disclosure: Claude's own guard hooks went live mid-bootstrap. Claude finished writing the
  protected files through a script in its scratchpad, which bypassed its local guard. That's
  expected for a bootstrap, and it is exactly why ADR 0001 relies on server-side gates.)
- [X] Make yourself the only trusted signer, then sign and push (pre-push runs `make check`, so Docker/colima must be running):
  ```bash
  make hooks
  printf '%s namespaces="git" %s\n' "$(git config user.email)" "$(cat ~/.ssh/id_ed25519.pub)" > .github/allowed_signers
  make lock
  git add .github/allowed_signers harness.lock
  git commit -S -m "chore(harness): trust erika's signing key"
  git push -u origin main
  ```
  Note: the email you put in `allowed_signers` becomes public with the repo.

## 3. Lock it down (right after the push)

- [X] **Terraform** (repo settings, flip to public, `main` ruleset, Actions restrictions). On the Mac:
  ```bash
  cd infra/github
  export GITHUB_TOKEN="$(gh auth token)"
  terraform init && terraform plan     # expect: import repo, visibility -> public, + ruleset, + 2 permission resources
  terraform apply
  ```
- [X] **Fork PR safety** (public repo + self-hosted runner): Settings → Actions → General →
  *Approval for running fork pull request workflows* → **Require approval for all external contributors**.
  Never approve a fork run you haven't read.
- [X] **Least-privilege token for the sandbox.** `gh auth token` is your full-power token: with it the
  agent could rewrite the ruleset. Create a **fine-grained PAT** (Settings → Developer settings →
  Fine-grained tokens):
  - Repository access: only `erik-adelbert/wasmbox`
  - Permissions: Contents **RW**, Pull requests **RW**, Issues **RW**, Actions **R**, Commit statuses **R**, Metadata **R**
  - **Not** Administration, **not** Workflows, **not** Secrets/Variables.
  ```bash
  sbx secret set github --sandbox claude-wasmbox -t "<the new fine-grained token>"
  ```

## 4. Raspberry Pi 4B runner

Full instructions: [`design/pi-setup.md`](pi-setup.md) (Ubuntu Server 24.04, KVM check, `runner` user, service).

- [X] Pi flashed, on Ethernet, fixed IP, `kvm-ok` reports success.
- [X] Runner `wasmbox-pi` registered with label `kvm`, and shown as *Idle* in Settings → Actions → Runners.
- [X] Network done (`pi-setup.md` §0): Pi on an **ISP box** port; static leases for the inner router's WAN and the Pi; UPnP off on both; inner router WAN admin off and IPv6 firewall on.
  Your addresses go in `infra/pi/site.env` on your Mac (`cp infra/pi/site.env.example infra/pi/site.env`).
  It's gitignored: **don't write them here**, this file is public.
- [X] Hardening applied and `sudo pi-check admin` all ok (`pi-setup.md` §8).
- [X] Re-apply the hardening fixed in PR #3 (IPv6 stayed on at boot), then reboot and re-check.
  > result (2026-12-16): drop-in for `eth0` present, `pi-check admin`: 22 passed, 0 failed.
  Already done if this prints a file name and `0 failed` on the Pi:
  `ls /etc/netplan/60-wasmbox-noipv6-*.yaml && sudo pi-check admin | tail -1`.
  Otherwise, from the Mac, at the repo root on an up-to-date `main`:
  ```bash
  scp infra/pi/harden.sh infra/pi/pi-check.sh wasmbox-pi:
  ssh wasmbox-pi
  sudo ./harden.sh <ADMIN_IP> <ROUTER_IP>       # values from infra/pi/site.env
  sudo install -m 0755 pi-check.sh /usr/local/bin/pi-check
  sudo reboot
  # after the reboot:
  sudo pi-check admin && sudo -u runner pi-check   # expect 0 failed in both
  ```
- [X] Switch the KVM job on: Settings → Secrets and variables → Actions → **Variables** → New:
  `KVM_RUNNER` = `true`.

## 5. Mac: KVM through colima (optional)

- [X] `colima stop && colima start --vm-type vz --nested-virtualization --cpu 6 --memory 12 && colima ssh -- ls -l /dev/kvm`
  > result: `/dev/kvm` is present in the colima VM (2026-12-16):
  ```
  crw-rw---- 1 root kvm 10, 232 Dec 16 20:28 /dev/kvm
  ```

## 6. Sandbox network approvals

- [X] `unikraft.org` approved (needed in milestone 1):
  ```bash
  sbx policy approval ls          # sandbox claude-wasmbox, host unikraft.org
  sbx policy approval respond <approval-id> --option <option-id>
  ```
- [X] Deny the pending requests for `unikraft.io` and `registry.terraform.io`. Neither is needed:
  `unikraft.io` was approved by mistake and its rule removed, and you run Terraform on the Mac.
  Claude re-sent both requests on 2026-12-16 while checking the network.
- [X] M1, 2026-12-17: deny `get.kraftkit.sh`, `manifests.kraftkit.sh` and `index.unikraft.io`.
  Sources come from GitHub at pinned commits instead of kraftkit's package index.
- [X] M1, 2026-12-17: approve `www.musl-libc.org` (`lib-musl` fetches musl 1.2.3 from it); deny
  `sourceware.org` and `fossies.org` (Claude's probes). The spike's working path doesn't use
  musl-libc.org yet (it uses Debian's musl); the native port will.
- [x] 2026-12-17: remove the allow rule for `www.musl-libc.org` (default deny then applies).
  The build fetches musl only from snapshot.debian.org now (same file, pinned by sha256).
  Find the rule, then remove it with the scope it shows (`--sandbox` or global):
  ```bash
  sbx policy ls claude-wasmbox --wide | grep musl-libc
  sbx policy rm network --sandbox claude-wasmbox --resource www.musl-libc.org
  ```
- Claude will list any new host here when it gets blocked.

## 6b. Pi runner: QEMU for the M1 KVM boot

- [x] Check that QEMU is on the Pi (`design/pi-setup.md` §2 installs `qemu-system-arm`):
  ```bash
  qemu-system-aarch64 --version
  ```
  If it's missing, run `sudo apt-get install -y qemu-system-arm`. The `kvm` job of the `m1-native`
  workflow needs it, and fails at "Check QEMU on the runner" without it (not a required check).

## 7. Your recurring role

- Sign PRs labeled `harness`. Claude pushes them with a stale `harness.lock` (the hooks only warn),
  so `check` and `gate` are red until your commit. Review the diff, then:
  ```bash
  git fetch && git switch <branch> && git pull
  make lock && git add harness.lock
  git commit --allow-empty -S -m "chore(harness): approve <what>"
  git push && git switch main
  ```
  `--allow-empty` covers a PR whose lock is already current.
- Accept or reject ADRs in `design/adr/` (status `proposed` → `accepted`).
- [X] ADR 0002 (2026-12-17): embed WAMR as a native Unikraft application, not through the
  elfloader. Evidence: `design/research/m1-spike/`. Accept by changing its status, or comment on
  the PR.
- [X] ADR 0003 (2026-12-17): WAMR execution mode. Fast interpreter for M1, no JIT in the guest,
  AOT only after Pi measurements and with W^X. Accept by changing its status (or tell Claude), or
  comment on the PR.
- Accept or edit the milestone drafts in `design/milestones/README.md` (M1–M4 are proposals).
- Answer issues labeled `needs-erika`.
- `STATE.md` is always the current status.

---

## Milestone 0 sign-off (Claude demonstrates each; you tick)

- [X] `make check` passes locally and in CI.
- [X] The guard blocked the agent: already observed during bootstrap (bypassing git hooks and regenerating the lock were refused); Claude showed the session's blocks on 2026-12-16.
- [X] A non-conventional commit message is rejected (commit-msg hook plus CI).
- [X] A fake token in a commit is rejected by gitleaks.
- [X] An unsigned PR touching a protected path is red on `gate`, and turns green after your signed commit.
- [X] `kvm-smoke` is green on the Pi.
