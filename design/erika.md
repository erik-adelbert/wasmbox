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
- [x] M2, 2026-12-17: deny the pending request for `cdn.kernel.org`. It was Claude's probe for
  #45's baselines, and isn't needed: Firecracker's guest kernel comes from Firecracker's own
  artifacts (pinned by sha256).
  ```bash
  sbx policy approval ls          # sandbox claude-wasmbox, host cdn.kernel.org
  sbx policy approval respond <approval-id> --option <deny-option-id>
  ```
- Claude will list any new host here when it gets blocked.

## 6b. Pi runner: QEMU for the M1 KVM boot

- [x] Check that QEMU is on the Pi (`design/pi-setup.md` §2 installs `qemu-system-arm`):
  ```bash
  qemu-system-aarch64 --version
  ```
  If it's missing, run `sudo apt-get install -y qemu-system-arm`. The `kvm` job of the `m1-native`
  workflow needs it, and fails at "Check QEMU on the runner" without it (not a required check).

## 6c. Pi runner: rootless Podman for the M2 baselines (#45)

#45 compares WasmBox against wasmtime in a container, wasmtime under gVisor, and Firecracker.

**What the runner needs, and what it doesn't:**
- **No new network rules.** The Pi already allows HTTPS out. Every baseline (wasmtime, gVisor's
  `runsc`, Firecracker and its guest kernel and rootfs) is fetched by CI, pinned by version and
  checksum.
- **No new rights for Firecracker.** It runs as the runner with `/dev/kvm`, which the `kvm` group
  already gives.
- **Rootless Podman, for the two container baselines.** `design/pi-setup.md` §5 kept Docker off
  the Pi: membership of the `docker` group amounts to root. Rootless Podman needs no group and no
  daemon. The runner gets no new rights beyond its own user namespace, and `pi-check.sh`'s group
  check still passes. The container image comes from CI as an OCI archive (`podman load`), so the
  Pi pulls from no registry.

- [x] On the Pi, as your admin user:
  ```bash
  sudo apt-get update && sudo apt-get install -y podman uidmap
  grep '^runner:' /etc/subuid /etc/subgid    # both must print a range
  sudo loginctl enable-linger runner          # undone by 6d: harden.sh turns linger off
  sudo -iu runner env XDG_RUNTIME_DIR=/run/user/$(id -u runner) podman info --format 'rootless={{.Host.Security.Rootless}}'
  sudo -iu runner env XDG_RUNTIME_DIR=/run/user/$(id -u runner) podman unshare true && echo userns-ok
  ```
  Expected: `rootless=true`, then `userns-ok`. Each command is one line: `sudo -i` passes its
  command through the runner's login shell, which mangles quoted multi-line commands (an
  earlier version of this step failed with `bash: line 1:  : command not found`).
  - **If `grep` prints nothing:** run
    `sudo usermod --add-subuids 200000-265535 --add-subgids 200000-265535 runner`.
  - **If `podman unshare` fails:** paste the error here. Ubuntu 24.04 restricts unprivileged
    user namespaces through AppArmor. Claude will propose the narrowest fix, a profile for
    podman alone, rather than turning the restriction off.
- [x] Then tell Claude. A bench PR adds the baselines to the `bench` job (a `harness` PR,
  pushed by you because it changes the workflow).

**Superseded by 6e** (#45, option 1): inside the runner's sandbox a container can't mount its
own `/proc`, so the baselines run outside CI, from your admin account. The runner's Podman
stays as it is.

**Firecracker on the Pi 4 (GICv2):** the code is there, the platform is untested by Firecracker.
- **The code:** v1.19.0 keeps the GICv2 backend from firecracker-microvm/firecracker#1235
  (2019). Its `create_gic` tries a GICv3 first and falls back to GICv2. On the Pi 4, KVM offers
  only an in-kernel GICv2 (our bench's QMP probe: `kernel: true` for version 2 only), so
  Firecracker takes the fallback: the same in-kernel GIC-400 path as our QEMU (`kvm-arm-gic`).
  The pinned guest kernel has `CONFIG_ARM_GIC=y`.
- **Its tested platforms** (v1.19.0 README) are AWS metal instances only; on arm64, Graviton 2
  to 5, all GICv3. Nothing tests GICv2 or the Pi upstream.
- **So:** the baseline records the host's GIC (GICv2 only on the Pi, so that is what Firecracker
  gets; read from the host, as our bench does for QEMU). If it
  doesn't boot, or runs only through a path we can't confirm, the PR says so with the evidence,
  and the comparison is reported without it.

## 6d. Pi runner: a delegated cgroup for the guest pool (#44); linger off

The pool puts each slot's QEMU in its own cgroup: a memory limit, so a guest that blows up
takes down only its slot, never the pool or the other slots (ADR 0006). An unprivileged pool
needs a cgroup delegated to it; the runner's service had none, and cgroupfs read-only. The
`harness` PR for this changes `harden.sh`:
- **`Delegate=cpu memory pids`, `DelegateSubgroup=runner`:** systemd gives the runner its own
  service cgroup; the runner starts in its `runner` leaf, and a job makes the pool's cgroup
  beside it. The service's caps (6G, 3.5 cores, 1024 tasks) stay above everything, and a job
  can make at most 256 cgroups.
- **`ReadWritePaths=` that cgroup only:** `ProtectControlGroups=yes` stays, so the rest of
  cgroupfs is read-only to the runner.
- **Linger off, again** (it was turned on in 6c). A lingering user manager runs as the runner
  but outside the service's sandbox and caps: it starts the units a job writes in
  `~/.config/systemd/user` at every boot, and its bus starts any command
  (`systemd-run --user`). Podman doesn't need it (below). `/run/user` is hidden from the
  service too, and `pi-check` looks for a reachable bus, `/proc/PID/root` included.
- **The runner restart kills what's left in its cgroup first** (`KillMode=process` leaves a
  job's processes behind, and they would block the delegation). It ends a running job.
- **`job-cleanup.sh`** removes the cgroups a job made, after killing what's in them.

Tested before asking, in a container with Ubuntu 24.04's systemd 255 and the drop-in
`harden.sh` writes: `pi-check`'s new checks pass (and the delegation ones fail on the old
drop-in); as the service, the `kvm` job's new step and `test_pool` with QEMU 8.2: 33/33,
cgroup checks required; `job-cleanup.sh` killed and removed the job's cgroup; the restart
cleared processes the old layout left. Only the Pi itself is the real evidence: the PR's `ci`
pi-check job.

**Rootless Podman (#45), found on the way:** your 6c check passed outside the runner's
sandbox. Inside it (same rig), `newuidmap` can't work (`NoNewPrivileges`, no capabilities), so
there's no subuid range; with a single-uid mapping Podman builds an image, but can't run a
container: it can't mount `/proc`, which `ProtectKernelTunables` covers with read-only mounts.
#45 needs another way to run the container baseline; Claude will propose it there.

- [x] **Before** that PR merges (or the `kvm` job goes red), while the runner is idle (the
  restart ends a running job), on the Pi as your admin user, with the PR's `harden.sh` and
  `pi-check.sh` (from the Mac, `git show` them from its branch):
  ```bash
  sudo ./harden.sh <ADMIN_IP> <ROUTER_IP>       # values from infra/pi/site.env
  sudo install -m 0755 pi-check.sh /usr/local/bin/pi-check
  sudo pi-check admin | tail -1                 # expect 0 failed (checks linger is off)
  systemctl show 'actions.runner.*' -p Delegate -p DelegateSubgroup -p DelegateControllers -p ProtectControlGroups
  ```
  Expected: no `WARNING: processes left` from `harden.sh`, then `Delegate=yes`,
  `DelegateControllers=cpu memory pids`, `DelegateSubgroup=runner`, `ProtectControlGroups=yes`.
  No reboot needed. Then re-run the PR's checks (`ci`'s pi-check job checks the delegation
  from inside a job; `pi-check admin` can't) and merge it soon: once its `kvm` job has run,
  main's older pi-check reads the memory cap from the job's own leaf and fails until it merges.
  > result (2026-12-18): `pi-check admin` 23 passed, 0 failed; `Delegate=yes`,
  > `DelegateControllers=cpu memory pids`, `DelegateSubgroup=runner`,
  > `ProtectControlGroups=yes`. #80's `kvm` job: `test_pool` 33/33 with cgroups required;
  > `kvm-smoke` pi-check all ok. The restart SIGKILLed the runner, and GitHub refused its new
  > session for about 3 minutes ("A session for this runner already exists"): the next
  > `harden.sh` stops it gracefully first.

## 6e. Pi: the M2 baselines, run by you outside CI (#45)

`bench/m2_baselines.py` times WasmBox (cold and pooled), WAMR's iwasm, and wasmtime natively,
in a rootless Podman container, under gVisor and in a Firecracker microVM, taking turns, on
three workloads (hello, a compute loop, 64 MiB of memory). It takes about 15 minutes. It runs as
your admin user, not as the runner: the runner's sandbox stays as hardened.

What it needs, and why:
- **CI's `unikernel` artifact** of a green `main` run, and a checkout at that run's commit: the
  same kernel, modules, iwasm and wasmtime CI measures.
- **`/dev/kvm`** for you (QEMU and Firecracker), through the `kvm` group.
- **Rootless Podman** for you (installed in 6c), and `e2fsprogs` (Firecracker's root image).
- **A delegated cgroup**, which `systemd-run --user --scope -p Delegate=yes` gives: each run gets
  its own cgroup, whose peak memory is the run's.
- **HTTPS out** to `storage.googleapis.com` (gVisor), `github.com` (Firecracker) and
  `s3.amazonaws.com` (its guest kernel): about 100 MB, checked against `unikernel/pins.sh`,
  kept in `~/.cache/wasmbox/baselines`. About 1 GB of disk while it runs.

- [x] On the Pi, as your admin user, once:
  ```bash
  sudo apt-get update && sudo apt-get install -y gh e2fsprogs
  sudo usermod -aG kvm "$USER"     # then log out and back in
  test -r /dev/kvm && test -w /dev/kvm && echo kvm-ok
  grep "^$USER:" /etc/subuid /etc/subgid    # both must print a range (for rootless Podman)
  podman unshare true && echo userns-ok
  gh auth login                    # artifacts need a login, even on a public repo
  ```
  Expected: `kvm-ok`, two ranges, `userns-ok`. If `grep` prints nothing:
  `sudo usermod --add-subuids 300000-365535 --add-subgids 300000-365535 "$USER"`.
- [x] Each time (the latest green manual run on `main`: since the build split, only manual and
  weekly runs carry the bench inputs, in the `uk-m1` artifact; one command per line):
  ```bash
  cd ~
  R=erik-adelbert/wasmbox
  read -r RUN SHA < <(gh run list -R $R -w unikernel -b main -s success -e workflow_dispatch -L 1 --json databaseId,headSha -q '.[0]|"\(.databaseId) \(.headSha)"')
  rm -rf ~/wb-bench ~/wb-artifact && git clone -q https://github.com/$R ~/wb-bench && git -C ~/wb-bench checkout -q "$SHA"
  gh run download "$RUN" -R $R -n uk-m1 -D ~/wb-artifact
  cd ~/wb-bench && systemd-run --user --scope -p Delegate=yes bench/m2_baselines.py --artifact ~/wb-artifact --artifact-run "$RUN" --out ~/m2-baselines.json
  ```
  It prints one line per subject at the end. A baseline that can't run here is reported as
  `unavailable` with its error, and the others are measured anyway.
  - **If `wasmtime-gvisor` is unavailable** (rootless gVisor needs user namespaces that
    Ubuntu's AppArmor refuses by default: `fork/exec /proc/self/exe: permission denied`): the
    first run hit this. The fix is a profile for that one `runsc`, letting it create user
    namespaces. Add it for a run and remove it after: the binary is in a directory your account
    can write, so while the profile is loaded anything running as you could put another program
    at that path and get user namespaces. Add (for the default cache, no `XDG_CACHE_HOME`):
    ```bash
    RUNSC=$HOME/.cache/wasmbox/baselines/gvisor-20261214.0/runsc
    printf 'abi <abi/4.0>,\ninclude <tunables/global>\nprofile wasmbox-runsc %s flags=(unconfined) {\n  userns,\n}\n' "$RUNSC" |
      sudo tee /etc/apparmor.d/wasmbox-runsc >/dev/null
    sudo apparmor_parser -r /etc/apparmor.d/wasmbox-runsc
    ```
    Remove, once the run is done (`-R` takes the file, so it goes first):
    ```bash
    sudo apparmor_parser -R /etc/apparmor.d/wasmbox-runsc && sudo rm /etc/apparmor.d/wasmbox-runsc
    ```
    A new gVisor pin changes that path: the profile follows it.
  - **If `wasmtime-firecracker` is unavailable:** paste its error; that is a finding (the Pi 4's
    GICv2 is untested upstream, 6c), and the results are reported without it.
- [x] Copy `~/m2-baselines.json` into this repo's working tree on your Mac (for example
  `scp pi:m2-baselines.json bench/results/`) and tell Claude, who commits it with a summary.

## 6f. Pi: LLVM 19's library for wamrc (#121)

AOT runs `wamrc` on the host (ADR 0009). The `wamrc` CI builds for the Pi links Ubuntu's
`libLLVM.so.19.1` (Ubuntu builds LLVM with `LLVM_LINK_LLVM_DYLIB`, which WAMR's compiler follows). So the Pi needs Ubuntu's `libllvm19`,
at the version `bench/build-wamrc.sh` pins (about 130 MB with its dependencies).

- [x] On the Pi, from your admin account (done 2026-12-19: `1:19.1.1-1ubuntu1~24.04.2`):
  ```bash
  sudo apt-get update && sudo apt-get install -y libllvm19=1:19.1.1-1ubuntu1~24.04.2
  dpkg-query -W -f='${Version}\n' libllvm19
  ```
  Expected: `1:19.1.1-1ubuntu1~24.04.2`. If apt says that version isn't available, paste its
  output here: Ubuntu has moved on, and the pin in `bench/build-wamrc.sh` must follow.

## 6g. The nightly fuzz run's findings (#185)

The nightly `fuzz` workflow prints counts only: the repo is public and a finding may be a
vulnerability in WAMR or Unikraft, whose disclosure is yours. It uploads the inputs and logs
only if it can encrypt them to a public key of yours (an `age1...` key, or an `ssh-ed25519`
one); without one it uploads nothing and you rerun the target locally.

- [x] Optional, once, on your Mac. The private key stays with you, outside the repo:
  ```bash
  brew install age
  ssh-keygen -t ed25519 -N "" -C "" -f ~/.config/wasmbox-fuzz-ssh
  gh variable set FUZZ_AGE_RECIPIENT --repo erik-adelbert/wasmbox --body "$(cut -d' ' -f1,2 ~/.config/wasmbox-fuzz-ssh.pub)"
  ```
  An SSH key, not `age-keygen`'s: a current `age-keygen` can print a post-quantum key
  (`age1pq1...`), which the image's pinned `age` 1.2 can't encrypt to and the nightly script
  refuses. `age` on the Mac is only for reading the findings.
  To read a night's inputs and logs (the run's `fuzz-findings` artifact, uploaded every
  night once the key is set):
  ```bash
  gh run download RUN_ID --repo erik-adelbert/wasmbox -n fuzz-findings
  age -d -i ~/.config/wasmbox-fuzz-ssh findings.tar.age | tar -xf -
  ```
- [x] Once (the workflow is on main, and Claude's token can't start workflows): start one by
  hand, at a tenth of the time:
  ```bash
  gh workflow run fuzz --repo erik-adelbert/wasmbox -f scale=10
  ```

## 6h. Pi: WasmBox's attack-surface rows (#186)

`bench/m3_surface.py` traces QEMU with `strace` over six workloads, cold and pooled, and asks
QEMU for its devices and KVM's exit counters (`design/threat-model.md` section 9). About a
minute. As your admin user, like 6e. The only step that needs root is installing `strace`.

- [x] On the Pi, once:
  ```bash
  sudo apt-get update && sudo apt-get install -y strace
  ```
- [x] Then, on the Pi (the latest green run on `main`; one command per line):
  ```bash
  cd ~
  R=erik-adelbert/wasmbox
  read -r RUN SHA < <(gh run list -R $R -w unikernel -b main -s success -L 1 --json databaseId,headSha -q '.[0]|"\(.databaseId) \(.headSha)"')
  rm -rf ~/wb-surface ~/wb-surface-work && git clone -q https://github.com/$R ~/wb-surface && git -C ~/wb-surface checkout -q "$SHA"
  gh run download "$RUN" -R $R -n uk-m1 -D ~/wb-surface-work/out
  gh run download "$RUN" -R $R -n uk-aot -D ~/wb-surface-work/out
  chmod 755 ~/wb-surface-work/out/wamrc/lib/ld-linux-aarch64.so.1
  cd ~/wb-surface && git fetch -q origin main && git checkout -q origin/main -- bench/m3_surface.py
  sudo sysctl -w kernel.yama.ptrace_scope=1
  WASMBOX_WORK=~/wb-surface-work bench/m3_surface.py --out ~/m3-surface.json; sudo sysctl -w kernel.yama.ptrace_scope=2
  ```
  The Pi's hardening (`ptrace_scope = 2`) stops `strace` for an ordinary user; the two
  `sysctl` calls lower it to Ubuntu's default for the minute the run takes and restore it,
  whether the script succeeds or not.
  It prints a line per mode, the device count and a line per exit measurement. The `git
  checkout ... -- bench/m3_surface.py` line is only needed until a green run on `main` is
  newer than the script (the JSON records the script's own sha256 beside the commit). If
  the download fails, the artifacts have expired (14 days): start a run with
  `gh workflow run unikernel -R $R` and wait for its two build jobs.
- [x] Copy `~/m3-surface.json` into this repo's `bench/results/` on your Mac and tell Claude,
  who commits it and fills the table.

## 6i. Pi: the surface script again, with QEMU's rare paths (#212)

The same script as 6h now also traces eleven rarer runs (a timeout's kill, an idle guest, a
refused module, the memory limits, large memory, output and stdin, a grant over its cap):
the allowlist of ADR 0010 is drawn from what they show. Several minutes (not measured on the
Pi). As your admin user.

- [x] On the Pi, in one go (the same lines as 6h; `strace` is already there):
  ```bash
  cd ~
  R=erik-adelbert/wasmbox
  read -r RUN SHA < <(gh run list -R $R -w unikernel -b main -s success -L 1 --json databaseId,headSha -q '.[0]|"\(.databaseId) \(.headSha)"')
  rm -rf ~/wb-surface ~/wb-surface-work && git clone -q https://github.com/$R ~/wb-surface && git -C ~/wb-surface checkout -q "$SHA"
  gh run download "$RUN" -R $R -n uk-m1 -D ~/wb-surface-work/out
  gh run download "$RUN" -R $R -n uk-aot -D ~/wb-surface-work/out
  chmod 755 ~/wb-surface-work/out/wamrc/lib/ld-linux-aarch64.so.1
  cd ~/wb-surface && git fetch -q origin main && git checkout -q origin/main -- bench/m3_surface.py
  grep -q '^RARE = ' bench/m3_surface.py || echo "STOP: the script on main is too old, tell Claude"
  sudo sysctl -w kernel.yama.ptrace_scope=1
  WASMBOX_WORK=~/wb-surface-work bench/m3_surface.py --out ~/m3-surface-rare.json; sudo sysctl -w kernel.yama.ptrace_scope=2
  ```
  It prints, per mode, a line for the common workloads and two for the rare paths (the calls
  they add), then the devices and the exit counters. The last line must read
  `kernel.yama.ptrace_scope = 2`.
- [x] Copy `~/m3-surface-rare.json` into this repo's `bench/results/` on your Mac and tell
  Claude.
- [x] Once more, after the PR that adds `arguments` to the script is merged. The first run
  gave the calls; it did not say which `ioctl` requests, protections and flags QEMU uses
  once the guest runs, which the filter tests. Claude should have recorded them the first
  time. On the Pi (the clone and the artifacts from the first run are reused):
  ```bash
  cd ~/wb-surface && git fetch -q origin main && git checkout -q origin/main -- bench/m3_surface.py
  if grep -q 'def argument' bench/m3_surface.py; then sudo sysctl -w kernel.yama.ptrace_scope=1; WASMBOX_WORK=~/wb-surface-work bench/m3_surface.py --out ~/m3-surface-args.json; sudo sysctl -w kernel.yama.ptrace_scope=2; else echo "STOP: the script on main is too old, tell Claude"; fi
  ```
  Then copy `~/m3-surface-args.json` into `bench/results/` on your Mac and tell Claude.

## 6j. The allowlist measured: the manual run, then the surface script (#212)

QEMU's allowlist is on by default under KVM. Two things only you can start. Neither is
urgent; both are wanted before #212 closes.

- [x] On your Mac: a manual run. Done 2026-12-23 (run 51418381733, 1 h 36 min): green,
  the host-call corpus 840/840 and the benches under the list. It did not give the list's
  cost cleanly (see the last box).
- [x] (Done 2026-12-23; the result is in `bench/results/`.) On the Pi, as your admin user, after that run is done (the bench must not be
  disturbed). Several minutes. Each line is short on purpose:
  ```bash
  sudo -v
  cd ~
  R=erik-adelbert/wasmbox
  Q='.[0]|"\(.databaseId) \(.headSha)"'
  J=databaseId,headSha
  read -r RUN SHA < <(gh run list -R $R -w unikernel -b main -s success -L 1 --json $J -q "$Q")
  rm -rf ~/wb-surface ~/wb-surface-work
  git clone -q https://github.com/$R ~/wb-surface
  git -C ~/wb-surface checkout -q "$SHA"
  gh run download "$RUN" -R $R -n uk-m1 -D ~/wb-surface-work/out
  gh run download "$RUN" -R $R -n uk-aot -D ~/wb-surface-work/out
  chmod 755 ~/wb-surface-work/out/wamrc/lib/ld-linux-aarch64.so.1
  cd ~/wb-surface
  git fetch -q origin main
  git checkout -q origin/main -- bench
  grep -q cli_filter bench/m3_surface.py || echo "STOP: old script, tell Claude"
  export WASMBOX_WORK=~/wb-surface-work
  sudo sysctl -w kernel.yama.ptrace_scope=1
  grep -q cli_filter bench/m3_surface.py && bench/m3_surface.py --out ~/m3-on.json
  sudo sysctl -w kernel.yama.ptrace_scope=2
  ```
  The last line must read `kernel.yama.ptrace_scope = 2`; if the script stops with an
  error, run that last line by hand. Then copy `~/m3-on.json` into `bench/results/` on
  your Mac and tell Claude.
- [x] (Done 2026-12-24, run 51477183473: green; the list costs about 14 ms cold, 7 ms pooled.) On your Mac (the Pi step is done and #231 is merged, so any time): one more manual run (about 1 h 40 min). The
  first run compared two different commits; this one measures the list's cost on one.
  ```bash
  gh workflow run unikernel.yml -R erik-adelbert/wasmbox
  ```

## 6k. The Firecracker spike: sign its workflow, then start it (#213)

ADR 0011, decision 3: does the product's code boot and finish a run under Firecracker on
the Pi? The Pi has no Docker, so CI builds the kernel and the Pi boots it: a manual-only
workflow, `fc-spike.yml`. The workflow file is a protected path and my token can't push
it: it is the last commit on the branch, local in the shared tree; your push carries it.

- [x] (Done 2026-12-24, #233.) On your Mac, in the repo, once no manual run is going (replace `<N>` by the PR's
  number, which Claude gives you):
  ```bash
  git fetch origin
  git switch spike/213-firecracker
  make lock
  git add harness.lock
  git commit -S -m "chore(harness): lock for the Firecracker spike"
  git push
  gh pr merge <N> --squash --auto
  ```
- [x] (Done 2026-12-24: the second run, 51499469611, passed five of five.) After it has merged, start the spike (about 20 minutes; it waits behind a running
  bench):
  ```bash
  gh workflow run fc-spike.yml -R erik-adelbert/wasmbox
  ```
  If it fails, Claude fixes the script (not protected) and asks you for that one line again.
- [x] (Decided 2026-12-24: yes, after M3.5; milestone M3.6, #237 to #242.) Decide: does Firecracker become a milestone of its own (ADR 0011, decision 3, has the
  result and what the spike did not cover)? Tell Claude yes, no, or later.


## 6l. The flash-write test: sign it (#227)

A probe kernel writes to the machine's flash; under KVM with the allowlist on, QEMU should
be killed there (ADR 0010). The test is in protected paths, and the workflow file is the
last commit on the branch, local in the shared tree; your push carries it.

- [x] (Done 2026-12-24, #245; the Pi's run passed all four cases.) On your Mac, in the repo:
  ```bash
  git fetch origin
  git switch test/227-flash-write
  make lock
  git add harness.lock
  git commit -S -m "chore(harness): lock for the flash-write test"
  git push
  gh pr merge 245 --squash --auto
  ```
  Nothing to start afterwards: the Pi's job on main runs the test after the merge, and
  Claude reads it.


## 6m. No core dump of QEMU: sign it (#244)

A cold QEMU killed by its allowlist could leave a core dump with guest memory in it. The
fix is one line in the CLI; its test is in a protected path. No workflow change this time.

- [x] On your Mac, in the repo:
  ```bash
  git fetch origin
  git switch sec/244-no-core
  git pull
  make lock
  git add harness.lock
  git commit -S -m "chore(harness): lock for the no-core test"
  git push
  gh pr merge 247 --squash --auto
  ```

## 6n. Tier 2: accept, edit or redirect ADR 0012 (#214)

`design/adr/0012-g2-tier2.md` (proposed). In short: the allowlist already closed four of
the five things tier 2 was meant to close (signals to your processes, datagrams, `stat` of
any path, leaving the cgroup), without root. What is left is reading `/etc`, `/sys` and
`/usr`. The ADR proposes not to build a uid or namespaces for QEMU, to add the missing
tests, and to take tier 2 with Firecracker's jailer in M3.6.

- [x] Say one of: "adr 12: ok" (option C), "adr 12: namespaces" (B), "adr 12: uid" (A), or
  what to change. Nothing to type in a terminal.

## 6o. Tier 2's probes: sign them (#214)

You accepted option C. Its probes are written, and they corrected the ADR: `stat` of any
path is **not** closed by the allowlist (three items closed, not four). The ADR says so now;
your acceptance was given on the earlier table, so read "Correction after the probes" in
`design/adr/0012-g2-tier2.md` before signing: it also says a uid of its own would close
`stat` of your files, which the ADR had denied. You confirmed option C after the correction
("yes correct evrything and proceed with option c"). No workflow change.

- [x] On your Mac, in the repo:
  ```bash
  git fetch origin
  git switch sec/214-tier2-probes
  git pull
  make lock
  git add harness.lock
  git commit -S -m "chore(harness): lock for tier 2's probes"
  git push
  gh pr merge 251 --squash --auto
  ```

## 6p. Firecracker's design: accept or edit ADR 0013 (#237)

`design/adr/0013-firecracker-monitor.md` (proposed). In short: Firecracker on Linux with
KVM, QEMU elsewhere, chosen by `--monitor auto|firecracker|qemu` (opt-in until the suites
pass on the Pi); two kernel images; no root (our jail and filters around Firecracker, its
jailer measured but not adopted); runs are cold, the pool decided later with numbers.

- [x] Say "adr 13: ok", or what to change. Nothing to type in a terminal.

## 6q. The Pi runs the suite under Firecracker: sign the workflow (#238)

`wasmbox run --monitor` is merged (#254) but no guest has run under Firecracker through
the CLI: the development sandbox has no KVM. This workflow change builds the `fc` kernel,
ships the pinned Firecracker to the Pi, and runs `test_run.py` there with
`WASMBOX_MONITOR=auto`. The workflow commit is the last one on the branch, local in the
shared tree; your push carries it. **The first run on the Pi may fail** (Firecracker has
never run inside our jail on it); the job's other steps don't depend on the new one, and I
fix forward.

- [x] On your Mac, in the repo:
  ```bash
  git fetch origin
  git switch ci/238-fc-pi
  make lock
  git add harness.lock
  git commit -S -m "chore(harness): lock for the Pi's Firecracker run"
  git push
  gh pr merge 255 --squash --auto
  ```

## 6r. Pi: Firecracker's system calls, traced (#239)

To contain Firecracker (ADR 0013, decision 5) I need what it calls and opens on the Pi,
as 6h to 6j did for QEMU. It needs `ptrace` relaxed for a few minutes, which only you can
do. **Wait until I say the script is on main and its run is green.** Not while a bench
runs.

- [x] On the Pi, as your admin user. First, alone:
  ```bash
  sudo -v
  ```
- [x] Then this block (a few minutes; each line is short on purpose):
  ```bash
  cd ~
  R=erik-adelbert/wasmbox
  Q='.[0]|"\(.databaseId) \(.headSha)"'
  J=databaseId,headSha
  read -r RUN SHA < <(gh run list -R $R -w unikernel -b main -s success -L 1 --json $J -q "$Q")
  rm -rf ~/wb-surface ~/wb-surface-work
  git clone -q https://github.com/$R ~/wb-surface
  git -C ~/wb-surface checkout -q "$SHA"
  gh run download "$RUN" -R $R -n uk-m1 -D ~/wb-surface-work/out
  (cd ~/wb-surface-work/out/firecracker && sha256sum -c SHA256SUMS)
  chmod 755 ~/wb-surface-work/out/firecracker/firecracker
  cd ~/wb-surface
  test -x bench/m3_surface_fc.py || echo "STOP: old script, tell Claude"
  export WASMBOX_WORK=~/wb-surface-work
  sudo sysctl -w kernel.yama.ptrace_scope=1
  test -x bench/m3_surface_fc.py && bench/m3_surface_fc.py --out ~/m3-fc.json
  sudo sysctl -w kernel.yama.ptrace_scope=2
  ```
  The last line must read `kernel.yama.ptrace_scope = 2`; if the script stops with an
  error, run that last line by hand. Then copy `~/m3-fc.json` into `bench/results/` on
  your Mac and tell Claude.

## 6s. Firecracker's shorter jail: sign it (#239)

Your trace showed Firecracker opens nothing under `/usr` and only `/etc/localtime` under
`/etc`. Its jail now allows neither, which closes for Firecracker what ADR 0012 left open
for QEMU. The test is in a protected path, and the workflow builds Firecracker before the
tests that probe it. The workflow commit is last and local; your push carries it. The
Pi's job after merge is the first KVM run inside this jail; I fix forward.

- [x] On your Mac, in the repo:
  ```bash
  git fetch origin
  git switch sec/239-fc-jail
  make lock
  git add harness.lock
  git commit -S -m "chore(harness): lock for Firecracker's jail"
  git push
  gh pr merge 259 --squash --auto
  ```

## 6t. Firecracker's filter, pinned: sign it (#239)

Firecracker now runs under a filter of ours (#260): 25 calls for its main thread, 18 for
the vCPU's, against its default's 59. The Pi ran the suite under it, 90/90. This PR adds
the test that pins those lists, so that widening the filter needs your signature. One
protected file changes (`tests/security/qemu/test_filter.py`, and the README beside it).

- [x] On your Mac, in the repo:
  ```bash
  git fetch origin
  git switch test/239-fc-filter-pin
  git pull
  make lock
  git add harness.lock
  git commit -S -m "chore(harness): lock for Firecracker's filter test"
  git push
  gh pr merge 261 --squash --auto
  ```

## 6u. Decide: Firecracker without root, or with its jailer (ADR 0014, #239)

Read `design/adr/0014-firecracker-containment.md` (two pages). It lists what holds a
compromised Firecracker today, the five things left open, and what the jailer would add
and need (root for each run). Three options; I recommend A: stay without root, and set the
core limit to 1 so that hosts piping cores to a handler get no guest memory either.

- [x] Tell Claude: "adr 14: A" (or B, or C). Nothing to run.

## 6v. Option A's two limits: sign it (#239)

What you chose in ADR 0014: the core limit becomes 1 byte (so a host that pipes cores to a
handler gets no guest memory either, under QEMU too), and Firecracker can't grow a file
past the output disk's size. The checks are in a protected test.

- [x] On your Mac, in the repo:
  ```bash
  git fetch origin
  git switch sec/239-core-fsize
  git pull
  make lock
  git add harness.lock
  git commit -S -m "chore(harness): lock for the core and file-size limits"
  git push
  gh pr merge 263 --squash --auto
  ```

## 6w. The security suites under Firecracker: sign it (#240)

CI builds the fuel and AOT kernels for Firecracker, and the Pi runs eight security suites a
second time with Firecracker as the monitor. The Pi's job grows from about 47 to about 65
minutes a push. The workflow change is a commit in your checkout that Claude can't push:
your `git push` carries it, so don't pull first.

- [x] On your Mac, in the repo:
  ```bash
  git switch test/240-fc-suites
  make lock
  git add harness.lock
  git commit -S -m "chore(harness): lock for the suites under Firecracker"
  git push
  gh pr merge 265 --squash --auto
  ```

## 6x. One manual run on the Pi (#240, #230)

The host-call corpus under Firecracker and the benches run only on manual and weekly runs.
One manual run closes #240, gives #230 its measurement, and gives #241 its numbers:
Firecracker beside cold and pooled QEMU (the pool decision waits for them). Start it once
the bench PR for #241 is merged (Claude says when). It takes a couple of hours on the Pi;
nothing to do meanwhile.

- [x] On your Mac, in the repo:
  ```bash
  gh workflow run unikernel.yml --ref main
  ```
  Then tell Claude "the run is started".

Done 2026-12-25 (run 51733577644, all green): #240 closed; #241's numbers are in
`bench/README.md`; #230 got half of its 22 ms back and stays open.

## 6y. Decide: the pool, and the default monitor (ADR 0015, #241)

On the Pi a cold Firecracker run of hello takes 262 ms end to end, a pooled QEMU run 277 ms,
a cold QEMU run 462 ms. Firecracker's peak memory is 11 MiB against 69. Two decisions, both
answered in the chat, no command to type:

- [x] **The pool** (`design/adr/0015-pool-after-firecracker.md`): A, B, C or D. I recommend
  A: no Firecracker pool; with `--monitor auto` a run prefers cold Firecracker to a QEMU
  pool; the pool stays for hosts without Firecracker. Answer "adr 15: A" (or another letter).
- [x] **The default monitor** (ADR 0013, decision 1): Firecracker was opt-in until #240's
  suites passed on the Pi; they now do. Answer "default: auto" to make `--monitor auto` the
  default (Firecracker where it runs, QEMU elsewhere, the result saying which), or
  "default: qemu" to keep it opt-in.

Decided 2026-12-25: "adr 15: A, default: auto".

## 6z. Pi: Firecracker's surface, second pass (#242)

The last measurement of M3.6: the same trace as 6r, now under WasmBox's own filter, plus
the guest's exit counts from Firecracker's metrics. Same procedure as 6r, same few minutes.
**Wait until I say the script is on main and its run is green.** Not while a bench runs.

- [X] On the Pi, as your admin user. First, alone:
  ```bash
  sudo -v
  ```
- [X] Then this block:
  ```bash
  cd ~
  R=erik-adelbert/wasmbox
  Q='.[0]|"\(.databaseId) \(.headSha)"'
  J=databaseId,headSha
  read -r RUN SHA < <(gh run list -R $R -w unikernel -b main -s success -L 1 --json $J -q "$Q")
  rm -rf ~/wb-surface ~/wb-surface-work
  git clone -q https://github.com/$R ~/wb-surface
  git -C ~/wb-surface checkout -q "$SHA"
  gh run download "$RUN" -R $R -n uk-m1 -D ~/wb-surface-work/out
  (cd ~/wb-surface-work/out/firecracker && sha256sum -c SHA256SUMS)
  chmod 755 ~/wb-surface-work/out/firecracker/firecracker
  cd ~/wb-surface
  grep -q metrics-path bench/m3_surface_fc.py || echo "STOP: old script, tell Claude"
  export WASMBOX_WORK=~/wb-surface-work
  sudo sysctl -w kernel.yama.ptrace_scope=1
  grep -q metrics-path bench/m3_surface_fc.py && bench/m3_surface_fc.py --out ~/m3-fc2.json
  sudo sysctl -w kernel.yama.ptrace_scope=2
  ```
  The last line must read `kernel.yama.ptrace_scope = 2`; if the script stops with an
  error, run that last line by hand and paste the error to Claude. Then copy
  `~/m3-fc2.json` into `bench/results/` on your Mac and tell Claude.

## 6aa. The auto default and option A: sign it (#241, PR 271)

Your two decisions, implemented: `--monitor` defaults to `auto`, and under `auto` a run
that names a pool goes cold under Firecracker where it can run. Two protected suites gain a
case each and name QEMU for their pool cases; the workflow sets QEMU for the steps that
don't name Firecracker. The workflow commit is last and local; your push carries it. The
Pi's job after merge is the first run of the Firecracker side; I fix forward.

- [X] On your Mac, in the repo:
  ```bash
  git switch feat/241-auto-default
  make lock
  git add harness.lock
  git commit -S -m "chore(harness): lock for the auto default"
  git push
  gh pr merge 271 --squash --auto
  ```
  Then tell Claude "pushed".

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
- [X] ADR 0008 (2026-12-19): QEMU without transparent huge pages by default where it applies
  (host QEMU on Linux). Accepted by your instruction "make thp off by default where it applies".
- [X] ADR 0007 (2026-12-17): WASI capability grants. It sets an import allowlist, and directories
  are copied in and copied out. All three steps are built and merged (#59, #61, #63). Accept by
  changing its status.
- [X] ADR 0006 (2026-12-17, PR #67): cold start through a pool of paused, unbooted QEMUs (#44).
  #43 already met M2's bar, so the question is whether to build the pool now. Accept by
  changing its status, or answer on #44.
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
