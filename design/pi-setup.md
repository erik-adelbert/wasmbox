# Raspberry Pi 4B: KVM CI runner for WasmBox

Target: a Pi 4B (8 GB) running **Ubuntu Server 24.04 LTS (64-bit)**, wired by Ethernet, and
registered as a GitHub Actions self-hosted runner with the labels `self-hosted,linux,arm64,kvm`.

Why Ubuntu Server rather than Raspberry Pi OS: its arm64 kernel ships KVM enabled, it's a
standard Debian-family userland (the same tooling as our devcontainer), and it gets five years of LTS.

Hardware notes:
- Use a good SD card (A2 class), or better, boot from USB SSD: CI does a lot of I/O.
- Use a heatsink or fan case: the Pi 4 throttles under sustained load, which skews benchmarks.
- The Pi 4's interrupt controller is **GICv2**. Guests must use `-machine virt,gic-version=2`
  (or `host`). Claude will account for this in the KVM job definitions.

---

## 1. Flash (on the Mac)

1. Install Raspberry Pi Imager: `brew install --cask raspberry-pi-imager`.
2. Device: **Raspberry Pi 4**. OS: *Other general-purpose OS → Ubuntu → Ubuntu Server 24.04.x LTS (64-bit)*.
3. **Edit settings** (OS customisation) before writing:
   - Hostname: `wasmbox-pi`
   - Username: `erika` (your admin account), with a strong password
   - Services: enable SSH with **public-key authentication only**, and paste your `~/.ssh/id_ed25519.pub`
   - Locale and timezone as you like. No Wi-Fi needed (you use Ethernet).
4. Write, insert the card, and boot the Pi on Ethernet.

## 2. First login and base system

```bash
ssh erika@wasmbox-pi.local          # or the IP from your router's DHCP table
sudo apt update && sudo apt full-upgrade -y
sudo apt install -y build-essential qemu-system-arm qemu-utils cpu-checker git curl jq unattended-upgrades
sudo reboot
```

Give the Pi a **fixed IP**. A DHCP reservation on your router is the easiest way, and it leaves the Pi's config untouched.

## 3. Check KVM

```bash
ls -l /dev/kvm        # expect: crw-rw---- 1 root kvm ... /dev/kvm
kvm-ok                # expect: "KVM acceleration can be used"
```

If either fails, run `uname -a` and paste the output into `design/erika.md` §3.

## 4. Harden SSH

```bash
sudo tee /etc/ssh/sshd_config.d/10-wasmbox.conf >/dev/null <<'EOF'
PasswordAuthentication no
PermitRootLogin no
EOF
sudo systemctl restart ssh
```

## 5. Dedicated runner user

The runner gets **no sudo**. It is in the `kvm` group only, so it can start VMs and nothing more.

```bash
sudo useradd --create-home --shell /bin/bash runner
sudo usermod -aG kvm runner
```

Docker is deliberately not installed for now. Membership of the `docker` group amounts to root
access. If a later milestone needs containers on the Pi, Claude will propose rootless Podman instead.

## 6. Register the runner

On GitHub, go to **wasmbox → Settings → Actions → Runners → New self-hosted runner → Linux / ARM64**.
Copy the **registration token** shown on that page (it is valid for one hour). Then, on the Pi:

```bash
sudo -iu runner
mkdir actions-runner && cd actions-runner
curl -fsSLO https://github.com/actions/runner/releases/download/v2.339.0/actions-runner-linux-arm64-2.339.0.tar.gz
echo "e129f0ffb318df105d5bfe077981e1e064fda500be5e9f115574f490d0e21429  actions-runner-linux-arm64-2.339.0.tar.gz" | sha256sum -c -
tar xzf actions-runner-linux-arm64-2.339.0.tar.gz
./config.sh --url https://github.com/erik-adelbert/wasmbox \
            --token <REGISTRATION_TOKEN> \
            --name wasmbox-pi \
            --labels kvm \
            --work _work \
            --unattended
exit                                   # back to your admin user
cd /home/runner/actions-runner
sudo ./svc.sh install runner           # install the systemd service running as user 'runner'
sudo ./svc.sh start
sudo ./svc.sh status
```

The labels `self-hosted`, `linux` and `arm64` are added automatically. `kvm` is ours.

The runner is **not** ephemeral: re-registering it after every job would need a token
service, which is more moving parts than this stage warrants. Instead, CI jobs clean their
workspace, and only trusted events (see `design/erika.md` §0b) are routed to this runner.

## 7. Check

- GitHub → Settings → Actions → Runners shows `wasmbox-pi` as **Idle**.
- Tick §3 in `design/erika.md`. Claude will then push a `kvm-smoke` workflow job that runs
  `kvm-ok` and boots a tiny QEMU/KVM guest, which completes the milestone 0 checklist item.

## Maintenance

- `unattended-upgrades` applies security updates automatically.
- The runner updates itself by default.
- To remove it: `sudo ./svc.sh uninstall`, then `./config.sh remove --token <REMOVAL_TOKEN>` as `runner`.
