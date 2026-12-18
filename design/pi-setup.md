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

## 0. Network (double NAT, IPv4 + IPv6)

This guide assumes a common home setup: an **ISP box** (outer router), and behind it an **inner
router** that serves your Mac and other devices. Your own addresses, router models and
admin user go in `infra/pi/site.env` (copy `site.env.example`). That file is gitignored and stays
on your Mac: **never commit site-specific network details**. The repo is public.

```
Internet ── ISP box  <ROUTER_IP>  (outer LAN)
              ├── inner router  WAN <ADMIN_IP> ── inner LAN: Mac + your devices
              └── Pi  <PI_IP>   ← plug the Pi into an ISP box Ethernet port
```

**Why the outer side:** the inner router's NAT drops every connection the Pi tries to open
towards the inner LAN, so your Mac is out of the Pi's reach at the network level, not only by the
Pi's own firewall. You can still SSH from the Mac to the Pi (outbound through the inner router).
The Pi sees those connections as coming from the inner router's WAN address, `<ADMIN_IP>`.

Find `<ROUTER_IP>`: the inner router's status page shows its WAN gateway.

### ISP box

1. **Static DHCP leases**:
   - the inner router's WAN → `<ADMIN_IP>`. **Required**: the Pi's firewall only accepts SSH from this IP.
   - the Pi → a fixed `<PI_IP>` (add it after its first boot).
2. **UPnP off**, so no device on the outer LAN can open inbound ports by itself.
3. **IPv6 firewall on** (usually the default): with IPv6 there is no NAT, and this firewall stops
   unsolicited inbound connections from the internet.
4. A DMZ or port forward pointing at the inner router is fine. Nothing should point at the Pi:
   the runner only makes outbound connections.

### Inner router

1. **Web admin from WAN off**, router **SSH LAN-only** (or off).
   This matters: the Pi sits on the inner router's WAN side.
2. **UPnP off**.
3. **IPv6 firewall on**. With IPv6 there's no NAT, so this is what stops the outer side (Pi
   included) from opening connections to your devices' global IPv6 addresses. The Pi also has
   IPv6 disabled (§8), as a second layer.
4. Keep its firmware current. If the model is end-of-life, plan to replace it.

Other devices on the **outer** LAN (TV decoder, anything on the ISP box's Wi-Fi) are on the
Pi's side. The Pi's firewall denies all LAN destinations, so it can't reach them either.

## 1. Flash (on the Mac)

1. Install Raspberry Pi Imager: `brew install --cask raspberry-pi-imager`.
2. Device: **Raspberry Pi 4**. OS: *Other general-purpose OS → Ubuntu → Ubuntu Server 24.04.x LTS (64-bit)*.
3. **Edit settings** (OS customisation) before writing:
   - Hostname: `wasmbox-pi`
   - Username: your admin account (`<admin-user>`), **all lowercase**, with a strong password.
     Copy both from your password manager.
   - Services: enable SSH with **public-key authentication only**. Imager pre-fills the key field
     with `~/.ssh/id_rsa.pub` if it exists: clear it and paste `~/.ssh/id_ed25519.pub`.
   - Wi-Fi: leave it unconfigured (skip that step). The Pi uses Ethernet, and §8 turns the radio off.
   - Locale and timezone as you like.
4. Write the card, then **check it before the first boot**: re-insert it if Imager ejected it.
   Imager's settings are applied once, at first boot; a wrong username or key then means a reflash.
   ```bash
   grep -nE 'hostname|name:|lock_passwd|ssh_pwauth|sudo' /Volumes/system-boot/user-data
   grep -cF "$(cut -d' ' -f2 ~/.ssh/id_ed25519.pub)" /Volumes/system-boot/user-data   # must print 1
   ```
   Expect the hostname `wasmbox-pi`, your exact username, `lock_passwd: false`, `ssh_pwauth: false`,
   and your key found once. If a `sudo:` line grants `NOPASSWD`, any process running as your
   admin user can become root without your password: remove that line, or delete
   `/etc/sudoers.d/90-cloud-init-users` after the first login, once `sudo -v` accepts your password.
5. Optional, for a serial console (USB-serial adapter on GPIO 14/15): add these under `[all]` in
   `/Volumes/system-boot/config.txt`. `enable_uart=1` fixes the serial clock, which otherwise
   drifts with the CPU clock and gives garbage, or corrupted input that makes every login fail.
   `disable-bt` puts the full UART on GPIO 14/15 (`harden.sh` adds it anyway).
   ```
   enable_uart=1
   dtoverlay=disable-bt
   ```
   Then `ls /dev/cu.*` to find the adapter, and `screen /dev/cu.<adapter> 115200`.
6. Insert the card and boot the Pi on Ethernet. First-boot setup takes 2–3 minutes.

## 2. First login and base system

Add the Pi to `~/.ssh/config` on the Mac, so `ssh wasmbox-pi` picks the right user and key
(plain `ssh <ip>` logs in as your Mac username, which doesn't exist on the Pi):
```
Host wasmbox-pi
  HostName <PI_IP>
  User <admin-user>
  IdentityFile ~/.ssh/id_ed25519
  IdentitiesOnly yes
```

First, check the apt sources. Some images lack `noble-updates`: `apt` then misses bug-fix
updates, and installs fail with *"held broken packages"*.
```bash
ssh wasmbox-pi
grep -n Suites /etc/apt/sources.list.d/ubuntu.sources
# If the first line reads only "Suites: noble", add the missing sources:
sudo sed -i 's/^Suites: noble$/Suites: noble noble-updates noble-backports/' /etc/apt/sources.list.d/ubuntu.sources
```

Then update and install:
```bash
sudo apt update && sudo apt full-upgrade -y     # the update list must include noble-updates
sudo apt install -y build-essential qemu-system-arm qemu-utils cpu-checker git curl jq unattended-upgrades
sudo reboot
```

Give the Pi a **fixed IP** with a static lease on the ISP box (§0).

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
# /home/runner is private to 'runner' (mode 750 on 24.04): keep it so, and go through sudo.
sudo bash -c 'cd /home/runner/actions-runner && ./svc.sh install runner && ./svc.sh start && ./svc.sh status'
```

The labels `self-hosted`, `linux` and `arm64` are added automatically. `kvm` is ours.

The runner is **not** ephemeral: re-registering it after every job would need a token
service, which is more moving parts than this stage warrants. Instead, CI jobs clean their
workspace, and only trusted events (see `design/erika.md` §0b) are routed to this runner.

## 7. Check

- GitHub → Settings → Actions → Runners shows `wasmbox-pi` as **Idle**.
- Tick §3 in `design/erika.md`. Claude will then push a `kvm-smoke` workflow job that runs
  `kvm-ok` and boots a tiny QEMU/KVM guest, which completes the milestone 0 checklist item.

## 8. Harden (after the runner is installed)

`infra/pi/harden.sh` applies, idempotently:

| Control | Effect |
|---|---|
| ufw: inbound | SSH from `<ADMIN_IP>` only (the inner router's WAN, i.e. your Mac behind it) |
| IPv6 | **disabled** (sysctl), all IPv6 egress denied: with IPv6 there's no NAT, so LAN devices have global addresses the Pi could otherwise reach |
| ufw: outbound | internet over IPv4 on 80/443/123 only, DNS/DHCP to the ISP box; **every private LAN range denied**, so a compromised job can't reach the ISP box's UI, the inner router or other devices on the outer LAN |
| sshd | keys only, no root login, `AllowUsers <admin-user>@<ADMIN_IP>`, no forwarding |
| sysctl | restricted BPF, `ptrace`, `dmesg`, kernel pointers and kexec |
| Wi-Fi/BT | disabled in firmware (`dtoverlay`); avahi, bluetooth and ModemManager off |
| updates | unattended upgrades with automatic reboot at 04:00 |
| runner service | systemd sandbox: `NoNewPrivileges`, read-only OS, other homes invisible, private `/tmp`, devices limited to `/dev/kvm`, no capabilities; caps: 6 GB RAM, 3.5 cores, 1024 tasks; its own cgroup (only) delegated to the runner (cpu, memory, pids), for the guest pool's per-slot cgroups under those caps (256 at most); no lingering user manager for the runner, `/run/user` hidden |
| job cleanup | the workspace, the runner's temp files and the cgroups a job made are wiped after every job |

Keep a second SSH session open, and have the serial console (§1, step 5) or a keyboard and
HDMI screen ready: a wrong admin IP locks SSH out. Read both addresses on the Pi rather than
guessing them:
```bash
echo "$SSH_CLIENT" | cut -d' ' -f1        # ADMIN_IP: where your SSH comes from, as the Pi sees it
ip route | awk '/^default/ {print $3}'    # ROUTER_IP: the ISP box
```

```bash
# from the Mac, at the repo root
. infra/pi/site.env                       # your local values (gitignored)
scp infra/pi/harden.sh infra/pi/pi-check.sh "$ADMIN_USER@$PI_IP":
ssh "$ADMIN_USER@$PI_IP"
sudo ./harden.sh <ADMIN_IP> <ROUTER_IP>   # type the values from site.env
sudo reboot
```

After the reboot, connect by **IPv4 address** (`ssh <admin-user>@<PI_IP>`): mDNS (`.local`) and
IPv6 are off on the Pi.

Then verify. The checks **try** things (reach the Mac, write to `/usr`, use sudo...) rather than read configs:

```bash
sudo install -m 0755 pi-check.sh /usr/local/bin/pi-check
sudo pi-check admin           # host-level: firewall, sshd, sandbox drop-in, network, kernel
sudo -u runner pi-check       # as the runner: no sudo, no LAN access (sandbox checks need a CI job)
```

The full runner-side check (sandbox included) runs **inside a CI job** on the Pi. Claude will
propose a `harness` PR that adds it to the `kvm-smoke` job, so the hardening is re-verified on every run.

Recovery if locked out: serial console (or keyboard and HDMI), log in, `sudo ufw disable`, fix, `sudo ./harden.sh <ADMIN_IP> <ROUTER_IP>` with the right values.

## Maintenance

- `unattended-upgrades` applies security updates automatically.
- The runner updates itself by default.
- To remove it: `sudo ./svc.sh uninstall`, then `./config.sh remove --token <REMOVAL_TOKEN>` as `runner`.
