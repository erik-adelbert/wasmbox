#!/usr/bin/env bash
# Harden the wasmbox Pi 4B runner (Ubuntu Server 24.04). Idempotent: safe to re-run.
#
#   sudo ./harden.sh <ADMIN_IP> <ROUTER_IP>
#
#   ADMIN_IP   where your SSH comes from, as the Pi sees it. Behind a double NAT that's the
#              inner router's WAN IP: the only host allowed to SSH in.
#   ROUTER_IP  the ISP box (outer router). The only LAN host the Pi may reach (DNS, DHCP).
#
# Both are site-specific: keep them in infra/pi/site.env on your Mac (gitignored), never in the repo.
#
# Run it from a physical console or keep a second SSH session open: a wrong ADMIN_IP locks
# SSH out (recovery: keyboard + HDMI, `sudo ufw disable`).
set -euo pipefail

usage="usage: sudo ./harden.sh <ADMIN_IP> <ROUTER_IP>"
ADMIN_IP="${1:?$usage}"
ROUTER_IP="${2:?$usage}"
ADMIN_USER="${SUDO_USER:?run with sudo from your admin account, not as root}"
RUNNER_USER=runner
[[ $EUID -eq 0 ]] || { echo "run with sudo" >&2; exit 1; }
id "$RUNNER_USER" >/dev/null 2>&1 || { echo "create the '$RUNNER_USER' user first (pi-setup.md §5)" >&2; exit 1; }

say() { printf '\n== %s\n' "$*"; }

# Shared config, read by pi-check.sh (world-readable, no secrets).
cat > /etc/wasmbox-pi.conf <<EOF
ADMIN_IP=$ADMIN_IP
ROUTER_IP=$ROUTER_IP
EOF
chmod 0644 /etc/wasmbox-pi.conf

say "1. Firewall: inbound SSH from $ADMIN_IP only; outbound internet only, no LAN"
apt-get install -y ufw >/dev/null
ufw --force reset >/dev/null
ufw default deny incoming
ufw default deny outgoing
ufw allow in proto tcp from "$ADMIN_IP" to any port 22 comment 'ssh from admin Mac'
ufw allow out to "$ROUTER_IP" port 53 comment 'dns via router'
ufw allow out proto udp to "$ROUTER_IP" port 67 comment 'dhcp renewal'
ufw allow out proto udp to 255.255.255.255 port 67 comment 'dhcp discover'
# LAN and other private ranges are denied BEFORE the internet allows (first match wins).
for net in 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 100.64.0.0/10; do
  ufw deny out to "$net" comment 'no lateral movement'
done
# IPv6: LAN devices have *global* IPv6 addresses (no NAT), so range-based LAN blocking
# can't work. IPv6 is disabled outright (step 1b); this rule is a second safeguard.
ufw deny out to ::/0 comment 'no IPv6 egress at all'
ufw allow out 443/tcp comment 'https: github, actions, downloads'
ufw allow out 80/tcp comment 'http: ubuntu apt mirrors'
ufw allow out 123/udp comment 'ntp'
ufw --force enable

say "1b. IPv6 off (the runner doesn't need it: github.com is IPv4-only)"
cat > /etc/sysctl.d/89-wasmbox-noipv6.conf <<'SYSCTL'
net.ipv6.conf.all.disable_ipv6 = 1
net.ipv6.conf.default.disable_ipv6 = 1
net.ipv6.conf.lo.disable_ipv6 = 0
SYSCTL
sysctl -p /etc/sysctl.d/89-wasmbox-noipv6.conf >/dev/null
# The sysctl alone isn't enough: systemd-networkd re-enables IPv6 on the interfaces it
# manages at every boot (netplan's default is IPv6 link-local + router advertisements).
# Tell netplan not to, for every wired interface it already configures.
# Use netplan's own keys, not kernel names: a drop-in only merges into the definition with the
# same key. A different key would make a second, DHCP-less definition for the same NIC, and IPv4
# would be gone after the next reboot. Start clean so re-runs don't pile up stale drop-ins.
rm -f /etc/netplan/60-wasmbox-noipv6-*.yaml
keys="$(netplan get ethernets 2>/dev/null | awk -F: '/^[^[:space:]#][^:]*:/ {print $1}')"
[[ -n "$keys" ]] || { echo "netplan defines no ethernets: can't keep IPv6 off across boots" >&2; exit 1; }
for key in $keys; do
  dropin="/etc/netplan/60-wasmbox-noipv6-${key}.yaml"
  dhcp_before="$(netplan get "ethernets.${key}.dhcp4")"
  install -m 0600 /dev/stdin "$dropin" <<NETPLAN
network:
  version: 2
  ethernets:
    ${key}:
      link-local: []
      accept-ra: false
NETPLAN
  dhcp_after="$(netplan get "ethernets.${key}.dhcp4")"
  if [[ "$dhcp_after" != "$dhcp_before" ]]; then
    rm -f "$dropin"
    echo "netplan merge changed ${key}.dhcp4 (${dhcp_before} -> ${dhcp_after}); drop-in removed" >&2
    exit 1
  fi
done
netplan generate
# Running state: writing all.disable_ipv6=1 above already set every existing interface to 1.

say "2. SSH: keys only, no root, admin user from admin IP only"
cat > /etc/ssh/sshd_config.d/10-wasmbox.conf <<EOF
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
AllowUsers ${ADMIN_USER}@${ADMIN_IP}
X11Forwarding no
AllowAgentForwarding no
AllowTcpForwarding no
MaxAuthTries 3
EOF
sshd -t
systemctl restart ssh

say "3. Kernel hardening"
cat > /etc/sysctl.d/90-wasmbox.conf <<'EOF'
kernel.unprivileged_bpf_disabled = 1
net.core.bpf_jit_harden = 2
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
kernel.yama.ptrace_scope = 2
kernel.kexec_load_disabled = 1
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
fs.suid_dumpable = 0
EOF
sysctl --system >/dev/null

say "4. Attack surface: no Wi-Fi/Bluetooth, no unneeded services"
cfg=/boot/firmware/config.txt
for ov in disable-wifi disable-bt; do
  grep -qx "dtoverlay=$ov" "$cfg" || echo "dtoverlay=$ov" >> "$cfg"
done
for svc in bluetooth avahi-daemon ModemManager wpa_supplicant cups; do
  systemctl disable --now "$svc" >/dev/null 2>&1 || true
done

say "5. Updates: unattended, with automatic reboot at 04:00 when needed"
apt-get install -y unattended-upgrades >/dev/null
cat > /etc/apt/apt.conf.d/52wasmbox <<'EOF'
Unattended-Upgrade::Automatic-Reboot "true";
Unattended-Upgrade::Automatic-Reboot-Time "04:00";
EOF

# The runner unit has KillMode=process: a restart can leave a job's processes in the service
# cgroup, where they would keep jobs from enabling controllers for their own cgroups.
# Stop it first (SIGTERM: the runner ends its GitHub session; after a SIGKILL GitHub refused the
# new one for minutes), then kill what's left in its cgroups, then start (this ends a running
# job: run harden.sh while the runner idles).
restart_runner() {
  local cg="/sys/fs/cgroup/system.slice/$1" left="" _
  systemctl stop "$1" || true
  # Everything still in the unit's cgroups (the runner leaf, a job's pool cgroups): killed.
  if [[ -e "$cg/cgroup.kill" ]]; then echo 1 > "$cg/cgroup.kill"; fi
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    left="$(find "$cg" -name cgroup.procs -exec cat {} + 2>/dev/null | tr '\n' ' ')"
    [[ -z "${left// /}" ]] && break
    sleep 1
  done
  if [[ -n "${left// /}" ]]; then
    echo "WARNING: processes left in $1's cgroups: $left"
  fi
  systemctl start "$1"
}

say "6. Runner service sandbox (systemd)"
unit="$(systemctl list-unit-files 'actions.runner.*' --no-legend | awk '{print $1}' | head -n1)"
if [[ -z "$unit" ]]; then
  echo "runner service not installed yet: re-run this script after pi-setup.md §6"
else
  mkdir -p "/etc/systemd/system/${unit}.d"
  cat > "/etc/systemd/system/${unit}.d/10-sandbox.conf" <<EOF
[Service]
# Privileges
NoNewPrivileges=yes
RestrictSUIDSGID=yes
CapabilityBoundingSet=
AmbientCapabilities=
LockPersonality=yes
RestrictRealtime=yes
# Filesystem: OS read-only, other homes invisible, private /tmp
ProtectSystem=strict
ProtectHome=tmpfs
BindPaths=/home/${RUNNER_USER}
ReadWritePaths=/home/${RUNNER_USER}
PrivateTmp=yes
# Devices: standard pseudo-devices + KVM only
DevicePolicy=closed
DeviceAllow=/dev/kvm rw
# Kernel
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
# Resources: a runaway job can't take the Pi down (8 GB / 4 cores)
MemoryMax=6G
CPUQuota=350%
TasksMax=1024
# cgroups: the service's own cgroup is delegated to the runner, which starts in its "runner"
# leaf; jobs make sibling cgroups (the guest pool's slots, ADR 0006) under the caps above.
# Only that cgroup is writable: the rest of cgroupfs stays read-only (ProtectControlGroups).
Delegate=cpu memory pids
DelegateSubgroup=runner
ReadWritePaths=/sys/fs/cgroup/system.slice/%n
# A bound on the cgroups a job can make (each costs kernel memory); the limit file is root's.
ExecStartPre=+/bin/sh -c 'echo 256 > /sys/fs/cgroup/system.slice/%n/cgroup.max.descendants'
# No user manager for the runner (linger off, below): through its bus a job could start
# processes outside the caps above. /run/user is hidden too; pi-check also looks for a bus
# through /proc/PID/root.
InaccessiblePaths=-/run/user
EOF
  # A lingering user manager runs as the runner, outside this sandbox: it starts the units a
  # job writes in ~/.config/systemd/user at every boot, and its bus starts any command.
  loginctl disable-linger "$RUNNER_USER" 2>/dev/null || true
  systemctl daemon-reload
  restart_runner "$unit"
fi

say "7. Clean workspace after every job"
install -o "$RUNNER_USER" -g "$RUNNER_USER" -m 0755 /dev/stdin "/home/${RUNNER_USER}/job-cleanup.sh" <<'EOF'
#!/usr/bin/env bash
# ACTIONS_RUNNER_HOOK_JOB_COMPLETED: leave nothing behind for the next job.
set -u
[[ -n "${RUNNER_WORKSPACE:-}" && -d "$RUNNER_WORKSPACE" ]] && find "$RUNNER_WORKSPACE" -mindepth 1 -delete 2>/dev/null
find /tmp /var/tmp -mindepth 1 -user "$(id -un)" -delete 2>/dev/null
# Cgroups a job made beside the runner's own (harden.sh 6: Delegate): killed, then removed.
own="$(sed -n 's/^0:://p' /proc/self/cgroup)"
svc="/sys/fs/cgroup${own%/*}"
if [[ "${own##*/}" == runner && -w "$svc/cgroup.procs" ]]; then
  shopt -s dotglob nullglob
  for d in "$svc"/*/; do
    d="${d%/}"
    [[ "$d" == "$svc/runner" ]] && continue
    { echo 1 > "$d/cgroup.kill"; } 2>/dev/null
    for _ in 1 2 3 4 5 6 7 8 9 10; do
      find "$d" -depth -type d -exec rmdir {} \; 2>/dev/null
      [[ -d "$d" ]] || break
      sleep 0.5
    done
    [[ -d "$d" ]] && echo "job-cleanup: cgroup ${d##*/} still holds processes"
  done
fi
exit 0
EOF
envf="/home/${RUNNER_USER}/actions-runner/.env"
if [[ -f "$envf" ]]; then
  grep -q '^ACTIONS_RUNNER_HOOK_JOB_COMPLETED=' "$envf" \
    || echo "ACTIONS_RUNNER_HOOK_JOB_COMPLETED=/home/${RUNNER_USER}/job-cleanup.sh" >> "$envf"
  [[ -n "$unit" ]] && restart_runner "$unit"
fi

say "Done. Reboot once to apply the Wi-Fi/BT overlays, then run: ./pi-check.sh"
