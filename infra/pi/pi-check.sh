#!/usr/bin/env bash
# Verify the Pi's hardening by *trying* things, not by reading configs.
#
#   pi-check            as the runner: privileges, network, kernel
#                       (+ systemd sandbox checks when run inside a CI job, GITHUB_ACTIONS=true)
#   sudo pi-check admin host-level checks (firewall, sshd, service drop-in), network, kernel
#
# Exit 0 only if every check passes. Output never contains site addresses: it ends up in
# public CI logs.
set -uo pipefail
conf=/etc/wasmbox-pi.conf
# shellcheck source=/dev/null
[[ -r "$conf" ]] && . "$conf"
ADMIN_IP="${ADMIN_IP:-}"; ROUTER_IP="${ROUTER_IP:-}"

pass=0; fail=0
check() { # check "description" command...
  if "${@:2}" >/dev/null 2>&1; then printf '  ok    %s\n' "$1"; pass=$((pass+1))
  else printf '  FAIL  %s\n' "$1"; fail=$((fail+1)); fi
}
refuse() { # refuse "description" command...  (passes if the command FAILS)
  if "${@:2}" >/dev/null 2>&1; then printf '  FAIL  %s\n' "$1"; fail=$((fail+1))
  else printf '  ok    %s\n' "$1"; pass=$((pass+1)); fi
}
tcp() { timeout 3 bash -c "</dev/tcp/$1/$2"; }
# The runner's service cgroup: the job runs in its "runner" leaf (harden.sh: DelegateSubgroup).
svc_cg() { local own; own="$(sed -n 's/^0:://p' /proc/self/cgroup)"
  [[ "${own##*/}" == runner ]] && echo "/sys/fs/cgroup${own%/*}"; }
own_cg() { echo "/sys/fs/cgroup$(sed -n 's/^0:://p' /proc/self/cgroup)"; }
mem_capped() { local d; d="$(svc_cg)" || d="$(own_cg)"
  [[ -r "$d/memory.max" && "$(<"$d/memory.max")" != max ]]; }
cg_delegated() { local d; d="$(svc_cg)" && [[ -w "$d/cgroup.subtree_control" ]] &&
  for c in cpu memory pids; do grep -qw "$c" "$d/cgroup.controllers" || return 1; done; }
# Anything writable in cgroupfs but the service's subtree and the files Delegate= hands over
# (*.pressure: only PSI triggers).
cg_rest_writable() { local s; s="$(svc_cg)" || s="$(own_cg)"
  s="$(printf '%s' "$s" | sed 's/[][\\*?]/\\&/g')" # a pattern for find -path
  [[ -n "$(find /sys/fs/cgroup -path "$s/*" -type d -prune -o -writable ! -path "$s" \
    ! -path "$s/cgroup.procs" ! -path "$s/cgroup.subtree_control" ! -path "$s/cgroup.threads" \
    ! -path "$s/memory.oom.group" ! -path "$s/memory.reclaim" ! -path "$s/*.pressure" \
    -print -quit 2>/dev/null)" ]]; }
# Any user manager's bus, reached through a process's root (an overmount on /run/user doesn't
# stop that): a job could start processes outside the service's caps.
bus_reachable() { local b; for b in /proc/[0-9]*/root/run/user/*/bus; do [[ -S "$b" ]] && return 0; done; return 1; }
bpf_off() { [[ "$(cat /proc/sys/kernel/unprivileged_bpf_disabled)" != 0 ]]; }
sysctl_is() { [[ "$(cat "/proc/sys/${1//.//}" 2>/dev/null)" == "$2" ]]; }
ipv6_off_everywhere() { # every interface and the default for new ones, not only "all"
  [[ -d /proc/sys/net/ipv6/conf ]] || return 0 # ipv6.disable=1 on the kernel command line
  local f
  for f in /proc/sys/net/ipv6/conf/*/disable_ipv6; do
    case "$f" in */lo/*) continue ;; esac
    [[ -r "$f" ]] || continue # interface removed while looping
    [[ "$(cat "$f")" == 1 ]] || return 1
  done
}

echo "== KVM"
check  "/dev/kvm is readable and writable"            test -r /dev/kvm -a -w /dev/kvm

if [[ "${1:-}" != admin ]]; then
  echo "== Privileges (runner)"
  refuse "sudo is not available"                       sudo -n true
  refuse "not in docker/sudo/adm/lxd groups"           bash -c 'id -nG | tr " " "\n" | grep -qxE "docker|sudo|adm|lxd"'
  if [[ "${GITHUB_ACTIONS:-}" != true ]]; then
    echo "  (not inside a CI job: service-sandbox checks skipped)"
  else
  check  "no_new_privs is set (systemd sandbox)"       grep -qE '^NoNewPrivs:[[:space:]]+1' /proc/self/status
  refuse "/usr is not writable"                        touch /usr/.wasmbox-probe
  refuse "/etc is not writable"                        touch /etc/.wasmbox-probe
  refuse "other home directories are invisible"        bash -c 'ls /home | grep -vxq runner'
  check  "memory is capped by the service cgroup"      mem_capped
  check  "the service cgroup is delegated (cpu memory pids)" cg_delegated
  refuse "the rest of the cgroup tree is not writable" cg_rest_writable
  refuse "/run/user is hidden"                         ls /run/user
  refuse "no user manager's bus reachable (via /proc)" bus_reachable
  fi
fi

echo "== Network"
check  "site config present ($conf, written by harden.sh)" test -n "$ROUTER_IP"
check  "DNS resolves (via router)"                     getent hosts github.com
check  "HTTPS to github.com works"                     tcp github.com 443
if [[ -n "$ROUTER_IP" ]]; then
  refuse "router admin UI (:80) is unreachable"         tcp "$ROUTER_IP" 80
  refuse "router admin UI (:443) is unreachable"        tcp "$ROUTER_IP" 443
fi
if [[ -n "$ADMIN_IP" ]]; then
  refuse "admin host (:22) is unreachable"              tcp "$ADMIN_IP" 22
fi
check  "IPv6 disabled on every interface"             ipv6_off_everywhere
refuse "no global IPv6 address"                        bash -c 'ip -6 addr show scope global | grep -q inet6'
refuse "IPv6 internet unreachable"                     tcp ipv6.google.com 443
refuse "Wi-Fi interface is absent"                     test -e /sys/class/net/wlan0

echo "== Kernel"
check  "kptr_restrict = 2"                             sysctl_is kernel.kptr_restrict 2
check  "dmesg_restrict = 1"                            sysctl_is kernel.dmesg_restrict 1
check  "ptrace_scope = 2"                              sysctl_is kernel.yama.ptrace_scope 2
check  "unprivileged BPF disabled"                     bpf_off

if [[ "${1:-}" == admin ]]; then
  echo "== Host (admin)"
  check  "ufw is active"                               bash -c 'ufw status | grep -q "Status: active"'
  check  "sshd: password auth off"                     bash -c 'sshd -T | grep -qx "passwordauthentication no"'
  check  "sshd: root login off"                        bash -c 'sshd -T | grep -qx "permitrootlogin no"'
  check  "sshd: AllowUsers restricted"                 bash -c 'sshd -T | grep -q "^allowusers "'
  check  "runner service has a sandbox drop-in"        bash -c 'ls /etc/systemd/system/actions.runner.*.d/10-sandbox.conf'
  refuse "the runner has no lingering user manager"    test -e /var/lib/systemd/linger/runner
  check  "unattended-upgrades enabled"                 systemctl is-enabled unattended-upgrades
  refuse "bluetooth service is not running"            systemctl is-active bluetooth
fi

echo "== $pass passed, $fail failed"
[[ $fail -eq 0 ]]
