#!/usr/bin/env bash
# Stop: the agent may not end a turn with local changes that fail `make check-prepush`: the
# checks of `make check`, except that a stale harness.lock (expected on any harness branch until
# Erika's signed commit, #4) is not a failure here (#8). CI's `check` and `gate` stay strict.
set -uo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$root" || exit 0
input="$(cat)"
# Avoid loops: if we already blocked once in this stop sequence, let it stop.
[[ "$(jq -r '.stop_hook_active // false' <<<"$input")" == "true" ]] && exit 0
# Nothing changed and nothing unpushed: nothing to verify.
dirty="$(git status --porcelain 2>/dev/null)"
ahead="$(git rev-list --count '@{u}..HEAD' 2>/dev/null || git rev-list --count HEAD 2>/dev/null || echo 0)"
[[ -z "$dirty" && "$ahead" == "0" ]] && exit 0
command -v docker >/dev/null 2>&1 || [[ -n "${WASMBOX_DEVCONTAINER:-}" ]] || exit 0

if ! out="$(make --no-print-directory check-prepush 2>&1)"; then
  printf '%s\n%s\n' "make check-prepush fails; fix it before finishing (or say explicitly why not):" \
    "$(printf '%s\n' "$out" | tail -n 40)" >&2
  exit 2
fi
exit 0
