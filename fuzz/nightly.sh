#!/usr/bin/env bash
# Every fuzz target, one after the other, for a night's hour (M3, #185).
#
#   fuzz/nightly.sh [SCALE]
#
# SCALE: percent of each target's time (default 100: 57 minutes in all). After fuzz/build.sh.
# The attacker's input, the wasm loader, gets the most; the rest by how much code they reach.
#
# This prints counts only, never what a finding holds: on the public repository's runner the
# output is public, and a finding may be a vulnerability in someone else's code. Each
# target's full output is in $WASMBOX_WORK/fuzz/TARGET.run.log. If any target has a finding or
# didn't run, and $AGE_RECIPIENT is an age or ssh-ed25519 public key, the saved inputs, the
# logs and the undefined-behavior sites go into $WASMBOX_WORK/fuzz/findings.tar.age, encrypted
# to that key (age, in the fuzzing image); without a key nothing is packed.
#
# With $GITHUB_OUTPUT set, writes found (the targets with saved inputs, space-separated),
# broken (those that didn't run to their end) and encrypted (true or false).
# Exits 0 when every target ran, whatever was found (the workflow opens the issues and fails
# the job from `found`); 1 when one didn't run.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
scale="${1:-100}"
[[ "$scale" =~ ^[0-9]{1,4}$ ]] || { echo "SCALE: a percentage, 1 to 9999" >&2; exit 2; }
scale=$((10#$scale))
[[ "$scale" -ge 1 ]] || { echo "SCALE: a percentage, 1 to 9999" >&2; exit 2; }
work="${WASMBOX_WORK:-${XDG_CACHE_HOME:-$HOME/.cache}/wasmbox/unikernel}"
f="$work/fuzz"
mkdir -p "$f"

found=() broken=()
for spec in wasm:1200 aot:600 input:300 input-aot:300 tree:300 output:420 archive:300; do
  t="${spec%%:*}"
  secs=$((${spec##*:} * scale / 100))
  [[ "$secs" -ge 1 ]] || secs=1
  rc=0
  "$here/run.sh" "$t" "$secs" >"$f/$t.run.log" 2>&1 || rc=$?
  saved=0
  [[ ! -d "$f/crashes/$t" ]] || saved="$(find "$f/crashes/$t" -type f | wc -l)"
  ub=0
  [[ ! -f "$f/ub-$t.txt" ]] || ub="$(grep -c . "$f/ub-$t.txt" || true)"
  if [[ "$rc" -eq 0 ]]; then
    what="nothing found"
  elif [[ "$rc" -eq 1 && "$saved" -gt 0 ]]; then
    what="FINDINGS"
    found+=("$t")
  else
    what="DID NOT RUN (exit $rc)"
    broken+=("$t")
  fi
  echo "fuzz $t: ${secs}s, $what; $saved saved inputs, $ub undefined-behavior sites"
done

encrypted=false
if [[ ${#found[@]} -gt 0 || ${#broken[@]} -gt 0 ]]; then
  key="${AGE_RECIPIENT:-}"
  if [[ "$key" =~ ^age1[0-9a-z]{58}$ || "$key" =~ ^ssh-ed25519\ [A-Za-z0-9+/]{68}$ ]]; then
    image="wasmbox-fuzz:$(git -C "$here" hash-object Dockerfile | cut -c1-12)"
    rm -f "$f/findings.tar.age"
    docker run --rm --network none --user "$(id -u):$(id -g)" -v "$f":/f "$image" sh -c \
      'cd /f && tar -cf - --ignore-failed-read crashes ./*.log ub-*.txt bin/build.txt 2>/dev/null |
         age -r "$1" -o findings.tar.age' sh "$key"
    encrypted=true
    echo "fuzz: the inputs and logs are in findings.tar.age, encrypted"
  else
    echo "fuzz: no public key to encrypt to (AGE_RECIPIENT): nothing packed"
  fi
fi
if [[ -n "${GITHUB_OUTPUT:-}" ]]; then
  {
    echo "found=${found[*]:-}"
    echo "broken=${broken[*]:-}"
    echo "encrypted=$encrypted"
  } >>"$GITHUB_OUTPUT"
fi
[[ ${#broken[@]} -eq 0 ]] || { echo "fuzz: did not run: ${broken[*]}" >&2; exit 1; }
