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
# target's full output is in $WASMBOX_WORK/fuzz/TARGET.run.log. After each target its corpus
# is cleaned (fuzz/clean.sh): what stays in corpus/ is what the workflow may cache. If
# $AGE_RECIPIENT is an age (age1...) or ssh-ed25519 public key, the saved inputs, the held
# corpus inputs, the logs and the undefined-behavior sites go into
# $WASMBOX_WORK/fuzz/findings.tar.age, encrypted to that key (age, in the fuzzing image),
# every night; without a usable key nothing is packed.
#
# With $GITHUB_OUTPUT set, writes found (the targets with findings, space-separated),
# broken (those that didn't run to their end) and encrypted (true or false).
# Exits 0 when every target ran, whatever was found (the workflow opens the issues and fails
# the job from `found`); 1 when one didn't run.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
scale="${1:-100}"
[[ "$scale" =~ ^[0-9]{1,3}$ ]] || { echo "SCALE: a percentage, 1 to 200" >&2; exit 2; }
scale=$((10#$scale))
[[ "$scale" -ge 1 && "$scale" -le 200 ]] || { echo "SCALE: a percentage, 1 to 200" >&2; exit 2; }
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
  # What fuzz/run.sh fails on: for the C targets, not the out-of-memory inputs it keeps.
  saved=0
  case "$t" in output | archive) skip='' ;; *) skip='oom-*' ;; esac
  [[ ! -d "$f/crashes/$t" ]] ||
    saved="$(find "$f/crashes/$t" -type f ! -size 0 ! -name "$skip" | wc -l)"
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
  "$here/clean.sh" "$t" 2>&1 | tail -n 1
done

# The key as pasted: surrounding blanks and an ssh key's comment dropped.
encrypted=false
read -r k1 k2 _ <<<"${AGE_RECIPIENT:-}" || true
key="${k1:-}${k2:+ $k2}"
rm -f "$f/findings.tar.age"
if [[ -z "$key" ]]; then
  echo "fuzz: no public key to encrypt to (AGE_RECIPIENT): nothing packed"
elif [[ "$key" =~ ^age1[0-9a-z]{58}$ || "$key" =~ ^ssh-ed25519\ [A-Za-z0-9+/]{68}$ ]]; then
  image="wasmbox-fuzz:$(git -C "$here" hash-object Dockerfile | cut -c1-12)"
  if docker run --rm --network none --user "$(id -u):$(id -g)" -v "$f":/f "$image" bash -c '
      set -euo pipefail; shopt -s nullglob; cd /f
      pack=(); for p in crashes held ./*.log ub-*.txt bin/build.txt; do [[ ! -e "$p" ]] || pack+=("$p"); done
      tar -cf - "${pack[@]}" | age -r "$1" -o findings.tar.age' bash "$key" 2>/dev/null; then
    encrypted=true
    echo "fuzz: the inputs and logs are in findings.tar.age, encrypted"
  else
    rm -f "$f/findings.tar.age"
    echo "fuzz: AGE_RECIPIENT was refused or the packing failed: nothing packed"
  fi
else
  echo "fuzz: AGE_RECIPIENT is not an age1... or ssh-ed25519 public key: nothing packed"
fi
if [[ -n "${GITHUB_OUTPUT:-}" ]]; then
  {
    echo "found=${found[*]:-}"
    echo "broken=${broken[*]:-}"
    echo "encrypted=$encrypted"
  } >>"$GITHUB_OUTPUT"
fi
[[ ${#broken[@]} -eq 0 ]] || { echo "fuzz: did not run: ${broken[*]}" >&2; exit 1; }
