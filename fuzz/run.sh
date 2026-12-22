#!/usr/bin/env bash
# Run one fuzz target for a fixed time (M3, #182, #183, #184, #185).
#
#   fuzz/run.sh TARGET SECONDS
#
# TARGET: wasm, aot, input, input-aot or tree (fuzz/build.sh first), or output or archive (the
# host's Python, under atheris: fuzz/seeds.py first). In the fuzzing image, as the calling
# user, with no network. The corpus grows in $WASMBOX_WORK/fuzz/corpus/TARGET, from the seeds in
# $WASMBOX_WORK/fuzz/seeds/TARGET. Crashes, leaks and timeouts land in
# $WASMBOX_WORK/fuzz/crashes/TARGET. The log is $WASMBOX_WORK/fuzz/TARGET.log. UBSan's reports
# don't stop the run: each site, once, goes to $WASMBOX_WORK/fuzz/ub-TARGET.txt. Exits 1 if
# a crash (an AddressSanitizer report included), a leak or a timeout is saved there, 0
# otherwise. Out-of-memory inputs (oom-*: a worker over its memory limit) are kept and
# counted, not failed on. crashes/ and ub-TARGET.txt persist across runs and rebuilds: a saved
# finding fails every later run until its file is moved away. The Python targets run in one
# process (atheris has no fork mode): after a finding the run starts again, for the time left,
# and any saved file fails the run.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
[[ $# -eq 2 ]] || { echo "usage: fuzz/run.sh wasm|aot|input|input-aot|tree|output|archive SECONDS" >&2; exit 2; }
t="$1" secs="$2"
py=0
case "$t" in
  wasm | aot | input | input-aot | tree) ;;
  output | archive) py=1 ;;
  *) echo "TARGET: wasm, aot, input, input-aot, tree, output or archive" >&2; exit 2 ;;
esac
[[ "$secs" =~ ^[0-9]+$ ]] || { echo "SECONDS: a number" >&2; exit 2; }
secs=$((10#$secs)) # decimal, whatever zeros lead it
[[ "$secs" -ge 1 ]] || { echo "SECONDS: at least 1 (libFuzzer takes 0 as no limit)" >&2; exit 2; }
work="${WASMBOX_WORK:-${XDG_CACHE_HOME:-$HOME/.cache}/wasmbox/unikernel}"
f="$work/fuzz"
[[ "$py" -eq 1 || -x "$f/bin/fuzz-$t" ]] || { echo "missing $f/bin/fuzz-$t (fuzz/build.sh)" >&2; exit 2; }
mkdir -p "$f/corpus/$t" "$f/crashes/$t" "$f/seeds/$t"
image="wasmbox-fuzz:$(git -C "$here" hash-object Dockerfile | cut -c1-12)"
docker image inspect "$image" >/dev/null 2>&1 || docker build -q -t "$image" "$here" >/dev/null

# -max_len: the seeds are at most 1 MiB (fuzz/seeds.py). -timeout: a load that takes 10 s is a
# finding. -rss_limit_mb: 2 GiB a worker, under a GitHub runner's memory. -fork with the
# -ignore flags: a finding is saved and the campaign goes on, so one input doesn't end a night.
# An allocation over 256 MiB fails (ASAN_OPTIONS), as it would in a guest with its fixed RAM:
# the loader's own failure path runs, where libFuzzer would otherwise stop on the size alone.
jobs="$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2)"
[[ "$jobs" -le 4 ]] || jobs=4
san=(-e ASAN_SYMBOLIZER_PATH=/usr/lib/llvm-19/bin/llvm-symbolizer
  -e ASAN_OPTIONS=allocator_may_return_null=1:max_allocation_size_mb=256
  -e LSAN_OPTIONS=suppressions=/s/lsan.supp:print_suppressions=0
  -e UBSAN_OPTIONS=print_stacktrace=1:report_error_type=1)
# /tmp in memory: fuzz-tree extracts each input's archives there.
run=(docker run --rm --network none --tmpfs /tmp --user "$(id -u):$(id -g)" -e HOME=/tmp "${san[@]}"
  -v "$f":/f -v "$here":/s:ro)
if [[ "$py" -eq 1 ]]; then
  # The host's module as the repo has it, beside the targets (targets/hostfuzz.py). Inputs
  # stay under 64 KiB: Python runs a tenth as many a second, and the targets' limits are small.
  # Every saved file is a finding here, an out-of-memory or slow input included.
  run+=(-v "$here/../unikernel/host":/unikernel/host:ro "$image" /opt/atheris/bin/python "/s/targets/$t.py")
  : >"$f/$t.log"
  saved() { find "$f/crashes/$t" -type f | wc -l; }
  end=$((SECONDS + secs)) tries=0 done_ok=0
  while [[ $tries -lt 100 ]]; do
    left=$((end - SECONDS)) # once: 0 would mean no limit
    [[ $left -ge 1 ]] || break
    tries=$((tries + 1)) had="$(saved)"
    if "${run[@]}" -max_total_time="$left" -max_len=65536 -timeout=10 -rss_limit_mb=2048 \
      -artifact_prefix="/f/crashes/$t/" "/f/corpus/$t" "/f/seeds/$t" >>"$f/$t.log" 2>&1; then
      done_ok=1
    elif [[ "$(saved)" -eq "$had" ]]; then # it stopped, and not on a finding
      tail -n 20 "$f/$t.log"
      echo "fuzz $t: libFuzzer did not finish (see $f/$t.log)" >&2
      exit 1
    fi
  done
  tail -n 20 "$f/$t.log"
  if [[ "$(saved)" -gt 0 ]]; then
    echo "fuzz $t: findings in $f/crashes/$t" >&2
    exit 1
  fi
  [[ "$done_ok" -eq 1 ]] ||
    { echo "fuzz $t: libFuzzer did not finish (see $f/$t.log)" >&2; exit 1; }
  echo "fuzz $t: nothing found in ${secs}s"
  exit 0
fi
run+=("$image" "/f/bin/fuzz-$t")
rc=0
"${run[@]}" -max_total_time="$secs" -max_len=1048576 -timeout=10 -rss_limit_mb=2048 \
  -fork="$jobs" -ignore_crashes=1 -ignore_ooms=1 -ignore_timeouts=1 \
  -print_final_stats=1 -artifact_prefix="/f/crashes/$t/" "/f/corpus/$t" "/f/seeds/$t" \
  >"$f/$t.log" 2>&1 || rc=$?
tail -n 20 "$f/$t.log"
# In fork mode libFuzzer's exit code is its last job's, whatever was ignored: the saved files
# say what was found. Without its closing line, libFuzzer itself failed.
grep -q '^INFO: exiting' "$f/$t.log" ||
  { echo "fuzz $t: libFuzzer did not finish (exit $rc, see $f/$t.log)" >&2; exit 1; }

# UBSan's sites: fork mode's log keeps only some jobs' lines, so replay the corpus once, in
# one process, and collect every site it reports (they add up across runs in ub-TARGET.txt).
"${run[@]}" -runs=0 -timeout=10 -rss_limit_mb=2048 "/f/corpus/$t" "/f/seeds/$t" \
  >"$f/$t.replay.log" 2>&1 || echo "fuzz $t: the corpus replay stopped early (see $f/$t.replay.log)" >&2
{ cat "$f/ub-$t.txt" 2>/dev/null || true
  grep -oh '/[^ (),]*:[0-9]*:[0-9]*: runtime error: .*' "$f/$t.log" "$f/$t.replay.log" |
    sed 's/0x[0-9a-f]*/0x.../g; s/-\{0,1\}[0-9]\{6,\}/N/g' || true
} | sort -u >"$f/ub-$t.txt.new"
mv "$f/ub-$t.txt.new" "$f/ub-$t.txt"
echo "fuzz $t: $(grep -c . "$f/ub-$t.txt" || true) undefined-behavior sites so far ($f/ub-$t.txt)"
# The fork driver's own exit can leave an empty crash file: not an input, not a finding.
find "$f/crashes/$t" -type f -size 0 -delete
ooms="$(find "$f/crashes/$t" -type f -name 'oom-*' | wc -l)"
echo "fuzz $t: $ooms out-of-memory inputs kept in $f/crashes/$t"
if [[ -n "$(find "$f/crashes/$t" -type f ! -name 'oom-*' -print -quit)" ]]; then
  echo "fuzz $t: findings in $f/crashes/$t" >&2
  exit 1
fi
echo "fuzz $t: nothing found in ${secs}s"
