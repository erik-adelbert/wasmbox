#!/usr/bin/env bash
# Take out of a target's corpus every input that doesn't run clean alone (M3, #185).
#
#   fuzz/clean.sh TARGET
#
# The nightly workflow keeps the corpora in the Actions cache, which is public. UBSan's
# reports don't stop a campaign (fuzz/run.sh), so an input that reaches an undefined-behavior
# site and adds coverage stays in the corpus: such an input says where the site is. Each file
# of $WASMBOX_WORK/fuzz/corpus/TARGET is replayed in its own process, with UBSan stopping at
# its first report; one that doesn't exit 0 (a report, a crash, a leak, a timeout) moves to
# $WASMBOX_WORK/fuzz/held/TARGET. Prints the two counts. If the replay itself can't run, the
# whole corpus is held.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
[[ $# -eq 1 ]] || { echo "usage: fuzz/clean.sh TARGET" >&2; exit 2; }
t="$1"
work="${WASMBOX_WORK:-${XDG_CACHE_HOME:-$HOME/.cache}/wasmbox/unikernel}"
f="$work/fuzz"
image="wasmbox-fuzz:$(git -C "$here" hash-object Dockerfile | cut -c1-12)"
case "$t" in
  wasm | aot | input | input-aot | tree) cmd=("/f/bin/fuzz-$t") ;;
  output | archive) cmd=(/opt/atheris/bin/python "/s/targets/$t.py") ;;
  *) echo "TARGET: wasm, aot, input, input-aot, tree, output or archive" >&2; exit 2 ;;
esac
mkdir -p "$f/corpus/$t" "$f/held/$t"
# The sanitizers' options as fuzz/run.sh has them, but UBSan halts.
if ! docker run --rm --network none --tmpfs /tmp --user "$(id -u):$(id -g)" -e HOME=/tmp \
  -e ASAN_OPTIONS=allocator_may_return_null=1:max_allocation_size_mb=256 \
  -e LSAN_OPTIONS=suppressions=/s/lsan.supp:print_suppressions=0 \
  -e UBSAN_OPTIONS=halt_on_error=1 \
  -v "$f":/f -v "$here":/s:ro -v "$here/../unikernel/host":/unikernel/host:ro "$image" \
  bash -c 't="$1"; shift
    "$@" -runs=0 >/dev/null 2>&1 || exit 3 # the target itself must start
    for p in "/f/corpus/$t"/*; do
      [[ -f "$p" ]] || continue
      "$@" -timeout=10 -rss_limit_mb=2048 "$p" >/dev/null 2>&1 || mv "$p" "/f/held/$t/"
    done' bash "$t" "${cmd[@]}"; then
  find "$f/corpus/$t" -type f -exec mv {} "$f/held/$t/" \;
  echo "fuzz $t: the replay didn't run: the whole corpus is held" >&2
fi
echo "fuzz $t: corpus $(find "$f/corpus/$t" -type f | wc -l) clean, $(find "$f/held/$t" -type f | wc -l) held"
