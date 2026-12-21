#!/usr/bin/env bash
# Behaviour tests for the WasmBox unikernel: builds the test modules, then boots each one
# through run.sh (the `make m1-run` path) and checks its output and exit status.
#
# Usage: unikernel/tests/run-tests.sh      (after: unikernel/build.sh product tight)
#        MODULES_ONLY=1 unikernel/tests/run-tests.sh   only the test modules (out/tests/), no kernel
#   Accel and timeouts as for run.sh (kvm when /dev/kvm is usable, else tcg).
# Exit 0 only if every test passes. Logs: $WASMBOX_WORK/out/tests/*.log
set -euo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
work="${WASMBOX_WORK:-${XDG_CACHE_HOME:-$HOME/.cache}/wasmbox/unikernel}"
out="$work/out"
t="$out/tests"
# Host side first: the run I/O disk format (unikernel/io-format.md), no QEMU needed.
PYTHONDONTWRITEBYTECODE=1 python3 "$here/host/test_wbio.py" 2>&1 | tail -1 | grep -qx OK ||
  { PYTHONDONTWRITEBYTECODE=1 python3 "$here/host/test_wbio.py"; echo "host/test_wbio.py failed" >&2; exit 1; }
echo "  host/test_wbio.py OK"

[[ "${MODULES_ONLY:-0}" == 1 && "${SKIP_MODULE_BUILD:-0}" == 1 ]] &&
  { echo "MODULES_ONLY=1 with SKIP_MODULE_BUILD=1: nothing to do" >&2; exit 2; }
for v in product tight fuel; do
  [[ "${MODULES_ONLY:-0}" == 1 ]] && break
  [[ -f "$out/$v/wasmbox_qemu-arm64" ]] || { echo "missing $v kernel: run unikernel/build.sh product tight fuel" >&2; exit 2; }
done

if [[ "${SKIP_MODULE_BUILD:-0}" != 1 ]]; then
  # Test modules, built in the build image. oob_wrap must keep its dynamic base: if clang
  # folded the address, the test would no longer test the 32-bit wrap.
  image="wasmbox-unikernel:$(git -C "$here" hash-object Dockerfile | cut -c1-12)"
  docker image inspect "$image" >/dev/null 2>&1 || docker build -q -t "$image" "$here" >/dev/null
  mkdir -p "$t"
  docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -v "$here":/u:ro -v "$t":/t "$image" bash -c '
    set -euo pipefail
    rm -rf /t/rootfs && mkdir -p /t/rootfs/dev /t/rootfs/tmp
    "$WASI_SDK/bin/clang" --target=wasm32-wasip1 -O2 -o /t/rootfs/hello.wasm /u/examples/hello.c
    for m in exit3 exit256 nonl forge oob oob_edge oob_wrap recurse grow heapoom random escape wasi_escape loop \
        io_args io_echo io_binary io_interleave io_flood io_spin io_writes io_sleep cpu_work cpu_random fs_probe \
        mem_touch; do
      "$WASI_SDK/bin/clang" --target=wasm32-wasip1 -O1 -o "/t/rootfs/$m.wasm" "/u/tests/$m.c"
    done
    # #39: mem_limit as is, with an 8 MiB initial memory, and with a 2 MiB maximum.
    "$WASI_SDK/bin/clang" --target=wasm32-wasip1 -O1 -o /t/rootfs/mem_limit.wasm /u/tests/mem_limit.c
    "$WASI_SDK/bin/clang" --target=wasm32-wasip1 -O1 -Wl,--initial-memory=8388608 \
      -o /t/rootfs/mem_init8m.wasm /u/tests/mem_limit.c
    "$WASI_SDK/bin/clang" --target=wasm32-wasip1 -O1 -Wl,--max-memory=2097152 \
      -o /t/rootfs/mem_max2m.wasm /u/tests/mem_limit.c
    "$WASI_SDK/bin/clang" --target=wasm32-wasip1 -O1 -mexec-model=reactor \
      -o /t/rootfs/io_reactor.wasm /u/tests/io_reactor.c
    "$WASI_SDK/bin/llvm-objdump" -d /t/rootfs/oob_wrap.wasm > /t/oob_wrap.dis
    awk "/^[0-9a-f]+ <__original_main>:/ { inmain = 1; next } /^[0-9a-f]+ </ { inmain = 0 }
      inmain && /i32\\.store8[[:space:]]+32\$/ && prev ~ /i32\\.const[[:space:]]+1\$/ && prev2 ~ /local\\.get/ { found = 1 }
      inmain { prev2 = prev; prev = \$0 } END { exit !found }" /t/oob_wrap.dis ||
      { echo "oob_wrap.wasm: expected i32.store8 32 on a dynamic base (did clang fold it?)" >&2; exit 1; }
    (cd /t/rootfs && find . -mindepth 1 | sort | cpio -o -H newc --quiet) > /t/tests.cpio
  '
fi
[[ -f "$t/tests.cpio" ]] || { echo "missing $t/tests.cpio (built unless SKIP_MODULE_BUILD=1)" >&2; exit 2; }
if [[ "${MODULES_ONLY:-0}" == 1 ]]; then echo "  modules: $t/tests.cpio"; exit 0; fi

fail=0
limit=() # extra run.sh options for the next expect
# expect <variant> <module> <exit status> <regex that must appear>...
#   "@" in a regex stands for "wamr[TAG]", this run's random tag: only main.c knows it, so the
#   module can't print a matching line itself.
expect() {
  local v="$1" m="$2" want="$3" rc=0 got re ok=1 tag pfx
  shift 3
  tag="$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')"
  pfx='wamr\['"$tag"'\]' # a variable: bash would drop backslashes typed in the replacement
  got="$(WASMBOX_TAG="$tag" "$here/run.sh" ${limit[@]+"${limit[@]}"} -k "$out/$v/wasmbox_qemu-arm64" \
    -i "$t/tests.cpio" -l "$t/$v-$m.log" "/$m.wasm" 2>&1)" || rc=$?
  limit=()
  if [[ "$rc" != "$want" ]]; then echo "  exit status $rc, expected $want"; ok=0; fi
  for re in "$@" '^@: native stack [0-9]+ KiB below sp$'; do
    re="${re//@/$pfx}"
    grep -qE "$re" <<<"$got" || { echo "  missing: $re"; ok=0; }
  done
  if grep -qE 'CRIT|OPENED|PREOPEN|NOT TRAPPED|FAILED' <<<"$got"; then
    echo "  forbidden output found"
    ok=0
  fi
  if ((ok)); then
    echo "PASS $v $m"
  else
    echo "FAIL $v $m"
    fail=1
    tail -12 <<<"$got" | sed 's/^/  | /'
  fi
}
# run.sh exits with the module's status, or 125 when WAMR reports an exception.
expect product hello 0 '^hello from wasm$' '^@: /hello.wasm exited with 0$'
# #45: the baselines' memory workload, at its default 16 MiB (16 x 32640).
expect product mem_touch 0 '^mem_touch: 16 MiB touched, checksum 522240$' \
  '^@: /mem_touch.wasm exited with 0$'
expect product exit3 3 '^@: /exit3.wasm exited with 3$'
expect product exit256 125 '^@: /exit256.wasm exited with 256$'
expect product nonl 3 '^@: /nonl.wasm exited with 3$'
# A module printing fake result lines, then trapping: the trap wins.
expect product forge 125 '^@: Exception: unreachable$'
expect product oob 125 '^@: Exception: out of bounds memory access$'
expect product oob_edge 125 '^@: Exception: out of bounds memory access$'
expect product oob_wrap 125 '^@: Exception: out of bounds memory access$'
expect product recurse 125 '^@: Exception: wasm operand stack overflow$'
expect product grow 0 'grow: first grow\(1\) ok' 'grow: refused after [1-9][0-9]* more pages' \
  '^@: /grow.wasm exited with 0$'
# Linear memory at the refusal point, then host allocations of 2 MiB (granted), 192 MiB and
# 256 MiB (refused, ENOMEM = 48): none may crash the guest (#28).
# (WAMR's fd_write reports a failed allocation as errno 65535.)
expect product heapoom 0 '^heapoom: fd_write small: errno 0$' '^heapoom: fd_write big: errno [1-9]' \
  '^heapoom: sock_recv big: errno 48$' '^heapoom: survived$' '^@: /heapoom.wasm exited with 0$'
expect product random 0 '^random: ok$'
expect product escape 0 'open /hello.wasm: No such file' 'open /: No such file' \
  'open /dev/null: No such file' 'open \.\./hello.wasm: No such file'
expect product wasi_escape 0 'no preopen, every path_open refused'
# No CPU bound inside the guest: run.sh's timeout must stop the module (124).
limit=(-t 20)
expect product loop 124 '^loop: start$'
# Mutation build: WAMR is told the native stack ends 2 KiB below; its check must fire.
expect tight hello 125 '^@: Exception: native stack overflow$'
# Run disks (#38): the same modules through `wasmbox run`.
PYTHONDONTWRITEBYTECODE=1 python3 "$here/tests/test_run.py" "$t/rootfs" "$t/tests.cpio" || fail=$((fail + 1))
# The guest pool (ADR 0006): `wasmbox pool` and `wasmbox run --pool`; needs a host QEMU.
PYTHONDONTWRITEBYTECODE=1 python3 "$here/tests/test_pool.py" "$t/rootfs" "$t/tests.cpio" || fail=$((fail + 1))

if ((fail)); then echo "run-tests: FAILED" >&2; else echo "run-tests: all passed"; fi
exit "$fail"
