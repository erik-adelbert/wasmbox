#!/usr/bin/env bash
# The blessed runtimes' .aot files (ADR 0009 decision 11, #150), into $WASMBOX_WORK/out/blessed/:
# each wasm fetched and checked against unikernel/blessed.json, compiled with the pinned wamrc
# bundle (unikernel/build-wamrc.sh first) in its jail, and refused unless the .aot has exactly
# the sha256 the list pins and no LSE atomic. Linux only (the jail).
#
# Usage: unikernel/build-blessed.sh [--only NAME] [--modules DIR]
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
exec env PYTHONDONTWRITEBYTECODE=1 python3 "$here/host/wbblessed.py" build "$@"
