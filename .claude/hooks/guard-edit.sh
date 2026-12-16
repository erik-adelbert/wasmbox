#!/usr/bin/env bash
# PreToolUse(Edit|Write|NotebookEdit): protected files need a human in the loop.
# Decision "ask" means an interactive session prompts Erika; a headless run can't proceed.
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
# shellcheck source=harness/lib.sh
. "$root/harness/lib.sh"

input="$(cat)"
path="$(jq -r '.tool_input.file_path // .tool_input.notebook_path // empty' <<<"$input")"
[[ -n "$path" ]] || exit 0
case "$path" in "$root"/*) rel="${path#"$root"/}" ;; /*) exit 0 ;; *) rel="$path" ;; esac

if wb_is_protected "$rel" "$root/harness/protected.txt"; then
  jq -n --arg p "$rel" '{hookSpecificOutput:{hookEventName:"PreToolUse",permissionDecision:"ask",
    permissionDecisionReason:("\($p) is a protected harness file. Changes need Erika: approve here, and the PR will also need his signed commit.")}}'
fi
exit 0
