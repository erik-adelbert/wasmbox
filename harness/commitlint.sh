#!/usr/bin/env bash
# Conventional Commits checker.
#   commitlint.sh --file MSGFILE       (git commit-msg hook)
#   commitlint.sh --range A..B         (every non-merge commit in range)
#   commitlint.sh --title "PR title"   (squash-merge title)
set -euo pipefail

TYPES='feat|fix|docs|style|refactor|perf|test|build|ci|chore|revert|sec'
RE="^(${TYPES})(\([a-z0-9][a-z0-9._/-]*\))?!?: [^ ].{0,71}\$"

check_subject() {
  local subject="$1" where="$2" exempt="${3:-yes}"
  # git's own subjects for merges and autosquash; never for a PR title, which becomes a
  # non-merge commit on main.
  if [[ "$exempt" == yes ]]; then
    case "$subject" in
      "Merge "*|"fixup! "*|"squash! "*) return 0 ;;
    esac
  fi
  if [[ ! "$subject" =~ $RE ]]; then
    {
      echo "commitlint: bad subject ($where): $subject"
      echo "  expected: <type>(<scope>)?: <summary>  (max 72 chars after the colon)"
      echo "  types:    ${TYPES//|/, }"
    } >&2
    return 1
  fi
}

case "${1:-}" in
  --file)
    subject="$(grep -v '^#' "$2" | head -n1)"
    check_subject "$subject" "message"
    ;;
  --title)
    # The squash merge's subject is the title plus " (#NN)": lint that, with room for a
    # five-digit PR number, so a title too long for main fails on its PR, not after the merge.
    check_subject "$2 (#99999)" "PR title, as squashed" no
    ;;
  --range)
    # Read the log first: a failing `git log` must fail the check, not lint nothing.
    log="$(git log --no-merges --format='%H%x09%s' "$2")" \
      || { echo "commitlint: cannot read commit range '$2'" >&2; exit 1; }
    rc=0
    while IFS=$'\t' read -r sha subject; do
      [[ -n "$sha" ]] || continue
      check_subject "$subject" "${sha:0:12}" || rc=1
    done <<<"$log"
    exit "$rc"
    ;;
  *) echo "usage: commitlint.sh --file F | --range A..B | --title T" >&2; exit 2 ;;
esac
