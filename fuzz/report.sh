#!/usr/bin/env bash
# One open issue per fuzz target with findings (M3, #185), from the nightly workflow.
#
#   FOUND="aot tree" RUN_URL=https://... ENCRYPTED=true fuzz/report.sh
#
# A target that already has an open issue gets a comment on it. The text says which target
# and where the run is, never what was found: the repository is public and the finding may
# be a vulnerability in someone else's code, whose disclosure is Erika's (fuzz/README.md).
# Needs gh, authenticated, with issues: write.
set -euo pipefail

: "${FOUND:?the targets with findings}" "${RUN_URL:?the run}"
for t in $FOUND; do
  case "$t" in
    wasm | aot | input | input-aot | tree | output | archive) ;;
    *) echo "report: not a target: $t" >&2; exit 2 ;;
  esac
  title="fuzz: findings in the $t target"
  if [[ "${ENCRYPTED:-false}" == true ]]; then
    where="The inputs and logs are in that run's \`fuzz-findings\` artifact, encrypted to the key in the repository variable \`FUZZ_AGE_RECIPIENT\` (kept 30 days)."
  else
    where="Nothing was uploaded: the repository variable \`FUZZ_AGE_RECIPIENT\` is unset or isn't a usable public key (the run's log says which). To get the inputs, run the target locally (\`fuzz/README.md\`)."
  fi
  body="The nightly fuzz run saved inputs for \`$t\`: $RUN_URL

$where

Details stay out of this public issue until they are triaged (\`fuzz/README.md\`, Findings)."
  # The workflow's own issue only: anyone can open one with this title.
  n="$(gh issue list --state open --author "app/github-actions" \
    --search "in:title \"$title\"" --json number,title \
    --jq "map(select(.title == \"$title\")) | .[0].number // empty")"
  if [[ -n "$n" ]]; then
    gh issue comment "$n" --body "$body" >/dev/null
    echo "report: $t: commented on #$n"
  else
    gh issue create --title "$title" --label needs-erika --body "$body" >/dev/null
    echo "report: $t: issue opened"
  fi
done
