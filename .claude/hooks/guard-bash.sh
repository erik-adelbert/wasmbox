#!/usr/bin/env bash
# PreToolUse(Bash): refuse commands that bypass or weaken the harness.
# Best-effort pattern matching: the real gates are server-side (ruleset, token scope,
# signed-commit gate). This guard catches honest mistakes early.
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
# shellcheck source=harness/lib.sh
. "$root/harness/lib.sh"

cmd="$(jq -r '.tool_input.command // empty')"
[[ -n "$cmd" ]] || exit 0

decide() { # decide deny|ask REASON
  jq -n --arg d "$1" --arg r "$2" \
    '{hookSpecificOutput:{hookEventName:"PreToolUse",permissionDecision:$d,permissionDecisionReason:$r}}'
  exit 0
}

nl=$'\n'
# "Same command" = no |;& or newline in between.
X="[^|;&${nl}]"
deny_re=(
  '--no-verify'                                   'bypasses git hooks'
  "git${X}*[[:space:]]commit${X}*[[:space:]]-[amsSv]*n[amsSv]*([[:space:]]|$)" 'commit -n bypasses git hooks'
  "git${X}*[[:space:]]push${X}*(--force|[[:space:]]-f([[:space:]]|$)|[[:space:]]\+)"  'force push'
  "git${X}*[[:space:]]push${X}*[[:space:]](origin[[:space:]]+)?(HEAD:)?(refs/heads/)?main([[:space:]]|$)"  'direct push to main (open a PR)'
  'core\.hooksPath'                               'changing the hooks path disables the harness'
  'gpg\.ssh\.allowedSignersFile|allowed_signers' 'signer trust is Erika-only'
  "gh[[:space:]]+pr[[:space:]]+merge${X}*--admin" 'admin merge bypasses the ruleset'
  "gh[[:space:]]+api${X}*(rulesets|protection|/actions/permissions|/collaborators|/keys)" 'repository administration is Erika-only'
  'gh[[:space:]]+(secret|ruleset|repo[[:space:]]+(edit|delete|rename))' 'repository administration is Erika-only'
  'harness/lock\.sh[[:space:]]+gen|make[[:space:]]+lock' 'regenerating harness.lock is part of an approved protected change'
)
i=0
while [[ $i -lt ${#deny_re[@]} ]]; do
  if [[ "$cmd" =~ ${deny_re[$i]} ]]; then decide deny "harness: ${deny_re[$((i+1))]}"; fi
  i=$((i+2))
done

# Writes aimed at protected paths through the shell: ask.
# Candidate targets = redirection targets + arguments of file-mutating commands.
targets=()
while IFS= read -r t; do targets+=("$t"); done < <(
  { grep -oE '>>?[[:space:]]*[^[:space:];|&<>]+' <<<"$cmd" || true; } | sed -E 's/^>>?[[:space:]]*//'
  # shellcheck disable=SC2086  # word-splitting $rest into arguments is intended
  tr ';|&' '\n\n\n' <<<"$cmd" | while read -r w rest; do
    case "$w" in
      sudo) read -r w rest <<<"$rest" ;;
    esac
    case "$w" in
      rm|mv|cp|tee|chmod|chown|truncate|install|ln|touch|rmdir|unlink) printf '%s\n' $rest ;;
      sed|perl) [[ " $rest" =~ [[:space:]]-[a-zA-Z]*i ]] && printf '%s\n' $rest ;;
      git) [[ "$rest" =~ ^(checkout|restore|rm|mv|apply|am|reset)([[:space:]]|$) ]] && printf '%s\n' $rest ;;
    esac
  done
)
for t in "${targets[@]+"${targets[@]}"}"; do
  t="${t#\"}"; t="${t%\"}"; t="${t#\'}"; t="${t%\'}"
  case "$t" in -*|"") continue ;; "$root"/*) t="${t#"$root"/}" ;; ./*) t="${t#./}" ;; esac
  # A protected file, or a directory that contains protected files.
  if wb_is_protected "$t" "$root/harness/protected.txt" || wb_is_protected "$t/x" "$root/harness/protected.txt" \
     || [[ "$t" == "." || "$t" == "*" ]]; then
    decide ask "harness: this command may modify protected path '$t'. Erika must approve."
  fi
done
exit 0
