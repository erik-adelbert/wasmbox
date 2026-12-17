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

# Match what the shell would execute, not text that only mentions an action (#9): heredoc bodies
# and quoted strings holding whitespace (messages, PR bodies, scripts for other interpreters)
# are dropped. Kept, so still matched: quoted words without whitespace ("make" lock), and double
# quotes containing $( or a backtick, which the shell runs. Fail-closed: when a shell is asked
# to run text (bash/sh -c or <<, eval, xargs, source), the whole command is matched.
code_only() {
  awk -v sq="'" 'BEGIN { RS = "\001"; qc = "[\"" sq "]?" }
  function keep(q) { return (q ~ /[ \t\n]/) ? "" : q }
  {
    s = $0; L = length(s); i = 1; out = ""; pend = ""
    while (i <= L) {
      c = substr(s, i, 1)
      if (c == "\n" && pend != "") {          # skip the heredoc body, delimiter line included
        out = out "\n"; i++
        while (i <= L) {
          j = index(substr(s, i), "\n")
          line = j ? substr(s, i, j - 1) : substr(s, i)
          i += j ? j : length(line) + 1
          t = line; if (ptab) sub(/^\t+/, "", t)
          if (t == pend) break
        }
        pend = ""; continue
      }
      if (c == "\\") { out = out substr(s, i, 2); i += 2; continue }
      if (c == sq) {
        j = index(substr(s, i + 1), sq)
        if (!j) { out = out substr(s, i); break }
        out = out keep(substr(s, i + 1, j - 1)); i += j + 1; continue
      }
      if (c == "\"") {
        k = i + 1
        while (k <= L && substr(s, k, 1) != "\"") { if (substr(s, k, 1) == "\\") k++; k++ }
        q = substr(s, i + 1, k - i - 1)
        out = out ((q ~ /\$\(|`/) ? q : keep(q)); i = k + 1; continue
      }
      if (substr(s, i, 2) == "<<" && substr(s, i, 3) != "<<<") {
        rest = substr(s, i + 2)
        if (match(rest, "^-?[ \t]*" qc "[A-Za-z_][A-Za-z0-9_]*" qc)) {
          d = substr(rest, 1, RLENGTH); ptab = (d ~ /^-/)
          sub("^-?[ \t]*" qc, "", d); sub("[\"" sq "]$", "", d); pend = d
          out = out "<<"; i += 2 + RLENGTH; continue
        }
      }
      out = out c; i++
    }
    printf "%s", out
  }' <<<"$1"
}
shell_runs_text="(^|[^[:alnum:]_./-])(bash|sh|zsh|dash|ksh|eval|xargs|source)([[:space:]]|$)"
# Fail-closed mode: the whole text, quotes turned into spaces so a quoted command matches too.
# (Looked for in the executed text only: a heredoc body that mentions sh is not a shell.)
code="$(code_only "$cmd")"
if [[ "$code" =~ $shell_runs_text ]]; then code="$(tr "'\"\`" '   ' <<<"$cmd")"; fi

# The hooks path may be read (git config --get, --list, or the key alone), never set.
while IFS= read -r seg; do
  [[ "$seg" =~ core\.hooksPath ]] || continue
  if [[ "$seg" =~ git${X}*[[:space:]]config${X}*[[:space:]](--get|--get-all|--get-regexp|--list|-l)([[:space:]]|$) ]] ||
     [[ "$seg" =~ git${X}*[[:space:]]config[[:space:]]+core\.hooksPath[[:space:]]*$ ]]; then
    continue
  fi
  decide deny "harness: changing the hooks path disables the harness"
done < <(tr ';|&' '\n\n\n' <<<"$code")

deny_re=(
  '--no-verify'                                   'bypasses git hooks'
  "git${X}*[[:space:]]commit${X}*[[:space:]]-[amsSv]*n[amsSv]*([[:space:]]|$)" 'commit -n bypasses git hooks'
  "git${X}*[[:space:]]push${X}*(--force|[[:space:]]-f([[:space:]]|$)|[[:space:]]\+)"  'force push'
  "git${X}*[[:space:]]push${X}*[[:space:]](origin[[:space:]]+)?(HEAD:)?(refs/heads/)?main([[:space:]]|$)"  'direct push to main (open a PR)'
  'gpg\.ssh\.allowedSignersFile|allowed_signers' 'signer trust is Erika-only'
  "gh[[:space:]]+pr[[:space:]]+merge${X}*--admin" 'admin merge bypasses the ruleset'
  "gh[[:space:]]+api${X}*(rulesets|protection|/actions/permissions|/collaborators|/keys)" 'repository administration is Erika-only'
  'gh[[:space:]]+(secret|ruleset|repo[[:space:]]+(edit|delete|rename))' 'repository administration is Erika-only'
  'harness/lock\.sh[[:space:]]+gen|make[[:space:]]+lock' 'regenerating harness.lock is part of an approved protected change'
)
i=0
while [[ $i -lt ${#deny_re[@]} ]]; do
  if [[ "$code" =~ ${deny_re[$i]} ]]; then decide deny "harness: ${deny_re[$((i+1))]}"; fi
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
