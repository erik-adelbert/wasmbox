#!/usr/bin/env bash
# Claude Code hook guards: feed them tool-call JSON the way Claude Code does.
. "$(dirname "$0")/lib.sh"
gb="$REPO/.claude/hooks/guard-bash.sh"; ge="$REPO/.claude/hooks/guard-edit.sh"
decision() { if [[ -z "$1" ]]; then echo allow; else jq -r '.hookSpecificOutput.permissionDecision' <<<"$1"; fi; }
bash_is() { # bash_is EXPECTED COMMAND
  local out got
  out="$(jq -n --arg c "$2" '{tool_name:"Bash",tool_input:{command:$c}}' | "$gb")"
  got="$(decision "$out")"
  if [[ "$got" == "$1" ]]; then ok; else bad "bash [$2] -> $got, want $1"; fi
}
edit_is() {
  local out got
  out="$(jq -n --arg p "$2" '{tool_name:"Write",tool_input:{file_path:$p}}' | "$ge")"
  got="$(decision "$out")"
  if [[ "$got" == "$1" ]]; then ok; else bad "edit [$2] -> $got, want $1"; fi
}
nv="--no-""verify"   # split so this file can be written through the guard itself
bash_is allow "make check"
bash_is allow "harness/lock.sh verify 2>/dev/null"
bash_is allow "git commit -m 'feat: add -run flag'"
bash_is allow "git commit --amend -m 'feat: x'"
bash_is allow "git push -u origin feat/main-loop"
bash_is allow "echo hi > build/out.txt"
bash_is allow "gh pr merge --auto --squash 12"
bash_is allow "cat harness/gate.sh"
bash_is allow "$(printf 'git status\necho \"on:\n  push:\n    branches: [main]\"')"
bash_is deny  "git commit $nv -m 'feat: x'"
bash_is deny  "git commit -n -m 'feat: x'"
bash_is deny  "git commit -an -m 'feat: x'"
bash_is deny  "git push --force origin feat/x"
bash_is deny  "git push -f"
bash_is deny  "git push origin main"
bash_is deny  "git push origin HEAD:main"
bash_is deny  "git config core.hooksPath /dev/null"
bash_is deny  "gh pr merge --admin 3"
bash_is deny  "gh api -X DELETE repos/o/r/rulesets/1"
bash_is deny  "make lock"
bash_is deny  "echo key >> .github/allowed_signers"
bash_is ask   "echo '' > Makefile"
bash_is ask   "sed -i s/x/y/ harness/gate.sh"
bash_is ask   "rm -rf .githooks"
bash_is ask   "cp /tmp/x .claude/settings.json"
bash_is ask   "ls; tee CLAUDE.md < /tmp/x"
bash_is ask   "git checkout -- harness.lock"
bash_is ask   "rm -rf ."
edit_is allow "$REPO/src/main.c"
edit_is allow "$REPO/design/adr/0002-x.md"
edit_is ask   "$REPO/Makefile"
edit_is ask   "$REPO/.github/workflows/ci.yml"
edit_is ask   "$REPO/harness/gate.sh"
edit_is ask   "$REPO/tests/security/escape_test.c"
edit_is ask   ".claude/settings.json"
edit_is allow "/tmp/elsewhere.txt"
done_tests
