# ADR 0001: Harness trust model for autonomous development

- Status: accepted
- Date: 2026-12-15
- Deciders: Erika

## Context

WasmBox is developed mostly by an AI agent (Claude Code) running in a Docker sandbox. The agent
writes code, tests, CI and docs. Without care, the agent could also edit the checks that judge
its work: delete a failing test, relax a lint rule, change the CI workflow. Milestone 0 asks for a
constrained dev and CI environment, so that the agent's output can be verified mechanically
without re-deriving everything.

Constraints:
- The agent works with a GitHub token injected by the sandbox proxy, acting as Erika's account.
  GitHub "required reviews" are therefore useless: PR author and reviewer are the same account.
- The repo is public (decision `design/erika.md` §0b-B), so rulesets are free.
- One human, limited time: approvals must be rare and cheap.

## Decision

Layered gates, where each layer is out of reach of the one below it:

| Layer | Mechanism | Who can change it | Strength |
|---|---|---|---|
| 1. Instructions | `CLAUDE.md`, ADRs, `STATE.md` | protected | guidance only |
| 2. Agent hooks | `.claude/hooks/*`: ask on protected edits, deny bypass commands, Stop runs `make check` | protected | best-effort pattern matching |
| 3. Git hooks | commit-msg (Conventional Commits), pre-commit (gitleaks, lock), pre-push (`make check`) | protected | local, skippable by a determined actor |
| 4. CI `check` | the same `make check` in the pinned devcontainer image | protected | server-side |
| 5. CI `gate` | `harness/gate.sh` **from the base branch**: protected-path changes need an SSH-signed head commit from a key in the base's `.github/allowed_signers` | protected + signature | cryptographic |
| 6. Ruleset | PR required, `check` + `gate` required, no force-push or deletion, no bypass actors | Terraform, applied by Erika only | server-side |
| 7. Token scope | fine-grained PAT: no Administration, no Workflows permission | Erika only | server-side |

Key properties:
- **The judge comes from the base.** A PR can't modify the gate that evaluates it, because CI
  runs the gate script and reads the protected list and trusted signers from the base commit.
- **Approval is a signature, not a click.** Erika approves a protected change by pushing
  `git commit --allow-empty -S -m "chore(harness): approve"` on the PR. Signing the head covers the
  whole tree, and any later unsigned push turns the gate red again.
- **Workflow files are doubly protected:** the gate covers them, and the agent's token can't push
  them at all (GitHub enforces the Workflows permission).
- `harness.lock` is a **tripwire**, not a gate. Anyone can regenerate it, but a stale lock fails
  `make check`, and a fresh one makes every protected change obvious in the diff.
- Everything that runs in CI also runs locally through `make check`, in the same pinned image.

## Consequences

- Honest limit: layers 2 and 3 can be bypassed by an agent that deliberately obfuscates
  commands (for example by writing files from a script). They exist to catch mistakes quickly.
  The guarantees come from layers 5–7.
- The bootstrap commit (this harness) was written by the agent and is trusted only because
  Erika reviews it and signs it before applying the ruleset.
- Harness changes cost Erika one review and one signed commit. That cost is intended.
- Self-hosted KVM runner on a public repo: the workflow only routes pushes to `main` and same-repo
  PRs to it, and fork PR workflows require Erika's approval (repo setting).

## Alternatives considered

- **Branch protection with required review**: impossible, because the agent acts as Erika.
- **A separate bot account for the agent**: cleaner identity, but another account to manage.
  Can be revisited later: the gate design doesn't change.
- **Trusting the agent's instructions only**: no mechanical verification, which defeats milestone 0.
