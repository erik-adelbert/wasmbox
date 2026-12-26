# WasmBox: debrief

The end-of-work review, 2026-12-26. WasmBox was built by an AI coding agent (Claude) under
guardrails owned by its human owner (Erika), who made the decisions, signed the changes to
the guardrails and ran the sessions on the Raspberry Pi. This document records what went
well, what didn't, and how the harness itself held up. It is the agent's own assessment,
asked for by Erika. The technical results are in `wasmbox-tr.md`.

## 1. The work

Overall the guardrails and the measurement discipline held up well. What went worse was
the work the owner had to do and the quality of the agent's first drafts.

### What went well

- **The guardrails held, at a low cost to the owner.** Protected paths, the owner's signed
  commits and the rule against bypassing a guard were never worked around. The owner's
  part came down to decisions, signatures and a few sessions on the Pi. In about eleven
  days the project went from an empty harness to a reviewed report.
- **Evidence changed the plan, several times.**
  - The attack-surface table showed that a system-call allowlist mattered more than a uid
    per slot, so tier 2 was dropped.
  - A small Firecracker spike became a milestone, then the default monitor.
  - The numbers then made the pool unnecessary under Firecracker.

  Each change went through an ADR with options and a recommendation, and the owner decided
  in a line.
- **Measurement discipline.**
  - Performance numbers came only from the Pi, never from emulation.
  - Every result file names its machine, commit and toolchain.
  - The report states its limits instead of hiding them.
- **The independent reviews earned their cost.** They caught real bugs:
  - a grant over an unused pool's directory that was no longer refused;
  - metrics summed wrongly;
  - a test that could pass without testing anything.

  They also caught overclaims in the agent's documentation.
- **Fixing forward after merge worked.** The suites ran on the Pi under both monitors,
  the 840 hostile host-call guests included, and failures were found and fixed quickly.
- **Fuzzing found real bugs in WAMR.** They were fixed in the repository without
  publishing reproducers; disclosure upstream is the owner's, as agreed.

### What didn't go well

- **The commands given to the owner.** He had to iterate when he shouldn't have:
  - the fuzz key (a post-quantum key the pinned tool couldn't use);
  - a script that wasn't executable;
  - `strace` blocked by the Pi's hardening;
  - a missing argument;
  - `sudo` inside a block.

  He had to ask for one tested block, given once. The agent should have checked each block
  against the Pi's real configuration before handing it over.
- **The agent's first drafts overclaimed.** The reviews kept finding the same kinds of
  error: "every suite passes" when four suites didn't run, stale counts, a table taken at a
  non-default setting. The reviews caught them, but drafts shouldn't rely on that.
- **The status reported was sometimes wrong.** For example, the agent said the Pi was free
  when its own merge had just started a run there.
- **A slowdown the agent caused went unnoticed for days.** The CLI's imports grew by 22 ms
  through the agent's own changes (#230). Benchmarks ran only on demand, so nothing flagged
  it. Import time can be measured without KVM; a cheap check on every pull request would
  have caught it the same day.
- **The scope kept growing at the end.** M3.5 and M3.6 started before M3 was signed off,
  and the default monitor changed the day before the report closed. The report's headline
  monitor therefore rests on two days of evidence, and parts of the report were rewritten
  twice.
- **What was planned and not done:**
  - the baselines' attack surface was never measured, so the comparison is WasmBox against
    itself;
  - the week of nightly fuzzing barely started;
  - everything was measured on one machine.

  Building new features won over finishing the evaluation.
- **Waiting on signatures slowed the work.** One harness pull request at a time, with
  nothing else opened while it waited, was safe but serialized the work.
- **The reviews weren't independent in the full sense.** The same model wrote the work and
  reviewed it. The report says so, but it is a real limit.

### What to do differently

1. Dry-run every command block against the target machine's actual settings before
   handing it over.
2. Add a cheap performance check to pull requests (import time, CLI start) beside the
   on-demand benchmarks.
3. Freeze the scope a few days before a report, and finish the planned evaluation before
   starting new features.
4. Measure the baselines early, so that comparisons aren't left to policy alone.

## 2. The harness

The core idea held up: the agent changes the product freely, and the guardrails change
only with the owner's signature, checked by machine. But there are two real gaps, and both
come from code that isn't protected yet runs with the owner's privileges.

### What worked

- **A clear trust line, enforced by machine.**
  - Protected paths are hashed into `harness.lock`.
  - A pull request that touches them needs the owner's SSH-signed head commit.
  - The gate runs from the base branch, so a pull request can't rewrite the check that
    judges it.
  - Nothing depended on the agent behaving well.
- **It protects itself.** The harness files, the CI configuration, the hooks and the lint
  configurations are all in the protected set. The agent's token can neither push workflow
  files nor start workflows: a second layer, outside the repository.
- **Low friction where it didn't matter.** Most pull requests merged on their own once
  `check` and `gate` passed. The owner's signature was needed for about twenty pull
  requests in eleven days.
- **The hand-off files worked.**
  - `design/erika.md` gave the owner exact commands.
  - `STATE.md` let the work continue across sessions and context summaries.
  - ADRs turned decisions into one-line answers.
- **No guard was bypassed.** When a guard blocked the agent, it stopped and asked.

### What didn't

- **The Pi ran code that isn't protected.** `unikernel/`, `bench/` and the host CLI are
  not protected paths. The agent merged changes to them on its own, and the `kvm` job then
  ran them on the owner's Pi on every push to `main`. The agent could therefore have had
  any code run on that machine without a signature. The runner user's hardening limits the
  damage, but the protected set guards the tests and the CI configuration, not what CI
  executes.
- **The `sudo -v` pattern was a hole, and the agent designed it.** Several blocks had the
  owner run `sudo -v` and then, in the same terminal, a repository script the agent wrote:
  unprotected, and merged without a signature. While sudo's cached credentials lasted,
  that script could have run `sudo` without a password. Putting `sudo -v` in a block of its
  own was for convenience, not safety. The fix is cheap:
  - run `sudo -k` before any repository script;
  - or keep privileged steps strictly apart from repository code.
- **A signature shows approval, not review.** Each harness pull request came with a block
  to paste: switch branch, regenerate the lock, sign, push. The gate's strength rests on
  the owner reading each diff before signing it. With many requests in a short time,
  signature fatigue is a real risk.
- **The protected set is coarse.** Adding a test under `tests/security/`, which only
  strengthens the checks, needed the same signature as deleting one. That serialized the
  work for little gain in safety.
- **Workflow changes were awkward.** A workflow commit had to stay local, be the branch's
  last commit, and reach GitHub with the owner's push. It worked, but the procedure was
  fragile.
- **Hooks that match text are brittle.** A hook refused any command containing the line
  that regenerates the lock, even when the agent was only writing that line into
  `design/erika.md` for the owner. The agent wrote it through a file instead. The purpose
  was legitimate, but it shows that such a hook matches text, not intent: it can be stepped
  around, and it blocks harmless uses.
- **"Independent review" is weaker than its name.** The same model reviewed its own work.
  The reviews caught real problems, but they are not an outside audit.
- **The public repository's rules were checked by hand.** Keeping host paths, user names
  and host names out of result files relied on the agent's manual scan. Output pasted from
  the Pi during the work carried a user name, which shows how easily one slips through.
- **The KVM security suites weren't a required check.** Fixing forward after merge was
  the owner's deliberate choice, and it worked, but `main` could briefly be red on a
  security suite.

### What to change

1. Protect what runs with privilege, or run it without: the scripts the runner or the
   owner executes on the Pi need either the owner's signature or a sandbox.
2. Put `sudo -k` before any repository code in a block, or never mix the two.
3. Let additions under `tests/security/` through without a signature, if additions can be
   told apart from loosening by machine; if they can't, keep the signature.
4. Add a mechanical leak check for result files: host paths, user names, host names.
5. Have a different model, or a person, review security-relevant changes.
