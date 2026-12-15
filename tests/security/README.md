# Security test corpus (protected)

Escape and abuse attempts that must **fail to escape**. Each test is a WASM module plus an
expected outcome (trap, denied, killed by limit). The corpus is protected: tests can be added
through `harness` PRs, and a test is never removed or loosened without Erika's signature.

Populated from milestone 2 on (see design/milestones/README.md, M3).
