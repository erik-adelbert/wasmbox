# Security test corpus (protected)

Escape and abuse attempts that must **fail to escape**. Each test is a WASM module plus an
expected outcome (trap, denied, killed by limit), or, for guarantees of the guest kernel itself,
a native probe kernel:

- `wx/`: W^X in the guest (#24). `wxprobe.c` replaces the unikernel's `main.c` (`unikernel/build.sh
  wxprobe`); `test_wx.sh` boots each probe and checks that it was stopped for the right reason. The corpus is protected: tests can be added
through `harness` PRs, and a test is never removed or loosened without Erika's signature.

Populated from milestone 2 on (see design/milestones/README.md, M3).
