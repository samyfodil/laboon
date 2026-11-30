# Handover: review of wf/vfs4-pager (round 7, adversarial review)

Reviewed `git diff wf/vfs-complete...wf/vfs4-pager` at 8b2e0e7. The open
list in HANDOVER-pager.md still stands; this file adds the review's fixes
and verdict.

## Fixed (each with a test that failed first)

- 3e2fb37 Linux: mprotect(PROT_EXEC) of a MAP_SHARED mapping rewrote its
  syscall sites inside the shared pages. The file and every other mapping
  saw the patch (pread returned the patched bytes). This hit host files,
  memfds and the lazy backing of a non-host file. Now the code in shared
  memory runs as mapped, and its syscalls go through the seccomp trap,
  as they already did for a shared mapping made executable at mmap
  (mmap_linux.go `sharedRuns` + `protectCode`). reprotLazy fills and
  rewrites only private lazy mappings. Shared lazy pages open executable
  on their next touch.
  Tests: testdata/mmaplazy.c `exec` now checks the file with pread after
  each run (TestMmapLazyExec, TestMmapLazyHvf), and testdata/sharedexec.c
  covers "a shared mapping made executable by mprotect" (TestSharedExec).
  Both pass natively on Linux. darwin and Windows already passed both
  checks.
- 741a563 darwin and Windows: the stub opens the pages a fault's answer
  (lcPager) names only after the supervisor returns. A reclaim in between
  could drop one of those pages, set off by the same fault's settle (the
  clock makes two passes when every page has its ref bit set) or by
  another thread's. The stub then opened the page over a punched hole, and
  the guest read zeros. pagerServe now pins the answered run until the
  thread's next call. Windows unpins at lcPager as darwin's dispatch
  already did. Test: TestPageCacheAnswerPinned (pager_stub_test.go,
  darwin||windows, where the code lives). It failed on darwin/arm64
  before the fix ("answered page 96 dropped before the stub opened it").

## Results at 741a563

`-run 'TestMmap|TestMemtest|TestTmpfs|TestSharedExec|TestSelfStore|TestPageCache'`:
- linux/amd64: full sandbox suite ok (99 s).
- linux/arm64 VM: 48/48, with TestJit* and TestCrossExec added.
- darwin/arm64: 57/57, with TestHvf, TestFork, TestExec, TestPage4K,
  TestTruncate and TestVfork added.
- darwin/amd64: 55/55, with the same additions.
- windows/amd64: 44/44.
- windows/arm64: 44/44.

vet is clean on all six targets. No test is skipped. The remote dirs
(wfv4-pager-rev) are removed.

## Done criteria: NOT met

- "No eager fill for non-host mappings": the HVF stub still preads the
  whole range of an incongruent or non-exclusive MAP_FIXED file mapping
  (stub/macos/vmm.zig, NR_MMAP fixed path, `NR_PREAD64` after
  `lazyMap` declines). This is item 5 of HANDOVER-pager.md.
  Possible approach:
  - A private mapping in interior host pages it owns whole: anonymous RAM
    held without stage-2 access, filled by pread on its stage-2 fault.
  - Boundary host pages shared with other mappings: filled eagerly, at
    most 2 x 16 KiB per mapping.
  - A shared incongruent mapping cannot be coherent with 16 KiB host
    pages either way.
- darwin and Windows refuse a shared executable mmap of a non-host file
  (ENODEV). Linux maps it as a private memfd copy (mmapVFExec), which is
  not coherent with the file either. With 3e2fb37, the Linux fix would be
  to map it lazily with PROT_EXEC and let syscalls trap. darwin and
  Windows need the code-registry shadows (item 1).
- Benchmarks: not rerun. The fault path gained one pin append per answer,
  so the round 5 numbers in HANDOVER-pager.md stand.

## Next steps

1. HVF lazy fill for incongruent private MAP_FIXED (above), then the
   HVF items 2-5 of HANDOVER-pager.md.
2. A shared executable mapping of a non-host file:
   - Linux: lazy, without a rewrite.
   - darwin and Windows: shadows keyed by the backing.
3. The Windows x64 items (HANDOVER-pager.md item 8).
