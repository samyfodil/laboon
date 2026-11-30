# Handover: review of wf/vfs4-pager (round 4 review)

Reviewed wf/vfs-complete...wf/vfs4-pager (head 68ff647) and fixed on the
branch, each with a regression test (testdata/mmaplazy.c modes `stubmem`,
`trunccross`; tests TestMmapLazyStubMem, TestMmapLazyTruncCross):

- b53b2bf linux: futex / clock_gettime / clock_getres / getcpu on a lazy page
  not opened yet returned EFAULT (host call over PROT_NONE). The stub's
  in-place clocks now fall to the supervisor on EFAULT; the supervisor opens
  the page (`pagedIn`, local_linux.go) and runs the call once more.
- e2b6707 darwin: the same calls served in the stub (futex, clocks,
  getrandom, gettimeofday, sigaltstack, rt_sigprocmask) returned EFAULT.
  `sig.touch` asks LC_PAGER and opens the pages; `get`/`put`/`load32` and
  new `copyIn`/`copyOut` retry once. FUTEX_WAKE_OP opens its word for write.
- 0ddf0cd windows: clocks, gettimeofday, sigaltstack, rt_sigprocmask
  (sig.zig get/put) returned EFAULT; now touch via mem.lazyTouch and retry.
- beab8a5 darwin: a truncate shrink closed pages only in the truncating
  process; another process kept reading stale bytes past the new end
  (4 KiB guest pages under Rosetta, the host page holding the end) instead
  of SIGBUS. `closePast` now set on darwin backings; unix `resizeLocked`
  reports a shrink; the stub rounds lazyCut's start up to its page.

## Results at beab8a5

Selection `TestMmap|TestMemtest|TestTmpfs|TestSharedExec|TestSelfStore`
(12 TestMmapLazy* incl. the two new ones):
- linux/amd64: full ./internal/sandbox ok (77.7 s).
- darwin/arm64: 47/47 (+TestPage4K|TestHvf|TestExec); darwin/amd64 43/43
  (+TestExec).
- windows/arm64: 39/39 (at 0ddf0cd) and TestMmapLazy 12/12 at beab8a5.
- windows/amd64: 38/39 at 0ddf0cd: TestMmapLazyBudget hit the test's 120 s
  context three times while homelab .11 had load 17-19 on 4 cores (every
  test ~90x slower than arm64); rerun when the load fell: Budget 22.7 s
  pass, StubMem and TruncCross pass at beab8a5.
- linux/arm64 (TCG VM): 40/40 at 0ddf0cd.
- vet clean on all six targets incl. ./cmd/laboon/...

## Still open (criteria)

- darwin HVF is not lazy: vmm.zig handleMem NR_MMAP preads the mapping's
  whole range at mmap for host and non-host files (a whole-file mapping of
  a non-host file is read whole, eagerly), and writes shared ranges back
  only at msync/munmap. The VM maps RAM as RWX 2 MiB blocks, mprotect is a
  no-op, munmap never reclaims. Lazy needs per-page guest tables or
  stage-2 (hv_vm_protect, 16 KiB) no-access over unfilled pages, data-abort
  exits routed to LC_PAGER, and a range check in REP_PEEK/POKE.
  This is why criteriaHold is false.

## Still open (not criteria; see HANDOVER-pager.md items 2-4, 6, 7)

- Reclaim can close a page between a page-in and the copy that needed it
  (pageInOut, and the single retries added here); a per-page pin would close
  it.
- Fork window: a child not yet in fs.procs is not asked by reclaim; a page
  punched then reads zeros there.
- darwin refuses a shared executable mapping of a non-host file (ENODEV).
- mincore with its vector in a lazy page still EFAULTs on Linux (advise holds
  m.mu over the host call, so it cannot page in there).

## Remote dirs

Removed this review's own dirs (mac ~/wfv4-pager-rev, Windows x64/arm64
C:\Users\samy\wfv4-pager-rev, linux/arm64 VM ~/wfv4-pager-rev). The
implementer's ~/wfv4-pager dirs (mac 417 MB, both Windows VMs, the arm64 VM)
are still there; remove them when the track ends.
