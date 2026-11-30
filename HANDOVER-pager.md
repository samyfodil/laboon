# Handover: wf/vfs4-pager (lazy pager port), after round 4

Base: wf/vfs-complete 164ff8e. Round 1 = 354acef (darwin native stub), round
2 = 183e2a5 (Windows x64 + arm64, Linux exec ordering), round 3 = 2500e62
(Linux page-cache budget + reclaim, msync re-arm across processes), round 4 =
607ca7d (the same on darwin and Windows, dead darwin eager path removed).

## Round 4 (607ca7d)

- Reclaim and msync re-arm on the stub OSes (`pager_stub.go`, replaces
  `pagecache_stub.go`): `reclaims = true`. `sb.stubUsers(skip)` lists every
  address space (from `fs.procs`, deduped by memProc) whose `m.backing` holds
  sb, with its stub's id for it (Windows: the section key; darwin: the
  open-file id) and ospid. `askStubs` sends `codeLazy` {id, lo, hi, how} to
  each stub's service (`codeReg.ask`; a stopped stub answers false = keep):
  - how 0 (`lazyClose`, reclaim): the stub closes its lazy pages there, or
    answers 1 and closes nothing if a mapping not served by the pager maps
    the range (darwin: a non-lazy `backed` file vma not copied; Windows: a
    non-lazy view, an executable view, or a hot shadow). closeAcross then
    keeps the run (`sb.opened`).
  - how 1 (`lazyRearm`, msync): the supervisor first lets that address
    space's holds in the range go (`m.held`), then the stub makes its
    writable shared lazy pages read-only (a racing store re-holds; Windows
    applyLocked's "one too many" LET keeps the count right).
  - how 2 (`lazyCut`, Windows truncate shrink, was `codeCloseFile`): close
    every page from lo on, private copies too.
  - Stub side: Windows `mem.zig lazyRange` (serveCode op 6, answer in
    ch.ret); darwin `mem.zig serveLazy` via `service.zig` ID_LAZY
    (0x4c43011a), the ack now carries a u64 (`Ack`); Go `brokerLink.tell` /
    `winLink.tell` return (answer, ok).
  - Punch: Windows FSCTL_SET_ZERO_DATA, darwin F_PUNCHHOLE (via
    `unix.FcntlFstore`, fpunchhole = fstore_t's first fields).
  - `pagerServe` read/write marks the answered run `opened` (clears
    pgEvict) and calls `g.dfs.settle()` after its locks. `settle` now uses
    `pc.mu.TryLock`: a reclaim never waits on another (a stub thread can sit
    in a call that ends in settle while holding its own lock).
  - msync: Windows `syncBacking` / darwin `lcSyncFile` call
    `sb.rearmAcross(g.mp, lo, hi)` before `syncRange`. The Windows stub's
    msync now releases its lock around LC_SYNCBACKING (else two processes'
    msyncs deadlock on each other's service).
- darwin `materializeMapf`, `d.mapf`, `fillFile` deleted: no stub reaches
  them (the HVF stub, vmm.zig, maps every file by a forwarded pread of the
  mapping's range and never sends lcMmapFd). Grep evidence:
  `grep -rn 'materializeMapf\|fillFrom\|mapf\b' internal/sandbox` = nothing.
- Windows vet warning at mem_windows.go:583 fixed (uintptr -> pointer via
  `*(*unsafe.Pointer)(unsafe.Pointer(&base))`). vet clean on all 6 targets.

### Results at 607ca7d

`-run 'TestMmap|TestMemtest|TestTmpfs|TestSharedExec|TestSelfStore'` (all 10
TestMmapLazy* incl. Budget, MsyncFork, Private, Sigbus, Fork, Exec):
darwin/arm64 39/39 (+TestPage4K/TestHvf/TestExec: 45/45), darwin/amd64 39/39
(+TestExec 41/41), windows/amd64 38/38, windows/arm64 38/38, linux/arm64
39/39 (TCG VM), linux/amd64 full sandbox suite ok (77.6 s,
scratchpad/wfv4p/linux-full-r4.log; rerun after the darwin cleanup:
linux-full-r4b.log). TestSharedExec on the Windows x64 VM takes minutes
(slow, not hung).

### Benchmarks (ms; harness not committed: scratchpad/wfv4p/base/internal/
sandbox/zz_bench_test.go + bench/lazybench.c, bench/zz_node_test.go)

1 GiB non-host file, guest maps PROT_READ and reads one byte per page at
every 100th page (1%) or every page (100%); guest's map+touch, two runs each.
Default budget 512 MiB (100% reclaims).
- linux/amd64 (load 5-7), before = 164ff8e / after = 607ca7d:
  private 1% 165,145 / 153,144; private 100% 1151,798 / 910,938;
  shared 1% 95,116 / 103,116; shared 100% 575,629 / 764,738.
- mac M4 darwin/arm64: private 1% 4533,3409 / 77,67; private 100%
  2859,4190 / 3939,1632; shared 1% 3006,5683 / 283,349; shared 100%
  8884,8576 / 3659,2657.
- node -e 0 from a tarfs root (node:22-alpine exported tar, non-host files),
  6 runs: linux/amd64 before 273-333 / after 271-325 (no change; Linux had
  the pager at base); mac before 127-174 (median ~140) / after 125-259
  (median ~133); the Mac is noisy, first rounds had 1 s outliers both sides.
- node via `laboon -image node:22-alpine` (host rootfs, pager not involved),
  linux: before 82-86 / after 83-87 avg of 5.

## Open (next steps, in order)

1. darwin HVF lazy paging: the HVF stub copies a mapping's range by pread at
   mmap (host and non-host files alike) and writes writable shared ranges
   back at msync/munmap; it is neither lazy nor coherent across processes
   (also for host files). Making it lazy needs stage-2 / guest-PTE fault
   exits routed to lcPager and a RAM copy range check in vmm.zig
   REP_PEEK/POKE. The HVF stub has no codeLazy service (code_fns null:
   answers 0), fine while it maps no backing.
2. Reclaim vs deferred copies: reclaim can close a page between
   `pageInOut`/`pageIn` opening it and the stub's own copy into it (darwin
   deferred result, Linux the same). pgRef makes it need a full clock sweep
   first. A per-page pin count held across open..copy would close it.
3. Fork window: a fork child whose stub already has the parent's views but
   whose memProc is not yet in `fs.procs` / has no `m.backing` copy is not
   asked by reclaim; a page punched then reads zeros in it. Needs the child
   registered (or the backing reserved against reclaim) before its stub runs.
4. A stopped stub (ptrace / SIGSTOP) answers false, so reclaim keeps the
   pages; but a request already sent when it stops waits until it resumes,
   blocking that reclaim (others skip via TryLock). Truncate's lazyCut has
   the same wait, as fileTell did before.
5. darwin truncate shrink closes pages only in the calling process; it could
   send lazyCut through askStubs like Windows.
6. darwin refuses a shared executable mapping of a non-host file (ENODEV);
   Linux allows it.
7. Pre-existing Windows x64: map + mprotect(PROT_EXEC) + call + munmap in a
   loop hangs after ~1500 iterations (also host files); with a concurrent
   caller the backstop kills within ~10. snapView of a dirtied private view
   races a reader on another thread. Pages ready past eof (Windows
   kept-length truncate, regrow) count toward the budget, never reclaimed.
   MAP_FIXED over / mremap shrink of a lazy shared range keeps holds until
   unmap.

## Where things are

- Scratchpad (this session): wfv4p/{wx.sh,wxcp.sh,wa.sh,wacp.sh,macrun.sh,
  tail.ps1, stage/run.ps1, mmaplazy.{x64,a64}, bench/, node/node-*.tar}.
- Remote dirs (remove when the track is done): Mac ~/wfv4-pager (src, g, gx,
  test binaries, logs da/dx/h.log; 417 MB), Windows x64 VM
  C:\Users\samy\wfv4-pager (gx64, sel4.log), Windows arm64 VM
  C:\Users\samy\wfv4-pager (ga64, sel4.log), linux/arm64 VM ~/wfv4-pager
  (src, sandbox.test, sel.log).
- Guests: x64 `gcc -O2 -static-pie -pthread`; arm64 built on the linux/arm64
  VM the same way (zig musl gives non-PIE: don't).
