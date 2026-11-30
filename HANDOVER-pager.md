# Handover: wf/vfs4-pager (lazy pager port), after round 3

Base: wf/vfs-complete 164ff8e. Round 1 = 354acef (darwin native stub), round
2 = 183e2a5 (Windows x64 + arm64, Linux exec ordering), round 3 = 2500e62
(Linux page-cache budget + reclaim, msync re-arm across processes).

## Round 3 (2500e62), Linux only so far

- `pagecache.go` (all OSes): `pageCache` on `dfs` (`fs.pc`, init in each
  run_*.go from `Config.PageCache`, public `WithPageCache`, default
  `DefaultPageCache` 512 MiB, floor `minPageCache` = 64 pages). Every
  pgReady transition goes through `sb.readyLocked(d)` (pager.go: grow, fill,
  markDirty, truncPages; `goneLocked` at evict/flush). `fs.settle()` runs
  with no lock held (Linux: deferred in pagerFault/pageIn; regfile.go
  vfRead/vfReadAt/vfWriteAt) and reclaims down to 7/8 budget: clock per
  backing (`sb.hand`, `pgRef` second chance, `pgEvict` mark) -> per-OS
  `sb.closeAcross(ps)` -> `sb.punchLocked` for pages still
  `droppable`. Opening a page (`sb.opened`, Linux fillOpen) clears pgEvict.
- Linux (`pager_linux.go`): `sb.users` (addUser in addLazyMap/forkShMaps,
  dropUser in dropShMaps), `eachLazy`, `closeAcross` (mprotect NONE through
  `m.hopHost` = the process's hop thread; `hop.call(nil, ...)` now allowed;
  a page open in an exec mapping is kept), punch = fallocate PUNCH_HOLE on
  the memfd, `rearmAcross`. `g.setPages` -> `m.setPagesVia(host, ...)`.
- msync: `advise` now unlocks g.mp.mu before the write-back:
  `armShMaps` (under lock, own re-arm + list) then `syncShMaps(ws)`
  (rearmAcross other address spaces, syncRange; errEvicted = ok).
- New tests (mmaplazy.c modes `budget`, `msyncfork`):
  `TestMmapLazyBudget` (32x-budget file read twice via shared+private maps
  and a fork child; asserts `Config.pagePeak` <= budget + 2*faultAround
  and that the file was re-read) and `TestMmapLazyMsyncFork` (exactly one
  write-back; fails with 3 without rearmAcross). Both pass on linux/amd64
  (also -race); full linux/amd64 sandbox suite ok (80 s), log
  scratchpad/wfv4p/linux-full-r3.log. vet ok linux/darwin x amd64/arm64;
  windows vet reports `mem_windows.go:587 possible misuse of
  unsafe.Pointer`, PRE-EXISTING since 164ff8e (not from this track).
- darwin/Windows: `pagecache_stub.go` sets `reclaims = false` (settle is a
  no-op), so TestMmapLazyBudget and TestMmapLazyMsyncFork FAIL there until
  next steps 2-3 are done. The remote guest dirs also need the rebuilt
  mmaplazy (new modes) staged.

## Earlier rounds

- Linux (unchanged design: pager.go, pager_linux.go). Round 2: `reprotLazy`
  fills and opens a range made executable *without* PROT_EXEC; the mprotect
  exec path sets it after installRange rewrites. (On Linux a pre-rewrite run
  is served by the seccomp trap, so it is not guest-visible there;
  TestMmapLazyExec guards darwin/Windows, where it is a kill.)
- darwin native stub (arm64, x86-64 under Rosetta): round 1, see git show
  354acef. `lcPager` protocol now lives in `pager_stub.go` (darwin||windows):
  ops read/write/fill/let/hold/none, answer back|fwd<<32 or `pagerBus`,
  `memProc.held` + `adoptHeld` at fork, `errLazy`.
- Windows (183e2a5):
  - `sharedBackingWindows`: sparse temp file, no fill, `sb.lazy`.
    `mapSection` (shared) and `mapFill` with lazy=1 (private, non-exec) answer
    `backingSection`: section of the backing, args[4]=1. mapFill clears
    args[4] on every path (a stale 1 broke tmpfs-on-host private maps:
    that was the TestMemtest/TestTmpfsMmap/TestTmpfsGaps backstop kill).
  - Stub (stub/windows/mem.zig section "lazy mappings"): region `.lazy`
    (LAZY_SH/LAZY_PRIV), `.dirtied`; shared = view NOACCESS, private = COW
    view (PAGE_WRITECOPY) read-only until first store. `lazyFault` (VEH,
    before wxFault, both arches), `lazyTouch` (futex words), `applyLocked`,
    `downLocked` (leave/ro/close), `snapView` (private made exec or partly
    cut while dirtied -> anon memory), `closeFile` (codereg op 6).
  - Copies: chan_windows.go readMem/getBuf/writeMem retry through
    `pageIn` (pager_windows.go: REP_LAZYFIND 26 / REP_LAZYOPEN 27 via
    `hostChan.ask`).
  - Truncate-shrink of a lazy backing keeps the object length
    (`resizeLocked`, FSCTL_SET_ZERO_DATA tail) and `sb.closePast` broadcasts
    `codeCloseFile` to every stub mapping the key -> SIGBUS past EOF.
  - Held pages: let go at unmap (`dropBacking`), exec (`dropBackings`),
    teardown; copied at fork (`forkBacking`).
- `fillFrom` (eager whole-file fill) deleted. Remaining eager path:
  `materializeMapf` (darwin HVF only, mem_darwin.go:156).
- Results at 183e2a5, `-run 'TestMmap|TestMemtest|TestTmpfs|TestSharedExec|TestSelfStore'`:
  windows/amd64 36/36, windows/arm64 36/36, darwin/arm64 37/37,
  darwin/amd64 37/37. linux/amd64 full sandbox suite ok (107 s). vet clean
  on 6 targets. linux/arm64 not run.
- Benchmarks (1 GiB non-host file, guest maps it PROT_READ and reads one byte
  per page at every 100th page (1%) or every page (100%); ms, wall of the
  guest's map+touch; harness = a throwaway TestZZLazyBench + lazybench.c,
  not committed; recreate from this description):
  - mac M4 darwin/arm64, before = 164ff8e (eager), after = 183e2a5:
    private 1%: 4597/3470 -> 44/43; private 100%: 3762/5255 -> 1914/1981;
    shared 1%: 4463/3160 -> 186/129; shared 100%: 8851/8051 -> 2900/4118.
  - linux/amd64 (loaded host, load 6-8): 164ff8e already had the Linux pager,
    so before ~= after: private 1% ~180-200, 100% ~0.9-1.4 s; shared 1%
    ~130-350, 100% ~0.7-1.0 s.
  - node startup: not measured.

## Next steps (in order)

1. darwin HVF (4 KiB-page guests, vmm.zig): shared non-host mapping still
   refused (ENODEV), private still `materializeMapf` (eager). Needs stage-2
   / guest-PTE fault exits routed to lcPager and a RAM copy range check in
   vmm.zig REP_PEEK/POKE.
2. Reclaim on Windows and darwin (Linux done): implement `closeAcross`,
   `punchLocked`, `reclaims = true` per OS instead of pagecache_stub.go,
   and call `g.dfs.settle()` at the end of `pagerServe` (pager_stub.go,
   after all locks) and the copy-retry paths.
   - Windows: generalize codeCloseFile (codereg.go, stub/windows/mem.zig
     `closeFile(key, from)` -> `(key, from, to)`; truncate passes
     to=max) and send it per run of pages via
     `reg.fileTell({key, mappedShared}, ...)` (synchronous). The stub must
     refuse (report back, e.g. answer a bitmap/flag) pages it holds open in
     an executable view, or the supervisor must never pick pages of a key
     some stub maps executable; NOACCESS on a COW view keeps its copies,
     so private views are fine. Punch = FSCTL_SET_ZERO_DATA on the range
     (as resizeLocked does). Check fileTell's marks cover every lazy view
     (private ones too).
   - darwin: needs a codereg op for a file range (wx.zig service) that
     drops the stub's lazy pages (mem.zig lazyDown/unlazyLocked are the
     building blocks); punch = fcntl F_PUNCHHOLE on the temp file.
   Then TestMmapLazyBudget must pass on all four.
3. msync re-arm across processes on Windows/darwin: same broadcast with a
   "make read-only" op (stub sends pgOpLet for what it re-arms), then
   TestMmapLazyMsyncFork passes there. darwin truncate re-closing across
   processes can ride the same op.
4. Benchmarks: Linux 1 GiB 1%/100% with the 512 MiB default budget (100%
   now reclaims), node startup before/after (Linux, mac). The round-2
   harness was not committed (see below).

## Open failures / known gaps

- Windows x64, pre-existing (also with a host file, not lazy-related):
  mapping a file, mprotect PROT_EXEC, calling it and unmapping, in a loop,
  hangs after ~1500 iterations; with another thread calling into the
  mapping concurrently the guest is killed by the backstop within ~10
  iterations. That is why TestMmapLazyExec has no concurrent caller and 100
  iterations. Repro: write `b8 27 00 00 00 0f 05 c3` (getpid) to /tmp/f (a
  host file), loop 2000x { mmap(PROT_READ, MAP_PRIVATE or SHARED);
  mprotect(RX); call; munmap }, optionally with a second thread that keeps
  calling the current mapping (SIGSEGV handler with SA_NODEFER +
  siglongjmp).
- Windows: snapView of a dirtied private view races a reader on another
  thread (sees zeros mid-convert).
- darwin truncate re-closing runs only in the calling process.
- Reclaim (Linux) can close a page between `pageInOut` opening it and the
  stub's deferred-result copy into it (pgRef makes it need a full clock
  sweep first, so unlikely, but not excluded). A pin count per page held
  across pageInOut..copy would close it.
- Pages ready past eof (Windows kept-length truncate, regrow) count toward
  the budget but are never reclaimed (they cannot be re-read).
- MAP_FIXED over / mremap shrink of a lazy shared range keeps holds until
  unmap.

## Where things are

- Scratchpad (this session): wfv4p/{wx.sh,wxcp.sh,wa.sh,wacp.sh,wxtest.sh,
  macrun.sh, stage/run.ps1, mmaplazy.{x64,a64}}; logs linux-full3.log.
- Windows x64 VM: C:\Users\samy\wfv4-pager (gx64 guests, sel3.log).
  Windows arm64 VM: C:\Users\samy\wfv4-pager (ga64 = copy of wfv-final\g +
  new mmaplazy, sela.log). Mac: ~/wfv4-pager (src, g, gx, test binaries,
  da.log/dx.log), 417 MB. Remove all three when the track is done.
- Guests: x64 `gcc -O2 -static-pie -pthread`; arm64 built on the linux/arm64
  VM (homelab .10:2222) the same way (zig musl gives non-PIE: don't).
