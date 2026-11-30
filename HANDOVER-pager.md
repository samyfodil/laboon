# Handover: wf/vfs4-pager (lazy pager port), after round 2

Base: wf/vfs-complete 164ff8e. Round 1 = 354acef (darwin native stub), round
2 = 183e2a5 (Windows x64 + arm64, Linux exec ordering).

## Done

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
2. Bridge memory budget + clean-page reclaim, all OSes: close the page in
   every mapping (Windows: codereg broadcast like `closePast`; Linux/darwin
   need an equivalent cross-process close), then punch the backing hole
   (Linux fallocate PUNCH_HOLE, darwin F_PUNCHHOLE, Windows
   FSCTL_SET_ZERO_DATA), mark the page missing. Test: a file larger than the
   budget read twice stays under budget and reads right.
3. msync re-arm across processes (only the calling process re-arms).
4. Node startup benchmark before/after (Linux, mac).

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
