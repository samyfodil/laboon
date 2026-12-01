# Handover: wf/vfs4-pager (lazy pager port), after round 6

Base: wf/vfs-complete 164ff8e. Rounds 1-4 (354acef, 183e2a5, 2500e62,
607ca7d): darwin native stub, Windows x64+arm64, Linux page-cache budget +
reclaim, msync re-arm, exec ordering, the same reclaim/re-arm on darwin and
Windows (`pager_stub.go`, `codeLazy` how 0 close / 1 rearm / 2 cut). Review
fixes beab8a5 (darwin truncate shrink cuts in every process). The review
notes (HANDOVER-pager-rev.md) are folded in here.

## Round 5: darwin HVF is lazy (ccc7502..9e1585c)

The HVF stub (stub/macos/vmm.zig, guest at EL1 in Hypervisor.framework, RAM
= one MAP_SHARED file at IPA 0) maps a non-host file's mapping lazily at
stage 2:
- `lcMmapFd` with a[4]=1 = "lazy only": the supervisor answers 0 for host
  files and /dev/zero (they keep the pread copy), else sends the bridge fd
  (the writable sb.f: hv_vm_map refuses a mapping from an O_RDONLY fd) on
  fdlink fd 3. The stub hv_vm_unmaps the mapping's 16 KiB host pages, mmaps
  the bridge MAP_FIXED|MAP_SHARED there and hv_vm_maps them with no access.
  A non-fixed file mapping is placed congruent (address = offset mod 16 KiB)
  in host pages of its own.
- Per host page state (LST_R/W/COPY + guest prot): a stage-2 fault (EC 0x20
  /0x24, `Fault.s2`) asks LC_PAGER and hv_vm_protects the answered run (one
  call per run, c177456). A private store copies the page into anonymous RAM
  (a MAP_PRIVATE file mapping under hv_vm_map is snapshotted, so it cannot
  be used). Margins of a host page outside the mapping fault SEGV_MAPERR.
- The stub's own accesses: REP_PEEK/POKE answer errLazy (2) for closed
  pages; `lazyArgs` opens the pointer arguments of the calls it serves in
  place (clocks, futex, sigprocmask, sigaltstack, getrandom, mincore, ...).
- munmap/mremap shrink/msync/mprotect/madvise go through lazyUnmap/Sync/
  Protect/Discard; LET for writable pages, LC_UNMAPFILE for the last vma.
- `serveLazy` answers codeLazy (hvf_stub.zig `lazy_code`), so reclaim,
  msync re-arm and truncate cut reach HVF processes.
- cafa979: a mapping placed over part of a lazy one (MAP_FIXED, mremap's
  target, a munmap hole inside one host page) first makes the shared host
  pages plain RAM with the bytes the guest saw (`lazyCede`/`cede`), so no
  later store reaches the file's backing. Congruent MAP_FIXED file maps are
  lazy too.
- 11415a5: fork. The supervisor makes the child its own pairing
  (`hvfForkPairing`, fdOpLink sends the end to the parent stub, spawned as
  the child's fd 3), the child inherits the files on the same fds
  (`fdlink.inherit`) and the lazy vmas (`LazyRec` after the file list in the
  fork regs file). The snapshot skips backing-held pages; the child maps the
  backings again, closed. The eager `lazyForFork` is gone.
- 9e1585c: mincore with its vector in an untouched lazy page returned EFAULT
  on Linux (advise) and darwin/amd64 (native stub mem.zig); both open it
  first now. stubmem mode checks it.
- Tests: TestMmapLazyFixed (all platforms, checked against native Linux);
  TestMmapLazyHvf (darwin/arm64, guest `mmaplazy4k` = 4 KiB-linked
  static-pie, scripts/guests.sh) runs sparse, private, copy, threads,
  regrow, exec, budget, fixed, fork, msyncfork on HVF.

### Results at 9e1585c

`-run 'TestMmap|TestMemtest|TestTmpfs|TestSharedExec|TestSelfStore'`:
windows/amd64 41/41, windows/arm64 41/41, linux/arm64 42/42 (VM),
darwin/amd64 44/44 (+TestExec), darwin/arm64 53/53 (+TestPage4K, TestHvf,
TestExec, TestX64Dynamic, Fork*); full darwin/arm64 sandbox suite passes
(11415a5); linux/amd64 full sandbox suite ok 78.8 s. vet clean on all six.

### Benchmarks (ms)

1 GiB non-host file, guest reads one byte per 4 KiB page at every 100th
page (1%) or every page (100%); guest-measured map+touch. Harness (not
committed): a test that runs `lazybench.c` with `patternFS(1<<30/4096)` at
/data, args `pct [s]`.
- HVF (mac M4, load ~1.4), before f35411b (eager pread) / after c177456:
  private 1% 219,158 / 258,231; private 100% 195,193 / 821,604;
  shared 1% 123,119 / 671,323; shared 100% 184,178 / 1566,778.
  Lazy HVF is SLOWER than the eager copy for an in-memory filesystem: each
  stage-2 fault costs ~90 us (native darwin stub: ~25 us). Map time is
  0.3 ms instead of 120-215 ms, so it wins for files much larger than what
  is touched or for slow backends; see open item 1.
- Native darwin stub, linux/amd64 and node startup: unchanged code since
  round 4. Round 4 numbers: linux private 1% 153,144, 100% 910,938, shared
  1% 103,116, 100% 764,738; mac native private 1% 77,67, shared 1% 283,349;
  node -e 0 from a tarfs root linux 271-325 (before 273-333), mac median
  ~133 (before ~140).

## Round 6: reclaim pins and fork windows (a28dda1)

- Pins (pagecache.go `pagePin`, `g.pin`/`unpin`/`unpinFrom`, `sb.pins`): a
  supervisor copy that opens a lazy page pins it. Linux `pageIn` pins the
  file pages of the range per mapping; darwin/Windows `lazyOpen` pins the
  page lz names (`pinLazy`). Immediate copies (Linux writeMem/getBuf/
  readPrefix, darwin copyOp, Windows readMem/writeMem/getBuf) release their
  pins when done (`defer g.unpinFrom(len(g.pins))`); pins for a result the
  stub copies itself (pageInOut/pageInRange/pageInVec, pagedIn) last until
  the thread's next call (`unpin` at handler dispatch in run_{linux,darwin,
  windows}.go) or `release`. Reclaim skips pinned pages when choosing and
  dropping; Linux closeAcross keeps them open; stub closeAcross drops
  pinned pages from each run and publishes the run it is closing
  (`sb.cutLo/cutHi`, `sb.cutEnd` cond): a pin of a page in it waits for
  the close to end, then opens the page again.
- Fork window, Linux: `forkCopy(fs, g)` sets `m.forker`; until `forkEnd`
  (after hopFork, or deferred) other threads' pagerFault/pageIn wait
  (`awaitFork`), so the child's copy of the page states equals the host's
  at the host fork; closeAcross keeps the pages of a mid-fork parent and
  of a child without a running hop (`m.forking()`); eachLazy also visits
  address spaces added while it runs.
- Fork window, darwin/Windows: `pc.forkBegin` before the child gets the
  backings (fork_darwin.go before hvfForkPairing/forkTarget,
  proc_windows.go before forkBacking); `child.forkWin` (OnceFunc forkEnd)
  closes it once the child's ospid is registered (serveChild on darwin,
  after code.fork on Windows) or in `release`/serveChild's defer. settle
  skips reclaim while a window is open; a truncate's cut (`closePast`)
  runs under `pc.noForks`, waiting for windows to close.
- Tests (all platforms): TestPageCachePin, TestPageCacheForkBarrier;
  Linux: TestPageCacheForkWindow.

### Results at a28dda1

`-run 'TestMmap|TestMemtest|TestTmpfs|TestSharedExec|TestSelfStore|TestPageCache'`:
linux/amd64 full sandbox suite ok 78.5 s; linux/arm64 45/45 (VM);
darwin/arm64 45/45 + TestHvf|TestFork|TestExec|TestPage4K|TestTruncate|
TestVfork 11/11 + full darwin/arm64 sandbox suite PASS; darwin/amd64 46/46
(+TestExec); windows/amd64 43/43 (homelab .11 load ~9); windows/arm64
43/43. vet clean on all six. Benchmarks: no hot-path change (a pin costs
one sb.mu round per opened copy range); round 5 numbers stand.

## Open (in order)

1. DONE (d1cda51): a shared executable mapping of a non-host file works on
   every host. Linux maps the live backing unrewritten (its syscalls meet
   seccomp); darwin and Windows map the backing as shared code, the lazy
   pager keeping frozen pages frozen, and supervisor writes cool the hot
   pages (`liveBacking`, `markBacking`). Test: TestMmapLazySharedExec.
2. HVF fault cost: ~90 us per stage-2 fault (exit, lcCall round trip,
   hv_vm_protect). Profile: the exit path, whether the pager's answered
   run could be larger, batching LET/hv_vm_protect.
3. HVF SIGBUS granularity is the 16 KiB host page, the guest's is 4 KiB:
   modes sigbus and trunccross are not in TestMmapLazyHvf.
4. HVF futex FUTEX_WAKE returns the requested count, not the number woken
   (bucket broadcast, no waiter count): mode stubmem not in the HVF test.
   Pre-existing.
5. HVF mremap moving a lazy mapping returns ENOMEM. The eager fill is
   gone (ad906ef): a MAP_FIXED file mapping that does not own its host
   pages, or whose offset is out of step with them, is lazy in the host
   pages wholly inside it (private RAM copied from the backing on a touch,
   with fault-around, vmm.zig `fillApply`; the backing itself when in
   step), and only the at most two partial end pages are read in. A shared
   mapping out of step still reads in whole: 16 KiB host pages cannot hold
   it coherently. Tests: TestMmapLazyHvf/fixedfill, TestPage4KDynamicLazy,
   TestMmapLazyFixedFill.
6. A stopped stub (ptrace/SIGSTOP) holds a reclaim or truncate cut already
   sent until it resumes (others skip via TryLock). A fork child stopped
   before it checks in likewise holds a truncate's cut (pc.noForks).
7. Linux fork: the forking thread's own copies between forkCopy and the
   host fork (CLONE_PARENT_SETTID / pidfd writes) may open a page the
   child's state copy shows closed; harmless unless reclaim then punches
   it while the child still has it open at host level. Narrow.
8. Pre-existing Windows x64: map + mprotect(PROT_EXEC) + call + munmap loop
   hangs after ~1500 iterations (host files too); snapView of a dirtied
   private view races a reader; pages ready past EOF are never reclaimed;
   holds stay after MAP_FIXED over / mremap shrink of a lazy shared range.

## How to test (remote dirs were removed at the end of round 6)

- Mac (`ssh mac`, keep the dir under 1.5 GB, ~4.7 GB free): rsync the tree
  to ~/wfv4-pager/src, guests in ~/wfv4-pager/g (arm64: zig cc -target
  aarch64-linux-musl -O2 -static-pie -fPIE; mmaplazy4k adds
  -Wl,-z,max-page-size=4096) and gx (x64: gcc -O2 -static-pie -pthread).
  Build `GOOS=darwin GOARCH=arm64 go test -c`, `codesign -s - -f`, run from
  src/internal/sandbox with `LC_GUEST_DIR=~/wfv4-pager/g`. HVF stub:
  `sh stub/macos/build-hvf.sh`; native stubs `sh stub/macos/build.sh`.
- Windows VMs: test exe + guests dir, run with `LC_GUEST_DIR` set
  (PowerShell script). linux/arm64 VM: test binary run from a source tree
  (guestPath compiles testdata there).
- Round 6 staging (local, reusable): guests with a fresh mmaplazy/
  mmaplazy4k in scratchpad r6/ga (arm64) and r6/gx (x64), tarballs
  r6/ga.tgz, r6/gx.tgz, r6/td.tgz (testdata), r6/run.ps1 (Windows:
  `-exe -gt -pat -log`). zig is /tmp/zig-linux-x86_64-0.13.0/zig.
