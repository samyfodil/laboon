# Handover: wf/vfs4-pager (lazy pager port), after round 5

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

## Open (in order)

1. HVF fault cost: ~90 us per stage-2 fault (exit, lcCall round trip,
   hv_vm_protect). Profile: the exit path, whether the pager's answered
   run could be larger, batching LET/hv_vm_protect.
2. HVF SIGBUS granularity is the 16 KiB host page, the guest's is 4 KiB:
   modes sigbus and trunccross are not in TestMmapLazyHvf.
3. HVF futex FUTEX_WAKE returns the requested count, not the number woken
   (bucket broadcast, no waiter count): mode stubmem not in the HVF test.
   Pre-existing.
4. HVF mremap moving a lazy mapping returns ENOMEM; an incongruent or
   non-exclusive MAP_FIXED file mapping still preads its range eagerly
   (vmm.zig NR_MMAP fixed path; ld.so segments). A store into the margin of
   an open shared W host page outside the mapping reaches the backing only
   through the stub's own paths now (guest access faults SEGV_MAPERR).
5. Reclaim vs deferred copies: reclaim can close a page between a page-in
   (`pageInOut`/`pageIn`, the stub touches) and the copy that needed it. A
   per-page pin count held across open..copy closes it.
6. Fork window: a child not yet in `fs.procs` / without `m.backing` is not
   asked by reclaim; a page punched then reads zeros in it. Register the
   child (or reserve the backing) before its stub runs.
7. A stopped stub (ptrace/SIGSTOP) holds a reclaim or truncate cut already
   sent until it resumes (others skip via TryLock).
8. darwin refuses a shared executable mapping of a non-host file (ENODEV);
   Linux allows it.
9. Pre-existing Windows x64: map + mprotect(PROT_EXEC) + call + munmap loop
   hangs after ~1500 iterations (host files too); snapView of a dirtied
   private view races a reader; pages ready past EOF are never reclaimed;
   holds stay after MAP_FIXED over / mremap shrink of a lazy shared range.

## How to test (remote dirs were removed at the end of round 5)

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
