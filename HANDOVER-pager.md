# Handover: wf/vfs4-pager (lazy pager port), after round 1

Base: wf/vfs-complete 164ff8e. Linux lazy pager unchanged (see git log of
wf/vfs-pager for its design: pager.go, pager_linux.go).

## Done in round 1: darwin native stub (arm64 and x86-64 under Rosetta)

- Supervisor: `pager_darwin.go`. `mmapFd` (mem_darwin.go) maps every non-host
  file (shared and private, not under HVF) through the one per-vnode backing,
  now lazy (`sharedBackingDarwin` no longer fills; `sb.lazy = true`), and
  answers `kindLazy`/`kindLazyRO` << 32 | stub fd. `lcPager` (0x4c430040)
  serves the stub: op 0 read fault (fill the fault-around window, answer the
  ready run around the page in bytes: back | fwd<<32, or `pagerBus`), 1 write
  fault on a shared page (also holds the page writable), 2 fill a range, 3 let
  go of held pages, 4 hold a range. `memProc.held[id][page]` counts what an
  address space holds writable (sb.openWritable); dropped on lcUnmapFile,
  teardown (`release`), copied at fork (`adoptHeld` in `adopt`).
- Copies: `channel.copyOp` now saves/restores all six args (`askArgs`); a
  stub answer 2 is `errLazy` (page, id, off, op, len) and `g.copyOp`
  (pager_darwin.go) fills it, sends `repLazyOpen` (27) and retries. All
  darwin peek/poke callers use `g.copyOp`. `pageInOut` and `pageInRange`/
  `pageInVec` loop `repLazyFind` (26) for deferred results and for the
  stub-fd stdio paths in run_darwin.go (lxWrite/lxRead/lxWritev/lxReadv,
  where the stub does the host call on the guest buffer).
- Stub (stub/macos/mem.zig, section "lazy mappings of non-host files"): vma
  `.lazy` = LAZY | LAZY_RO | guest prot, `.backed` (last unmap releases the
  backing: `sharedIds` counts backed private ones too). Host protection is
  the page state: none = closed, read = open (a shared writable page waits
  for its first store), guest prot = full; a private page's first store
  `privCopy`s it (mach_vm_remap of an anon copy over it, VM_INHERIT_COPY).
  `mapLazy` (exec or off-page offset: PG_FILL then the old mapFile path),
  `lazyAsk`/`lazyApply`/`lazyBlock`/`lazyLets`/`lazyGen`, `lazyDown`
  (munmap: let go; msync MS_SYNC: re-arm to read-only + let go; mprotect:
  close), `lazyProtect` (piecewise; EXEC: `unlazyLocked` fills and makes it a
  plain mapping), `relazy` (after truncate/ftruncate/O_TRUNC open, both
  arches: remaps pages wholly past EOF closed, private copies too), extend
  (mremap growth stays closed), discard (DONTNEED of a private lazy page
  remaps the view), maps (guest prot), writablePrefix (guest prot).
- sig.zig: fault hook before wx.fault: lazyAsk -> goCallArgs(LC_PAGER) ->
  lazyApply -> retry, or SIGBUS (BUS_ADRERR); a fault on a page another
  thread opened since this thread's last lazy fault (lazy_seen vs lazyGen,
  read after lazyAsk) is retried. stub.zig: REP_PEEK/POKE/FORCEPOKE answer 2
  via `lazyRet`; REP_LAZYFIND/REP_LAZYOPEN; cutsFile knows arm64 numbers.
  stdio.zig: the in-stub fast path falls back to the supervisor when the
  buffer is in a lazy mapping (any lazy mapping for readv/writev).
- Tests: testdata/mmaplazy.c sigbus mode uses sysconf(_SC_PAGESIZE) (16 KiB
  pages on darwin/arm64: Linux semantics at that page size);
  TestMmapLazySigbus uses patternFS(16); TestMmapLazySparse bounds use
  `bpage`. lazy_darwin_test.go: lazyBacking = true (lazy_other_test.go is
  windows only); pager_other.go is windows only.
- Results (mac, ~/wfv4-pager, guests g = g3a64 + new mmaplazy, gx = g3x64 +
  new mmaplazy): darwin/arm64 and darwin/amd64 `-run
  'TestMmap|TestMemtest|TestTmpfs|TestSharedExec|TestSelfStore'` 36/36 pass
  each. Full sandbox suites at 354acef: darwin/arm64 306 pass 0 fail,
  darwin/amd64 304 pass 0 fail (base had the three TestMmapLazy* failing on
  both); logs mac:~/wfv4-pager/{da64,dx64}.log. linux/amd64 full sandbox
  suite ok (232 s, loaded machine; scratchpad/wfv4p/linux-full.log). vet
  clean on 6 targets (./... ./cmd/laboon/...).
- Not run this round: Windows (unchanged, still eager), linux/arm64.

## Next steps (in order)

1. Windows x64 + arm64 (mem_windows.go `sharedBackingWindows` still
   `fillFrom` whole; private non-host mappings `mapFill` copy eagerly).
   Supervisor owns the stub's address space there (VirtualProtectEx on
   g.sp.proc possible), but the stub serves mmap; mirror darwin: lazy views
   of the backing section (PAGE_NOACCESS), stub/windows/mem.zig wxFault
   unclaimed faults -> LC_PAGER-style call, apply, retry; ReadProcessMemory/
   WriteProcessMemory copies (chan_windows.go copyOp) retry like darwin's
   errLazy. Private: read-only view + private copy at first store. Then flip
   lazy_other_test.go to true and delete pager_other.go.
2. darwin HVF (4 KiB-page guests under vmm.zig): shared non-host mapping is
   still refused (ENODEV) and private still `materializeMapf` (eager whole
   file). Needs stage-2 / guest-PTE fault exits routed to lcPager and a RAM
   copy range check in vmm.zig REP_PEEK/POKE (~line 1014).
3. All OSes: bridge memory budget + clean-page reclaim (close the page in
   every mapping, then punch the backing hole: Linux fallocate PUNCH_HOLE on
   the memfd, darwin F_PUNCHHOLE on the temp file, Windows
   FSCTL_SET_ZERO_DATA); msync re-arm across processes (only the calling
   process re-arms; others' writable pages stay held: correct, rewritten each
   sync); exec ordering on Linux (`reprotLazy` opens exec pages before
   installRange rewrites them: open without PROT_EXEC, let the exec path set
   it; darwin already fills + unlazies before the exec mprotect path);
   tests for budget/reclaim and exec ordering.
4. Benchmarks not run: 1 GB non-host file touch 1%/100% and node startup,
   before (164ff8e) / after, Linux and mac.

## Known gaps / decisions

- darwin truncate re-closing (`relazy`) runs only in the process that made
  the call (other processes: arm64 host faults whole pages past EOF itself;
  x86-64 4 KiB pages inside the host's 16 KiB page past EOF read zero there).
- A MAP_FIXED over a lazy shared range does not let go of its held pages
  (they stay dirty until the file's last unmap in that process).
- mremap shrink of a lazy shared range does not let go of the tail's holds.
- Remote dirs: mac:~/wfv4-pager (src, g, gx, test binaries, logs): remove
  when the track is done.
