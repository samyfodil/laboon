# Handover: wf/vfs-pager (stage 5a, lazy pager)

Base: wf/vfs-complete (d7b7a20).

## Done (Linux)

- `internal/sandbox/pager.go` (all OSes): a lazy `shBacking` (`sb.lazy`) is
  reserved at file size and filled on demand: per-page `pgReady`/`pgDirty`,
  16-page aligned fault-around (`faultLocked`; a failed speculative read falls
  back to the demanded page alone, whose failure is SIGBUS), `wopen` counts
  mappings holding a page writable, write-back writes only dirty pages clipped
  to EOF (`writeBackPagesLocked`) and keeps a page dirty while any mapping holds
  it writable. Reads/writes through the backing (`ReadAt`, `writeAtLocked`)
  fill their range first. Truncate forgets pages past the end under `sb.mu`, so
  no stale fill lands (fills and truncate are serialized by `sb.mu`).
- `internal/sandbox/pager_linux.go`: per-mapping page state in `shMap.st`
  (`mpClosed`/`mpRead`/`mpFull`). `mmapVF` maps shared AND private non-exec
  mappings of a vnode over the one backing with PROT_NONE; private is host
  MAP_PRIVATE over the memfd (exact Linux COW + truncate revoking COW pages).
  `pagerFault` (hooked in `lx_signal.go` lxSigFault for SIGSEGV) looks the
  address up in the supervisor's table, fills, opens; writable shared pages open
  read-only and the first store faults again to mark dirty. msync re-arms
  (write-protects) the caller's own writable pages before writing back.
  mprotect (`reprotLazy`) closes lazy pages again (exec: fills + opens them);
  mremap closes the range first (one host VMA) and carries the lazy entry;
  fork deep-copies `st` and counts writable pages; `/proc/self/maps`
  (`lazyView`) shows the guest's protection, merged per mapping.
- Supervisor copies recover: `getBuf`/`readMem`/`writeMem`/`readPrefix`
  (chan_linux.go, fault_linux.go) page in and retry once; `putOut` pages in a
  deferred result's destination before the stub copies it; the stub's stdio
  fast path falls back to the supervisor on EFAULT (stub/zig/stub.zig, stubs
  rebuilt). Callers under `g.mp.mu` (installRange, installCode, mmap copy) use
  raw `g.mp.read/write`.
- A MAP_FIXED mmap (any kind) and an MREMAP_FIXED move drop the file
  mappings they replace from the table (`takeShMaps`, put back if the mmap
  fails); before, a replaced entry stayed (stale lazy entries reprotected
  ld.so's segments: TestMemFSRootExec). `removeShMap` no longer appends into
  the slice it iterates.
- Tests: `mmaplazy_test.go` + `testdata/mmaplazy.c` (sparse touch with counted
  ReadAt/WriteAt, private/shared coherence, SIGBUS past EOF and after
  truncate, write()/read() through unfilled pages). `TestMmapMsyncWriteBack`
  now expects exactly one write-back on Linux (dirty-only).

- Review fixes: a fault on a lazy page that another thread opened meanwhile
  is retried (`lazyOpens`/`lazySeen`, pager_linux.go) instead of SIGSEGV
  (TestMmapLazyThreads); a truncate that grows past the old end makes the new
  pages ready zeros (`truncPagesLocked`), so a store through a mapping that
  still holds them open is not overwritten by a later fill
  (TestMmapLazyRegrow). TestMmapLazyFork covers fork. `mmaplazy` now builds
  with `-pthread` and must be staged in the mac/Windows guest dirs before the
  TestMmapLazy* tests run there.

## Next steps

1. darwin: `mem_darwin.go sharedBackingDarwin` still fills whole (eager,
   `lazy=false`); `pagerFault` is a no-op stub (`pager_other.go`). Port: map
   bridge views PROT_NONE, route the stub's fault (stub/macos/sig.zig
   LC_SIGFAULT, jit.zig fault-flip, HVF vmm.zig ~1161) to `pagerFault`
   (already called from the shared lxSigFault); guarded copies chan_darwin.go
   ~190 and HVF RAM copy vmm.zig ~1014 need the same retry. Private = read-only
   view + explicit copy at first write.
2. Windows: same with `sharedBackingWindows` and stub/windows/mem.zig
   wxFault (~1517) handing unclaimed faults to LC_SIGFAULT (it already does);
   ReadProcessMemory copies need the retry.
3. Linux leftovers: bridge memory budget / clean-page reclaim (close the page
   in every mapping, then punch the memfd hole); msync re-arm only re-arms the
   calling process (other processes' writable pages stay dirty, correct but
   rewritten each sync); 1 GB benchmark (touch 1%/100%) and node startup not
   measured; exec-of-non-host-program test not added (mmapVFExec stays eager,
   reads via the lazy backing's ReadAt).
4. mac/Windows test runs not done; only vet for all six targets.
5. `reprotLazy` making a range executable opens its lazy pages at the exec
   protection before `installRange` rewrites them; open them without
   PROT_EXEC there and let the exec path set the final protection.

## Notes

- `GOOS=windows go vet ./internal/sandbox` reports `mem_windows.go:481
  possible misuse of unsafe.Pointer`: pre-existing at the base, file untouched.
- Full linux/amd64 sandbox log: scratchpad/pager-full.log.
