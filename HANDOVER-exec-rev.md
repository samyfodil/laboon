# wf/vfs4-exec adversarial review (round 4)

Reviewed `git diff wf/vfs-complete...wf/vfs4-exec` (implementer head 2653384).
HANDOVER-exec.md still holds the track's merge resolutions and open items.

## Fixed here (each with its failing test first)

- 7623d41 fallocate: an offset plus length that overflows is EFBIG and a
  punch without KEEP_SIZE is EOPNOTSUPP before the file is looked at;
  lseek SEEK_DATA/SEEK_HOLE at a negative offset is ENXIO. darwin and
  Windows hosts answered 0 and EINVAL (new Allocate/HoleSeeker). Probes:
  testdata/hostmap.c holes(), testdata/tmpfsgaps.c; native-checked.
- b9f9dac TestExecSources mode memfdmap: a memfd written through a shared
  mapping still in place, run by execveat (passes everywhere; a guard).
- 9b9a480 exec read a non-host program through its File, not its live shared
  backing, so a program written with pwrite beside a read-only MAP_SHARED
  mapping ran stale bytes (ENOEXEC; Linux runs it). `liveProg`/`liveFile` in
  lx_progfile.go read and size it through the backing. TestExecSources mode
  livemap (mem root failed before the fix).
- 4af9420 fallocate on a file with no host object (memfs) returned 0 for
  every mode and left a punched range's bytes. vfFallocate now follows tmpfs:
  plain allocate extends, KEEP_SIZE no-op, PUNCH_HOLE|KEEP_SIZE zeroes
  through the description, others EOPNOTSUPP (tmpfs refuses ZERO_RANGE).
  TestHostMap runs holes() on a memfs mount /m too.

## Verified

- `git grep -n HostFd -- '*.go'`: empty.
- SEM_UNDO: TestSysVUndoBeforeExitNotify fails 3/3 on windows/arm64 with the
  pre-fix ordering (childDone before undoSems), passes with it.
- Final gates (set = TestExecSources 48 subtests, TestMemfdExec,
  TestMemfdSeals, TestHostMap*, TestProcExe, TestSpecialOpen, TestSysV*,
  TestOPathExec, TestTmpfsGaps, + TestExecImageSource on darwin; hostfs
  TestFileAllocateHoles/TestInheritedSeekKeepsOffset; readonly): see the
  final report for the per-platform table.
- go vet six targets clean except the pre-existing mem_windows.go:525.

## Open (not fixed, not this track's criteria)

1. Windows codeImage (mem_windows.go) and other mmap-exec readers of a
   non-host file read d.vf, not the live backing (d.content()).
2. FifoStreamer is a host-descriptor hand-out for FIFOs that AGENTS.md now
   lists as an exception; decision 2a (Poll(waiter), host kinds arm their
   own fd) would fold it into the FIFO kind once core grows Poll.
3. TestReadOnlyMountFifo and readonly TestReadOnlyFifoStream are unix-only
   (host FIFOs via mkfifo); a Windows variant would need a laboon FIFO set
   up under a read-only mount.
4. exitNotifyHook is a package-level test seam in non-test code.
5. Harness notes: run the linux suite without GOTMPDIR under /dev/shm
   (paths under /dev resolve to the synthetic devfs: ENOENT) and with a
   short TMPDIR (AF_UNIX path limit): TMPDIR=/tmp/claude-1000/rv4t.

## Logs / scripts

- /dev/shm/rv4/logs/{full-4.log, mac-3.log, win-a64-3.log, win-x64-3.log,
  la64-3.log}; scripts scratchpad/rv/s/{build.sh, mac.sh, win.sh, r.ps1,
  la64.sh, w.sh}; probes scratchpad/rv/{gx64,ga64}.
- Remote dirs (wfv4-exec-rev on mac, both Windows VMs, linux/arm64 VM) are
  removed at the end of the review.
