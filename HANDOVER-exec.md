# wf/vfs4-exec handover (round 1)

Track: exec loading through the vfs on all three OSes, HostFd() gone,
Allocator/HoleSeeker everywhere, Windows SEM_UNDO ordering.
Base wf/vfs-complete 164ff8e. Branch wf/vfs4-exec.

## Done (commits on the branch)

- e5a2ebd hostfs: `hostfile_caps_darwin.go` Allocate (F_PREALLOCATE past EOF,
  ftruncate unless keep-size) + PunchHole (F_PUNCHHOLE on whole blocks, zeros
  for the partial head/tail and when the fs refuses; clamped to EOF);
  `hostfile_caps_windows.go` Allocate (truncate up, FileAllocationInfo for a
  non-sparse file, never shrinking), PunchHole (FSCTL_SET_SPARSE +
  FSCTL_SET_ZERO_DATA, zero writes as fallback), SeekData/SeekHole
  (FSCTL_QUERY_ALLOCATED_RANGES walk, ERROR_MORE_DATA paging, all-data
  fallback, ENXIO at/after EOF as core.Errno 6). `inheritedFile`
  SeekData/SeekHole run on `reopenOwn` (new description; linux /proc/self/fd,
  darwin F_GETPATH + identity check), all-data when it will not reopen, so the
  caller's shared offset never moves. `reopenOf` = `reopenOwn` else dup.
  sandbox `seekDataHole` maps ENXIO through osErrno (core.Errno on Windows).
  Windows `endWinProcess`: detachAll/undoSems/dropBackings before childDone
  (sp.close after). `exitNotifyHook` (lx_fork.go endProcess, nil in
  production) lets TestSysVUndoBeforeExitNotify assert no process reports its
  exit holding SEM_UNDO adjustments. TestHostMap: host_writer case (guest maps
  /w/h shared, prints MAPPED; the test checks the guest's store is in the host
  file, writes 'H' from the host, answers on stdin; the guest sees it) and
  TestHostMapReadOnlyMount (namespace over readonly.ReadOnly(hostfs.Dir):
  O_RDWR EROFS, WithMapping(true) EACCES without lending, read lends).
- 4c5e76d errno_windows: Go's invented EACCES/ENXIO map to their Linux errnos.
- 365711b exec through the vfs: `lx_progfile.go` `progOpen` {core.File, node,
  stable, own, hold *dfile}; `openProg(gp)` (Namespace Resolve + Node.Open,
  kind check, stable = Mapper && (RO fs || union lower)); `descProg(d)`
  (O_PATH pin reopened -> hostfs.Adopt, d.vf held by ref, d.f dup ->
  hostfs.Adopt). `descExec` returns progOpen; execTarget threads it; t.drop
  releases t.src. Linux `progFile` embeds progOpen: view = MAP_PRIVATE mmap
  inside WithMapping else ReadAt into a buffer (short read = errTruncated);
  mapSegments passFd inside WithMapping else the copy path; prepared-image
  cache only with an identity (infoIdentity). /proc/<pid>/exe: `exePin(t,
  node)` pins the opened node (pinOpen by handle) or the execveat
  description (now also an O_PATH or supervisor-owned one). Windows
  `readImage(*execSrc)` reads through the File (stable from openProg,
  identity from infoIdentity). darwin `execSrc` is a named string,
  `execSource(gp, progOpen)` -> `fexecHost(core.File)` -> `copyProg`
  (clone inside WithMapping, else read through the File). Deleted:
  openFile, openRead, spillToHost, exePinOf, markSrcOwn, execSrcRead.
  hostfs.Adopt(*os.File) core.File added. Tests: TestExecSources (static
  non-PIE `hello_nopie`, static-PIE `hello`, dynamic dynroot hello, #! script
  x path/execveat/procfd/memfd x host root/memfs root = 32 subtests; guest
  internal/sandbox/testdata/execsrc.c, testdata/hello_nopie.c),
  TestOpenProgMapper (was TestOpenReadMapper), imgstore stable test on
  openProg.

## Gates (this round)

- linux/amd64: full sandbox package green (226 s under load 30;
  /dev/shm/wfv4-exec/linux-full.log). Use a SHORT TMPDIR (/tmp/wfv4-exec-tmp):
  a long scratchpad TMPDIR breaks TestMountSocket/TestUnixAddrContained
  (sun_path), and TMPDIR under /dev breaks every host-path program (the
  guest's /dev is devfs).
- darwin/arm64, darwin/amd64, windows/amd64, windows/arm64: TestExecSources
  32/32, TestHostMap, TestHostMapReadOnlyMount, TestSysVUndoBeforeExitNotify,
  *Exec*, TestProcExe, TestOpenProgMapper, TestImgStore*, MemFS*, hostfs
  TestFileAllocateHoles + TestInheritedSeekKeepsOffset: all pass.
  TestSysVIPC 20/20 on windows/amd64 and windows/arm64.
  TestSysVUndoBeforeExitNotify fails 3/3 on windows/amd64 with the old
  proc_windows.go (go test -overlay), passes with the fix.
- FULL sandbox suites at 365711b: darwin/arm64 305 pass, darwin/amd64 303,
  windows/amd64 280, windows/arm64 275; each fails only TestMmapLazy{Private,
  Sigbus,Fork} (pager track, known since wf/vfs-complete) and TestNode (the
  binary ran outside the repo tree, so ../../testdata/node is missing; run
  it from internal/sandbox to cover it).
- go vet six GOOS/GOARCH on ./... ./cmd/laboon/...: clean (except the known
  mem_windows.go unsafe.Pointer warning).
- linux/arm64: not run this round.

## Not done: next steps

1. HostFd() still on hostfs.hostFile (hostdirfs.go ~956) and forwarded by
   readonly roHostFile/roMapHostFile (node.go 175-200). Users, all through
   sandbox/hostfile.go `hostDupOf`/`hostStreamer`/`hostBacked`:
   fifo_unix.go:106 (host FIFO data plane), fifo_windows.go:42 (dup only kept
   as d.f), lx_fsopen.go install (host specials: device/socket nodes stream
   through a dup), anonDesc (O_TMPFILE/memfd data plane), pinOpen + install
   `d.hf = nf` (hostBacked), fileops.go:402, lx_fs.go openDir (directory dup
   for getdents/fchdir), opath_linux.go pinPathFD. Plan (decision 2a): give
   each kind's File the capability its fileOps needs instead of a raw fd —
   e.g. a hostfs FIFO/device File with nonblocking ReadSeq/WriteSeq + a
   core Poller (arm its own fd inside hostfs), directories read through
   ReadDir only (getdents already lists through the namespace for non-host),
   O_PATH pins as node handles (handles track), anon files as Mapper +
   ReadAt/WriteAt (no dup). `hostBacked` becomes "has core.Mapper" for
   regular files. CHECK the wf/vfs4-kinds and wf/vfs4-handles branches
   first: they own those kinds and may already have removed most users;
   rebase onto them, or coordinate through the integrator, rather than
   redoing their work.
2. darwin non-host programs are still copied to a host temp file
   (run_darwin.go copyProg -> privateCopy(dir, -1, ...)), because the darwin
   stubs (stub.zig loadAndEnter, hvf_stub.zig loadGuestAt, Rosetta x64 stub)
   open the program by path. To stop the spill: hand the stub an anonymous
   object instead of a path (shm_open object filled by the supervisor, or
   a pipe of the bytes, passed over the fdlink with SCM_RIGHTS, and the
   loaders mmap MAP_PRIVATE from the fd), and have guestIsX64/needsHvf/
   resolveInterp/writeExecSites read the core.File instead of the host path.
   The host-backed path (APFS clone inside WithMapping) is the loader-image
   exception and may stay.
3. Exec of a non-host program on Linux copies the segments eagerly
   (writeMem); the lazy pager could serve them (pager track decision 1b) —
   optional, measure first.
4. Run TestExecSources + TestHostMap + hostfs tests on linux/arm64 (VM via
   scratchpad/a64ssh.sh).

## Logs / files

- Local: /dev/shm/wfv4-exec/{linux-full.log,mac*.log,w*full.log} (RAM, gone
  on reboot), gocache /dev/shm/wfv4-exec/gocache (delete when done),
  /tmp/wfv4-exec-tmp (test TMPDIR). Scripts: scratchpad/wfv4/{build.sh,
  mac.sh, macfull.sh, w.sh, r2.ps1, full.ps1, link.ps1}; staged guests
  scratchpad/wfv4/{gx64,ga64} (hardlinked g3 + execsrc, hello_nopie,
  hostmap rebuilt).
- Remote (remove when the track is done): mac:~/wfv4-exec (ga64, gx64,
  darwin-*/ binaries + logs), C:\Users\samy\wfv4-exec on both Windows VMs
  (arm64 ga64 = hardlinks of wfv-final\g plus the three new guests).
- The local root disk ran full mid-round (other jobs); build with
  GOCACHE=/dev/shm/wfv4-exec/gocache as build.sh does.

## Decisions

- An exec source is a `progOpen`; a descriptor's File is borrowed with a
  dfile reference, never re-opened by path.
- exitNotifyHook is a nil-by-default test seam at the one place an exit
  becomes visible; it asserts ordering, it does not delay anything.
- Windows Allocate never sets FileAllocationInfo on a sparse file (it would
  truncate a file whose allocation is below EOF).
