# wf/vfs4-exec handover (round 5)

Track: exec loading through the vfs on all three OSes, HostFd() gone,
Allocator/HoleSeeker everywhere, Windows SEM_UNDO ordering.
Base wf/vfs-complete 164ff8e. Branch wf/vfs4-exec.

## Done

Round 1 (e5a2ebd, 4c5e76d, 365711b; details in git log):
- Exec through the vfs: `lx_progfile.go` progOpen/openProg/descProg; Linux
  progFile maps inside WithMapping else ReadAt; Windows readImage reads the
  File.
- hostfs Allocate/PunchHole/SeekData/SeekHole on darwin and Windows;
  inheritedFile SeekData/SeekHole never move the shared offset.
- Windows endWinProcess settles SEM_UNDO/detach before childDone
  (TestSysVUndoBeforeExitNotify, exitNotifyHook seam).
- TestHostMap host_writer case, TestHostMapReadOnlyMount, TestExecSources
  (32 subtests), hostfs TestFileAllocateHoles/TestInheritedSeekKeepsOffset.

Round 2 (6cc8b3e): directory descriptions hold no host descriptor; socket and
block-device opens are ENXIO; Windows FIFO ends keep the node's handle;
hostBacked(f) = core.Mapper; TestSpecialOpen.

Round 3 (0aa82d9): darwin never spills a program with no host file.
- `execimg_darwin.go`: darwin `execSrc` = {progOpen, Stat, clone, img}. A
  host program (core.Mapper) is the run's APFS clone of the lent object
  (loader-image exception, cached per file version in fs.run.sites via
  dfs.cloneOf); anything else (or a clone APFS refuses) keeps its bytes in
  `img`. ELF headers, PT_INTERP, svc sites (computeSitesFile), the #! head and
  the exec bit (the File's mode) are read through the File; the path-based
  computeSites, resolveInterp, headBytes, execHead, copyProg, privateCopy and
  fexecHost are gone.
- `imgLink` hands images to one stub: clone path, or a pipe the supervisor
  fills from `img` (feedImage goroutine): inherited at spawn as fd 5/6
  (`fd:<fd>:<size>`, hex; initial run, respawn, HVF) or lent over the fdlink
  pairing (`fdlink:<id>:<size>`; in-place exec, pooled stub). add names,
  commit sends + starts writers (only after the last failure point, so no
  stray datagram is ever left queued), done closes what is left.
- Stub: stub.zig `openSrc`/`closeSrc` (`.mem` ElfSrc, as the vDSO);
  fdlink.zig `take(id)` collects datagrams until id arrives and removes it;
  hvf_stub.zig loadGuestAt reads `fd:` from the inherited pipe.
- Test: TestExecImageSource (darwin unit: memfs program -> no lc-exec-* file,
  pipe carries the exact bytes; host program -> one clone, same bytes).

Round 4 (eaf5b2b): HostFd is down to the Linux O_PATH pin.
- `core.FifoStreamer` (core/fs.go): an open host FIFO hands the supervisor
  its stream (owned dup), FIFOs only (anything else ErrUnsupported).
  hostfs `hostFile.Stream` (hostfile_caps_unix.go); readonly passes it
  through (roStreamFile/roMapStreamFile). fifo_unix.go openFifoHost uses it.
- HostFd now exists only on linux: hostfs/hostfile_caps_linux.go and the
  readonly forwarders in readonly/pin_linux.go, used only by
  opath_linux.go pinPathFD. hostDupOf/hostStreamer are gone.
- anonDesc (memfd, O_TMPFILE): a vf File through regOps, seals checked in
  regWrite, linkUnnamed reads od.vf (the same hunks as wf/vfs4-kinds 9dd4da0).
- A read-only mount opens a FIFO for writing (Linux sb_permission refuses
  only REG/DIR/LNK): readonly roNode.Open and sandbox readOnlyMount check the
  node kind. Verified natively (unshare -Urm, ro bind remount).
- Renamed mmapHostFd -> mmapObject, adoptHostFd -> adoptRecvFd.
- Tests: TestReadOnlyMountFifo (unix; testdata/rofifo.c), TestMemfdSeals
  (all OSes; testdata/memfdseal.c, native-checked), readonly
  TestReadOnlyFifoStream (unix).

Round 5 (c9b21ba, 84e2869): HostFd is gone.
- c9b21ba merges wf/vfs4-handles at e3f2600, not its head 10b606f (its
  O_PATH description holds its node, opathops.go; the host O_PATH pin, copyUpPin, pinOpen, d.pin are
  gone). Resolutions: descProg opens an O_PATH description's node for
  reading (Reg only, else EACCES); exePin(t, loc) is an O_PATH description
  (pathDesc) of t.from's node, else of loc (progOpen.loc, the location
  openProg resolved; progOpen.node replaced), else of t.elf resolved;
  install -> describe keeps regular files only (ENXIO otherwise); Windows
  fifoDesc keeps the node handle (hf, sn) and hostless("fifo:").
- 84e2869 deletes hostFile.HostFd (hostfs/hostfile_caps_linux.go) and
  readonly/pin_linux.go. `git grep -n HostFd -- '*.go'` is empty.
- Not 10b606f: wf/vfs4-handles 10b606f ("a relative walk begins at the
  held directory") breaks Windows: built from the handles branch alone,
  TestCwdIdentity, TestCwdFollowsOutsideRename and the new TestCwdSwapRace
  fail on windows/arm64 (create relative to a moved cwd: ENOENT); at
  e3f2600 the first two pass. Handles track owns it.
- Integration: wf/vfs4-handles commits after e3f2600 merge on top normally;
  a conflict in lx_exec.go/lx_progfile.go/lx_fsopen.go/fifo_windows.go
  keeps the resolutions above. wf/vfs4-kinds: lx_fsopen.go anonDesc, take
  kinds' version (same intent).

## Gates (round 5, at 84e2869)

- linux/amd64: `go test ./internal/sandbox/ ./internal/namespace/
  ./filesystems/...` all ok (sandbox 80 s), log /dev/shm/wfv4-exec/full-r5.log.
- Set = TestExecSources (32 subtests), TestHostMap*, TestProcExe,
  TestSpecialOpen, TestMemfd*, TestReadOnlyMount*, TestOPath*, TestFifo*,
  TestSysV*, TestCwd*, TestMountMove, TestChrootConfined (+
  TestExecImageSource on darwin), plus hostfs allocate/seek and readonly:
  darwin/arm64 23/23 and darwin/amd64 23/23 (TestExecSources 32/32 subtests
  each), windows/arm64 21/21 + TestSysVIPC 20/20, linux/arm64 22/22,
  windows/amd64 20/21 + TestSysVIPC 20/20: the failure is TestFifoReuse
  (stub status 0x82 at its 120 s context, homelab .11 at load 15-17), as in
  rounds 2-3 here and on the handles branch alone; it passes everywhere else.
  hostfs allocate/seek and readonly tests pass on all five.
- go vet six targets clean except the pre-existing mem_windows.go:525.
- Probes rebuilt from this tree: scratchpad/wfv4/guests5.sh (gcc x64, zig
  0.13 arm64 musl; opathexec/procexe keep their earlier arm64 builds, zig
  0.13 musl lacks execveat).

## Gates (round 4, at eaf5b2b)

- linux/amd64 full `go test ./internal/sandbox/`: ok (77 s).
- Set = TestExecSources (32 subtests), TestHostMap*, TestProcExe,
  TestSpecialOpen, TestMemfdSeals, TestMemfdExec, TestReadOnlyMount*,
  TestOPath*, TestFifo*, TestSysV* (+ TestExecImageSource on darwin):
  darwin/arm64 17/17, darwin/amd64 17/17, windows/amd64 14/14 + TestSysVIPC
  20/20 (homelab .11 at load 16-18), windows/arm64 14/14 + TestSysVIPC 20/20,
  linux/arm64 13/13. hostfs allocate/seek + readonly tests pass on all.
- go vet all six targets clean except the pre-existing windows
  mem_windows.go:525 warning.
- Trial merges (aborted, nothing committed): wf/vfs4-handles conflicts in
  exec_linux.go, fifo_windows.go, lx_exec.go, lx_fsopen.go, opath_linux.go;
  wf/vfs4-kinds only in lx_fsopen.go (anonDesc, identical intent).

## Gates (round 3, at 0aa82d9 / d1d8af7, historical)

- linux/amd64 full `go test ./internal/sandbox/`: ok at d1d8af7 (98 s).
- darwin/arm64 + darwin/amd64: TestExecImageSource, TestExecSources (32
  subtests: host+mem roots x static/PIE/non-PIE(HVF)/script x
  path/fd/procfd/memfd), TestHostMap*, TestProcExe, TestSpecialOpen + hostfs
  allocate/seek: all pass. Full suite: arm64 307 pass / 4 fail, amd64 305 /
  4; the four are TestMmapLazy{Private,Sigbus,Fork} (known, HANDOVER-final
  item 1, pager track) and TestNode (testdata/node not staged on the mac).
- windows/arm64: TestExecSources (32 subtests), TestHostMap*, TestSpecialOpen,
  TestProcExe, TestSysVUndoBeforeExitNotify + hostfs allocate/seek pass;
  TestSysVIPC 20/20.
- windows/amd64 (homelab .11 at load 14-23): the same exec set passes;
  TestSysVIPC 20/20 after d1d8af7. Before it, 14/20 and 17/20: ipctest slept
  200 ms and assumed its forked semaphore waiter was blocked by then (a
  timing assumption, not SEM_UNDO); it now waits for GETNCNT. Guests rebuilt
  in scratchpad/wfv4/{gx64,ga64}/ipctest and copied to both VMs and the mac.
  TestFifoReuse still hits its 120 s context there under load (300
  mkfifo/unlink/create rounds, no FIFO opened; known load-sensitive across
  branches, see HANDOVER-kinds); rerun it on a quiet host.
- linux/arm64 (TCG VM): TestExecSources (32 subtests), TestHostMap*,
  TestSpecialOpen, TestProcExe + hostfs allocate/seek: pass.
- darwin arm64+amd64 after d1d8af7: TestSysV*, the exec set and
  TestExecImageSource: 9/9 each.
- go vet linux/darwin x amd64/arm64 clean; windows prints the pre-existing
  `mem_windows.go:525 possible misuse of unsafe.Pointer` only.

## Not done: next steps

All track done criteria hold (see round 5 gates). Open, not this track:
1. mmap of a memfd ignores seals on every OS (MAP_SHARED+PROT_WRITE with
   F_SEAL_WRITE succeeds; Linux EPERM; also mprotect EACCES and F_ADD_SEALS
   EBUSY with a writable shared mapping).
2. A FIFO on a non-host filesystem (memfs/tmpfs) on unix fails EINVAL in
   openFifoHost (no FifoStreamer); it needs a supervisor pipe keyed by node
   identity, as fifo_windows.go does.
3. Optional: Linux non-host program segments are copied eagerly (writeMem);
   the lazy pager could serve them. Measure first.
4. sandbox/opath_linux.go (handles' version) keeps oPathHost and
   reopenReadable with no user; the handles track owns that file.
5. TestFifoReuse fails on windows/amd64 only (stub status 0x82 after its
   120 s context, on a host at load 15-17), on this branch and on the
   handles branch alone; never investigated on a quiet host.
6. wf/vfs4-handles 10b606f breaks TestCwd* on Windows (see round 5).

## Logs / files

- Local (RAM): /dev/shm/wfv4-exec/{full-r5b.log (linux/amd64 at 84e2869),
  mac-r5b.log, wa64-r5b.log, wx64-r5b.log, la64-r5b.log}.
- Scripts: scratchpad/wfv4/{build.sh os/arch (worktree -17), mac.sh
  RUNREGEX, win5.sh x64|a64 RUNREGEX (copies tests + probes, runs r2.ps1:
  set + TestSysVIPC x20), guests5.sh NAMES (rebuild probes; arm64 needs
  PATH=/tmp/zig-linux-x86_64-0.13.0:$PATH)}; scratchpad/wfv4r3/a64.sh
  RUNREGEX (linux/arm64 VM).
- Remote dirs mac:~/wfv4-exec, C:\Users\samy\wfv4-exec on both Windows
  VMs and ~/wfv4-exec on the linux/arm64 VM were removed at the end of
  round 5.

## Decisions

- An exec source is a `progOpen`; a descriptor's File is borrowed with a
  dfile reference, never re-opened by path.
- darwin: a program with no host object is never written to a host file; it
  travels as bytes over a pipe. The APFS clone of a host program stays: it is
  the loader image (mapped copy-on-write, immune to later host writes).
- A directory description holds no host descriptor of its directory.
- Sockets and block devices are never opened in place on the host: Linux
  gives ENXIO for both, and devices are served by the supervisor.
- Windows Allocate never sets FileAllocationInfo on a sparse file.
- A host FIFO's data plane is its stream, handed by its open file
  (core.FifoStreamer), FIFOs only: the AGENTS.md exception list names it next
  to BindSocket/ReachSocket. No generic host-descriptor accessor remains
  outside the Linux O_PATH pin.
