# wf/vfs4-exec handover (round 3)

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

## Gates (round 3, at 0aa82d9 / d1d8af7)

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

1. HostFd still exists (the done criterion "no HostFd in non-test code" is
   NOT met). Remaining users on this branch (`git grep -n 'hostDupOf('`):
   - fifo_unix.go openFifoHost: the unix FIFO data plane is a dup of the host
     FIFO. Nobody has taken this yet. It needs the kinds track's host poller
     (HANDOVER-kinds item 1, decision 2a) so hostfs can serve the FIFO stream
     and arm its own fd, or a FIFO becomes a supervisor pipe object keyed by
     node identity as on Windows (Linux's pipe_inode_info belongs to the
     inode). wf/vfs4-handles 510b637 rewrote openFifo: do it after that merge.
   - opath_linux.go pinPathFD: already removed on wf/vfs4-handles (32ad946).
   - lx_fsopen.go anonDesc: already removed on wf/vfs4-kinds (9dd4da0).
   After those merges and the FIFO: delete hostDupOf/hostStreamer
   (hostfile.go), HostFd on hostfs.hostFile (hostdirfs.go ~956) and
   roHostFile/roMapHostFile in readonly/node.go (wrapFile keeps
   roMapFile/roFile). Rename mmap_linux.go `mmapHostFd` and msg_unix.go
   `adoptHostFd` (supervisor-owned fds, but the done grep matches them).
2. Optional: Linux non-host program segments are copied eagerly (writeMem);
   the lazy pager could serve them. Measure first.

## Logs / files

- Local: /dev/shm/wfv4-exec/{macfull3.log, out/} (RAM), gocache
  /dev/shm/wfv4-exec/gocache (delete when done), TMPDIR /tmp/wfv4-exec-tmp
  (short path: a long one breaks sun_path tests).
- Scripts: scratchpad/wfv4/{build.sh (worktree -11), mac.sh RUNREGEX,
  macfull.sh, w.sh x64|a64, r2.ps1 -G gx64|ga64 -Run REGEX (+ TestSysVIPC
  x20)}; scratchpad/wfv4r3/a64.sh RUNREGEX (linux/arm64 VM: syncs source to
  ~/wfv4-exec/src, runs the cross-built test there).
- Remote (remove when the track is done): mac:~/wfv4-exec (~420 MB),
  C:\Users\samy\wfv4-exec on both Windows VMs, ~/wfv4-exec on the linux/arm64
  VM.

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
