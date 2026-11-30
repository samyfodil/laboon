# wf/vfs4-exec handover (round 2)

Track: exec loading through the vfs on all three OSes, HostFd() gone,
Allocator/HoleSeeker everywhere, Windows SEM_UNDO ordering.
Base wf/vfs-complete 164ff8e. Branch wf/vfs4-exec.

## Done

Round 1 (e5a2ebd, 4c5e76d, 365711b; details in git log):
- Exec through the vfs: `lx_progfile.go` progOpen/openProg/descProg; Linux
  progFile maps inside WithMapping else ReadAt; Windows readImage reads the
  File; darwin execSource -> fexecHost -> copyProg (APFS clone inside
  WithMapping, else bytes read through the File into a run temp file).
- hostfs Allocate/PunchHole/SeekData/SeekHole on darwin and Windows;
  inheritedFile SeekData/SeekHole never move the shared offset.
- Windows endWinProcess settles SEM_UNDO/detach before childDone
  (TestSysVUndoBeforeExitNotify, exitNotifyHook seam).
- TestHostMap host_writer case, TestHostMapReadOnlyMount, TestExecSources
  (32 subtests), hostfs TestFileAllocateHoles/TestInheritedSeekKeepsOffset.

Round 2 (6cc8b3e):
- openDir: every directory description is the run's empty directory
  (openEmpty); listing, stat, setattr already go through readDirNS, dirHandle
  and the node. The backend's open still gates the open (EACCES etc.).
- Opening a socket or block device is ENXIO (Linux sock_no_open, no block
  driver); `install` now takes regular files only (a non-regular one raced in
  -> ENXIO). The in-place host-special open + dup is gone.
- Windows FIFO: d.f is a `hostless("fifo:")` placeholder, d.hf/d.sn the
  node's handle; `pipeOps.stat` answers a FIFO end from metaFile (node
  identity, fchmod'd mode) else hostKindStat.
- `hostBacked(f)` = f implements core.Mapper (no descriptor involved).
- Test: TestSpecialOpen (internal/sandbox/testdata/specialopen.c, checked
  natively on Linux 6.8 except the block mknod, which needs root natively).

## Gates (round 2, at 6cc8b3e)

- linux/amd64 full `go test ./internal/sandbox/` green (218 s, load ~50;
  /dev/shm/wfv4-exec/linux-full2.log).
- darwin/arm64 + darwin/amd64: TestSpecialOpen, TestMemDev, TestFifo*,
  TestMknod*, TestMemFS*, TestOPath*, TestExecSources, TestHostMap*,
  TestProcExe + hostfs allocate/seek tests: 14/14 pass each.
- windows/arm64: same set + TestSysV*: 17/17 pass (32 subtests), TestSysVIPC
  20/20. windows/amd64: the same set 16/17 + TestSysVIPC 20/20; the one
  failure is TestFifoReuse hitting its 120 s context (homelab .11 at load
  17-25). It never opens a FIFO (300 mkfifo/unlink/create rounds), and the
  round-1 binary (4ebf50a) on the same VM took 105 s once and timed out
  once, so it is the VM's speed, not this change. Rerun it on a quiet host.
- go vet six GOOS/GOARCH on ./... ./cmd/laboon/...: clean.

## Not done: next steps

1. HostFd still exists. Remaining users (grep `hostDupOf(`):
   - fifo_unix.go openFifoHost: the unix FIFO data plane is a dup of the host
     FIFO. Fix belongs with the kinds track's step 2 (per-run host poller,
     decision 2a): either hostfs serves the FIFO stream and arms its own fd,
     or a FIFO becomes a supervisor pipe object keyed by node id as on
     Windows (Linux's pipe_inode_info is the inode's; pipefifo_fops are not
     the filesystem's). Note wf/vfs4-handles 510b637 rewrote openFifo.
   - opath_linux.go pinPathFD: the Linux O_PATH pin. The handles track's
     step 2 replaces pathFD/pinned/pinUp with a held pathNode + opathOps and
     reopen through pathNode.Open; HostFd's last user goes with it.
   - lx_fsopen.go anonDesc: already gone on wf/vfs4-kinds (9dd4da0, memfd/
     O_TMPFILE are vf+vn+hf regOps); it disappears at the merge.
   Once those land: delete hostDupOf/hostStreamer (hostfile.go), HostFd on
   hostfs.hostFile (hostdirfs.go ~956) and roHostFile/roMapHostFile in
   readonly/node.go (wrapFile keeps roMapFile/roFile). Also rename
   mmap_linux.go `mmapHostFd` and msg_unix.go `adoptHostFd` (supervisor-owned
   fds, not HostFd, but the done grep matches them; adoptHostFd is touched by
   wf/vfs4-kinds 9dd4da0, so rename after that merge).
2. darwin: a program with no host file is still copied to a run temp file
   (run_darwin.go copyProg -> privateCopy(dir, -1, ...)). Design found this
   round, no stub change made yet:
   - The stub's loader already takes an `ElfSrc` union (stub.zig ~1994):
     `.file` (pread + MAP_PRIVATE congruent segments) or `.mem` (bytes; every
     segment read in, as the vDSO is loaded). A non-host image can be `.mem`.
   - Hand the stub the bytes through a supervisor-owned pipe (no shm, no
     file): the image string slot carries `pipe:<fd>:<size>`; the stub mmaps
     anon `size` bytes, reads the pipe to EOF into it, loads with `.mem`,
     munmaps. The supervisor writes the File's bytes (ReadAt) into the pipe
     from a goroutine and closes it.
     - Initial spawn (run_darwin.go stubArgv ~410) and respawn
       (execRespawn): the read end goes in cmd.ExtraFiles at a fixed number.
     - In-place exec (exec_darwin.go packStrings -> stub lcExec): send the
       read end over the fdlink (fdlink.zig OP_INSTALL + REP_FDSYNC, as an
       mmap'd file is sent) and reference it by id, `fdid:<id>:<size>`.
     - hvf_stub.zig loadGuestAt (~116) reads by path: give it the same
       pipe/.mem path (it copies PT_LOADs into guest RAM already).
     - The x86-64 (Rosetta) stub is stub.zig built for x86_64: same code.
   - Go side reads through the File, not a path: resolveInterp,
     needsHvf, guestIsX64, computeSites (use computeSitesFile with the
     File + its Stat), execHead (mode/exec bit from the File's Stat).
   - The host-backed path (APFS clone inside WithMapping) is the loader-image
     exception and may stay.
   - Test: TestExecSources' memfs-root and memfd cases already cover
     non-host programs; add an assertion that no `lc-exec-*` file appears in
     the run temp dir for a memfs-root exec (darwin only; the run's tmp dir
     is Config-visible to the test through the TMPDIR it sets).
3. Optional: Linux non-host program segments are copied eagerly (writeMem);
   the lazy pager could serve them. Measure first.
4. linux/arm64 (TCG VM, scratchpad/a64ssh.sh): TestExecSources, TestHostMap,
   TestSpecialOpen, hostfs tests not run yet.

## Logs / files

- Local: /dev/shm/wfv4-exec/{linux-full2.log, wa64-r3.log, out/} (RAM),
  gocache /dev/shm/wfv4-exec/gocache (delete when done), TMPDIR
  /tmp/wfv4-exec-tmp (a short path: a long one breaks sun_path tests, one
  under /dev breaks host-path programs).
- Scripts: scratchpad/wfv4/{build.sh (worktree path now -8), mac.sh RUNREGEX,
  w.sh x64|a64, r2.ps1 -G gx64|ga64 -Run REGEX (also TestSysVIPC x20),
  peek.ps1}. Guests: scratchpad/wfv4/{ga64,gx64} (+ specialopen); arm64
  guests build with /tmp/zig-linux-x86_64-0.13.0/zig cc -target
  aarch64-linux-musl -fPIE -static-pie.
- Remote (remove when the track is done): mac:~/wfv4-exec (~420 MB),
  C:\Users\samy\wfv4-exec on both Windows VMs.

## Decisions

- An exec source is a `progOpen`; a descriptor's File is borrowed with a
  dfile reference, never re-opened by path.
- A directory description holds no host descriptor of its directory; the
  placeholder only keeps `d.f != nil` checks working until the kinds track
  deletes the legacy d.f paths.
- Sockets and block devices are never opened in place on the host: Linux
  gives ENXIO for both, and devices are served by the supervisor.
- Windows Allocate never sets FileAllocationInfo on a sparse file.
