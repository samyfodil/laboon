# Final integration, round 1 (wf/vfs-complete)

## Done

- Merged with --no-ff onto 164ff8e, in order:
  - wf/vfs4-exec 9a87f6d: clean.
  - wf/vfs4-handles f2f26b4: conflicts in lx_fsopen.go and lx_fsx.go. Kept
    exec's regular-only `describe` (specials are ENXIO in openRest) and added
    handles' `fsys` parameter and `nfs`. linkUnnamed takes handles' `dloc`
    with exec's `od.vf` check. The Windows fifoDesc also sets `nfs`.
  - wf/vfs4-kinds 23feab1: kinds deleted epoll_{darwin,linux}.go and
    fdpoll_unix.go. HEAD's O_PATH checks moved into the common epoll.go and
    fdpoll.go. Because O_PATH now has `opathOps`, kinds' `ops == nil` O_PATH
    tests became `d.fx.opath` wherever Linux checks before the file
    operation:
    - EBADF: epoll_ctl, ioctl, flock, fcntl locks and F_SETFL, lseek,
      ftruncate, readahead, mmap.
    - POLLNVAL: poll.
    - select of an O_PATH fd reports readable and writable, as Linux 6.8
      does (checked natively).

    opathOps gained xattrs, mapObject and reopen (reopenPath). The rest of
    the resolution:
    - descExec keeps exec's descProg, but without the `d.f` case.
    - fallocate keeps the punch-hole EOPNOTSUPP check, then dispatches
      through ops.
    - reopen tries reopenPath first, then ops.reopen.
    - mmap_linux uses ops.mapObject with mmapObject.
    - HEAD's FIFO pipeOps.stat now uses the node's handle, else a per-OS
      `pipeStat` (the Windows pipefs inode).
    - pipeOps.setattr changes a FIFO node through its handle.
    - The unused openSpecial, reopenReadable and oPathHost are gone.
  - wf/vfs4-pager 6a0f31f: `mapf` and `pinUp` are gone (pager and handles
    each removed one). The darwin `d.f` and `mapf` cases in
    stubFdOf/libFile are dropped. The macOS stubs were rebuilt from the
    merged zig (stub/macos/build.sh, build-hvf.sh).
- Fixes found by the corpus, each in its own commit with a test that failed
  first:
  - 683ea74, darwin: mmap of any host file gave ENODEV. Since kinds, a
    regular file has kernel I/O, and the darwin guard refused any
    description with `kio()`. Covered by TestHostMap, TestMemtest,
    TestRunDynamic, TestAlpine, TestNode and others on darwin.
  - 1921593: pread, pwrite and lseek of a host stream with an offset.
    Discarded stdio is the host null device, which Linux lets you pwrite.
    TestStdioDiscardGuestView failed on linux; testdata/stdiocheck.c now
    also checks pread.
  - dae679e, overlayfs: a rename through the overlay now looks up a held
    node's path-bound top node again. On Windows, fstat of an O_PATH fd of
    a copied-up FIFO gave ENOENT after a rename (TestMknodRdevImage on
    windows/arm64; the bug came from wf/vfs4-handles). New test:
    TestOverlayHeldFollowsRenamePathBound, which fails without the fix.
- Guests were restaged at 9ed8423:
  - scratchpad/g4x64: all parts.
  - scratchpad/g4a64: musl and go built here; glibc built on the arm64 VM.

## Gates

The commits after 9ed8423 are the three fixes, the dead-code removal and this file. Logs are in scratchpad/f1.

- linux/amd64: `go test ./... ./cmd/laboon/...` at dae679e passes,
  including internal/sandbox (linux-all3.log). The 9ed8423 run passed too
  (linux-all2.log).
- linux/arm64 (VM, TCG):
  - The full corpus at 9ed8423 passes every package, including
    internal/sandbox (8662 s), except the root package's
    TestStdioDiscardGuestView, which 1921593 fixes.
  - At dae679e, the root package, overlayfs and the stdio, mknod, O_PATH,
    FIFO, overlay and mount sandbox tests all pass.
  - Logs: VM ~/wfv4-final1/la64-all.log and la64-head.log.
- darwin/arm64: every package passes at 9ed8423, and internal/sandbox, root
  and overlayfs pass at dae679e.
- darwin/amd64 (Rosetta):
  - At 9ed8423, 14 sandbox tests failed on the darwin mmap ENODEV, which
    683ea74 fixes.
  - At dae679e, internal/sandbox, root, overlayfs and rewrite pass. All
    other packages passed at 9ed8423.
- windows/arm64:
  - At dae679e, internal/sandbox has 304 passes and 2 failures (open
    failure 1).
  - Root, overlayfs and internal/rewrite pass at dae679e (rewrite needs go
    on PATH). All other packages passed at 9ed8423.
- windows/amd64:
  - At 9ed8423, every package passes. internal/sandbox has 308 passes and 3
    failures: open failure 1 and TestMknodRdevImage, which dae679e fixes.
  - At dae679e, the targeted sandbox set, root and overlayfs pass, except
    open failure 1.
  - TestHandleCountStable took 3237 s there because Defender (MsMpEng)
    scanned the 10000-file bind directory. It is slow, not hung; on arm64
    it took 178 s.
- Container sweeps at dae679e (laboon built from HEAD):
  - linux/amd64: sweep 14/14, work 14/14, load 5/5 (sweep-linux.log).
  - windows/amd64: sweep 14/14, work 14/14, load 5/5 (sweep-wx.log; load
    rerun after copying scripts/load).
  - darwin/arm64: a 9-image subset (python, node, ruby, php, busybox, redis,
    postgres, with python and node work runs), 9/9 (macsweep.sh). The Mac
    had 3 GB free, so the cache stayed in the run dir, and it was removed
    afterwards.

## Open failures

1. TestCwdSwapRace and TestDirFdFollowsOutsideRename fail on windows/amd64
   and windows/arm64, and on no other platform. Both are new tests from
   wf/vfs4-handles that encode Linux behaviour Windows does not have yet.
   Neither is in main 8d8c784. The work is HANDOVER-handles.md step 1:
   - Windows identity creates (OpenFileById, then NtCreateFile with
     RootDirectory).
   - Windows directory descriptions that do not hold a directory handle
     open, which today stops a host rename above them.

   Fixing both is the next step on this branch.

## Design audit (greps from the old HANDOVER-audit.md, non-test internal/sandbox)

- `\bd\.f\b`: 89. `hostFd(`: 80. `HostFd`: 0. Host device opens: 0.
- Every hit is in one of these places:
  - a kind's own implementation: hoststream*.go, kindpoll_*.go, pipe_*.go,
    lx_pipe.go, net_unix.go, vlo_unix.go, sock*.go, seqpacket_unix.go,
    msg_unix.go, vmcast_unix.go, kernelio_unix.go, device_unix.go,
    console_unix.go
  - sockets under WithNet: lx_vnet.go
  - the Mapper callback: mmap_linux.go, mem_darwin.go
  - the stub channel, hop and fault: host_*.go, fault_*.go, signal_unix.go,
    stdio_unix.go, stdiofd_unix.go, stdinfeed_unix.go
  - SysV and shm backings: lx_sysvipc.go, shmback_windows.go

  This matches the classification in HANDOVER-kinds.md.
- Path and stat calls (`os.Open*`, `os.Stat`, `unix.Fstat`, `hostfs.*Stat*`,
  `windows.CreateFile`): 81, down from 90 on kinds and 100 on pager.
  They fall in these classes:
  - host info: hostinfo_linux.go, smaps, vma, ptracemem, mem_linux
  - run temp dirs: lx_fs.go upper dir, lx_mount.go, lx_procfs.go empty dir
  - loader images and the image cache: lx_elf.go, load_linux.go,
    imgcache_windows.go, imgstore.go, execimg_darwin.go, run_*.go,
    stubproc_windows.go
  - Mapper and bridge objects: mmap_linux.go, mem_*.go
  - stdio: stdio_*.go
  - socket binds: unixpath_*.go
  - the stub-stdio reopen through /proc/self/fd: opath_linux.go reopenMode
  - kinds: kindops.go, hoststream.go, kindpoll_unix.go, msg_unix.go
    SCM_RIGHTS
  - lx_overlay.go and lx_procfs.go: StatOf of a FileInfo the vfs returned,
    with no host access

- Nothing remains outside AGENTS.md's exceptions, except the items the
  track handovers name:
  - cwd, root and O_PATH keep path hints that Locate re-checks
    (HANDOVER-handles-rev.md)
  - procfs and union directory handles (HANDOVER-kinds.md)

## Remaining handovers

- HANDOVER-handles.md and HANDOVER-handles-rev.md: the Windows identity
  creates (open failure 1), path hints, and the darwin check-then-act
  window for special files.
- HANDOVER-kinds.md and HANDOVER-kinds-rev.md: directory listing through
  the opened directory, scm_fds, host-pipe peek on darwin and Windows,
  F_SETPIPE_SZ on Windows, TFD_TIMER_CANCEL_ON_SET, and the TestEpollClose
  flake.
- HANDOVER-pager.md and HANDOVER-pager-rev.md:
  - HVF eagerly preads a MAP_FIXED file mapping.
  - darwin and Windows give ENODEV for a shared executable mmap of a
    non-host file.
  - HVF items: fault cost, SIGBUS granularity, FUTEX_WAKE count, mremap.
  - Windows x64 items.
- Deleted because their work is done or carried here:
  - HANDOVER-final.md (replaced by this file)
  - HANDOVER-audit.md (rerun above)
  - HANDOVER-ops.md (its steps are done: HostFd is gone and fileOps exists)
  - HANDOVER-exec.md and HANDOVER-exec-rev.md (track criteria met; their
    open items follow)
- Carried from exec:
  - memfd mmap ignores seals (it should give EPERM, mprotect EACCES, and
    F_ADD_SEALS EBUSY).
  - A FIFO on memfs or tmpfs on unix fails with EINVAL.
  - Windows codeImage reads d.vf, not the shared backing.
  - TestReadOnlyMountFifo is unix-only.

## Next steps

1. Windows identity creates and directory descriptions without a held
   handle (open failure 1), then rerun TestCwd*, TestDirFd* and
   TestHandleCountStable on both Windows arches.
2. The track items listed above.

## Notes

- This machine's root disk was full (0 to 70 MB free) during the run. Use
  GOCACHE, GOTMPDIR and TMPDIR on /run/user/1000 (tmpfs) for builds and the
  linux suite. Never use /dev/shm: guest paths under /dev resolve to the
  synthetic devfs. The pre-existing ~/.cache/go-build is 53 GB.
- Linux arm64: run go test on the VM (~/wfv4-final1/src, log
  la64-all.log). The sandbox suite takes about 90 minutes under TCG.
- darwin: internal/rewrite needs go on PATH ($HOME/gosdk/go/bin).
- Not removed (deleting them was refused for lack of authorization): the older dirs mac:~/wfv-final, and ~/wfv-final and ~/wfv-integ on the arm64 VM.
  windows/arm64 has none; this round installed one under
  wfv4-final1\gosdk, which was removed afterwards.
- Scripts are in scratchpad/f1:
  - buildtests.sh: test binaries for every package.
  - macall.sh: per-package runner on the Mac.
  - wall.ps1: per-package runner on Windows.
  - macsweep.sh: the Mac sweep subset, with the image cache in the run dir.
  - vet.sh: six-target vet.
