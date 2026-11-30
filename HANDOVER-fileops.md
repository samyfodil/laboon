# wf/vfs-fileops handover

Item: fileOps backbone (stage 2 step 3 of HANDOVER-ops.md). Base wf/vfs-complete d7b7a20.

## Done

- `internal/sandbox/fileops.go`: `fileOps` (read/write at the description's
  offset, pread/pwrite, iovec-based so readv/writev/preadv/pwritev use the same
  methods, seek, getdents, ioctl, poll(waiter), stat, setattr, statfs,
  truncate, fallocate, fsync, setFlags (F_SETFL hook), release), `waiter` and
  `waitQueue`, `pollKind` (pollFixed / pollQueue / pollHost).
- `dfile.ops` fixed at first install (`ftable.add`/`installAt` -> `opsFor`):
  `regOps` for every description with `vf` (every backend's regular file,
  inherited stdio files, O_PATH pins' copies, /proc/<pid>/fd reopens), `dirOps`
  for directories opened by openat (`dirIDok`). `ops == nil` is the legacy
  boundary: each handler dispatches `d.ops` first and its remaining body is the
  legacy per-kind path.
- Handlers dispatching through ops: read, readv, write, writev, pread, pwrite,
  preadv, pwritev, lseek, getdents64, fsync/fdatasync, ftruncate, fallocate,
  fstat (fdStatOf, so statx/newfstatat AT_EMPTY_PATH and /proc fd stat too),
  fstatfs (fdStatfs), fchmod/fchown/futimens (inPlaceSetAttr), ioctl past the
  generic FIONBIO/FIOCLEX/FIOASYNC, fcntl F_SETFL, last unref (release).
- Poll: regOps/dirOps report pollFixed (DEFAULT_POLLMASK); poll/select
  (pollReqOf on unix, pollOf on windows) take them as always ready; epoll_ctl
  refuses them with EPERM on all three epoll implementations (darwin used to
  accept a directory).
- Directory handle: `dfile.dh`, the opened node's own host File, held when
  `core.WritableInPlace(node)` (host bind, top layer of a union, tmpfs on host).
  fstat, fchmod, fchown, futimens, fchmodat(AT_EMPTY_PATH) through it follow
  the directory after rename and after rmdir, as Linux does (was ENOENT).
  The handle is closed by release. A directory of a non-host backend (memfs,
  `d.mem.vn`) uses its node as the handle when the node changes in place
  (`dfile.memDir`), so the same holds there (review fix).
- fsync/fdatasync of a directory succeeds even where the host refuses to
  flush a read-only directory handle (Windows answered EACCES; review fix).
- Tests: testdata/fileops.c + TestFileOps (poll/select masks, epoll EPERM on
  file and dir, FIONREAD on a regular file, EISDIR/EINVAL/ENOTDIR on dir/file
  misuse; host bind and overlay /tmp); testdata/fddirmove.c extended (fstat,
  fchmod, futimens on a removed directory).

Counts (non-test internal/sandbox): `d.f` 144 -> 144; `hostFd()` 9 -> 10 (the
F_SETFL O_APPEND call moved into regOps.setFlags, the legacy branch keeps its
own); `d.ops` 0 -> 52.

## Gates

- Linux amd64: full `go test ./internal/sandbox/` green twice (82 s, 84 s).
- mac darwin/arm64: TestFileOps TestFdDirMoved TestFdAttr TestFsOps
  TestFileOffset TestReadOnlyMount TestOPathReadOnly TestMemfdExec TestTmpfs*
  TestMknod* TestFchmodSocketPipe TestEpoll* TestPoll* TestSelect* TestDir*
  green; ~/wfv-fileops removed.
- Windows x64: same set minus TestMknod/TestFchmodSocketPipe green;
  C:\Users\samy\wfv-fileops left (test binary + guests), remove when done.
- go vet six GOOS/GOARCH on ./internal/sandbox ./cmd/laboon/... . clean
  (only the pre-existing mem_windows.go unsafe.Pointer warnings).
- New guests built in scratchpad/fo-g/{a64,x64} (fileops, fddirmove, fdattr):
  restage them into g3a64/g3x64. fileops.c and fddirmove.c changed again in
  review (scratchpad/rg/{a64,x64} hold the review builds); rebuild from source.
- Review: linux full package green (76 s); TestFileOps TestFdDirMoved green on
  darwin/arm64 and windows/amd64.

## Not done (next steps, phase A follow-up)

0. Brief items still missing: fileOps has no xattr and no mmap-source method
   (f*xattr and mmap still take the legacy route for regular files), and the
   legacy boundary is `ops == nil` plus each handler's tail, not a legacyOps
   type.

1. memfd and O_TMPFILE (`anonDesc`, lx_fsopen.go) still have no ops: they
   are `f` (dup) + `hf`. Move them to `vf`+`vn`+`hf` like `copyUpPinned`'s copy,
   add `d.sealCheckWrite(off, n)` in regWrite with the resolved offset (the
   legacy one passes -1 for a sequential write, so F_SEAL_GROW checks the
   wrong end), make linkat's O_TMPFILE copy (lx_fsx.go ~657) read `od.vf`,
   then delete the memfd branches in writeFile/plainHost/sealCheckWrite.
2. Directory listing still resolves the name (readDirNS + dirID check); list
   through the held node/handle once core has a ReadDir on an open File.
3. A union directory below the writable top keeps the dirAt name route (no
   `dh`): the overlay's Open returns the lower layer's File, whose SetAttr
   would change the lower layer. Needs overlayfs to return a File for a
   directory that copies up on SetAttr and reports the union's Stat.
4. procfs reopen of a directory (lx_procfs.go ~700) gets dirOps but no `dh`
   (no Dup on core.File for directories).
5. The waiter is defined but no kind queues on it yet: the first pollQueue
   kind must make hostPoll (fdpoll_linux.go/fdpoll_darwin.go) and the windows
   poll loop wake on `waiter.wake` (the thread's wake fd, `sigThread.wakeWrite`)
   and re-ask ops.poll on wake, and epoll must keep a waiter per registration.

## Phase B, per kind (each moves its handler branches into an ops type, sets it in opsFor, and deletes the legacy branch)

- pipe / FIFO (`pipe`, `fifo`): read/write via pipe.io, seek ESPIPE, poll pollQueue from the pipe's buffer, statfs pipefs, F_SETPIPE_SZ, release closes the end and drops the fifo count
- socket (`sk`): read/write via sockRead/sockWrite, ioctl sockIoctl, poll pollQueue or the host socket armed inside its implementation, statfs sockfs, fchmod on its inode
- eventfd (`ev`): read/write, poll pollQueue (drop the readiness pipe), anon stat
- timerfd (`tfd`): read, poll pollQueue (drop the readiness pipe), write EINVAL
- signalfd (`sf`): read, poll pollQueue
- pidfd (`pid`): read EINVAL, poll on process exit
- inotify (`fx.in`): read, poll pollQueue, FIONREAD
- epoll (`ep`): poll pollQueue on its ready list, epoll of epoll
- devices (`sn`, `full`, `null`, host char devices, /dev/zero etc.): read/write (fillsReads), ENOSPC for full, stat via metaFile/sn, ioctl
- procfs/sysfs synthetic files (`mem`) and procfs directories (isDir without dirIDok): memRead/memPread/memLseek/memWrite into ops
- tty / pty (`pty`, `tty`): termRead/termWrite, ttyIoctl/ptyIoctl, poll
- stub stdio and the stdin feed (`stub`, `feed`): stdioRead, the stub fast path
- O_PATH (`fx.opath`, `pathFD`, `pinned`): an ops type whose I/O is EBADF and whose stat is the pinned object's
- bpf prog, SysV shm fds, SCM_RIGHTS-received host fds (msg_unix.go ~646): host-backed kinds
