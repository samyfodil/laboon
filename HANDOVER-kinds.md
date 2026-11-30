# wf/vfs4-kinds handover (after round 2)

Track: finish fileOps and decision 2a for every fd kind except O_PATH (handles
track). Branch wf/vfs4-kinds, base wf/vfs-complete 164ff8e. Read the brief's
done criteria; this file says where the work stands.

## Done (round 1: d94bec1..a467b5e; round 2: a2655a6..)

- Round 1: memOps (/proc, /sys, cgroup files), dirOps for /proc dirs, ptyOps
  (wait queues, no readiness pipes), hostStreamOps (stdio, received fds),
  specialOps, bpfOps, regOps for memfd/O_TMPFILE. Test TestKinds
  (testdata/kinds.c).
- a2655a6: the legacy ops==nil path is gone. `opsFor` (fileops.go) covers
  every kind; a description of no kind panics at install (`ftable.add` /
  `installAt`, lx_fs.go), O_PATH alone keeps nil ops. A reopen of an
  O_PATH-pinned object (lx_procfs.go reopen -> `reopenedFile`, hostfile.go)
  is regOps (hostfs.Inherited) or hostStreamOps. Handlers call only ops and
  answer EBADF for nil ops: read/readv/write/writev/pread/pwrite/preadv/
  pwritev (lx_fs.go, lx_fsio.go), lseek, getdents64, fstat (fdStatOf keeps
  only the O_PATH statGuest), ftruncate, fallocate, fsync, ioctl (lx_fdref.go,
  incl. FIOCLEX on O_PATH = EBADF as Linux), F_SETFL, flock/fcntl locks
  (lx_fslock.go: key = fsFile, sn, else ops.stat inode). Deleted: file(),
  ioFile, plainHost, plainRead, fillsReads, readFull, the handler tails.
  Still nil-tolerant for O_PATH only: unref (releaseAll), inPlaceSetAttr
  (handleSetAttr), fdStatfs (statfsOf).
- 8cf1b54: `nodeAttrs` (kindops.go) replaces the perm atomics: fchmod,
  fchown, futimens of a nameless fd (`nameless`, lx_fsx.go: name not "/...")
  go to ops.setattr; streamOps keeps them on the pipe (both ends) or the
  description; fstat reports them. anonOps.setattr EPERM; futimens(NULL) of
  an anon fd EACCES. hostfs.Modeless deleted. readahead served (lx_fsio.go).
  fadvise ESPIPE only for pipes. /dev/random pollQueue IN|RDNORM (epoll
  accepts it); RNDADDTOENTCNT/ADDENTROPY/ZAPENTCNT/CLEARPOOL/RESEEDCRNG EPERM.
  pnodeFS/devFS `born` time for synthetic node times. /proc/self/fd/N reopen
  of an anon kind EACCES (anonOps.anonInode). sigFile.pidfd and the
  lx_procsig.go setArmed loop deleted.
- 9e4dc77: fdinfo (lx_procgen.go) through ops: pos via ops.seek, ino via
  ops.stat, flags from fx.oflags (no forced O_LARGEFILE), per-kind lines via
  the `fdinfoer` interface (eventops.go): eventfd count/id/semaphore (unix
  and windows evOps), signalfd sigmask, timerfd clockid/ticks/settime flags/
  it_value/it_interval (timerfd.flags), pidfd Pid/NSpid (-1 when ended).
  inotify fds are O_RDONLY (flags 00). kinds.c `nameless()` + `fdinfos()`;
  both pass natively under `unshare -Ur` (Linux 6.8) and in laboon.

## Gates (round 2)

- linux/amd64 full `go test ./internal/sandbox/` green at a2655a6 and 8cf1b54
  and at the fdinfo commit (logs scratchpad/kinds2/full{1,2,3}.log).
- darwin/arm64 targeted set (41 tests, regex in the gate command of
  scratchpad/kinds/run.ps1 plus Inotify) all PASS at the fdinfo tree.
- windows/amd64 and windows/arm64: the same targeted set, 38 PASS each at
  9e4dc77 (C:\Users\samy\wfv4-kinds\run1.log). An earlier x64 run at
  8cf1b54 had TestFifoReuse time out (120 s, stub status 0x82) while homelab
  .11 was at load 28; it passed on the rerun. Watch it.
- go vet six GOOS/GOARCH clean (scratchpad/kinds2/vet.sh).
- Guests: kinds rebuilt in scratchpad/kinds2/{ga64,gx64}; restage into
  g3a64/g3x64 (or copy over g/kinds) before a mac/windows run.
- HANDOVER-kind-dev.md deleted (all its items done). Mac ~/wfv4-kinds
  removed at the end. Windows C:\Users\samy\wfv4-kinds left
  on BOTH VMs (test exe + guests) for the next round.

## Done-criteria status

- ops==nil: only O_PATH (opsFor panics otherwise). Handles track owns O_PATH.
- d.f / hostFd( outside kind implementations: NOT met. Non-test counts: 129
  `d.f`, 81 `hostFd(` (were 152/84). Biggest: net_unix.go 14, vlo_unix.go 13,
  lx_fsio.go 11 (readAt/writeAt/readNonblock helpers, splice/sendfile/tee),
  lx_fs.go 8 (readHost/writeHost used by pipe/socket/stream ops, F_SETPIPE_SZ),
  regfile.go 7 (tell/seek/read of a host-f regular: dead once every regular is
  vf), lx_vnet.go 7, hostfile.go 7, lx_procfs.go 6 (reopen dupMode of a host
  stream), kindpoll_unix.go 6.
- epoll/poll/select per-kind switches: NOT met (pollReqOf in fdpoll_unix.go,
  register/kqFds/vloFd in epoll_linux/darwin, Windows pollOf switch).

## Next steps (in order)

1. Decision 2a for host-backed kinds (pipes, sockets, hostStreamOps, epoll on
   epoll): streamOps.poll and epOps.poll still return pollHost. Agreed shape:
   a per-run host poller (linux epoll / darwin kqueue, edge-triggered, one
   registration per host fd at creation, keyed by a generation id) whose
   events wake the kind's waitQueue; ops.poll queues w first, then asks the
   host (poll 0) for the mask, returns pollQueue. Then fdpoll/epoll need only
   pollQueue: delete hostReadiness/hostReq/kqFds/vloFd/ringPollState and the
   host-epoll part of epoll_linux/darwin. Release drops the generation so a
   reused host fd cannot wake a stale queue. EPOLLEXCLUSIVE then single-wakes
   for every kind (waitQueue.wakeAll).
2. darwin ring pipes (pipe_darwin.go: fillPipe/drainPipe) and Windows
   bufferPipe/pipeEnd/sockets/eventfd/pty on waitQueues; Windows pollOf and
   its epoll then call only ops.poll; Windows signalfd readiness per thread.
3. Nested epoll precise after an LT report (HANDOVER-kind-event item 1).
4. send/recv/shutdown/sockopt/splice/tee/sendfile on ops; F_SETPIPE_SZ
   (lx_fs.go ~1810, setHostPipeSize) on pipeOps.
5. darwin seqpacket SIOCINQ per-seqPair counter (HANDOVER-kind-io item 6).
6. Directory listing through the directory handle; union dirs below the top
   and procfs dir reopens get handles (HANDOVER-fileops items 2-4); dirs
   still hold d.f.
7. fdinfo: epoll "tfd: events: data: pos: ino: sdev:" lines and inotify
   "inotify wd: ino: sdev: mask: ignored_mask:" lines are not produced yet.
   TFD_TIMER_CANCEL_ON_SET has no source (clock_settime refused).

## Known gaps (not fixed)

- O_TMPFILE fstat st_nlink 1 (Linux 0); linkat of an O_TMPFILE copies data.
- Reopen of a pty or a synthetic /proc file via /proc/self/fd returns the same
  description (lx_procfs.go reopen `d.f == nil` branch); Linux opens anew.
- No mmap seal checks. Stdio null is the host /dev/null (hostStreamOps).
- write(2) on an inotify fd: Linux EBADF (O_RDONLY); check inOps.write.

## Decisions

- Host stdio / received host fds are their own kind (hostStreamOps).
- A nameless object's attributes live in the supervisor (nodeAttrs), never
  the host descriptor's mode: matches Linux on every host (darwin and Windows
  keep none for pipes/sockets).
- The guest is root of a user namespace for anon-inode and random-device
  permission rules (checked with `unshare -Ur`).
