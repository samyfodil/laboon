# wf/vfs4-kinds handover (after round 1)

Track: finish fileOps and decision 2a for every fd kind except O_PATH (handles
track). Branch wf/vfs4-kinds, base wf/vfs-complete 164ff8e. Read the brief's
done criteria; this file says where the work stands.

## Done in round 1 (commits d94bec1..a467b5e)

- memops.go `memOps`: synthetic /proc, /sys, cgroup files (d.mem, no vn).
  read/readv/pread/pwrite/lseek/ioctl/fsync/ftruncate/fallocate; the legacy
  memRead/memPread/memWrite/memPwrite/memLseek/memOf/memStat and their handler
  branches are deleted. Linux rules checked natively: seq_file pwrite ESPIPE,
  FIONREAD = 0 - offset, chmod EPERM (path and fd: pnodeNode.SetAttr), owner
  and time changes accepted unkept, ftruncate of a writable one 0, fallocate
  EOPNOTSUPP/EBADF. chown no longer sets Mode unless it clears set-id bits.
- /proc directories (pDir) pin their node (dirID/dinfo/dirNode) and get dirOps.
- tty.go `ptyOps` for every pty side and the run's console; tty_unix.go: a side
  waits on `ttyHub.q[2]` wait queues (pollQueue), the two host readiness pipes
  per side, `sideFile`, `readyOut`, the pty branches in fdpoll_linux/darwin,
  epoll_linux/darwin, kqFds and the `dfile.tty` flag are gone. Windows ptys
  still report pollHost (bus/stamp) through `ptmx.poll`.
- hoststream.go `hostStreamOps` (stdio pipes/streams, fds received over a host
  socket: msg_unix.go adoptHostFd; a received regular file is inheritedFile)
  and `specialOps` (backend specials opened in place: lx_fsopen.go install
  default branch; device_unix.go openDeviceBacking); `specialStat` replaces
  the fdStatOf middle. Stub-stdio reopens (lx_procfs.go reopen) carry
  hostStreamOps; the generic dupMode reopen copies `ops: d.ops`. A stdio fd
  with no file is left closed (stdioFile returns nil).
- lx_bpf.go `bpfOps` (anon inode, no host /dev/null).
- memfd/O_TMPFILE (`anonDesc`) are vf+vn+hf (regOps); seals checked in regWrite
  at the resolved offset; linkUnnamed reads od.vf; the memfd branches of
  writeFile/plainHost are gone.
- held() also counts any non-O_PATH description with ops.
- Tests: testdata/kinds.c + TestKinds (kindio_test.go): synthetic file, /proc
  dir, pty pair (poll, ET epoll, writev, FIONREAD, hangup, ESPIPE/EINVAL/ENODEV),
  memfd seals, O_TMPFILE writev/fchmod/link. testdata/bpfdev.c gained the prog
  fd checks. kinds.c passes natively on Linux 6.8 (x64).

## Gates (round 1, at a467b5e / 9dd4da0)

- linux/amd64 full `go test ./internal/sandbox/` green 3x (152 s, 169 s, 192 s
  at load 15-30; logs scratchpad/kinds/full{1,2,3}.log).
- darwin/arm64, windows/amd64, windows/arm64: targeted set (regex in
  scratchpad/kinds/run.ps1: Kinds KindIO EventKinds FileOps MemDev Mknod PtyFS
  TTY Stdio BpfDev Memfd Epoll Poll Select Proc FdAttr Openpty Pipe Fifo Sock
  Unix Dev Fd Console) all PASS: 41 / 38 / 38 tests.
- go vet six GOOS/GOARCH clean (scratchpad/kinds/vet.sh).
- Guests: new `kinds` and `bpfdev` in scratchpad/kinds/{ga64,gx64} (restage into
  g3a64/g3x64). Mac ~/wfv4-kinds removed. Windows C:\Users\samy\wfv4-kinds is
  left on BOTH VMs (test binary + g3 guests + new ones) for the next round.
- Disk note: this machine's / hit 0 MB free once mid-round (other agents'
  scratch); check `df -h /` before long runs.

## Still nil ops (what keeps the legacy path alive)

grep `&dfile{` without ops and not matched by opsFor:
1. O_PATH (`fx.opath`, opath_linux.go, pathFD reopen in lx_procfs.go reopen):
   handles track. opsFor returns nil for it on purpose.
2. lx_sysvipc.go:322 SysV shm segment: never installed in an fd table
   (bridge object); fine, but give it no dfile at all eventually.
3. Directories still hold `d.f` (openDir / openEmpty) though they run dirOps.
Everything else installed through ftable.add/installAt gets ops (opsFor or set
at construction). Next: make opsFor's fallthrough impossible (every kind
listed; `ftable.add` panics or refuses nil ops except opath), then delete each
handler's legacy tail after `if d.ops != nil` (lx_fs.go readAsking/writeFile/
plainHost/plainRead/lseek/fdStatOf tail, lx_fsio.go pread/pwrite/fallocate/
fsync tails, lx_fsx.go ftruncate tail, lx_fdref.go unref/ioctl tails,
fileops.go "legacy" comments, fcntl F_SETFL else-branch).

## Next steps (in order)

1. Legacy deletion above (O_PATH keeps an early EBADF/own-stat guard at each
   handler until the handles track gives it ops).
2. Decision 2a for host-backed kinds: pipes, sockets, hostStreamOps still
   return pollHost and poll/select/epoll read hostReadiness/kqFds/vloFd.
   Design (agreed shape): a per-run host poller (linux epoll / darwin kqueue,
   edge-triggered, registered once at socket/pipe creation keyed by a
   generation id) that wakes the kind's waitQueue; ops.poll queues w FIRST,
   then asks the host (poll 0) for the mask, returns pollQueue. Then epoll
   (linux+darwin) needs only epollQueue; delete register/watch/kqFds/vloFd/
   hostReq/ringPollState and the host-epoll part. Deregistration on release
   must drop the generation so a reused host fd cannot wake a stale queue.
   EPOLLEXCLUSIVE then works for every kind via waitQueue.wakeAll.
3. darwin ring pipes (pipe_darwin.go) and Windows bufferPipe/pipeEnd/sockets/
   eventfd/pty: signal a waitQueue instead of ring fds and stamps; Windows
   pollOf (poll_windows.go) and its epoll switch then call only ops.poll with
   waiters; Windows signalfd readiness per asking thread (sigRun.pendingFor).
4. Nested epoll precise after LT report (HANDOVER-kind-event item 1).
5. send/recv/shutdown/sockopt/splice/tee/sendfile on ops; F_SETPIPE_SZ on
   pipeOps; fchmod/fchown/futimens of pipes and sockets as Linux (native probe
   scratchpad/kinds/np.c: pipe/socket fchmod+futimens succeed and fstat shows
   them; anon inode fchmod/fchown/futimens EPERM for non-root; reopen of an
   anon fd via /proc/self/fd EACCES; readahead of anon/pipe EINVAL).
6. darwin seqpacket SIOCINQ per-seqPair counter (HANDOVER-kind-io item 6).
7. Directory listing through the directory handle; union dirs below the top
   and procfs dir reopens get handles (HANDOVER-fileops items 2-4).
8. Dead code: sigFile.pidfd and the lx_procsig.go setArmed loop.
9. kind-event gaps: fdinfo per-kind lines + ino (native shows eventfd-count,
   eventfd-id, eventfd-semaphore, ino), TFD_TIMER_CANCEL_ON_SET source.
10. kind-dev gaps: synthetic /dev timestamps, privileged random ioctls EPERM,
    /dev/random pollable (always-ready pollQueue).

## Known gaps found this round (not fixed)

- O_TMPFILE fstat reports st_nlink 1 (Linux 0); pre-existing (checked on the
  base build). linkat of an O_TMPFILE copies its data (Linux links the inode,
  later writes show through the name).
- Reopen of a pty via /proc/self/fd returns the same description (Linux opens
  a new one; a ptmx reopen makes a new pair).
- No mmap seal checks (F_SEAL_WRITE vs shared writable mappings).
- memOps.setattr / pnodeNode.SetAttr refuse every mode change (procfs rule);
  sysfs/cgroup let root chmod (kernfs). The stdio null device is the host
  /dev/null through hostStreamOps (fstat shows the host's rdev; darwin 3:2);
  it should be devOps null with the guest node.

## Decisions

- Host descriptors that are the guest's stdio or arrived over a host socket are
  their own kind (hostStreamOps), the AGENTS.md stdio / WithNet exception.
- A kind whose ops own the attribute rule still reaches it through the
  handler's existing fdInPlace/name route; fchmod's raw d.f.Chmod branch for
  pipes/sockets is untouched (item 5).
