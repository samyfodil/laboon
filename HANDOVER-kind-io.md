# wf/vfs-kind-io handover

Item: pipes, FIFOs and sockets onto fileOps (phase B). Base wf/vfs-complete 33fa770.

## Done

- `internal/sandbox/kindops.go`: `streamOps` (shared: pread/pwrite EINVAL for a
  negative offset else ESPIPE, seek ESPIPE, getdents ENOTDIR, truncate EINVAL,
  fallocate ESPIPE, fsync EINVAL, stat `hostKindStat`, statfs, setattr, ioctl),
  `pipeOps` (pipe ends and FIFO ends: pipeVector for a supervisor pipe, else
  readHost/writeHost on the vector at once; release closes the pipeIO end and
  drops the FIFO count, moved out of releaseAll), `sockOps` (sockRead/sockWrite).
  `opsFor` gives them to every description with `pipe`, `fifo` or `sk`.
- Handlers: the pipe/socket branches of read, readv, write, writev are deleted;
  plainHost/plainRead and lseek no longer test for these kinds; fdStatOf's tail
  shares `hostKindStat`.
- Readiness (unix): `kindpoll_unix.go` `hostReadiness.hostReq` — the pipe and
  socket ops name their own host descriptors (ring fds, host pipe with its
  write-only flag, socket plus its vlo side) for poll/select (`pollReqOf`).
- Linux-behaviour fixes found by the new probe: darwin SIOCINQ/FIONREAD of a
  datagram/UDP socket reported every queued datagram plus address
  (now SO_NREAD = next datagram, `sockinq_darwin.go`); Windows epoll_ctl ADD of
  a FIFO failed EPERM (regular-file check now only for kinds without ops).
- Test: testdata/kindio.c + TestKindIO (pipe, FIFO, unix stream/dgram/seqpacket,
  loopback UDP, SCM_RIGHTS-passed pipe in one epoll set filled by a forked
  child; poll, select, FIONREAD, readv, lseek, pread, fsync, fstat, fstatfs,
  EBADF write on a read end, hangup + EOF).

## Gates

- Linux amd64: full `go test ./internal/sandbox/` green (75 s) after commit 1;
  green again after commit 2 (80.6 s, scratchpad/kio/linux-full2.log).
- mac darwin/arm64: pipe/fifo/socket/epoll/poll/select/net/loop/vnet/FileOps
  set + TestKindIO green after the SIOCINQ fix. Full package (before that fix):
  only staging gaps failed (hostmap, mmaplazy guests not in g2a64; node
  testdata absent). ~/wfv-kind-io removed.
- Windows x64: same targeted set + TestKindIO green. C:\Users\samy\wfv-kind-io removed.
- go vet six GOOS/GOARCH on ./internal/sandbox ./cmd/laboon/... clean (only
  the existing mem_windows.go unsafe.Pointer warning).
- New guest kindio (and fileops) must be restaged into g3a64/g3x64:
  zig cc -target aarch64-linux-musl -fPIE -static-pie / gcc -static-pie.

## Not done (next steps)

1. Decision 2a proper: pipe/sock `poll` still returns `pollHost`; epoll
   (epoll_linux.go/epoll_darwin.go `register`, `kqFds`, `vloFd`) and the
   windows poll loop (`pollOf`, which still switches on d.pipe/d.sk) do not
   ask the ops. Next: give `hostReadiness` an arm/disarm on the shared
   platform poller keyed by the registration id (ep.seq is already the
   generation), make epoll call it, then move the windows pollOf pipe/sock
   cases into a windows `pollState` method on pipeOps/sockOps.
2. Supervisor pipes (darwin ring, windows bufferPipe) should signal through a
   waitQueue (pollQueue) instead of ring fds / stamps; needs fileops step 5
   (hostPoll waking on waiter.wake).
3. send*/recv*/shutdown/getsockopt/setsockopt/splice/tee/sendfile still go
   straight to d.sk / d.pipe (socket-only syscalls, which Linux also reaches
   via sock_from_file); splice/sendfile select by isPipe/plainHost. Route them
   through a sockOps/pipeOps method set if the design wants it.
4. fchmod of a pipe/socket keeps its own branch before inPlaceSetAttr;
   streamOps.setattr is handleSetAttr, which has no handle or node for a pipe
   or socket (unverified what fchown/futimens answer there; Linux changes the
   pipefs/sockfs inode). Move into streamOps.setattr with the perm store.
5. F_SETPIPE_SZ/F_GETPIPE_SZ stay in fcntl on d.pipe.
6. darwin SIOCINQ of an emulated SOCK_SEQPACKET (seqPair, host SOCK_DGRAM)
   is wrong with more than one record queued: Linux (unix_inq_len) sums every
   queued record, the host answers SO_NREAD = the first record ("ab" then
   "cde" gives 2, Linux 5). The host's FIONREAD is data + 16 per record
   (sun_noname), and SO_NUMRCVPKT is a separate call, so no atomic host
   answer exists; the exact fix is the supervisor keeping the pair's queued
   bytes itself (seqPair counter on send/recv/end datagram). kindio.c's
   two-record FIONREAD check covers stream, dgram and UDP only until then;
   add SEQ to its `queued` list with the fix.
