# wf/vfs4-kinds handover (after round 3)

Track: finish fileOps and decision 2a for every fd kind except O_PATH (handles
track). Branch wf/vfs4-kinds, base wf/vfs-complete 164ff8e. Read the brief's
done criteria; this file says where the work stands.

## Done

- Round 1 (d94bec1..a467b5e): memOps, dirOps for /proc dirs, ptyOps (wait
  queues), hostStreamOps, specialOps, bpfOps, regOps for memfd/O_TMPFILE.
  TestKinds (internal/sandbox/testdata/kinds.c).
- Round 2 (a2655a6..9e4dc77): no legacy ops==nil path. `opsFor` (fileops.go)
  covers every kind and panics otherwise; it runs at both install points
  (`ftable.add`, `installAt`, lx_fs.go); O_PATH alone keeps nil ops and every
  handler answers EBADF for it. nodeAttrs for nameless fds, readahead,
  fadvise, /dev/random poll + EPERM ioctls, synthetic /dev,/proc,/sys times,
  anon reopen EACCES, fdinfo per kind (eventfd, signalfd, timerfd, pidfd).
- Round 3:
  - f5da0e4 decision 2a on linux and darwin. `hostwatch_unix.go`: a host-backed
    kind (pipeOps on a host pipe, sockOps, hostStreamOps) registers its own
    host fds, edge-triggered, with one process-wide host poller
    (`hostpoller_linux.go` epoll / `hostpoller_darwin.go` kqueue, EV_CLEAR,
    EVFILT_SOCK for stream sockets) on first poll; events wake the kind's
    waitQueue (`dfile.hw`). Linux: generation number in the event data, a
    stale event wakes nothing. Darwin: kevents name the fd, the poller keeps
    fd -> (gen, queue); a stale event can only wake spuriously. Unwatch in
    `releaseAll` (lx_fdref.go) before the fd closes; vlo socket swaps
    (`swapFile` -> `rewatch` -> `rewatchHost`). Events are taken only in
    `drain` under `dmu` together with their wake-ups; the poller goroutine
    waits for readability and drains, and every epoll scan with host items
    (`ep.nhost`) drains first, so a wait right after the supervisor's own
    write sees it (m3io pipe-state). The kind's level comes from `hostLevel`
    (linux: poll(2) = Linux bits; darwin: throwaway kqueue, pipe/EOF rules)
    and `sockLevel` (fdpoll_linux.go: vlo side, vnet CLOSE_WAIT;
    fdpoll_darwin.go: sockPollState hangup rules).
  - epoll is the supervisor's own eventpoll on linux and darwin
    (`epoll_unix.go`; epoll_linux.go, epoll_darwin.go, epollq_unix.go gone):
    items queue a waiter on their file, a wake-up puts the item on the ready
    list (`rdl`), scans re-poll (LT back on the list, ET waits for a wake-up,
    ONESHOT disabled until MOD), items that do not fit maxevents stay on the
    list, EFAULT puts them back. `wq` = epoll_wait threads (exclusive
    waiters), `pq` = polls of the epoll fd. EPOLLEXCLUSIVE is
    ep_poll_callback's rule (takes the wake-up only when a thread waits and
    the key is its single direction) for every kind. Nested epoll precise
    after an LT report (`ep.poll` drops non-ready items unless woken since,
    `seq`). ELOOP for loops and chains past EP_MAX_NESTS (depthUp + 1 +
    depthDown > 4), EINVAL for adding itself, EBADF for O_PATH, EINVAL for
    unknown epoll_create1 flags. The epoll has no host fd any more.
  - poll/select (`fdpoll_unix.go`): `pollWait` asks only `ops.poll` with one
    waiter on every file; the thread blocks on its wake pipe. select's sets
    are Linux's POLLIN_SET/POLLOUT_SET/POLLEX_SET (exceptfds now served).
    `waitIn` replaces the stdio and vlo recv host waits. Deleted: hostPoll
    (both), pollReq/pollRes, pollReqOf, hostReadiness/hostReq, kqFds,
    ringFds, ringPollState, pollRevents, pollHangup, peekEOF.
  - 343de55 darwin ring pipe: wait queues `rq`/`wq` (Linux rd_wait/wr_wait);
    a write wakes readers with IN, a read wakes writers with OUT; the mirror
    pipe writes (in/full/edges) are gone (the host pipes stay only as the
    ends' d.f identity).
  - c6c23ed `pipeKind` interface (lx_fsio.go): isPipe/F_SETPIPE_SZ/vmsplice/
    splice/tee/fadvise find a pipe through pipeOps or a host-FIFO
    hostStreamOps; `g.sock` (lx_net.go, sockfd_lookup) finds a socket through
    sockOps.
  - f9940fc windows epoll: the same ELOOP nesting check (`epollNestCheck`,
    eventops.go, shared).
  - 73b1ad0 fdinfo of an epoll: "tfd: events: data: pos: ino: sdev:" lines
    (`epollFdinfo`, eventops.go; unix and windows epOps).
  - Tests: eventkinds.c `epolls()` (nested precise, ELOOP/EINVAL chains,
    epoll_create1 flags), kinds.c fdinfo epoll line (native under
    `unshare -Ur`, Linux 6.8), TestEpollExclusiveWake (epoll_unix_test.go,
    darwin+linux). Obsolete host-epoll unit tests removed from
    epollrace_linux_test.go (TestEpollWake kept).

## Gates (round 3)

- linux/amd64 full `go test ./internal/sandbox/` green at f5da0e4 (88 s),
  c6c23ed (107 s, host loaded) and f9940fc (101 s,
  scratchpad/kinds3/full3.log); -race green on Epoll/EventKinds/KindIO/
  Kinds/Poll/Net/Loop/Vnet/Pipe/Fifo/SignalIO.
- darwin/arm64: targeted set (regex in scratchpad/kinds3/run.ps1 plus
  Inotify|TestSignalIO|TestNet|Loop|Vnet|Splice|Tee) 60 PASS at f9940fc. Full
  package at f5da0e4: only TestMmapLazy{Private,Sigbus,Fork} (darwin lazy
  pager not ported, HANDOVER-pager step 1) and TestNode (testdata not staged).
  mac ~/wfv4-kinds removed.
- windows/arm64: targeted set (scratchpad/kinds3/run.ps1) 38 PASS at f9940fc
  (C:\Users\samy\wfv4-kinds\run3.log). windows/amd64: the same 38 PASS at
  f9940fc (sandbox3.test.exe, run4.log; homelab .11 at load 15-18). An
  overlapping x64 run of the f5da0e4 exe (run3.log) failed TestKinds and
  TestEventKinds (their guests were restaged mid-run with checks that exe
  lacked), TestFifoReuse (120 s timeout, the known load flake) and
  TestWindowsConsole (two suites at once on 4 loaded vCPUs); all four pass
  in run4. A sandbox.test.exe process (pid 330876, high CPU) seen on the x64
  VM was not started by this round and was left alone. Windows
  code changed only by: kindpoll_windows.go (streamOps/epOps poll = pollHost,
  moved), hostwatch_windows.go (no-op), epoll fdinfo and nesting check,
  pipeKind, g.sock via ops. C:\Users\samy\wfv4-kinds left on both VMs.
- go vet six GOOS/GOARCH clean (scratchpad/kinds3/vet.sh).
- Guests rebuilt in scratchpad/kinds3/{ga64,gx64} (kinds, eventkinds);
  restage into g3a64/g3x64 or the remote g dirs before a run.

## Done-criteria status

- ops==nil: only O_PATH (opsFor panics otherwise). MET except O_PATH (handles).
- epoll/poll/select per-kind switches: MET on linux and darwin (fdpoll_unix.go,
  epoll_unix.go call only ops.poll). NOT met on windows: `pollOf`
  (poll_windows.go) still switches on d.pipe/d.sk/d.ev/d.tfd/d.sf/d.px/
  d.fx.in/d.pty/d.ep, and windows epoll uses stamps.
- d.f / hostFd( outside kind implementations: NOT met. Non-test counts 120
  `d.f`, 81 `hostFd(` (were 129/81). Classes: socket kind implementation
  (net_unix 14, vlo_unix 12, lx_vnet 7, sockopt_unix 2, seqpacket_unix 2,
  msg_unix 2, sockio_windows 2, fdpoll_* 2, kindpoll_unix 4); generic I/O
  helpers lx_fsio.go 11 (readAt/writeAt/readSome/writeAll used by splice,
  sendfile, copy_file_range: need a supervisor-buffer read/write on ops);
  regfile.go 7 (host-f regular tell/seek/read); hostfile.go 7, lx_procfs.go 6
  (reopen of a host stream); lx_fs.go 6; mapping (mem_darwin 4, mmap_linux 2,
  mem_windows 2, codereg_darwin 2, shm*, vmcast: core.Mapper exception);
  run_darwin 3, lx_exec 2 (loader/exec images: supervisor's own).

## Next steps (in order)

1. Windows decision 2a: give Windows kinds wait queues and reuse
   epoll_unix.go/fdpoll_unix.go (make them platform-neutral: the only
   platform piece is the thread's block, unix wake pipe vs windows
   `waitOn(kick)`). Wake sites: dsock `n.changed(s)` (net_windows.go; also
   find every `changed(nil)`), bufferPipe (pipe_windows.go), pipeEnd.changed
   (pipeend_windows.go), Windows eventfd `ev.touch` (poll_windows.go),
   ttyDev.touch (tty_windows.go; ptmx.poll returns pollHost now). Then pollOf
   and the windows epoll/stamps go; Windows signalfd readiness per thread
   (sfOps already uses the asking thread on unix).
2. A supervisor-buffer read/write on fileOps (kernel_read/kernel_write) so
   splice/sendfile/copy_file_range/tee stop using readAt/writeAt/readSome/
   writeAll's per-kind d.f branches (lx_fsio.go).
3. darwin seqpacket SIOCINQ per-seqPair counter (HANDOVER-kind-io item 6).
4. Directory listing through the directory handle; union dirs below the top
   and procfs dir reopens get handles (HANDOVER-fileops items 2-4).
5. inotify fdinfo lines (needs file handles); TFD_TIMER_CANCEL_ON_SET has no
   source (clock_settime refused).
6. darwin ring pipes: drop the host pipes behind d.f (synthesize the pipefs
   stat) so a darwin pipe holds no host fd.
7. Perf to measure: darwin hostLevel makes a kqueue per query (3 syscalls);
   a pooled query kqueue would make it 2.

## Known gaps (not fixed)

- O_TMPFILE fstat st_nlink 1 (Linux 0); linkat of an O_TMPFILE copies data.
- Reopen of a pty or a synthetic /proc file via /proc/self/fd returns the same
  description (lx_procfs.go reopen `d.f == nil` branch); Linux opens anew.
- No mmap seal checks. Stdio null is the host /dev/null (hostStreamOps).
- write(2) on an inotify fd: Linux EBADF (O_RDONLY); check inOps.write.
- Host poller key on linux is the host's level at the edge, so a socket
  readable and writable at once gives no EPOLLEXCLUSIVE single wake (a
  listening socket, the common case, does).

## Decisions

- Host stdio / received host fds are their own kind (hostStreamOps).
- A nameless object's attributes live in the supervisor (nodeAttrs).
- The guest is root of a user namespace for anon-inode and random-device
  permission rules (checked with `unshare -Ur`).
- One process-wide host poller (not per run): it holds no guest state, only
  registrations keyed by generation; it lives for the process.
- Host events are taken only together with their wake-ups (drain under dmu),
  so a non-blocking scan after the supervisor's own write is exact without
  any delay.
