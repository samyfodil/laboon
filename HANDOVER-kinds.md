# wf/vfs4-kinds handover (after round 4)

Track: finish fileOps and decision 2a for every fd kind except O_PATH (handles
track). Branch wf/vfs4-kinds, base wf/vfs-complete 164ff8e. Read the brief's
done criteria; this file says where the work stands.

## Done

- Round 1 (d94bec1..a467b5e): memOps, dirOps for /proc dirs, ptyOps, hostStreamOps,
  specialOps, bpfOps, regOps for memfd/O_TMPFILE. TestKinds (testdata/kinds.c).
- Round 2 (a2655a6..9e4dc77): no ops==nil path. `opsFor` (fileops.go) covers
  every kind and panics otherwise; it runs at both install points (`ftable.add`,
  `installAt`, lx_fs.go); O_PATH alone keeps nil ops (every handler answers
  EBADF). nodeAttrs, readahead, fadvise, /dev/random poll + EPERM ioctls,
  synthetic /dev,/proc,/sys times, anon reopen EACCES, fdinfo per kind.
- Round 3 (f5da0e4..f9940fc): decision 2a on linux and darwin (host poller,
  `hostwatch_unix.go`; supervisor eventpoll; poll/select ask only ops.poll),
  darwin ring pipe rd/wr wait queues, pipeKind/sockOps lookups, epoll fdinfo,
  ELOOP nesting check.
- Round 4:
  - 3cc98e9 Windows decision 2a. `epoll.go` and `fdpoll.go` (were
    epoll_unix.go/fdpoll_unix.go) serve all three OSes; the only platform piece
    is the thread's block, `threadWait` (threadwait_unix.go: wake pipe;
    threadwait_windows.go: a one-token channel + `waitOn`). Windows kinds have
    wait queues: bufferPipe `q[2]` (rd/wr, keys IN|RDNORM / OUT|WRNORM),
    pipeEnd `wq` (watcher's `changed`), dsock `wq` (woken by `dnet.changed`
    with the socket's pollMask as key), Windows eventfd `wq` (key by direction),
    ttyHub `q[2]` (like unix). `kindpoll_windows.go`: pipeOps/sockOps poll;
    hostStreamOps is pollFixed (stdio file or NUL, as Linux's regular files and
    /dev/null). ptmx.poll moved to tty.go (shared). Deleted: pollOf, noteState,
    the Windows epoll (stamps, epollReg, collect, levelState), the Windows
    ppoll/pselect6/pollFds/selectFds, pollState, pollHost, all readiness
    stamps (dnet.seq, pipe/tty/socket/pollNote stamps), pipeEnd buses +
    forgetPipeBus, epollBufMax. The run bus (`n.notify`) now only wakes a
    kind's own blocked reads/writes. TestEpollExclusiveWake now
    epoll_test.go (all OSes).
  - 651da32 readHost/writeHost moved from lx_fs.go to hoststream.go (the host
    descriptor kinds' I/O), with hostKRead/hostKWrite.
  - f927dc3 `kernelIO` (kernelio.go): Linux kernel_read/kernel_write per kind
    (`kread/kwrite(g, d, b, off, nonblock)`; off<0 = description offset), on
    regOps, devOps, pipeOps, hostStreamOps, sockOps (unix only,
    kernelio_unix.go). A kind without it: EINVAL. sendfile/splice/
    copy_file_range use g.kread/g.kwrite; readAt/writeAt/readSome/writeAll/
    seqRead are gone; give-back seeks go through ops.seek. sendfile's source
    check is `positional()` (regOps, devOps, or a host regular file).
    memOps deliberately has no kernelIO: native 6.8 refuses splice from
    /proc/self/status (proc_single_file_operations has no splice_read).
    eventkinds.c timerfd check uses a far deadline for its EAGAIN read (the
    20 ms one failed once on the loaded x64 VM).
  - e78554b signalfd dead code: sigFile.armed/setArmed/mu/holders and
    sigFileFork removed; refreshFiles just wakes every signalfd's queue (Linux's
    signalfd_notify wakes on every signal; each poller asks for its own
    thread).

## Gates (round 4)

- 3cc98e9: linux/amd64 full ./internal/sandbox green (scratchpad/k4/full1.log);
  darwin/arm64 targeted set 60 PASS; windows/arm64 targeted set 54 PASS;
  windows/amd64 53 PASS + TestEventKinds failing once on the 20 ms timerfd
  window (passes 8/8 rerun; test fixed in f927dc3).
- f927dc3 (before the 651da32 move, same code): linux full green
  (full2.log); darwin/arm64 60 PASS; windows/arm64 54 PASS; windows/amd64
  54 PASS (incl. TestEventKinds).
- e78554b (HEAD): linux/amd64 full green (scratchpad/k4/full4.log, 81 s);
  darwin/arm64 targeted set 62 PASS (mac ~/wfv4-kinds/d3.log); windows/arm64
  56 PASS and windows/amd64 56 PASS (C:\Users\samy\wfv4-kinds\run5.log on each VM).
- Targeted regex: scratchpad/k4/run.ps1 (Windows) and scratchpad/k4/darwin.sh
  (darwin). Scripts: scratchpad/k4/upwx.sh, upwa.sh (upload exe + guests +
  run), vet.sh (six GOOS/GOARCH + gofmt). Guests: scratchpad/k4/{ga64,gx64}
  (eventkinds rebuilt, kinds from kinds3). zig: /tmp/zig-linux-x86_64-0.13.0/zig.
- Mac ~/wfv4-kinds was removed. C:\Users\samy\wfv4-kinds on both
  Windows VMs are this track's.

## Done-criteria status

- ops==nil: only O_PATH (opsFor panics otherwise). MET except O_PATH.
- epoll/poll/select per-kind switches: MET on all three OSes (epoll.go,
  fdpoll.go call only ops.poll; no pollOf).
- d.f / hostFd( outside kind implementations: NOT met. Non-test counts 117
  `d.f`, 80 `hostFd(`. Classes: socket kind (net_unix, vlo_unix, lx_vnet,
  sockopt_unix, seqpacket_unix, msg_unix, sockio_windows, fdpoll_*,
  kindpoll_unix, kernelio_unix); host stream kind (hoststream.go,
  kernelio.go host pipes); mapping (mem_darwin, mmap_linux, mem_windows,
  codereg_darwin, shm*, vmcast: core.Mapper exception); loader/exec
  (run_darwin, lx_exec); still to move: regfile.go (tell/seek/SEEK_DATA host
  fallbacks: are they reachable now that every regular file has d.vf?),
  hostfile.go (fsFile/hostStat/hostDevIno host fallbacks), lx_procfs.go
  (reopen through /proc/self/fd of a host stream), fileops.go regOps.setFlags
  host O_APPEND fallback, lx_fsio.go setPipeSize (host pipe), termios_unix
  FIONREAD, lx_pipe.go dup, lx_fdref.go close, device_unix/lx_fsopen (special
  file open: the kind's constructor).

## Next steps (in order)

1. d.f reduction: give regular files no d.f fallback (check `d.vf == nil`
   reachability in regfile.go/hostfile.go), move regOps.setFlags' host
   fallback into the backend (core.AppendSetter only), move setPipeSize,
   termios FIONREAD and the /proc reopen of host streams into
   pipeOps/hostStreamOps methods. Windows anon kinds still hold `hostless`
   NUL placeholders as d.f (eventfd, timerfd, signalfd, pidfd, inotify,
   epoll via anonFile): drop them (unix has none).
2. darwin seqpacket SIOCINQ per-seqPair counter (HANDOVER-kind-io item 6).
3. Directory listing through the directory handle; union dirs below the top
   and procfs dir reopens get handles (HANDOVER-fileops items 2-4).
4. inotify fdinfo lines; TFD_TIMER_CANCEL_ON_SET has no source.
5. darwin ring pipes: drop the host pipes behind d.f.
6. fileOps xattr and mmap-source methods (brief), F_SETPIPE_SZ on Windows
   host pipe ends, fchmod/fchown/futimens on pipes/sockets audit.
7. Windows sockets have no kernelIO (sendfile/splice to a socket EINVAL;
   Linux allows it): implement sockOps kread/kwrite on Windows over the
   socket queues.

## Known gaps (not fixed)

- O_TMPFILE fstat st_nlink 1 (Linux 0); linkat of an O_TMPFILE copies data.
- Reopen of a pty or a synthetic /proc file via /proc/self/fd returns the same
  description; Linux opens anew.
- No mmap seal checks. Stdio null is the host /dev/null (hostStreamOps).
- write(2) on an inotify fd: Linux EBADF; check inOps.write.
- hostStreamOps.seek is ESPIPE even for a regular-file stdio (Linux seeks).
- Windows socket wake key is the whole pollMask, so a socket readable and
  writable at once gives no EPOLLEXCLUSIVE single wake (as the linux host
  poller).
- bufferPipe (Windows) accepts a partial write > PIPE_BUF when blocking;
  Linux blocks until all is written.

## Decisions

- Host stdio / received host fds are their own kind (hostStreamOps).
- A nameless object's attributes live in the supervisor (nodeAttrs).
- The guest is root of a user namespace for anon-inode and random-device
  permission rules (checked with `unshare -Ur`).
- One process-wide host poller (unix); Windows kinds wake their own queues.
- The run bus on Windows serves only a kind's own blocked calls; pollers
  never wait on it.
- kernelIO is an optional fileOps extension, as Linux's read_iter/
  write_iter may be NULL: no kernelIO = EINVAL.
