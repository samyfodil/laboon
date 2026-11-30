# wf/vfs4-kinds handover (after round 7)

Track: finish fileOps and decision 2a for every fd kind except O_PATH (handles
track). Branch wf/vfs4-kinds, base wf/vfs-complete 164ff8e. Read the brief's
done criteria; this file says where the work stands. HANDOVER-kind-io/-event/
-dev are folded in here.

## Round 7 (after the review round, de8ede8)

- a6bda21 tee(2) was ENOSYS. Optional fileOps extension `teeIO` (kernelio.go):
  pipeOps/hostStreamOps `ktee`; a supervisor pipe (darwin ringPipe, Windows
  bufferPipe) `peek`s its head (`pipePeek`) and kwrites it nonblocking into
  out; a Linux host pipe uses the host's tee (pipe_linux.go `hostTee`);
  darwin/Windows host pipes and FIFOs (pipeEnd, host FIFO) have no peek:
  EINVAL. Handler `tee` (lx_fsio.go) waits via `pollWait` for in readable and
  out writable, like link_pipe. Windows sockets gain kernelIO
  (kernelio_windows.go): kread over `g.recv`, kwrite over `g.send` with a
  `sendSrc` (guest iovecs or a supervisor buffer) that every Windows sender
  takes now. `served()` deleted (hasData covers it). SIGPIPE on EPIPE from
  sendfile/splice/tee/vmsplice on every OS (`g.sigpipe`, raiseSelf moved to
  lx_signal.go); splice/sendfile into a pipe no one reads is EPIPE before
  reading (`readerGone`), splice from a pipe at EOF too, as Linux. kinds.c
  `tees()` (checked against native first).
- 61f28fa EPOLLEXCLUSIVE single wake for host-backed registrations: the Linux
  host poller holds each descriptor in two ET epolls (one per direction) and
  keys a wake-up by the epoll it came from (hostpoller_linux.go); darwin's
  kqueue filters already did. Windows sockets wake with Linux's
  sock_def_readable key on bytes/connections in (`readyIn`) and
  sock_def_write_space's on room made (`readyOut`). Tests TestHostWakeKey
  (darwin+linux, fails on the old poller with key 0x5), TestSockWakeKey
  (windows).
- 049819f eventfd-id is an ida (lowest free id, released by evOps.release),
  as eventfd_ida. kinds.c fdinfos.
- /dev/tty under the CLI with no controlling terminal: laboon already gives
  ENXIO; the review probe printed errno after isatty() calls (ENOTTY). Not a
  bug.

## Gates (round 7)

- linux/amd64 full ./internal/sandbox green at 049819f
  (scratchpad/r7/full3.log, 87 s; full1/full2 at the earlier commits too).
- go vet six GOOS/GOARCH + gofmt clean at 049819f (scratchpad/r7/vet.sh).
- darwin/arm64 targeted set (r7/darwin.sh regex, + TestHostWakeKey) 63 PASS,
  0 FAIL at 049819f (mac ~/wfv4-kinds/d2.log).
- windows/amd64 and windows/arm64 targeted sets (r7/run.ps1 regex, +
  TestSockWakeKey) 57 PASS, 0 FAIL each at 049819f (r7/wx3.out, r7/wa3.out;
  C:\Users\samy\wfv4-kinds-rev\rev.log). An earlier arm64 run (wa2) failed
  TestKinds only because the new kinds guest reached the VM before the
  eventfd-ida build, and TestWindowsConsole once (ConPTY rendered "C1> " as
  "C1>\x1b[K"); both passed on the rerun. Watch TestWindowsConsole for a
  flake.
- Scripts: scratchpad/r7/{vet.sh,darwin.sh,upwx.sh,upwa.sh,run.ps1,fails*.ps1}.
  Windows dir C:\Users\samy\wfv4-kinds-rev (both VMs, guests in g\). Mac dir
  ~/wfv4-kinds removed; to re-stage: mkdir ~/wfv4-kinds/g, rsync g3a64/ then
  r7/ga64/ into it, copy the darwin test binary, codesign -s - -f. Guests r7/gx64,
  r7/ga64 (kinds); the rest from g3a64/g3x64. zig 0.13
  /tmp/zig-linux-x86_64-0.13.0/zig.

## Done-criteria status

- ops==nil: only O_PATH (handles track). `opsFor` (fileops.go) panics for a
  description of no kind and runs at both install points (`ftable.add`,
  `installAt`). MET except O_PATH.
- epoll/poll/select per-kind switches: MET (epoll.go, fdpoll.go call only
  ops.poll on every OS).
- d.f / hostFd( (non-test, at 049819f): 87 `d.f`, 79 `hostFd(`. Classes:
  - host stream kind (hostStreamOps/specialOps): hoststream.go,
    hoststream_unix.go, kernelio_unix.go, kindops.go 125,219, stdiofd_unix.go,
    fault_linux.go, fault_darwin.go, signal_unix.go, host_unix.go,
    device_unix.go 76 and lx_fsopen.go 630 (specialOps constructors: a
    WithDevice backing dup'd per open; `install` dups a non-regular host
    node's descriptor in the generic open path; the review called these a
    judgement call).
  - socket kind (WithNet / BindSocket exception): net_unix.go, vlo_unix.go,
    lx_vnet.go, msg_unix.go, sockopt_unix.go, seqpacket_unix.go,
    sockpoll_linux.go, sockpoll_darwin.go, sockstate_darwin.go,
    kindpoll_unix.go, vmcast_unix.go.
  - pipe kind: lx_pipe.go, pipe_linux.go (hostTee), pipe_darwin.go,
    kindpoll_windows.go 57.
  - mapping (core.Mapper / bridge exception): mem_darwin.go, mmap_linux.go,
    shm_linux.go, shmback_windows.go, load_linux.go.
  - stdio bridge / caller terminal: console_unix.go, stdio_unix.go,
    stdinfeed_unix.go, host_linux.go, host_darwin.go, hostfile.go 70.
  - description plumbing: lx_fdref.go 27-28 (releaseAll closes d.f),
    hostfile.go 105, host_unix.go / host_windows.go (hostFd itself).
  Still a judgement call; ending it means each kind's release closing its
  own host file instead of releaseAll, and moving device_unix.go:76 /
  lx_fsopen.go:630 into a host-node kind file.

## Next steps (in order)

1. Splice from a pipe whose write then fails (EAGAIN/EPIPE into a socket or
   full pipe) loses the bytes it read: Linux leaves them in the pipe. Use
   `pipePeek` then consume what was written for supervisor pipes; Linux host
   pipes need host splice (both ends host) or a peek via host tee. Also
   splice into a pipe moves at most its room (no blocking for the rest).
2. Nameless-kind xattrs (pipe, socket, anon inode): Linux xattr_permission
   gives user.* get ENODATA / set,remove EPERM, trusted.* (userns root) the
   same, unknown prefixes EOPNOTSUPP; sockets list "system.sockprotoname".
   laboon answers EOPNOTSUPP to all on Linux/Windows (lx_xattr.go stub);
   memfd user.* xattrs missing. Part of the all-OS xattr vfs item.
3. fdinfo: unix socket `scm_fds:` (Windows can count rx rights; unix needs a
   per-socket in-flight count kept by lend/received), inotify `inotify wd:`
   lines (need f_handle). epoll `sdev` follows laboon's own anon dev: fine.
4. tee from darwin/Windows host pipes and FIFOs (pipeEnd, host FIFO) is
   EINVAL: needs a peek (PeekNamedPipe on Windows).
5. Directory listing through the directory handle, union directories below
   the top, procfs directory reopens (HANDOVER-fileops items 2-4).
6. send/recv/shutdown/sockopt still reach d.sk directly; move onto sockOps
   if wanted.
7. Nested epoll precision after a level-triggered report (verify vs native).
8. TFD_TIMER_CANCEL_ON_SET has no clock-set source (clock_settime refused).
9. F_SETPIPE_SZ on Windows host pipe ends; darwin ring pipes still hold host
   pipes for the stub's fast path.
10. TestEpollClose flake (one failure under load in round 5): not reproduced
    in 1200 runs; root cause unknown.

## Known gaps (not fixed)

- O_TMPFILE fstat st_nlink 1 (Linux 0); linkat of an O_TMPFILE copies data.
- Reopen of a pty or a synthetic /proc file via /proc/self/fd returns the same
  description; Linux opens anew.
- No mmap seal checks. Stdio null is the host /dev/null (hostStreamOps).
- bufferPipe (Windows) accepts a partial write > PIPE_BUF when blocking.
- unix pipes/sockets fstat is still the host inode (Windows is supervisor's).
- Pipe-to-pipe tee/splice count bytes, not Linux's pipe buffer slots.

## Decisions

- Host stdio / received host fds are their own kind (hostStreamOps).
- A nameless object's attributes live in the supervisor (nodeAttrs); on
  Windows its identity too (pipefs/sockfs inode numbers).
- The guest is root of a user namespace for anon-inode and random-device
  permission rules (checked with `unshare -Ur`).
- One process-wide host poller (unix); Windows kinds wake their own queues.
  A wake-up key is one direction whenever Linux's would be.
- kernelIO and teeIO are optional fileOps extensions (none = EINVAL).
- SIGPIPE for sendfile/splice/tee/vmsplice is raised by the supervisor on
  every OS; write/send keep the stubs' own epipeRaises.
- mmap of a kind without a host object to lend is ENODEV, as Linux for
  pipes, sockets, ttys and procfs files.
