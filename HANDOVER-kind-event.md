# wf/vfs-kind-event handover

Item: eventfd, timerfd, signalfd, pidfd, inotify and epoll onto fileOps with
wait-queue readiness (decision 2a). Base wf/vfs-complete 33fa770.

## Done

- `eventops.go`: `anonOps` (shared anon inode: one ino as on Linux, ESPIPE
  pread/pwrite, lseek 0, ENOTTY ioctl, ENODEV fallocate, EINVAL
  fsync/truncate, anon_inodefs statfs) and per-kind ops: `evOps`
  (eventfd_unix.go / poll_windows.go), `tfdOps`, `sfOps`, `pidOps`, `inOps`
  (FIONREAD), `epOps`. `opsFor` falls through to `eventOpsFor`.
- Readiness pipes gone: eventfd, timerfd, signalfd, inotify and pidfd
  (pidfd_open/CLONE_PIDFD: `pstate.exit *pidExit`, `dfile.px`) hold no host
  fd on unix (`anonFile` = nil; Windows keeps its NUL placeholder). Reads take
  iovecs (scatter/gather), so readv works. A blocking timerfd read is now
  signal-interruptible (cond + condWaitIntr, was done/stop only).
- `waiter`/`waitQueue` (fileops.go): wake carries Linux's key mask; a waiter
  tracks its queues (`done`); EPOLLEXCLUSIVE wakes the first exclusive taker
  and rotates it. `pollNote.touch/touchKey` wakes the queue (and Windows' bus).
- poll/select (unix): `pollReq.q` for pollQueue files; `queueArm` queues a
  waiter that writes the thread's wake pipe, `queuePoll` re-asks ops.poll each
  pass; `pollRes.q/mask` gives the exact Linux mask (eventfd POLLIN/POLLOUT
  only, timerfd/signalfd POLLIN only, inotify/pidfd IN|RDNORM).
- epoll (linux + darwin): `epollq_unix.go` `epollQueue` per epoll (linux: an
  eventfd in the host epoll; darwin: EVFILT_USER on the kqueue), `queueReg`
  per pollQueue registration with hit/off; LT re-arms (settle), ET reports once
  per keyed wake-up, ONESHOT disables until MOD; ep_insert-style initial poll
  with the caller's g. `epollExclusiveCheck` on all three epolls (ADD-only,
  allowed bits, not on an epoll, MOD of an exclusive reg EINVAL).
- signalfd readiness is the asking thread's (thread + process pending), as
  Linux evaluates it in the caller's context (`sigRun.pendingFor`).
- Windows `pollOf` masks fixed to Linux's per kind (noteState takes the mask).
- Test: testdata/eventkinds.c + TestEventKinds (masks, semaphore, readv,
  LT/ET/ONESHOT, fork-wake, EXCLUSIVE rules, nested epoll, timerfd ABSTIME and
  periodic, signalfd epoll/poll + wake from another process, pidfd poll/epoll,
  read EINVAL/lseek ESPIPE, inotify coalescing + FIONREAD + ET, exec with
  CLOEXEC kinds gone and inherited eventfd+epoll working). Verified against
  the native Linux kernel first.

## Review fixes (2d3b307..6220b22)

- signalfd(fd, mask) on an existing signalfd answered EBADF (g.file needs d.f);
  it re-masks again.
- /proc/<pid>/fd/N of these kinds read "/dev/null"; it names the kind again.
- flock answered 0 without locking and F_SETLK EBADF; locks now key on the
  inode ops.stat reports, so every anonymous file shares one inode as on Linux
  (flock on one eventfd blocks another).
- signalfd/timerfd/inotify reads and eventfd writes take a vector one buffer
  at a time (Linux 6.8 ->read/->write, do_loop_readv_writev); eventfd reads
  stay whole (read_iter).
- testdata/eventkinds.c fdops() and vectors() cover these; native Linux first.

## Gates

- linux/amd64: full `go test ./internal/sandbox/` green (77 s at 6c7d355,
  75 s at the pidfd change; scratchpad/ke/full3.log).
- darwin/arm64: TestEventKinds TestEpoll* TestFileOps TestSignal* TestTimer*
  TestAlpine green; full package: only 9 failures, all harness: unstaged
  guests (hostmap, mmaplazy from phase A, missing in g2a64) and TestNode
  (needs repo testdata). mac dir removed.
- windows/amd64: full package, the same 9 harness failures only, all else
  green; log C:\Users\samy\wfv-kind-event\full.log (dir still on the VM, created
  by the implementer; the reviewer did not delete it).
- go vet six GOOS/GOARCH clean (only mem_windows.go:509).
- Review: linux full package green (76 s); darwin full package and windows
  x64 full package: only the harness failures above (darwin also TestFileOps,
  whose fileops guest is not in g2a64); TestEventKinds passes on both.
- Guests: eventkinds built in scratchpad/ke/{a64,x64}; restage into g3a64/g3x64.

## Open (next steps)

1. Nested epoll / poll of an epoll fd is not precise after an LT report: the
   inner epoll's host side stays readable (settle re-arms) until the inner is
   waited on again, where Linux's ep_eventpoll_poll re-polls its ready list.
   Needs a precise inner check (scan qregs + host part) without consuming the
   host ET edges.
2. Windows still waits through the run bus and its own epoll; its eventfd is
   its own struct (poll_windows.go). The ops exist there, but the Windows
   loop does not use waiters. Windows signalfd readiness is still the union
   of holders (`sf.armed`), not the asking thread's.
3. Host registrations (sockets, pipes) on Linux/darwin epoll still lose
   EPOLLEXCLUSIVE's single wake-up (the host epoll gets the bit masked off).
4. `sigFile.pidfd` is now unused (pidfds are `pidExit`); delete it with the
   lx_procsig.go setArmed loop.
5. signalfd and locks are fixed; the remaining `d.f == nil` checks should be
   audited the same way (probe: scratchpad/kerev/probe.c against native).
   Pre-existing, not from this branch: /proc/self/fdinfo lacks the per-kind
   lines (eventfd-count, ...) and reports ino 0; opening /proc/self/fd/N of
   an anonymous file succeeds (Linux: EACCES); fchmod on one succeeds;
   readahead answers ENOSYS (Linux: EINVAL).
6. TFD_TIMER_CANCEL_ON_SET has no source of clock sets (clock_settime is
   refused), so ECANCELED is never reported; fine until a realtime set exists.
