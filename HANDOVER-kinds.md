# wf/vfs4-kinds handover (after round 5)

Track: finish fileOps and decision 2a for every fd kind except O_PATH (handles
track). Branch wf/vfs4-kinds, base wf/vfs-complete 164ff8e. Read the brief's
done criteria; this file says where the work stands. HANDOVER-kind-io.md and
HANDOVER-kind-event.md are folded in here (their open items are below).

## Adversarial review (round 6, after 66a8bd7)

Confirmed against native Linux (`unshare -Ur`), each with a failing test first:

- e012763 read/write of an anon file not open for it is EBADF (inotify write
  was EINVAL); `anonOps` read/write -> `noIO` (eventops.go). eventkinds.c.
- 9eb5e7a pty side opened O_RDONLY accepted writes, O_WRONLY blocked in read:
  ptyOps checks `accessOK` (tty.go). kinds.c pty().
- b9b85be fdinfo `flags:` printed generic open bits (x86-64 memfd showed
  O_NOFOLLOW): `guestABI.oflagsOut` (lx_abi*.go), used by fdinfo. kinds.c.
- d047706 splice from an empty unix stream socket ignored SPLICE_F_NONBLOCK
  and blocked uninterruptibly in a host read (not even SIGKILL of the guest's
  supervisor via timeout ended it): kread gets the flag and each kind decides
  (pipe, host-stream pipe, AF_UNIX stream socket); `hostKRead`/`hostKWrite`
  block through `readIntr`/`writeIntr` (EINTR/restart on a signal). kinds.c
  `splices()` (periodic ITIMER_REAL makes the signal land during the wait).

Gates at d047706 (plus this file):
- linux/amd64 full ./internal/sandbox green (scratchpad/rk/full1.log, 78 s).
- darwin/arm64 targeted set (k5 regex) 62 PASS, 0 FAIL (mac ~/wfv4-kinds-rev/d1.log).
- windows/amd64 and windows/arm64: 55 PASS, TestKinds FAILS only on
  `splices()` lines 359/367/369 (errno 22): Windows sockets have no kernelIO,
  so any splice to/from a socket is EINVAL. This is next-step 3 below, now
  with a test; it is the first thing to do (sockOps kread over `g.recv` with
  MSG_DONTWAIT for a unix stream + nonblock; kwrite needs a byte-slice source
  for unixSend/tcpSend/loopSend/udpSend, which gather guest iovecs today).
- TestEpollClose flake: not reproduced, 1200/1200 (8 parallel x 150) on this
  host under load 6-27.
- Scripts: scratchpad/rk/{vet.sh,darwin.sh,run.ps1,prep.ps1,fails.ps1};
  guests rk/gx64, rk/ga64 (kinds, eventkinds, kindio rebuilt).

Found, not fixed (native Linux differs):
- tee(2) is ENOSYS (no handler at all); Linux tees between pipes.
- fd xattr calls on a pipe/socket are EOPNOTSUPP; Linux: get ENODATA, set
  EPERM (user.* on a non-regular inode). memfd user.* xattrs (tmpfs, 6.6+)
  EOPNOTSUPP. Part of the all-OS xattr item (8).
- fdinfo: eventfd-id is 0; epoll tfd line `sdev` differs from the anon
  inode's st_dev reported by fstat on the host kernel (laboon d, host f);
  unix socket has no `scm_fds:`; inotify has no `inotify wd:` lines.
- open("/dev/tty") succeeds under cmd/laboon with no controlling terminal
  (stdin /dev/null, stdout a file); Linux ENXIO.
- Done criterion 2 judgement hits besides the plumbing class: device_unix.go:76
  (an attached WithDevice backing dup'd per open) and lx_fsopen.go:630
  (`install` dups the host descriptor of a non-regular host node in the
  generic open path, not in a kind file). Raw unix fd calls outside kind
  files are stub/hop plumbing (run_*, fork_*, exec_darwin, pool_darwin,
  stubexit_darwin, mem_*, mmap_linux), signal wake pipes (signal_unix.go),
  eventfd_unix.go 149/164 (the kind's own), terminal probes (stdio_*,
  console_unix.go), WithNet/BindSocket (lx_portpub, unixpath_*, netos_*,
  netlink_unix), O_PATH (opath_linux.go, handles track).

## Done

- Rounds 1-2: an ops type per kind (memOps, dirOps, ptyOps, hostStreamOps,
  specialOps, bpfOps, regOps for memfd/O_TMPFILE, devOps, anonOps kinds);
  `opsFor` (fileops.go) covers every kind and panics otherwise, at both
  install points (`ftable.add`, `installAt`); O_PATH alone keeps nil ops.
- Round 3: decision 2a on linux/darwin (host poller hostwatch_unix.go,
  supervisor eventpoll, darwin ring wait queues).
- Round 4: Windows decision 2a (epoll.go/fdpoll.go shared by all OSes, only
  `threadWait` is per platform), kernelIO for splice/sendfile/copy_file_range,
  signalfd dead code gone.
- Round 5:
  - 8da96f3 fileOps gains `xattrs` (fsXattrs / noXattrs; darwin's f*xattr
    goes through it), `mapObject` (mmap source: regOps lends its core.Mapper,
    specialOps its own host descriptor, every other kind ENODEV; linux,
    darwin and windows mmap use it) and `reopen` (open of /proc/<pid>/fd/N:
    regOps dup, devOps, pipeOps, hostStreamOps via `reopenHost`, sockOps
    ENXIO, anonOps EACCES, memOps/streams keep the description). No regular
    file host fallbacks: size0/tell/seek/SEEK_DATA/O_APPEND/hostStat/
    hostDevIno/guestDevIno d.f branches deleted (`g.ident(d)` = ops.stat
    identity). fcntl locks and copy_file_range use ops.seek/ops.stat;
    hostStreamOps.seek seeks a regular host file. /proc/self/fd link of a pipe
    or socket is `pipe:[ino]`/`socket:[ino]` of ops.stat. kinds.c `streams()`.
  - 111d320 Windows: no NUL placeholder (`hostless`/`anonFile` deleted) for
    anon kinds, sockets, pipes; supervisor pipes report a pipefs inode
    (pipeObj ino/uid/gid/born, `newPipe`/`newPipeObj`, dev 0xe), sockets a
    sockfs one (dev 8, creator cred); hostfs Windows FileStat's pipe:/socket:
    name hack removed. FIONREAD of pipes/host streams through the kind's
    `fionread` (unix termios_unix.go, windows tty_windows.go); unix
    sockIoctl serves sockets only. darwin seqPair counts queued bytes per end
    (`queue`/`inq`, also in kernelio_unix kread/kwrite): SIOCINQ sums every
    record. fexecve/libFile/modified host fallbacks gone. fdpoll_{linux,darwin}
    -> sockpoll_*, poll_darwin -> sockstate_darwin (socket kind files).
  - next commit: Windows SIOCINQ of seqpacket = s.rx.n (all records).

## Gates (round 5, at the Windows SIOCINQ commit)

- linux/amd64 full ./internal/sandbox green (scratchpad/k5/full5.log, 82 s).
  full4.log failed once in TestEpollClose ("readable after mod": write to a
  host socketpair, then epoll_wait(0) missed EPOLLIN) under load avg 6; it
  passed 600/600 isolated (4 parallel x 150) and the next full run. Open:
  find the window (hostwatch_unix.go drainHost / hostpoller_linux.go drain
  vs a MOD re-registration) rather than treat it as noise.
- darwin/arm64 targeted set 62 PASS (mac d4.log).
- windows/arm64 56 PASS, windows/amd64 56 PASS (scratchpad/k5/wa3.out,
  wx3.out; C:\Users\samy\wfv4-kinds\run5.log on each VM). The x64 VM is
  shared with another agent (load ~93%).
- Scripts in scratchpad/k5: vet.sh (six GOOS/GOARCH + gofmt), darwin.sh
  <log>, upwx.sh / upwa.sh (upload exe + kinds/eventkinds/kindio + run.ps1),
  fails.ps1 (print each FAIL's context). Guests: k5/gx64, k5/ga64 (symlinks to
  k4's dirs, kinds/kindio rebuilt this round). zig 0.13 at
  /tmp/zig-linux-x86_64-0.13.0/zig. Mac dir ~/wfv4-kinds (remove when done).

## Done-criteria status

- ops==nil: only O_PATH. MET except O_PATH (handles track).
- epoll/poll/select per-kind switches: MET (epoll.go, fdpoll.go call only
  ops.poll on every OS).
- d.f / hostFd(: 89 `d.f`, 78 `hostFd(` non-test. Every hit, by class:
  - host stream kind (hostStreamOps/specialOps): hoststream.go, hoststream_unix.go,
    kernelio_unix.go 14, kindops.go 125,219 (streamOps stat of a host
    descriptor), stdiofd_unix.go 37,105 (stub stdio), fault_linux.go
    51,54,97, fault_darwin.go 16, signal_unix.go 222,236 (helpers of the
    host-descriptor read/write), host_unix.go 51,163 (status flags of a
    handed-in descriptor), device_unix.go 76 and lx_fsopen.go 630 (specialOps
    constructors).
  - socket kind: net_unix.go, vlo_unix.go, lx_vnet.go, msg_unix.go 673,701,
    sockopt_unix.go 117,294, seqpacket_unix.go 155,175, sockpoll_linux.go,
    sockpoll_darwin.go, sockstate_darwin.go 29, kindpoll_unix.go 43-68,
    vmcast_unix.go 241 (WithNet / BindSocket exceptions).
  - pipe kind: lx_pipe.go 85,88,113 (linux host pipe), pipe_darwin.go 62
    (ring's host pipes), kindpoll_windows.go 57 (host stdio pipe FIONREAD).
  - mapping (core.Mapper / bridge exception): mem_darwin.go 487, mmap_linux.go
    905 (xfer channel), shm_linux.go 61, shmback_windows.go 12 (SysV),
    load_linux.go 449 (loader image).
  - stdio bridge / caller terminal (AGENTS exception): console_unix.go
    72-110, stdio_unix.go 136,188, stdinfeed_unix.go 13, host_linux.go 21,
    host_darwin.go 26 (hostIsTTY), hostfile.go 70 (inheritedFile).
  - description plumbing: lx_fdref.go 27,28 (releaseAll closes what the
    description holds), hostfile.go 105 (held), host_unix.go 68 /
    host_windows.go 15 (hostFd itself).
  Judgement call left: whether the plumbing class counts as "inside a kind";
  moving releaseAll's d.f close into each kind's release would end it.

## Next steps (in order)

1. Directory listing through the directory handle (needs core: ReadDir on an
   open File; `dirAt` still resolves by name), union directories below the
   top (overlay Open must return a copy-up-on-SetAttr File) and procfs
   directory reopens (Dup on directory Files): HANDOVER-fileops items 2-4.
2. send/recv/shutdown/getsockopt/setsockopt still reach d.sk directly (Linux
   reaches them via sock_from_file too); move onto sockOps if wanted.
3. Windows sockets have no kernelIO: sendfile/splice to a socket is EINVAL
   (Linux allows). Needs byte-slice send/recv helpers over the socket queues
   (sendIov/recv take guest iovecs today).
4. EPOLLEXCLUSIVE single wake for host-backed registrations (unix host
   poller and Windows socket wake key = whole pollMask).
5. Nested epoll precision after a level-triggered report: verify against
   native with the supervisor eventpoll (HANDOVER-kind-event item 1).
6. inotify fdinfo `inotify wd:` lines (need f_handle); TFD_TIMER_CANCEL_ON_SET
   has no clock-set source (clock_settime refused).
7. F_SETPIPE_SZ on Windows host pipe ends; darwin ring pipes still hold host
   pipes (pipe_darwin.go) for the stub's fast path.
8. Linux/Windows xattrs: lx_xattr.go answers "no xattrs" there; only darwin
   serves them (now via fileOps.xattrs). Making it all-OS is a vfs item.

## Known gaps (not fixed)

- O_TMPFILE fstat st_nlink 1 (Linux 0); linkat of an O_TMPFILE copies data.
- Reopen of a pty or a synthetic /proc file via /proc/self/fd returns the same
  description; Linux opens anew.
- No mmap seal checks. Stdio null is the host /dev/null (hostStreamOps).
- write(2) on an inotify fd: Linux EBADF; check inOps.write.
- bufferPipe (Windows) accepts a partial write > PIPE_BUF when blocking.
- unix pipes/sockets fstat is still the host inode (Windows is supervisor's).

## Decisions

- Host stdio / received host fds are their own kind (hostStreamOps).
- A nameless object's attributes live in the supervisor (nodeAttrs); on
  Windows its identity too (pipefs/sockfs inode numbers).
- The guest is root of a user namespace for anon-inode and random-device
  permission rules (checked with `unshare -Ur`).
- One process-wide host poller (unix); Windows kinds wake their own queues.
- kernelIO is an optional fileOps extension (no kernelIO = EINVAL).
- mmap of a kind without a host object to lend is ENODEV, as Linux for
  pipes, sockets, ttys and procfs files.
