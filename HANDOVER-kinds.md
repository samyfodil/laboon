# wf/vfs4-kinds handover (after round 8)

Track: finish fileOps and decision 2a for every fd kind except O_PATH (handles
track). Branch wf/vfs4-kinds, base wf/vfs-complete 164ff8e. Read the brief's
done criteria; this file says where the work stands. HANDOVER-kind-io/-event/
-dev and HANDOVER-fileops are folded in here.

## Round 8 (after 8efbd49)

- b0d3d98 Each kind closes its own host file: `releaseAll` (lx_fdref.go) no
  longer touches `d.f`; hostStreamOps/specialOps, pipeOps, sockOps and dirOps
  release call `closeHost` (hoststream.go) after it. A SysV segment's file is
  a kind (`shmOps`, lx_sysvipc.go) that lends its backing through
  `mapObject`; shmat maps through `withMapObject`. A WithDevice node is a kind
  (`deviceOps`, device_unix.go). The generic open path builds a host special
  through `openSpecial` (hoststream.go).
- e1b82b0 Splice as Linux (`spliceOnce`, lx_fsio.go): a pipe read from is
  peeked (`pipeSplice.head`: supervisor pipes peek their buffer, a Linux host
  pipe tees into a private pipe and reads that back) and only what the output
  took is taken; a pipe written to waits for room and gets at most its room
  (`pipeSplice.room`: buffer free space, Linux F_GETPIPE_SZ - FIONREAD); the
  non-pipe side's O_NONBLOCK (or either pipe's) makes it nonblocking, as
  do_splice; splice between one pipe's ends is EINVAL. Darwin/Windows host
  pipes and FIFOs (no peek, no room) keep the read-then-write path.
  kinds.c `spliceKeeps()` (native first).
- cdc2979 xattrs on inodes that keep none (lx_xattr.go `noXattr`; linux and
  windows for every object through `noXattrCall` in xattr_other.go; darwin for
  fd kinds without a host xattr file and nodes that are not core.XattrNode):
  Linux's xattr_permission (user.* only on regular files and directories,
  trusted.* never for the guest), cap_inode_setxattr (security.* changes EPERM
  except on anon inodes), anon_inodefs's permission refusal (EACCES for other
  prefixes), sockfs's `system.sockprotoname` (get and list; names in
  `sockProtoName`), flags EINVAL, size E2BIG. Kinds mark themselves with
  `anonInode()` (anonOps) and `protoName()` (sockOps). kinds.c `xattrs()`.
- 8fea673 An epoll holding an epoll whose registrations are host-backed
  drains the host poller before looking at its ready list (`viaHost`, counts
  nested epolls in `nnest`), so epoll_wait(0) right after a write sees it, as
  Linux's synchronous wake-up. kinds.c `nestedEpoll()` (failed before: the
  outer saw nothing for the first write).
- 29aa7ab inotify fdinfo: `inotify wd:%x ino:%x sdev:%x mask:%x
  ignored_mask:0 ` per watch, newest first; no file handle (laboon's
  filesystems have no export operations: no name_to_handle_at). `kernelDev`
  shared with the epoll lines. kinds.c fdinfos().
- ffed09b `held()` is `d.vf != nil || d.ops != nil && !d.fx.opath` (stub-served
  stdio always had `d.f`, so it was held already).
- Verified as already matching native, no change: reopen through
  /proc/self/fd of a synthetic /proc file (new description), a socket
  (ENXIO), a ptmx (a new pair), a pts (same tty) (scratchpad/r8/xp/reo.c).
- send/recv/shutdown/sockopt: they are sockfd_lookup (`g.sock`, gated on
  sockOps) plus the socket's own operations, Linux's proto_ops, not
  file_operations; left as they are by design.

## Gates (round 8)

- linux/amd64 full ./internal/sandbox green at ffed09b (77.6 s) and at
  cdc2979 (75.8 s).
- go vet six GOOS/GOARCH (tests included) + gofmt clean at ffed09b
  (scratchpad/r8/vet.sh).
- darwin/arm64 targeted set (r8/darwin.sh regex): 63 PASS 0 FAIL at 8fea673
  (r8/d1.out), and 63 PASS 0 FAIL again at ffed09b (r8/d2.out).
- windows/amd64, windows/arm64 targeted sets (r8/run.ps1 via upwx.sh/upwa.sh):
  57 PASS 0 FAIL each at 8fea673 (r8/wx1.out, r8/wa1.out), and 57 PASS 0 FAIL each again at
  ffed09b (r8/wx2.out, r8/wa2.out).
- Scripts: scratchpad/r8/{build.sh,vet.sh,darwin.sh,stagemac.sh,upwx.sh,
  upwa.sh,run.ps1,c2.sh,c2lines.sh}. Guests r8/ga64/kinds (zig 0.13
  aarch64-linux-musl), r8/gx64/kinds (gcc -static-pie); the rest from
  g3a64/g3x64. Windows dir C:\Users\samy\wfv4-kinds-rev on both VMs. Mac dir
  ~/wfv4-kinds removed; to re-stage run r8/stagemac.sh after r8/build.sh.

## Done-criteria status

- ops==nil: only O_PATH (handles track). `opsFor` (fileops.go:202) panics for
  a description of no kind; it runs at both install points (lx_fs.go:819
  `ftable.add`, lx_fs.go:831 `installAt`) and for a reopen of an object no
  descriptor holds (lx_procfs.go:632). MET except O_PATH.
- epoll/poll/select per-kind switches: MET. fdpoll.go (ppoll, select) and
  epoll.go call only `ops.poll`; epoll.go reads `d.ep` only for its own
  nesting and EPOLLEXCLUSIVE checks (Linux's is_file_epoll).
- d.f / hostFd( in non-test internal/sandbox at ffed09b: 90 `d.f`, 81
  `hostFd(` (scratchpad/r8/c2lines.sh prints file:lines). Every hit, by class:
  - kind implementation files: hoststream.go (all), hoststream_unix.go,
    kindops.go 134,228 (pipe/socket fstat), kindpoll_unix.go,
    kindpoll_windows.go 57, lx_pipe.go, pipe_linux.go, pipe_darwin.go 62,
    device_unix.go 80 (deviceOps), lx_sysvipc.go 336 (shmOps), stdiofd_unix.go
    (stub stdio, hostStreamOps), kernelio_unix.go 18 (seqpacket socket).
  - socket kind under WithNet / BindSocket: net_unix.go, vlo_unix.go,
    lx_vnet.go, msg_unix.go, sockopt_unix.go, seqpacket_unix.go,
    sockpoll_linux.go, sockpoll_darwin.go, sockstate_darwin.go, vmcast_unix.go.
  - host-stream helpers those kinds call with their own file: fault_linux.go
    51,54,97, fault_darwin.go 16, signal_unix.go 222,236, host_unix.go 51,163.
  - mapping (core.Mapper) and bridge objects: mem_darwin.go 487, mmap_linux.go
    905 (hop transfer channel), load_linux.go 449 (loader image),
    shmback_windows.go 12 (shared backing).
  - stdio bridge and the caller's terminal: console_unix.go, stdio_unix.go,
    stdinfeed_unix.go 13, host_linux.go 21, host_darwin.go 26, hostfile.go 70
    (a caller's regular stdio file inherited as a hostfs File).
  - definition: host_unix.go 68, host_windows.go 15 (hostFd itself).
  No hit is in a syscall handler outside a kind; lx_fdref.go, lx_fsopen.go and
  hostfile.go:105 no longer have any.

## Next steps (in order)

1. Directory listing through the opened directory, not its name
   (`readDirNS`, lx_fs.go ~2033, keeps the dirID check and lists nothing once
   the name resolves elsewhere; Linux lists the opened directory after a
   rename). Capture the opened `loc.FS` with `dirNode` at open
   (lx_fsopen.go ~367, lx_procfs.go ~686) and list `FS.ReadDir(dirNode)`
   where the node is identity-stable (hostfs handle mode `HostNode.ref`, Linux
   and darwin; memfs). Not through `dh`: a union's top-layer File would list
   the upper layer alone. Path-mode nodes (Windows hostfs) would list an
   impostor, so they keep the name route until hostfs lists by handle there.
   Then: a union directory below the top gets a handle (overlayfs returns a
   File that copies up on SetAttr and stats as the union), and a procfs
   directory reopen gets `dh` (needs a Dup on core.File for directories).
2. scm_fds: unix sockets print `scm_fds: N` (count of rights queued to the
   socket). Connected unix sockets share `credLink` (cred_unix.go): count
   rights sent toward a side and those taken by a receive; but read() takes
   no control (recvInto oobCap 0), so the host drops the tokens uncounted:
   receive with recvOobCap and discard instead. Unconnected datagram sendto
   has no link. Windows can count `seg.rights` in `s.rx.segs`.
3. tee/splice from darwin/Windows host pipes and FIFOs (pipeEnd, host FIFO):
   no peek, so tee is EINVAL and splice keeps read-then-write. Windows:
   PeekNamedPipe with a buffer.
4. F_SETPIPE_SZ on Windows host pipe ends; darwin ring pipes still hold host
   pipes for the stub's fast path.
5. TFD_TIMER_CANCEL_ON_SET has no clock-set source (the guest cannot set the
   clock; a host clock step is not watched).
6. Open of a 0444 /proc file O_WRONLY: native root of a user namespace opens
   it (the inode's owner is mapped), laboon answers EACCES (lx_procfs.go
   pFile `wr && !n.write`). procfs permission, not strictly this track.
7. TestEpollClose flake (one failure under load in round 5): not reproduced
   since; root cause unknown. TestWindowsConsole flaked once on arm64 (round
   7).

## Known gaps (not fixed)

- O_TMPFILE fstat st_nlink 1 (Linux 0); linkat of an O_TMPFILE copies data.
- memfd user.*/security.* xattrs (Linux tmpfs keeps them; laboon on linux and
  windows keeps none for any file): the all-OS xattr vfs item.
- No mmap seal checks. Stdio null is the host /dev/null (the bridge's null
  device).
- bufferPipe (Windows) accepts a partial write > PIPE_BUF when blocking.
- unix pipes/sockets fstat is still the host inode (Windows is supervisor's).
- Pipe-to-pipe tee/splice count bytes, not Linux's pipe buffer slots; a Linux
  host pipe's room is bytes (size - queued), so a pipe full of small writes
  may take less than its room says (the splice then waits for POLLOUT).
- A splice that peeked a pipe and a plain read of the same pipe running at
  once can interleave (Linux holds the pipe lock across splice).
- inotify watches are by path, not inode (two names of one inode are two
  watches; a rename does not carry the watch).

## Decisions

- Host stdio / received host fds are their own kind (hostStreamOps).
- A nameless object's attributes live in the supervisor (nodeAttrs); on
  Windows its identity too (pipefs/sockfs inode numbers).
- The guest is root of a user namespace for anon-inode, xattr and
  random-device permission rules (checked with `unshare -Ur`).
- One process-wide host poller (unix); Windows kinds wake their own queues.
  A wake-up key is one direction whenever Linux's would be.
- kernelIO, teeIO and pipeSplice are optional fileOps extensions (none =
  EINVAL, or the read-then-write splice path).
- SIGPIPE for sendfile/splice/tee/vmsplice is raised by the supervisor on
  every OS; write/send keep the stubs' own epipeRaises.
- mmap of a kind without a host object to lend is ENODEV, as Linux for
  pipes, sockets, ttys and procfs files.
- A kind's release closes its own host file (closeHost) after releaseAll.
- Socket calls (send/recv/shutdown/options) stay on the socket object behind
  `g.sock`, as Linux's proto_ops.
