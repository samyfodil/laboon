# wf/vfs-kind-dev handover

Item: devices, procfs/sysfs synthetic files, tty/pty, design audit.
Base wf/vfs-complete 33fa770.

## Done

- `internal/sandbox/devfs.go`: `devOps` (fileOps) for the memory devices
  /dev/null, zero, full, random, urandom, synthetic (`pseudoOpen` pDev) and
  mknod'd (`openVirtualDev`). Linux mem.c/random.c semantics: null reads EOF,
  zero/full read zeros, full writes ENOSPC, random devices read crypto/rand
  and gather written bytes (EFAULT on a bad buffer), lseek always 0,
  pread/pwrite like read/write (EINVAL on a negative offset), ioctl ENOTTY
  (random: RNDGETENTCNT, else EINVAL), ftruncate/fsync EINVAL, fallocate
  ENODEV, poll DEFAULT_POLLMASK (epoll EPERM), fstat/fchmod/fchown through the
  guest object's node (`d.sn`, plus `hf` for a host-backed node), a
  /proc/self/fd reopen is a new description keeping a dup of the handle (works
  unlinked), flock/fcntl locks keyed by the node.
- `kernelIO` (kread/kwrite) on a description: sendfile and splice to and from
  a device go through it (`hasData`, `held` include it).
- mmap of /dev/zero: anonymous memory, private or shared, on linux (g.mmap),
  darwin (`isZeroDev` replaces the `d.gp == "/dev/zero"` name check) and
  windows (mapFile/mapFill/mapSection; was ENODEV). Other devices ENODEV.
- Terminal numbers made by mknod (5:0, 5:2, 136:N) open the guest's own
  terminal (`openTermDev`, shared by unix and windows; `openTTY` moved to
  devfs.go) instead of the host's /dev/tty. Unknown numbers ENXIO.
- Removed: `hostDevOpen` (unix and the windows zero/random pipe goroutines),
  `hostDevByRdev`, `dfile.full`, `pnode.host`, the gp-name branch in
  `fillsReads`, os.Open("/dev/urandom") in randomUUID, the host /dev/null and
  /dev/tty opens in the stub-stdio reopen (now the null memDev, and
  `reopenMode` of the caller's own handle).
- Audit: HANDOVER-audit.md (table). AGENTS.md Rule 3 gained the exception
  list.
- Test: testdata/memdev.c + TestMemDev (mknoddev_test.go).
- Review fix: lseek answers EINVAL for a whence past SEEK_MAX before any
  llseek; write(2) of zero bytes reaches the driver (/dev/full ENOSPC) while
  writev/pwritev of nothing return 0 (TestMemDev covers both; green on
  linux/amd64, darwin/arm64, windows/amd64).

## Gates

- linux/amd64: full `go test ./internal/sandbox/` green (79 s, load ~5) after
  the device commit, and again after the lock fix (87 s, log
  scratchpad/kd-linux-full2.log). mac ~/wfv-kind-dev removed; Windows
  C:\Users\samy\wfv-kind-dev kept (test binary + guests), remove when done.
- darwin/arm64 (mac ~/wfv-kind-dev): TestMemDev TestMknodDev TestMknodRdev*
  TestTmpfs*Dev* TestPtyFS TestTTY TestFileOps TestStdio* TestProc*
  TestDevShm* TestWritableOverlayAndDevices green.
- windows/amd64 (C:\Users\samy\wfv-kind-dev): same set green.
- go vet six GOOS/GOARCH on ./... ./cmd/laboon/... clean (only the existing
  mem_windows.go unsafe.Pointer warning).
- Guest built: scratchpad/kd-g/memdev.{a64,x64}; restage `memdev` into
  g3a64/g3x64 (rebuild from testdata/memdev.c: it gained flock checks).

## Not done (next steps)

1. procfs/sysfs/cgroup synthetic files (`d.mem`, memRead/memPread/memLseek/
   memWrite) are still on the legacy tail; give them a `memOps` type in
   opsFor (`d.mem != nil && d.mem.vn == nil`) and delete the mem branches in
   read/pread/lseek/write. Synthetic directories (openEmpty) likewise.
2. tty/pty (`d.pty`, termRead/termWrite, ttyIoctl/ptyIoctl) are still legacy.
3. /dev/random reports pollFixed, so epoll_ctl refuses it (EPERM); Linux's
   random_fops has random_poll (always ready once the pool is), while
   urandom_fops has no poll, so EPERM is right for /dev/urandom (checked on
   host 6.8). Give /dev/random an always-ready pollQueue once kind-event lands
   queue support in poll/epoll (epoll_ctl still refuses any d.f == nil).
4. legacyOps boundary (`ops == nil`) kept: kind-io and kind-event had no
   commits when this ran, so most kinds are not migrated.
5. Audit opens: bpf prog placeholder (host /dev/null), memfd/O_TMPFILE.
6. Synthetic /dev nodes report zero timestamps (pnodeNode.Stat), the legacy
   path reported time.Now; devtmpfs reports the node's times.
