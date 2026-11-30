# Handover: wf/vfs4-handles (stage 1, Linux + darwin), after round 2

Branch wf/vfs4-handles, based on wf/vfs-complete 164ff8e.

Commits from round 1:
- c58e342: the handle tree.
- 4ef81ab: aliased names.
- 510b637: FIFO identity.
- 47eb2de: bind holds its root.

Commits from round 2:
- f52c1d7: a removed directory reports no links.
- ece14d6: the working directory is held and found again by identity.

## How the handle tree works (round 1, unchanged)

hostfs handles form a tree of single names (`filesystems/hostfs/handle.go`).
- Each handle keeps `link{parent, name}`, and a directory keeps one handle per
  looked-up name in `kids`.
- A lookup walks one name at a time. An OwnedDir with exact names trusts a
  cached child within an epoch. Every other tree re-confirms the name with
  `idAt`.
- The tree follows laboon's own renames, and `HostNode.at()` is the current
  path. OwnedDir gens are filed under that path.
- An evicted handle reopens by its one name and accepts only the same
  dev/ino. There is no path re-walk.
- Linux chmod's last resort fchmods a fd opened through the checked name.
  Linux link fails with EPERM rather than link a name.
- A blocking FIFO open waits on the object itself. The FIFO rendezvous is
  keyed by NodeID. `bind.Bind` holds its root.

## Done in round 2

1. The image root's writable layer is `hostfs.NewOwnedDir(upper)` on Linux and
   darwin (`internal/sandbox/upper_unix.go`).
   - Windows keeps `NewHostDirFS(upper, fs.hostFS)` (`upper_windows.go`),
     because its host backend makes the upper case-sensitive.
   - The overlay keeps its own generations, so nothing was lost by dropping
     the CachedFS for the upper.
   - The full suite is green, and the benchmarks are not slower (table below).
2. The working and root directories are held locations: `procFs.cwd/root` are
   `dirRef{loc namespace.Loc, gone, pin}` (`lx_fsx.go`).
   - `loc.Node` is held, and `loc.Path` is where the directory was last found.
   - `dirRef.now` calls `Namespace.Locate`, which works in two steps:
     - It returns the location while `loc.Path` still resolves to the same
       FS and NodeID.
     - Otherwise it asks the FS (the new `core.Locator`) where the node is
       now, and checks that answer by resolving it under each mount point of
       that FS.
   - `hostfs.(*HostDirFS).Locate` (`locate_unix.go`) climbs the held
     descriptor's `..` chain. At each level it finds, with `idAt`, the name
     that reaches the child, until it reaches the root handle's id.
   - `getcwd`, a relative walk from AT_FDCWD (`relStart`), and
     `/proc/<pid>/cwd` all use `cwdNow()`, so the cwd follows a rename made
     by anyone.
3. Removed-cwd semantics, as on Linux. `deadCwd` covers "." / "" / "./."
   from a working directory that no path reaches:
   - `walkLocAt` returns the held Loc, so stat, statx and every lookupLoc
     user act on the dead directory.
   - `statx` with AT_EMPTY_PATH stats the held node.
   - `faccessat2` checks access on the held node (`dacAccessInfo`).
   - `openPath` opens the held directory (`openDirLoc`, split out of the
     directory branch). A write or create gets EISDIR.
   - getdents of a directory whose node has `Nlink == 0` fails ENOENT
     (`dirents`).
   - "./x" and mkdir in the dead directory fail ENOENT.
4. Link counts (commit f52c1d7):
   - memfs counts a directory's name, and a removed directory reports 0.
   - hostfs sets `removed` on laboon's own unlink and rename-over, and a
     removed directory stats `Nlink 0`, which darwin's fstat does not report.
     The host's 0 is kept; Windows floors to 1 (`nlink_*.go`).
   - overlayfs reports nlink 1 only for a directory merged from more than one
     layer, as Linux `ovl_getattr` does.
   - `nodeStat` no longer raises 0 to 1.
5. Tests:
   - `testdata/cwdident.c`, in `dead_dot`: stat, AT_EMPTY_PATH, access,
     "./x", mkdir, open "." and getdents, before and after a new directory
     takes the removed one's path.
   - The new `outside` mode of cwdident.c:
     - The guest prints "ready" and waits on stdin. Meanwhile
       TestCwdFollowsOutsideRename renames the host directory o to q.
     - The guest then checks getcwd, a create in the cwd, `..`, and
       `chdir ..`.
   - Both modes pass natively on Linux (scratchpad/h5/native.sh).
   - hostfs: TestLocateFollowsOutsideRename.

## Gates (branch head ece14d6)

- vet: clean on 6 targets. The only finding is the pre-existing
  mem_windows.go:525.
- linux/amd64, logs in scratchpad/h5: full ./internal/sandbox is ok in
  sb2.log (76 s). filesystems/..., namespace, core, root and oci are ok in
  pk2.log.
- darwin/arm64:
  - hostfs: PASS.
  - Targeted tests PASS: TestCwdIdentity, TestCwdFollowsOutsideRename,
    TestFifo*, TestChrootConfined and TestOPath*.
  - Full suite: only TestMmapLazy{Private,Sigbus,Fork} fail, as on base,
    because the pager is Linux-only. TestNode passes when run from x/y with
    testdata/node staged.
  - mac:~/wfv4-handles has been removed.
- windows/amd64 and windows/arm64:
  - hostfs: PASS.
  - TestFifo*, TestOPath* and TestChrootConfined: PASS.
  - On the x64 VM, TestFifoReuse failed: the stub exited with 0x82 after
    120 s. The round-1 binary fails the same way, and the VM CPU was at 99%,
    so this is load. It passes on arm64.
  - TestCwdIdentity (the dead_dot part) and TestCwdFollowsOutsideRename FAIL
    on Windows. This is the Windows open item below.
  - Dirs: C:\Users\samy\wfv4-handles on both VMs (run.ps1, one.ps1,
    hfs.ps1). The guests there are cwdident.x64/.a64 from scratchpad/h5.
- Benchmarks at load ~5, base.test is 164ff8e, interleaved twice, ns/op:

| benchmark | base | new |
| --- | --- | --- |
| StatBindDeep | 37-41k | 7-9k |
| StatResolve | 5.5k | 4.2-4.7k |
| StatTmpfsDeep | 0.6-1.0k | 1.1k |
| StatNoRootDeep | 1.06k | 0.6-1.0k |
| StatDirect | 0.6-1.2k | 0.6-1.1k |

  These are within noise or faster. None of them measures a relative walk
  from a chdir'd cwd, which now pays one extra cached Resolve (Locate's
  check). Add such a benchmark if it matters.

## Not done: exact next steps, in order

1. Windows cwd identity: TestCwdIdentity and TestCwdFollowsOutsideRename
   fail there.
   - Windows hostfs needs a `Locate`, for example from
     GetFinalPathNameByHandle on a held directory handle, relative to the
     root's.
   - A held directory node must stat and open after its removal, which
     needs a handle-held node.
   - It must report `Nlink 0` once removed. The `removed` flag in handle.go
     is the model; `nlink_windows.go` floors to 1 today.
2. O_PATH descriptions still use pathFD, pinned, pinLower, pinCopy, pinUp and
   roMount. They live in `lx_fsopen.go` (the opath branch),
   `opath_linux.go`, `lx_procfs.go` around 598-640, `lx_exec.go:271` and
   `lx_fdref.go:41`.
   - Replace them with `d.pathNode` (`core.Hold`) plus an `opathOps`
     fileOps. Reopen through `pathNode.Open`.
   - A readonly node refuses a write open, so roMount goes.
   - Move the anonymous copy-up of a lower file whose name is gone into
     overlayfs.
   - Test an O_PATH reopen after rename and after unlink, in /tmp, a bind
     and memfs.
3. Directory descriptions are still path-based:
   - `d.name()` is the start of an openat(dirfd, ...), and
     `readDirNS(d.name())` lists by path.
   - Give a dir description a held Loc, as the cwd has, and make
     `startDir` use `Locate`.
   - Then an open dirfd follows an outside rename. getdents lists through
     `dirNode` instead of returning empty for an impostor; Linux lists the
     original, or ENOENT once it is removed.
   - fchdir already passes the description's node.
4. The chroot root holds its node, but `chrootRoot()` reads `loc.Path`. It
   follows laboon's renames (moveCwds), but not outside ones. Use `now()`
   there if a per-walk Locate is affordable.
5. Overlay `Locate`: an image-root directory is changed only by laboon, so
   it is not needed yet. A bind made by mount(2) (`bind.Bind`) does not
   forward `Locate`; add the forwarding by subtracting the bind root's rel.
6. A cwd that is alive but unreachable (moved out of every mount) reads as
   removed. On Linux, getcwd gives "(unreachable)", and names below the
   directory still resolve. This needs walks that start at the held node,
   not at a path: `Walk` would need a held start Loc. Today a relative walk
   joins the verified path.
7. Image root identity-swap race test, cwdident-style, on /tmp. The upper
   now has handles, so it should pass. It has not been written.
8. Namespace mountpoints hold nothing: mounts are keyed by path. Hold the
   mountpoint node from Mount to Unmount, minding the per-guest vns copies.
9. darwin linkAt keeps a check-link-check window, which the platform cannot
   close.

## Decisions

- One handle per looked-up name, and reopen checks dev/ino.
- An OwnedDir is trusted within an epoch. Other trees re-confirm each name.
- A held directory is located by its path first. Only when that path no
  longer reaches it does the FS's `Locate` run (the slow path, for outside
  renames).
- A dead cwd is "." only. Every name below it is ENOENT, and ".." is the
  parent of the last path.
- A removed directory has `Nlink 0` on every backend that can tell. Windows
  floors to 1 until its handles exist.
