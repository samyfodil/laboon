# Handover: wf/vfs-handles (stage 1, Linux + darwin)

Base: wf/vfs-complete (2c72341).

## Done

- `core.Holder` / `core.Hold(n)`: the release contract. A node kept past the
  call that found it (cwd, root, O_PATH fd, mountpoint) is held and released
  exactly once. The overlay holds every layer node backing it.
- `filesystems/hostfs/handle.go`: a `HostNode` over a raw host tree (Dir,
  OwnedDir/tmpfs, hostRoot, program dirs) carries a `nodeRef` to a refcounted
  `hostHandle`. Every lookup goes through the parent's handle; every node op
  goes through its own handle.
  - Linux (`handle_linux.go`): an O_PATH|O_NOFOLLOW descriptor from
    `openat2(parent, rel, RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS)`. Open and
    chmod go through `/proc/self/fd/N`, utimes through `AT_EMPTY_PATH`, link
    through `/proc/self/fd/N` with `AT_SYMLINK_FOLLOW`.
  - darwin (`handle_darwin.go`): an O_SEARCH descriptor for a directory. A
    non-directory is (parent handle, name) and holds its parent. Fifo and
    socket creation go through `inDirFd` (the existing fchdir dance, now
    shared).
  - Windows: no handleHost. It keeps the winwalk path, and Hold is a no-op.
  - Budget: one process-wide table. It holds `nofileLimit()/4` descriptors,
    clamped to [64, 8192] (getrlimit, no env). Referenced handles (holds and
    ops in flight) are never closed. Unreferenced ones go by a clock sweep,
    and the sweep runs at most every budget/4 adds. Removing or renaming over
    a name closes the idle handles of that object (`handles.unpinned`), so a
    deleted file's storage is freed. The match is by dev/ino, and it is safe
    because a handle's object cannot be reused while the handle is open.
  - An evicted unheld node rebinds by its path, which is a fresh lookup. If
    that lookup reaches another object (a different dev/ino from the node's),
    the operation fails ENOENT instead of acting on it; a match is never taken
    as proof of identity beyond what a fresh lookup gives. This is the
    deliberate ceiling: only held nodes keep their object past the eviction
    horizon. The upgrade path is Namespace walks/caches that Hold/Release
    nodes (a dcache).
- cmd/laboon RLIMIT_NOFILE: no code was added. Go's `syscall` package init
  already raises the soft limit to the hard limit (minus 1) in every Go
  binary on Linux and darwin (`$GOROOT/src/syscall/rlimit.go`), so the
  budget sees the raised limit.
- sandbox `procFs` (`lx_fsx.go`):
  - cwd and root are `dirRef{path, gone, pin}`. The pin holds the node.
  - `users` refcounts the guests sharing a procFs:
    - `child()` shares it.
    - fork, unshare and the non-CLONE_FS clone call `setPfs(clone)`.
    - CLONE_FS calls `setPfs(share)`.
    - `release()` calls `setPfs(nil)`.
    - closeRange(UNSHARE) drops only the old descriptor table
      (`dropFtable`), keeping the context, vcpu and address space.
  - `moveCwds` moves the cwd and the root with CompareAndSwap.
  - `removedDir` marks a cwd/root gone on rmdir, and on a rename that
    replaces a directory.
  - A gone cwd behaves as on Linux:
    - getcwd returns ENOENT.
    - /proc/pid/cwd reads "path (deleted)".
    - A relative path whose first name is not ".." fails ENOENT, even after a
      new directory takes the old path.
    - "../x" walks from the parent (`relStart`, used by walkLocAt and
      resolveHow).
- Tests:
  - `filesystems/hostfs/handle_unix_test.go` (linux + darwin): dir identity
    across a swap for lookup, create, mkdir, rename, unlink, chmod, utimes
    and readdir; a removed dir replaced by a symlink acts on nothing; the
    budget holds over 100k lookup+open+close (fd count stable); a held node
    survives eviction.
  - `handle_linux_test.go`: a file node opens and chmods the looked-up file
    after a rename-over, and refuses link of the now-unlinked file as Linux
    does; remove and rename-over close the pins.
  - `testdata/cwdident.c` + `internal/sandbox/cwdident_test.go`
    (TestCwdIdentity, in the overlay /tmp, a host bind and memfs): rename
    above the cwd, rmdir'd cwd semantics, a replaced cwd, and
    close_range(UNSHARE) keeping the cwd.
  - `TestTmpLayerRefusesSwappedSymlink` was updated: nodes now act on the
    renamed-away objects, never on the host directory behind the symlink.

## Gates run

- Linux amd64: full `./internal/sandbox/` green, plus filesystems/core/
  namespace/root; see the final run in the structured result.
- mac (darwin/arm64): hostfs tests PASS (handle tests included). The sandbox
  suite was run with `-test.skip TestTerminalInput`.
  - TestTerminalInput hangs on base too, under ssh without a tty.
  - TestMmapSharedOTrunc and TestMmapSharedRemapFd fail identically on base
    (wf/vfs-complete).
  - sockwhite, ttyraw and stdoutgone guests are not staged in the prebuilt
    dirs. Once sockwhite was built and staged, TestSocketBindOverWhiteout
    passed.
- Windows x64: hostfs tests PASS; TestCwdIdentity and TestChrootConfined
  PASS.
- go vet for all six GOOS/GOARCH: clean, except
  internal/sandbox/mem_windows.go:380/511 (unsafe.Pointer), which is
  pre-existing on base.

## Benchmarks (Linux, load ~4.5 before / ~7 after, so treat as indicative)

| benchmark | before | after |
| --- | --- | --- |
| StatTmpfsDeep | ~4.1 us | ~1.0 us |
| StatNoRootDeep | ~3.7 us | ~1.05 us |
| StatBindDeep | ~14.5 us | ~10 us |
| StatDirect | ~0.95 us | ~1.2 us |
| StatResolve | ~5.8 us | ~5.8 us |
| HReadDir | ~3.6 ms | ~2.4 ms |

StatDirect and StatResolve go through the overlay. Its upper is path based,
so those two stay within noise. HLstatDeep and HOpenDeep are path-level and
unchanged in code (3.3-4.4 us before, 2.0-2.4 us after, all noise).

Logs:
/tmp/claude-1000/-home-samy-Documents-laboon/e75e51a8-f5dd-4382-82c3-345c816bc966/scratchpad/wfvh/bench-{before,after}.txt.

## Not done / next steps

1. The image-root overlay upper (`lx_fs.go` setupOverlay) still uses
   CachedFS, which is path based, so the guest's main writable tree has no
   handles. Give the upper a raw LinuxFS/DarwinFS (handles) and keep
   CachedFS for the lower only. This needs care with CachedFS's `absent`
   map for upper paths and with the shared-invalidation comment there, so
   measure StatResolve before and after.
2. O_PATH dfiles (`lx_fsopen.go` opath branch, `opath_linux.go`) still hold
   a separate host O_PATH fd (`pathFD`). Replace it with `core.Hold(loc.Node)`
   plus Node.Open for exec/reopen. Directory O_PATH fds hold nothing yet.
3. The Namespace is path based. A walk starts from a cwd *path*, and the pin
   only guarantees the object. So a cwd moved by a writer outside laboon
   (host bind) is not followed, and "." of a gone cwd fails ENOENT where
   Linux stats the dead directory. Fixing both needs Walk.Start to be a held
   Loc (dentry parent chain).
4. Bind mounts (`filesystems/bind`) do not hold their root node yet, and the
   namespace mountpoints hold nothing.
5. `HostNode.p` is the name at lookup time. `changed()` (OwnedDir gens) is
   keyed by it, so a dir node held across a rename of its ancestor would bump
   a stale hash. Today no held node is passed as a directory to
   Create/Remove/Rename (the sandbox resolves the parent fresh), but keep
   this in mind when Walk starts taking held nodes.
6. Fixed in review: `closeRange(UNSHARE)` used to call `g.release()`, which
   also dropped the vcpu and the mm reference of a live guest (System V
   attaches detached; on darwin the memory socket closed). cwdident.c now
   checks shm_nattch and a shared file mapping after the unshare.

## Decisions

- Handles are created only for HostDirFS over a raw handleHost backend.
  CachedFS (the overlay lower, which is immutable) stays path based.
- Regular open files do not hold their node: the open host file already
  pins the object, and holding would cost a second descriptor per open file.
- An evicted unheld node rebinds by its path (a fresh lookup) and fails if
  that reaches another object (`TestEvictedNodeNeverReachesSwappedObject`).
