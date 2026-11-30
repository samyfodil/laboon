# Handover: wf/vfs-handles2 (stage 1, continued)

Base: wf/vfs-complete (d7b7a20). Read HANDOVER-handles.md first: it still
describes the handle machinery and its decisions.

## Done on this branch

- Linux hostfs opens without the host's /proc (`handle_linux.go`).
  - A non-directory's handle now keeps its parent handle and name, as darwin's
    does (`newNamedHandle(fd, parent, name, id)`).
  - openH: a directory opens below its own descriptor (`openat2(fd, ".")`).
    Any other object opens by (parent, name) with openat2
    RESOLVE_BENEATH|NO_SYMLINKS, and the opened descriptor's dev/ino must be
    the node's, or the open is dropped. Non-fifos open O_NONBLOCK first, so
    an impostor fifo cannot block the open, and the flag is cleared after.
    O_TRUNC is held back from the name open and applied (ftruncate, or a
    checked writable open for O_RDONLY|O_TRUNC) only once the descriptor is
    the node's; a name open that fails while the name reaches another object
    counts as ENOENT, so the /proc fallback still reaches the node's file
    (reviewer fixes 2151035, c4cc8bf; tests TestTruncatingOpenSparesImpostor,
    TestTruncatingOpen, TestOpenPastFifoImpostor).
    Only when the name no longer reaches the object (renamed or unlinked)
    does it fall back to the /proc magic link, which is what a reopen of
    /proc/self/fd/N does on Linux. With no /proc that case fails ENOENT.
  - chmodH tries, in order: fchmodat2(AT_EMPTY_PATH) (kernel 6.6+), the
    /proc link, then (parent, name) checked against the node's identity.
  - linkAt tries the /proc link (AT_SYMLINK_FOLLOW). On ENOENT it falls back
    to a (parent, name) link that is checked before and after, and undone if
    the name reached another object.
  - Test: `TestHandlesWithoutProc` points procFd at a missing directory and
    disables fchmodat2. It checks open, chmod and link, and that a swapped
    name is refused.
- darwin non-directory handles (`handle_darwin.go`).
  - stat, readlink, chmod, utimes and link first check that (parent, name)
    still has the node's dev/ino (`named`), and fail ENOENT otherwise.
  - open checks the opened descriptor (`sameObject`), with the same
    O_NONBLOCK-first rule.
  - Test: `TestFileSwapNeverActsOnImpostor` (linux + darwin).
- sandbox: setCwd/setRoot take the node, and the check's node is the one
  pinned. There is no second resolution, except an O_PATH directory open,
  whose dirNode is a second Resolve of its path (the whole open path is still
  path-based). dirNode is a bare Node, not held: the hold is taken at fchdir,
  so it belongs with the O_PATH node-pin step below.
  - chdir, chroot and pivot_root use `enterable` (one lookupLoc plus a Kind
    check).
  - applyInitDir does one Resolve.
  - fchdir uses `dfile.dirNode`. It is set by directory opens and by
    directory O_PATH opens. A description made by a /proc reopen or a dup
    copy has no dirNode, and fchdir then pins by path.

## Gates run

- go vet for all six GOOS/GOARCH over ./... and ./cmd/laboon/...: clean.
- linux/amd64:
  - hostfs: PASS.
  - Targeted TestCwdIdentity, TestChrootConfined: PASS.
  - Full sandbox package log (first run):
    /tmp/claude-1000/-home-samy-Documents-laboon/e75e51a8-f5dd-4382-82c3-345c816bc966/scratchpad/h2/sandbox-full.log
- mac (darwin/arm64), in ~/wfv-handles2:
  - hostfs: PASS.
  - TestCwdIdentity, TestChrootConfined, TestOPathExec, TestOPathReadOnly:
    PASS.
- Windows x64, in C:\Users\samy\wfv-handles2:
  - hostfs: PASS.
  - The same four sandbox tests: PASS.

- Full linux/amd64 sandbox package: green twice (76 s, then 80 s after the
  last hostfs change).
  - In one earlier run, at load average 8, TestPtraceFollow hit its 60 s
    context and was killed. An isolated rerun right after failed the same
    way.
  - It then passed 206 times: 6 single runs, -count=20, and 6 concurrent
    -count=30 runs. It also passed once on base.
  - This branch does not touch ptrace. Treat it as a load-sensitive flake
    to watch, not as fixed.
- A Linux file handle keeps the whole rel path below the directory it was
  looked up from, so the lookup is a single openat2. An earlier per-component
  version made StatBindDeep 3.4x slower.

## Benchmarks (linux/amd64, load average about 5; base is wf/vfs-complete)

| benchmark | base | this branch |
| --- | --- | --- |
| StatBindDeep | 8.1 us | 8.2-8.8 us |
| StatTmpfsDeep | ~1.0 us | 0.78-0.80 us |
| StatNoRootDeep | ~1.05 us | 0.80-0.84 us |
| StatDirect | ~1.2 us | 0.74-0.84 us |
| StatResolve | ~5.8 us | 5.4-5.6 us |
| HReadDir | ~2.4 ms | 1.8 ms |
| HLstatDeep | about 2 us | 1.56 us |
| HOpenDeep | about 2.2 us | 1.41 us |

Only StatBindDeep was re-measured on base in this session. The other base
figures are the "after" column of HANDOVER-handles.md, taken at a different
load, so those rows are indicative only.

## Not done / next steps (in order of value)

1. Walks start from the pinned object. Today every syscall handler resolves
   to a guest path string, then acts by path (lstatGuest, openPath ...).
   What remains:
   - `namespace.Walk` needs a `StartLoc` (a held Loc) whose ".." is the
     object's current parent.
   - The handlers need to carry the Loc they resolved instead of re-resolving
     the string.
   - Then a cwd moved from outside laboon is followed, and "." / "" /
     AT_EMPTY_PATH from a removed cwd act on the dead directory (Linux: stat
     ".", open "." O_RDONLY and fchmod all work, "./x" is ENOENT).
   - Suggested first cut: in `relStart`, when the cwd is gone and p cleans to
     ".", hand back the pinned node. This needs the callers (stat, open,
     chmod, getdents) to take a Loc. walkLocAt already returns one, so start
     with statLoc and the open path, which already take loc.Node.
2. O_PATH descriptions still hold `pathFD` (opath_linux.go) or `pinned`.
   - Replace both with `core.Hold(loc.Node)` plus a Node.Open reopen.
   - Drop `d.roMount` for O_PATH (the read-only wrapper refuses).
   - Linux node opens no longer need /proc, so reopen-by-node also works
     nested.
   - The remaining /proc users in the sandbox are opath_linux.go:62/117
     (reopen of pathFD) and hostfs_linux.go hChmod/reopenOf.
3. Image-root overlay upper (lx_fs.go setupOverlay) is still a path-based
   CachedFS. Give the upper a raw LinuxFS/DarwinFS (handles) and keep CachedFS
   for the lower. Watch the `absent` map and measure StatResolve.
4. Bind mounts and namespace mountpoints hold no node.
5. `HostNode.p` is stale after an ancestor rename, so changed()/OwnedDir gens
   can bump a stale key. This becomes live once walks take held nodes (item
   1).
6. A handle's (parent, name) is not updated when laboon itself renames the
   object.
   - Linux: an open of a renamed file falls back to /proc. With no /proc it
     fails ENOENT.
   - darwin: it fails ENOENT, which is no worse than before, when it acted on
     whatever had the old name.
   - Fix: on renameAt, have `handles` rebind the moved object's handles.
     `parent`/`name` would then need to be atomic, as readers do not lock.
7. Tests still owed: cwd follows an outside rename (needs item 1),
   removed-cwd "." semantics (item 1), O_PATH reopen after rename/unlink
   (item 2), identity-swap races on the main writable tree (item 3). The
   100k-open handle budget is covered by the existing
   `TestHandleBudgetStable` in handle_unix_test.go.

## Decisions

- Linux keeps the O_PATH descriptor as the identity pin and adds
  (parent, name) only for opening. /proc remains only as the fallback for an
  object whose name is gone, which is Linux's own /proc/self/fd/N reopen
  semantics, never the common path.
- The O_NONBLOCK-first open is used for every non-fifo, so a swapped-in fifo
  cannot wedge the supervisor before the identity check.
