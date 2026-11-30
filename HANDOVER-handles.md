# Handover: wf/vfs4-handles (stage 1, Linux + darwin), after round 1

Branch wf/vfs4-handles, based on wf/vfs-complete 164ff8e. Commits:
c58e342 (handle tree), 4ef81ab (aliased names), 510b637 (FIFO identity),
47eb2de (bind holds). This file replaces HANDOVER-handles2.md (deleted).

## Done this round

1. hostfs handles are a tree of single names (`filesystems/hostfs/handle.go`).
   - Every handle except a root keeps `link{parent, name}`: one name in its
     directory's handle. A directory keeps its looked-up children in `kids`
     (one handle per name, under `kmu`), as a dentry does.
   - A lookup walks one name at a time (`walkH` -> `child`).
     - An OwnedDir with exact names trusts a cached child within an epoch.
       `OwnedDir.Touch` bumps the epoch, and `seen` records the epoch.
     - Any other tree re-confirms the name: `idAt` must equal the child's id,
       and the child's open fd keeps that inode from being reused.
     - An OwnedDir whose host aliases names (darwin, case-insensitive) is
       untrusted. TestOwnedDirWalkAliasedName needs that.
   - Linux deep lookups in a tree others change go through `deepH`. One
     openat2 of the whole rel (RESOLVE_BENEATH|NO_SYMLINKS) finds the object.
     It is filed under the cached parent only after `idAt(parent, leaf)`
     matches. Otherwise the walk goes name by name. This is the lookup
     itself; no operation after the lookup resolves a multi-component path.
   - Create, Link, Remove and Rename update the tree under the directory's
     `kmu`. Rename uses `lockPair` and `moved`.
     - A node follows laboon's own renames: `HostNode.at()` returns the
       current path.
     - `changed()` files OwnedDir gens under the directory's current path.
     - The making locks are keyed by (dir handle, name), not by path.
   - Eviction (budget clock) closes the fd of an unreferenced handle.
     - The next use reopens it through `reopen`: one openChild in the parent
       (itself reopened if needed), accepting only the same dev/ino. There is
       no `lookupFromRoot` and no path re-walk.
     - A name laboon removed, or one found to reach another object, sets
       `gone`, and a closed `gone` handle is never reopened.
     - Ceiling, documented: an unheld node whose fd was evicted does not
       follow an outside rename (the reopen fails ENOENT). Held nodes keep
       their fd and follow everything.
   - Memory: `nodeRef` counts nodes per handle (`runtime.AddCleanup`).
     - `prune` drops a handle once no node names it, its fd is closed and it
       has no kids. Eviction hands such handles to `go pruneAll`, because
       the caller may hold a kmu.
     - `prune` takes `d.kmu` and then `h.kmu.TryRLock`, never blocking, so it
       cannot deadlock against `lockPair`.
   - Linux (`handle_linux.go`):
     - A non-directory opens by its name, always nonblocking first, and is
       checked by dev/ino. If the name no longer reaches it, the open falls
       back to /proc/self/fd.
     - A blocking fifo open goes through /proc on the object itself, so it
       never waits on an impostor.
     - The chmod last resort fchmods a fd opened through the checked name.
       There is no name chmod, so no TOCTOU. A socket has no last resort.
     - link: /proc link first, then AT_EMPTY_PATH (CAP_DAC_READ_SEARCH).
       Otherwise it fails EPERM rather than link a name, or ENOENT if nlink
       is 0.
   - darwin (`handle_darwin.go`):
     - A non-directory is reached by (parent, name), checked on every use
       (`withName`).
     - Opens are nonblocking first, with an identity check.
     - linkAt keeps its check-link-check-undo. darwin has no fd link.
2. sandbox FIFO rendezvous (`fifo_unix.go`).
   - It is keyed by the FIFO's NodeID, as Windows already did, not by path.
   - The node is resolved once, held across the wait, and opened. Before,
     the open re-resolved gp after the wait.
   - Test TestFifoIdentity (testdata/fifoident.c) fails on base 164ff8e and
     passes on this branch. It matches native Linux.
3. `filesystems/bind`: `Bind` holds its root for the bind's lifetime, freed
   by `AddCleanup`. Test TestBindHoldsItsRoot, in hostfs, fails without the
   hold.
4. New hostfs tests:
   - TestRenamedNodeOpensWithoutProc: laboon renames, then eviction, with no
     /proc.
   - TestBlockingFifoOpenWaitsOnItsObject.
   - TestOwnedDirGenFollowsRename.
   - TestHandlesWithoutProc: link now expects success or EPERM.
   - The eviction tests use `evictAll(t)`, because a repeated lookup no
     longer creates handles.

## Gates run (all on the branch head before this file)

- vet: clean for 6 targets over ./... ./cmd/laboon/.... The only finding is
  the pre-existing mem_windows.go:525 unsafe.Pointer.
- linux/amd64:
  - Full ./internal/sandbox: ok, in sb2.log and sb3.log under
    scratchpad/h4.
  - Also green: hostfs (with -race on the handle tests), filesystems/...,
    namespace, core, root package, oci.
- darwin/arm64, in mac:~/wfv4-handles (remove it when done):
  - hostfs: PASS.
  - Full sandbox suite (`-test.skip TestTerminalInput`): only
    TestMmapLazy{Private,Sigbus,Fork} fail. They are known on base: the
    pager is Linux-only.
  - TestNode passes when run from x/y with testdata/node staged.
  - TestFifoIdentity, TestCwdIdentity, TestChrootConfined and TestOPath*
    pass.
- windows/amd64 and windows/arm64, in C:\Users\samy\wfv4-handles:
  - hostfs: PASS.
  - TestFifoIdentity, TestFifo*, TestCwdIdentity, TestChrootConfined and
    TestOPath*: PASS.
  - The guests used are in scratchpad/h4/gx64 and h4/ga64.
- Benchmarks were run interleaved base/new. Load averaged 22-35, so they
  are very noisy. All were within noise of base; StatBindDeep looked slower
  until `deepH`, and now equals base.

| benchmark | base | new |
| --- | --- | --- |
| StatTmpfsDeep | 0.9-3.4 us | 0.9-2.5 us |
| StatNoRootDeep | 0.9-2.5 us | 1.0-2.5 us |
| StatResolve | 5.2-35 us | 5.2-12 us |
| StatBindDeep | 14-27 us | 15-19 us |
| HLstatDeep | 1.7-2.1 us | 2.0-2.6 us |
| HOpenDeep | 1.8-2.4 us | 1.8 us |
| HReadDir | 2.7-4.4 ms | 2.7-2.9 ms |

  - Base tree: scratchpad/h4/base (git archive 164ff8e).
  - Test binaries: h4/base.test, h4/new.test, h4/hbase.test, h4/hnew.test.
  - Re-measure on a quiet machine before the final gate.

## Not done: exact next steps, in order

1. The namespace walk starts from a held object, not a path (the core of
   stage 1). procFs cwd and root are still `dirRef{path, gone, pin}`, and
   every handler resolves a guest path string. The done criterion needs
   cwd, root and O_PATH to hold node references only. Proposed design:
   - Add a dentry-like `namespace.Loc` chain: `Loc{FS, Node, parent *Loc,
     name string}`, with `Walk.StartLoc` and `Walk.RootLoc` taking held
     Locs.
     - ".." is `parent`, clamped at RootLoc.
     - The mount crossing at a child is looked up by the mount table keyed
       by (parent Loc identity, name), or keep the path key and derive the
       path from the chain.
   - Get the current path of a held hostfs dir from its handle:
     `hostHandle.path()` covers laboon renames. For outside renames, the
     handle can walk ".." by fd (openat(fd, "..") plus a readdir scan for its
     ino) up to the root handle's id. Add it as a hostfs Node method, for
     example `CurrentPath() (string, bool)`, and use it for getcwd when the
     cached path no longer resolves to the pinned node.
   - Then "." / "" / AT_EMPTY_PATH from a removed cwd return the pinned
     node. relStart already special-cases ".."; return a Loc there.
     Handlers must take a Loc: stat, statx, open, fchmodat, utimensat and
     faccessat. Linux behaviour: stat "." works, open "." O_RDONLY works,
     getdents on it is ENOENT (IS_DEADDIR), and "./x" or mkdir are ENOENT.
   - Tests still owed: cwd follows an outside rename (a host bind renamed
     by the test between two guest steps; sync over a pipe), and the
     removed-cwd "." semantics. Extend testdata/cwdident.c and check it
     against native first: `gcc -static-pie testdata/cwdident.c` and run it.
2. O_PATH descriptions (`lx_fsopen.go` opath branch, `opath_linux.go`,
   `lx_procfs.go` around 598-640, `lx_exec.go:271`, `lx_fdref.go:41`) still
   use `pathFD`, `pinned`, `pinLower`, `pinCopy`, `pinUp` and `roMount`.
   - Replace them with `d.pathNode` (from `core.Hold(loc.Node)`, released
     in `release`) plus a new `opathOps` fileOps. Today `opsFor` returns nil
     for O_PATH, and 33 `fx.opath` checks are spread over the handlers.
   - Reopen goes through `pathNode.Open(flags)`. readonly.ReadOnly's node
     refuses a write open, so `roMount` goes.
   - A write reopen of a lower-only file whose union name is gone needs an
     anonymous copy-up in overlayfs. Today copyUpPin/copyUpPinned do it in
     the sandbox; move that into the union (stage 3, "union owns upper").
   - fchdir uses `dirNode`, which is not held. Hold it in the O_PATH
     description.
   - Test: an O_PATH reopen after rename and after unlink, in /tmp (union),
     a bind and memfs.
3. The image-root overlay upper (`lx_fs.go:244`) is still
   `NewHostDirFS(upperDir, fs.hostFS)` over the shared CachedFS, which is
   not a handleHost, so there are no handles there.
   - Giving it `NewRawHostFS(upperDir)` loses the CachedFS invalidation the
     Namespace's resolve cache relies on (genOf of the overlay). The upper
     would first need to be an OwnedDir-style gens source, and the overlay
     gen would have to combine it.
   - Measure StatResolve and node startup before and after.
   - Then add the identity-swap race test on /tmp of the image root,
     cwdident-style.
4. Namespace mountpoints hold nothing: mounts are keyed by path. Hold the
   mountpoint node at Mount and release it at Unmount. Mind the per-guest
   vns copies, which share FS objects.
5. darwin linkAt still has a check-link-check window, which the platform
   cannot close.

## Decisions

- One handle per looked-up name. Nodes reach their object through it. A node
  never acts on another object, and reopen checks dev/ino.
- An OwnedDir with exact names is trusted within an epoch, matching the
  namespace's own resolve-cache assumption. Every other tree re-confirms
  each name.
- Without /proc or CAP_DAC_READ_SEARCH, Linux link fails EPERM rather than
  race on a name.
- The FIFO rendezvous is per object (NodeID), as on Windows.
