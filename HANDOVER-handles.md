# Handover: wf/vfs4-handles (stage 1), after round 5

Branch wf/vfs4-handles, based on wf/vfs-complete 164ff8e.

- Rounds 1-4: c58e342 .. e3f2600 (handle tree, FIFO identity, held cwd/root,
  O_PATH holds its node, Windows held pins, POLLNVAL for O_PATH, mounts stay
  on their directory). Details of those rounds are in git log.
- Round 5:
  - 10b606f namespace: a relative walk begins at the held directory.
  - b8c32da namespace: a walk from a path-bound node begins where its object
    is now (Windows).

## How it works now

Walks (round 5, `internal/namespace/namespace.go`):
- `Walk.From` (a held `Loc`): a relative walk begins at that node.
  `walkFrom` first tries the cache: when the start path still reaches the
  node (`reaches`, no clone) and the joined path resolves at the same
  generation, that answer is used. Otherwise `walkIn` walks from the node.
- A removed start (dir, nlink 0): "." gives the node, a name below gives
  ENOENT, ".." walks from the parent of the path it had.
- `Loc.Dir`: for a missing final name reached a name at a time, the
  directory it was looked up in. `createFile` (O_CREAT) creates there, not
  at a re-resolved `path.Dir(gp)`; `openPath` skips the lstat re-walk when
  the walk already found the name missing.
- `core.PathBound` / `IsPathBound`: a node that reaches its object by its
  path (Windows `HostNode` with `ref == nil`; an overlay node with such a
  layer). The walk from one begins at `ns.Locate(from)`, which is the node
  the path reaches now.
- Sandbox `relStart` returns the start path and the held `Loc`: the cwd pin
  (`c.pin.node`, unless `gone`) or a directory description's held node.
- Directory descriptions hold their node (`dfile.dirFS`, `dfile.dirRel`,
  released in `lx_fdref.go` with `pathRel`).

Overlay (round 5, `filesystems/overlayfs/overlay.go`):
- `overlayNode.p` is an `atomic.Pointer[string]`, read with `path()`.
- `dirTop(d)`: the directory's own top-layer object when it has one,
  else the copy-up at its path. A lower-only directory cannot have been
  renamed, because a rename copies its tree up first.
- `child(d, name)`: the node after a create, looked up from d, not by path.
- `moved` (Rename and RenameExchange through the overlay) moves the path of
  every held node at or below the renamed name. `changedIn` bumps dirGens
  at the nodes' current paths.

## Gates (head b8c32da plus this handover)

Logs in
`/tmp/claude-1000/-home-samy-Documents-laboon/e75e51a8-f5dd-4382-82c3-345c816bc966/scratchpad/h8`.
- vet: clean on 6 targets (`./... ./cmd/laboon/...`), apart from the
  existing mem_windows.go:525.
- linux/amd64: full `./internal/sandbox` (sb3.log, 89 s),
  `./internal/namespace` and `./filesystems/...` ok (sb2.log).
  - `-race` for overlayfs, namespace, and the sandbox tests
    TestCwdSwapRace, TestCwdIdentity, TestOPath* and TestMountMove: clean.
- New tests:
  - TestCwdSwapRace (testdata/cwdswap.c, verified natively) fails without
    the held start (about 100 misplaced names in /tmp and 2000 in /bind)
    and passes with it.
  - TestWalkFromHeld (namespace) and TestOverlayHeldDirFollowsRename
    (overlayfs).
- darwin/arm64 at 10b606f (mac:~/wfv4-handles, removed after):
  - hostfs, namespace and overlayfs PASS.
  - TestCwd{Identity,SwapRace,FollowsOutsideRename}, TestFifo*,
    TestMountMove, TestOPath*, TestChrootConfined and TestProcExe PASS.
  - The arm64 guests were built with zig into h7/ga.
- darwin/arm64 at b8c32da: namespace and the same sandbox list PASS again.
- Windows: at 10b606f, TestCwdIdentity and TestCwdFollowsOutsideRename
  regressed, because by-path nodes were walked from a stale path. b8c32da
  fixes that (PathBound + Locate). Results at b8c32da:
  - windows/arm64 (VM, C:\Users\samy\wfv4-handles, w.ps1): hostfs PASS.
    TestChrootConfined, TestCwdIdentity, TestCwdFollowsOutsideRename,
    TestFifo*, TestMountMove, TestOPath* and TestProcExe PASS.
    TestCwdSwapRace FAILS.
  - windows/amd64 (x64 VM, c.ps1, TestCwd only): TestCwdIdentity and
    TestCwdFollowsOutsideRename PASS. TestCwdSwapRace FAILS (ENOENT creates
    and misplaced names) after 916 s, with host .11 at load 17.
  - TestCwdSwapRace cannot pass on Windows until creates there go by
    identity (next steps, item 1). It is also slow there, so N in
    cwdswap.c may need to be lower.
- Benchmarks: `BenchmarkResolveStat/relativeHeld` (new, From walk) is
  about 1040 ns against 940 ns for `relative` (Start path), with the same
  allocations: the cost of one cache probe. The absolute-path benchmarks do
  not change (the code path is untouched).

## Not done (done criteria still open), in order

1. Windows identity creates: a by-path node can only act by path. Create
   relative to a directory handle opened transiently by file id
   (OpenFileById + NtCreateFile RootDirectory), and do not hold it open:
   NTFS refuses renames above an open directory. Then TestCwdSwapRace can
   pass on Windows.
2. Operations other than O_CREAT open still re-resolve the walk's path:
   - an existing file's open: `lstatGuest(gp)`, `openRest(gp)`;
   - mkdirat, mknodat, symlinkat, linkat, unlinkat and renameat.
   Pass the walk's `Loc` (Node, or Dir for a missing name) through to them,
   the way `createFile` does now. Extend cwdswap.c with mkdirat and
   unlinkat races.
3. The directory description's getdents still reads by path
   (`readDirNS(d.name())`). Use `d.dirNode`.
4. Mounts hold no node:
   - a mount point renamed from outside (the host) loses its mount;
   - other mount namespaces' mounts and Config binds are not moved by a
     rename.
   Hold the mountpoint node in `dynMount` and relocate it with `Locate`.
5. `chrootRoot()` does not use now(). overlay and bind are not Locators,
   so a cwd in the image root renamed from outside is not followed.
   Overlay held paths move only on renames made through the overlay.
6. The /proc fd and exe links show the name at open time.
7. A darwin linkAt check-link-check window (a platform limit). The
   windows/amd64 TestFifoReuse flake on the overloaded x64 VM (rounds 2-4).
8. No guest-level 100k open/close handle-count test yet. hostfs
   TestHandlesStayWithinBudget covers the handle tree. The held overlay
   registry entry goes with each release.

## Decisions

- Linux overlayfs semantics: a refused copy-up is EEXIST (round 3).
- Held objects are followed by identity: the hostfs handle tree
  (Linux/darwin), the overlay `held` registry (paths moved by `moved`),
  darwin pins, and Windows `heldPins`.
- A walk begins at the held node, unless the node is PathBound; then it
  begins at the node its path reaches now.
- The cached fast path of a held walk is trusted at one generation,
  matching the resolve cache's own consistency model.
- Windows never holds a live directory open (NTFS rename restriction).
- select on an O_PATH fd reports it ready, as native Linux does; only poll
  gives POLLNVAL.
