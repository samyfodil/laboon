# Handover: wf/vfs6-listing (directory identity leftovers)

Base 7abf6a6. Worktree /home/samy/Documents/lc-wt/vfs6-listing.

## Done
- getdents lists the opened directory through its held node (`listDir`,
  `d.dirFS.ReadDir(d.dirNode)`); `readDirNS`, `dirID`/`dirIDok`, `dinfo`,
  `memDir`, `inodeMeta.canon` are gone. ".." comes from where the directory
  is now (Namespace.Locate), else its retargeted name. bindFS, hostRoot and
  the overlay now implement Locate too (overlay: top layer's Locate, else
  the held node's tracked path), so a root-overlay directory renamed through
  a guest bind mount lists its new parent as "..".
- overlayfs: an opened directory is `unionDir`; `topDir` gives held nodes
  the top copy it makes. A node's layers are one immutable `layerSet`
  swapped atomically (setTop/moved under heldMu), so readers (ReadDir, Stat,
  Open, ID, ...) never race a copy-up (TestOverlayHeldDirCopyUpRace, -race).
- memfs: `Locate`.
- hostfs path-mode open (Windows): a name now reaching another object fails
  `core.ErrStale` (ESTALE); the sandbox open re-resolves once (openPath ->
  openOnce, Namespace.Invalidate). A node the walk found that is gone by the
  open (its handle closed after a rename over it) is stale too. Guest test
  TestOpenWhileReplaced (testdata/openswap.c) fails on Linux without it.
- darwin: non-directories are acted on by identity through volfs
  (`/.vol/<dev>/<ino>`, volfs_darwin.go `byID`): open, pin, stat, chmod,
  utimes, readlink, xattrs, socket connect. A volume volfs does not serve
  falls back to the checked name (noVolfs). openbyid_np needs a private
  entitlement, so volfs it is. Test: hostfs TestSpecialActsOnCheckedNode
  (real fifo + unix socket swapped for impostors; darwin+linux, Windows has
  no host fifos).
- procfs: per-process dirs (/proc/<pid>, task, fd, fdinfo, ns) list ENOENT
  once the process is reaped (pt entry gone) or the thread ended; task lists
  threads of the process object (t.ps == p.ps), not by tgid number. Guest
  check: dirlist.c "proc" mode.
- darwin: a directory removed outside laboon stats nlink 0 (dirgone_darwin.go).

## Open
- TestCwdSwapRace hangs on Windows x64 at the base commit too (pre-existing).
- TestHandleCountStable on Windows x64 is very slow under VM load.

## Logs / staging
Scratchpad r2/ (guests a64/x64 rebuilt for dirlist+openswap; arm64 ones are
musl via zig as no arm64 gcc was up), x64-full.txt, a64-full.txt.
