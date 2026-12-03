# wf/vfs6 handover

Branch `wf/vfs6`, worktree `/home/samy/Documents/lc-wt/vfs6`. Based on
7abf6a6, because origin/main (7d6b7e7) does not contain it yet (PR #54 not
merged). Nothing has been pushed.

## Done

The tracks are merged in order: walkroot (3c59aae), listing (e2d4a92), kinds
(069a2db), hvf (c7fd8f0), limits (7e37554). Only hvf changed Zig, and its
rebuilt `stub/macos/hvf_stub.bin` came in with it, so no stub rebuild was
needed.

How the conflicts were resolved:

- `filesystems/overlayfs/overlay.go` (walkroot with listing): this keeps
  listing's immutable `layerSet` (`set` with `ls()`) and walkroot's `gone`
  flag and `removed()`. The two `Locate` methods are now one: a gone node, or
  one that is not an overlay node, is not located. Otherwise the top layer's
  Locator answers, and the kept path is the fallback. `Lookup`, `ReadDir`,
  `Stat`, `Remove` and `CloneNode` carry both changes.
- `filesystems/overlayfs/held_test.go`: both new tests are kept.
- `internal/sandbox/hoststream.go` `reopenHost`: listing removed
  `dinfo`/`dirID`. Walkroot's held `dirNode` and `core.Hold` are kept, and the
  reopened description also gets its own `dh` when the source had one.
- `internal/sandbox/lx_fsopen.go` `openOnce`: walkroot's `loc := wloc` and the
  node-based `dacOpen(wloc, fi, flags)` after the stat are kept, along with
  listing's ESTALE retry (`stale`, `how.found`, and the deferred
  ENOENT-to-ESTALE). Listing's `found()` re-resolve in open is dropped.
  `found()` is still used by `lx_fsx.go`.
- `internal/sandbox/lx_procfs.go` `pseudoOpen` pDir: `g.dirDesc(loc, gp)` runs
  on the walked loc, with no second Resolve.
- `overlay.StatFS` (listing with limits): limits wins, so StatFS reports the
  top layer, as Linux overlayfs does.

## Not done: verification

`go build ./...` (linux/amd64) passes. Nothing else ran: the session's
permission classifier refused `go vet` and further Go runs.

Next steps, in order:
1. `go vet ./...` for linux, darwin and windows on amd64 and arm64, then
   `go test ./...` on linux/amd64. Also run `go test -race ./filesystems/overlayfs/`;
   it passed after the listing merge.
2. The full `internal/sandbox` suite on each target:
   - linux/arm64 (colima, or the homelab .10 VM)
   - darwin/arm64 (Mac, `/Volumes/extend/vfs6`)
   - darwin/amd64 under Rosetta, if `macos/gate/remote.sh` supports it
   - Windows x64, with local amd64 guests and `-test.timeout 170m`
   - Windows arm64
3. Fix what breaks, on wf/vfs6.

## Carried open issues from the tracks

- Walkroot left a Windows x64 run going: `sandbox-x64w.test`, PID 49932, dir
  `C:\Users\samy\gaps\vfs6-walkroot`. Read it, then remove the dir. PID 392744
  is not a vfs6 agent's.
- Windows x64 TestHandleCountStable and TestCwdSwapRace take hours on the
  loaded .11 host. TestCwdSwapRace also hangs at base 7abf6a6.
- Walkroot: '..' from a held start that was removed climbs from its hold-time
  path. execve, mount targets and the setns source are still path-based.
  /proc/<pid>/fd/N of a regular file re-walks its name after a sameObject
  check.
- Listing: path-mode hostfs over CachedFS keeps stale ids, which only path
  mode reaches. Darwin volumes that volfs does not serve still act through the
  checked name. The arm64 dirlist/openswap guests are musl zig builds.
- Linux TestNet/allowed depends on example.com being reachable.
