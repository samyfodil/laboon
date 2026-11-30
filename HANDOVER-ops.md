# wf/vfs-ops handover

Item: Stage 2 groundwork (remove raw host-fd calls, explicit core capabilities,
fileOps for regular files and directories). Base wf/vfs-complete (2c72341).

## Done (step 1 of 3)

Commit "vfs: fd metadata, statfs and xattr changes go through the open file or its node":

- memfd and O_TMPFILE are unnamed files on the run's private layer
  (`dfs.anonFile`, `dguest.anonDesc`, lx_fsopen.go; replaces copyFS, which
  copyUpPinned now shares). The description keeps `hf` (its core.File) plus a
  dup as `d.f` data plane, the same shape as a host special. fchmod/futimens go
  through `hf.SetAttr`; owner/mode overrides live in that layer's MetaStore and
  fstat reads them back through `hf.Stat`.
- Directory fds act on their vfs node reached through `dguest.dirAt`
  (lx_fsopen.go): it resolves the description's current name (`d.name()`,
  which follows renames) and checks `d.dirID`, so fchmod, futimens, fchown,
  fstatfs, darwin fsetxattr and fstat reach the opened directory and never an
  impostor at its old path, and see a union copy-up made by any handle. A node
  held since open is not a handle (a HostNode is its path; an overlayNode
  caches its layer and is mutated by copyUp), so none is kept on the dfile
  (review fix 8542d00, TestFdDirMoved). Once the directory is gone from its
  name, fstat reports the open-time `dinfo` and a change fails ENOENT (Linux
  would still change the unlinked inode: needs a real directory handle, step 3).
- `inPlaceSetAttr` has no raw fallback any more; `attrTarget.f` is gone.
- fstatfs: `fdStatfs` asks `core.FileStatFSer` on the open file (hostFile
  implements it), else the directory's `core.StatFSer`, else reports
  pipefs/sockfs/anon_inodefs for an fd of no filesystem, as Linux does.
- darwin fd xattrs go through `core.XattrFile` (hostFile implements it in
  filesystems/hostfs/xattr_file_darwin.go) or the node's XattrNode;
  `inPlaceFd`, raw Fgetxattr/Flistxattr/Fsetxattr/Fremovexattr are gone.
- readonly wrapper now wraps nodes (roNode) and files (roFile/roHostFile):
  SetAttr, write-mode Open, WriteAt, Truncate, Setxattr, Removexattr refuse
  with EROFS; StatFS, Dup, Sync, HostFd, Cloner, MagicLinker forwarded;
  `readOnlyFS` forwards StatFS and unwraps nodes for Lookup/ReadDir/LookupPath/
  ReachSocket. `d.roMount` is now only set and read for O_PATH pins (the raw
  pathFD reopen in lx_procfs.go:597/613, which does not go through the wrapper).
- Probe testdata/fdattr.c + TestFdAttr: dir fd, file fd, O_TMPFILE on host
  bind /w, overlay /tmp and a guest tmpfs; memfd; dir + file fd on a read-only
  bind (EROFS); pipe fstatfs = PIPEFS_MAGIC.

Counts (non-test internal/sandbox files): `d.f` 148 -> 144; `hostFd()` 13 -> 9;
raw FchmodOf/FutimesOf/FstatfsOf/F*xattr calls in handlers 7 -> 0.

## Gates run

- Linux amd64: full `go test ./internal/sandbox/` green (78s); core and
  filesystems package tests green.
- mac (darwin/arm64): TestFdAttr, TestFsOps, TestFileOffset, TestReadOnlyMount,
  TestOPathReadOnly, TestMemfdExec, TestTmpfs*, TestMknod*, TestFchmodSocketPipe green.
  ~/wfv-ops removed afterwards.
- Windows x64: TestFdAttr, TestFsOps, TestFileOffset, TestReadOnlyMount,
  TestOPathReadOnly, TestMemfdExec, TestTmpfsGaps green. C:\Users\samy\wfv-ops
  left in place (test binary + guests; remove when done).
- go vet all six GOOS/GOARCH on core, filesystems/..., internal/sandbox, root:
  clean except the pre-existing mem_windows.go:380/511 unsafe.Pointer warnings.

## Not done: next steps

2. Replace the hidden `HostFd()` assertion (hostfile.go:19; users
   mmap_linux.go:544/863, mem_darwin.go ~465, mem_windows.go ~160,
   codereg_windows.go ~203, lx_fs.go fcntl O_APPEND, regfile.go SEEK_DATA/HOLE,
   load_linux.go ~100/~449 and darwin/windows loaders) with explicit core
   capabilities: `core.Mapper` (WithMapping(func(obj) error), handed straight to
   the hop thread/stub, never stored), SeekData/SeekHole, Allocate/PunchHole,
   Sync, append-mode control. The readonly roHostFile already forwards HostFd;
   it must forward the new capabilities instead (Mapper read-only, Allocate ->
   EROFS).
3. Internal fileOps (Linux file_operations) on dfile for regular files and
   directories; handlers dispatch through ops. Not started.

## Decisions

- Unnamed files keep a dup as `d.f` for now (seals, mmap and writes still key
  off `d.f`/`fx.memfd`); moving memfd fully onto `vf` needs per-inode seals
  (Linux keeps seals on the inode, laboon keeps them on the description, so a
  /proc/<pid>/fd reopen of a memfd loses them: pre-existing) and is a step-3 job.
- `setAttrAt` and the path-based xattr route keep their `core.IsReadOnly(fsys)`
  check: it is per filesystem, and covers a read-only-of-itself filesystem
  whose nodes do not refuse on their own.
- Pre-existing: an fd on a non-host (in-memory) directory has `d.f == nil`, so
  fchmodat's `!d.held()` check gives it EBADF before the `dirAt` route;
  `held()` could include `dirIDok`.
