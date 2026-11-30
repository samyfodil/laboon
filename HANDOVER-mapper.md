# wf/vfs-mapper handover

Item: explicit core capabilities replace HostFd() for regular files (decision 1b).
Base wf/vfs-complete d7b7a20. Commit 35d9484.

## Done

- core/fs.go: `MapObject`, `Mapper` (WithMapping(write, fn), object valid only
  inside fn), `HoleSeeker`, `Allocator` (Allocate keepSize / PunchHole),
  `Syncer` (Sync/DataSync), `AppendSetter`.
- hostfs (hostfile_caps*.go): hostFile implements Mapper (rc.Control holds the
  fd for fn), HoleSeeker + SetAppend on unix, Allocator + fdatasync on Linux,
  DataSync = Sync on darwin/windows.
- readonly: roMapFile lends the object for read mappings only (write -> EACCES);
  roFile answers SeekData/SeekHole (forwarded or all-data) and DataSync; no
  Allocator/AppendSetter through a RO mount.
- sandbox: `hostFdOf` and `d.hostFd()` are gone. `withMapObject` /
  `d.withMapObject` / `d.mapObj` (hostfile.go) are the only way to the object;
  `nonHost()` = no core.Mapper. Users moved: mmapFile + stubFd (linux),
  stubFdOf (darwin, takes write), mapSection -> mapHostSection (windows),
  codereg_windows modified/fileModified/truncated (truncated now takes a
  `hostObj` callback), sharedOf/truncateShared, fcntl O_APPEND (AppendSetter)
  and F_SETPIPE_SZ (d.f only), SEEK_DATA/HOLE (HoleSeeker), fallocate
  (Allocator, else the old generic path), fsync/fdatasync (Syncer, fdatasync no
  longer aliases fsync), darwin exec privateCopy (clone inside WithMapping),
  linux exec source (dup made inside WithMapping).
- Tests: testdata/hostmap.c + TestHostMap (shared map coherence both ways and
  reaching the host file, private COW, SEEK_DATA/HOLE, punch/keep-size/allocate,
  fsync/fdatasync, F_SETFL O_APPEND on/off, RO-mount shared-writable mmap EACCES
  + mprotect EACCES); filesystems/readonly TestReadOnlyMapper (WithMapping(true)
  EACCES, read lends, no Allocator/AppendSetter).

## Gates

- linux/amd64 full sandbox package green (89.7s); core, filesystems/... green.
- mac darwin/arm64: TestHostMap + FdAttr/FsOps/FileOffset/ReadOnlyMount/
  OPathReadOnly/MemfdExec/Tmpfs*/*Mmap*/*Exec* green (~/wfv-mapper, remove when
  done: it holds the g2a64 guests + hostmap).
- Windows x64: same set green (C:\Users\samy\wfv-mapper, remove when done).
- go vet six GOOS/GOARCH on ./... and ./cmd/laboon/...: clean except the
  pre-existing mem_windows.go unsafe.Pointer warnings.
- Probe binaries: scratchpad/mapper/hostmap.{x64,a64} (restage into g3x64/g3a64).

## Not done: next steps

1. HostFd() still exists on hostfs.hostFile (and roHostFile/roMapHostFile
   forward it) for ONE user: `hostDupOf` (hostfile.go, via `hostStreamer`),
   the stream plane of host specials (dirs, FIFOs, devices, O_PATH pins:
   fifo_unix/windows.go, lx_fsopen.go:645/751, lx_fs.go openRead (non-regular
   kinds only; a regular program is dup'd inside WithMapping) and openDir,
   opath_linux.go:36) and `hostBacked()` (install/holdNode/copiedUp/
   unnamed-file hf). Those kinds belong to phase B (kind-io/kind-dev fileOps);
   when they own their fds, delete HostFd, hostStreamer and hostBacked.
2. Exec loader on Linux still works on an *os.File: load_linux.go progFile
   (Fstat+Mmap of pf.f, mapSegments passFd(hostFd(img.file.f))) and
   exePinOf(pf.f). The regular-file source is now a dup made inside
   WithMapping (lx_exec.go), so no HostFd, but the image is not yet a
   core.File. Next: progFile{f core.File}; identity from Info; view = Mmap
   inside WithMapping else ReadAt into a buffer; mapSegments passFd inside
   WithMapping else the existing copy fallback; wrap d.f / O_PATH reopen /
   openFile results as a core.File (hostfs helper). Then a non-host exec test
   (memfs-mounted static/dynamic/PIE/script) on linux, mac, win x64.
3. Allocator on darwin (F_PREALLOCATE / F_PUNCHHOLE) and Windows
   (FSCTL_SET_ZERO_DATA + sparse) not implemented: they keep the generic path
   (grow by truncate, punch by zero writes), same as before. HoleSeeker on
   Windows not implemented (all data), as before.
4. inheritedFile (caller stdio) inherits hostFile's SeekData/SeekHole, which
   move the shared offset (pre-existing with the old hostFd path).

## Decisions

- RO refusal: the guest handler already refuses PROT_WRITE MAP_SHARED on a
  non-writable description (EACCES); the wrapper's WithMapping(true) EACCES is
  the backend-level guarantee (unit-tested).
- darwin stub caches one object per description; the first mapping decides
  the write request; the hostfs fd's own access mode still bounds later maps.
- Windows passes write = d.writable() (the section's page protection).
