package core

// A Snapshotter is a FileSystem that can give a read-only view of itself as it
// is at the call, which later changes to it do not reach: a lower an Overlay
// can take as fixed while the filesystem goes on changing.
type Snapshotter interface {
	Snapshot() (Snapshot, error)
}

// A Snapshot is a read-only, point-in-time FileSystem. Every change fails
// with EROFS. Close frees what only it held; the files it opened stay
// readable until they are closed.
type Snapshot interface {
	FileSystem
	StatFSer
	Close() error
}
