package hostfs

import "golang.org/x/sys/unix"

// DataSync is fdatasync on h's descriptor.
func (h hostFile) DataSync() error { return unix.Fdatasync(int(fdOf(h.File))) }

// Allocate reserves [off, off+n) on the host, growing the file unless keepSize.
func (h hostFile) Allocate(off, n int64, keepSize bool) error {
	mode := uint32(0)
	if keepSize {
		mode = unix.FALLOC_FL_KEEP_SIZE
	}
	return unix.Fallocate(int(fdOf(h.File)), mode, off, n)
}

// PunchHole deallocates [off, off+n) on the host, keeping the file's size.
func (h hostFile) PunchHole(off, n int64) error {
	return unix.Fallocate(int(fdOf(h.File)), unix.FALLOC_FL_PUNCH_HOLE|unix.FALLOC_FL_KEEP_SIZE, off, n)
}

// HostFd is the host descriptor behind h, borrowed: h keeps owning it. Only
// the Linux O_PATH pin takes it, until an O_PATH description holds its node.
func (h hostFile) HostFd() uintptr { return fdOf(h.File) }
