package hostfs

import (
	"bytes"
	"unsafe"

	"golang.org/x/sys/unix"
)

// dirGone is whether the directory open as fd, the object dev/ino (dev as
// HostStat has it), was removed. macOS keeps counting a removed directory's
// names, so its link count does not tell. Its volume looks it up by its object
// id (fsgetpath) wherever renames moved it, and finds it no more once it is
// removed. A name that reached it is not asked: a rename racing the ask can
// give that name to another object while the directory is still there.
func dirGone(fd uintptr, dev, ino uint64) bool {
	var sf unix.Statfs_t
	if unix.Fstatfs(int(fd), &sf) == nil {
		var buf [unix.PathMax]byte
		_, _, e := unix.Syscall6(unix.SYS_FSGETPATH, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), uintptr(unsafe.Pointer(&sf.Fsid)), uintptr(ino), 0, 0)
		switch e {
		case 0:
			return false
		case unix.ENOENT:
			return true
		}
	}
	return pathGone(fd, dev, ino)
}

// pathGone is dirGone for a volume that cannot look an object up by its id:
// the directory's path (F_GETPATH), which follows a rename, reaches it no
// more. A path that changed between two asks was a rename under way.
func pathGone(fd uintptr, dev, ino uint64) bool {
	var buf [unix.PathMax]byte
	last := ""
	for range 3 {
		if _, _, e := unix.Syscall(unix.SYS_FCNTL, fd, unix.F_GETPATH, uintptr(unsafe.Pointer(&buf[0]))); e != 0 {
			return false
		}
		p := string(buf[:bytes.IndexByte(buf[:], 0)])
		var st unix.Stat_t
		if unix.Lstat(p, &st) == nil && darwinRdev(uint64(uint32(st.Dev))) == dev && st.Ino == ino {
			return false
		}
		if p == last {
			return true
		}
		last = p
	}
	return false
}

// unlinkedDir zeroes the link count of st, fd's stat, when fd is a directory
// that was removed.
func unlinkedDir(fd uintptr, st *HostStat) {
	if st.mode&lxSIFMT == lxSIFDIR && st.nlink != 0 && dirGone(fd, st.dev, st.ino) {
		st.nlink = 0
	}
}
