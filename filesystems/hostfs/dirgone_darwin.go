package hostfs

import (
	"bytes"
	"unsafe"

	"golang.org/x/sys/unix"
)

// dirGone is whether the directory open as fd, the object dev/ino (dev as
// HostStat has it), was
// removed. macOS keeps counting a removed directory's names, so its link count
// does not tell; its path (F_GETPATH), which follows a rename, reaches it no
// more. A path that changed between two asks was a rename under way.
func dirGone(fd uintptr, dev, ino uint64) bool {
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
