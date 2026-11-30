package hostfs

import (
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Allocate reserves [off, off+n) on the host, growing the file unless
// keepSize. APFS preallocates only past the file's end (F_PREALLOCATE); a
// range inside it is already the file's.
func (h hostFile) Allocate(off, n int64, keepSize bool) error {
	fd := fdOf(h.File)
	var st unix.Stat_t
	if err := unix.Fstat(int(fd), &st); err != nil {
		return err
	}
	end := off + n
	if end <= st.Size {
		return nil
	}
	fst := unix.Fstore_t{Flags: unix.F_ALLOCATEALL, Posmode: unix.F_PEOFPOSMODE, Length: end - st.Size}
	if err := unix.FcntlFstore(fd, unix.F_PREALLOCATE, &fst); err == unix.ENOSPC {
		return err
	}
	if keepSize {
		return nil
	}
	return unix.Ftruncate(int(fd), end)
}

// fpunchhole is the kernel's fpunchhole_t.
type fpunchhole struct {
	flags, reserved uint32
	off, length     int64
}

// PunchHole deallocates [off, off+n) on the host, keeping the file's size.
// F_PUNCHHOLE takes whole filesystem blocks, so the partial blocks at either
// end, and a range the filesystem cannot punch, are overwritten with zeros, as
// Linux zeroes a partial block it punches.
func (h hostFile) PunchHole(off, n int64) error {
	fd := fdOf(h.File)
	var st unix.Stat_t
	if err := unix.Fstat(int(fd), &st); err != nil {
		return err
	}
	end := min(off+n, st.Size)
	if end <= off {
		return nil
	}
	bs := int64(st.Blksize)
	if bs <= 0 {
		bs = 4096
	}
	lo, hi := (off+bs-1)/bs*bs, end/bs*bs
	if lo >= hi {
		return zeroFill(h, off, end)
	}
	if err := zeroFill(h, off, lo); err != nil {
		return err
	}
	if err := zeroFill(h, hi, end); err != nil {
		return err
	}
	arg := fpunchhole{off: lo, length: hi - lo}
	_, err := unix.FcntlInt(fd, unix.F_PUNCHHOLE, int(uintptr(unsafe.Pointer(&arg))))
	runtime.KeepAlive(&arg)
	if err != nil {
		return zeroFill(h, lo, hi)
	}
	return nil
}
