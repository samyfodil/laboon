package hostfs

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

// fileStandardInfo is FILE_STANDARD_INFO.
type fileStandardInfo struct {
	allocationSize, endOfFile int64
	numberOfLinks             uint32
	deletePending, directory  bool
}

func (h hostFile) standardInfo() (fileStandardInfo, error) {
	var si fileStandardInfo
	err := windows.GetFileInformationByHandleEx(windows.Handle(fdOf(h.File)), windows.FileStandardInfo, (*byte)(unsafe.Pointer(&si)), uint32(unsafe.Sizeof(si)))
	return si, err
}

func (h hostFile) sparse() bool {
	var bi windows.ByHandleFileInformation
	return windows.GetFileInformationByHandle(windows.Handle(fdOf(h.File)), &bi) == nil && bi.FileAttributes&windows.FILE_ATTRIBUTE_SPARSE_FILE != 0
}

// Allocate reserves [off, off+n) on the host, growing the file unless
// keepSize. NTFS reserves clusters for a non-sparse file's allocation size; a
// sparse file's clusters come as it is written.
func (h hostFile) Allocate(off, n int64, keepSize bool) error {
	si, err := h.standardInfo()
	if err != nil {
		return err
	}
	end := off + n
	if end <= si.endOfFile {
		return nil
	}
	if !keepSize {
		if err := h.File.Truncate(end); err != nil {
			return err
		}
	}
	if end <= si.allocationSize || h.sparse() {
		return nil
	}
	err = windows.SetFileInformationByHandle(windows.Handle(fdOf(h.File)), windows.FileAllocationInfo, (*byte)(unsafe.Pointer(&end)), uint32(unsafe.Sizeof(end)))
	if err == windows.ERROR_DISK_FULL {
		return err
	}
	return nil
}

// PunchHole deallocates [off, off+n) on the host, keeping the file's size:
// the file is made sparse and the range zeroed, which frees its clusters. A
// filesystem without sparse files gets the zeros written.
func (h hostFile) PunchHole(off, n int64) error {
	si, err := h.standardInfo()
	if err != nil {
		return err
	}
	end := min(off+n, si.endOfFile)
	if end <= off {
		return nil
	}
	hd := windows.Handle(fdOf(h.File))
	var ret uint32
	if windows.DeviceIoControl(hd, windows.FSCTL_SET_SPARSE, nil, 0, nil, 0, &ret, nil) == nil {
		z := windows.FileZeroDataInformation{FileOffset: off, BeyondFinalZero: end}
		if windows.DeviceIoControl(hd, windows.FSCTL_SET_ZERO_DATA, (*byte)(unsafe.Pointer(&z)), uint32(unsafe.Sizeof(z)), nil, 0, &ret, nil) == nil {
			return nil
		}
	}
	return zeroFill(h, off, end)
}

// allocRange is FILE_ALLOCATED_RANGE_BUFFER.
type allocRange struct{ off, length int64 }

// SeekData is the next allocated range at or after off.
func (h hostFile) SeekData(off int64) (int64, error) { return h.seekExtent(off, false) }

// SeekHole is the next unallocated range at or after off, the file's end at
// the latest.
func (h hostFile) SeekHole(off int64) (int64, error) { return h.seekExtent(off, true) }

// seekExtent walks the file's allocated ranges from off
// (FSCTL_QUERY_ALLOCATED_RANGES): a non-sparse file is one range, all data.
func (h hostFile) seekExtent(off int64, hole bool) (int64, error) {
	si, err := h.standardInfo()
	if err != nil {
		return 0, err
	}
	size := si.endOfFile
	if off < 0 || off >= size {
		return 0, lxENXIO
	}
	hd := windows.Handle(fdOf(h.File))
	pos := off
	var out [64]allocRange
	for q := (allocRange{off, size - off}); q.length > 0; {
		var ret uint32
		err := windows.DeviceIoControl(hd, windows.FSCTL_QUERY_ALLOCATED_RANGES, (*byte)(unsafe.Pointer(&q)), uint32(unsafe.Sizeof(q)),
			(*byte)(unsafe.Pointer(&out[0])), uint32(unsafe.Sizeof(out)), &ret, nil)
		if err != nil && err != windows.ERROR_MORE_DATA {
			if hole {
				return size, nil
			}
			return off, nil
		}
		rs := out[:ret/uint32(unsafe.Sizeof(out[0]))]
		for _, r := range rs {
			if !hole {
				return max(r.off, off), nil
			}
			if r.off > pos {
				return pos, nil
			}
			pos = max(pos, r.off+r.length)
		}
		if err == nil || len(rs) == 0 {
			break
		}
		last := rs[len(rs)-1]
		q = allocRange{last.off + last.length, size - (last.off + last.length)}
	}
	if !hole {
		return 0, lxENXIO
	}
	return min(pos, size), nil
}
