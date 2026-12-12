package hostfs

import (
	"errors"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

// fileSupportsBlockRefcounting is the volume flag of a filesystem whose files
// can share clusters (ReFS).
const fileSupportsBlockRefcounting = 0x08000000

// integrityInfo is FSCTL_GET_INTEGRITY_INFORMATION_BUFFER.
type integrityInfo struct {
	ChecksumAlgorithm uint16
	_                 uint16
	Flags             uint32
	ChunkSize         uint32
	ClusterSize       uint32
}

// setIntegrityInfo is FSCTL_SET_INTEGRITY_INFORMATION_BUFFER.
type setIntegrityInfo struct {
	ChecksumAlgorithm uint16
	_                 uint16
	Flags             uint32
}

// duplicateExtents is DUPLICATE_EXTENTS_DATA.
type duplicateExtents struct {
	File         windows.Handle
	SourceOffset int64
	TargetOffset int64
	ByteCount    int64
}

// blockSource is an open file whose clusters a new file on its volume can
// share.
type blockSource struct {
	f      *os.File
	size   int64
	sparse bool
	integ  integrityInfo
}

func integrityOf(h windows.Handle) (integrityInfo, error) {
	var i integrityInfo
	var n uint32
	err := windows.DeviceIoControl(h, windows.FSCTL_GET_INTEGRITY_INFORMATION, nil, 0, (*byte)(unsafe.Pointer(&i)), uint32(unsafe.Sizeof(i)), &n, nil)
	return i, err
}

// blockSourceOf is f as a blockSource, errors.ErrUnsupported where its volume
// has no block cloning.
func blockSourceOf(f *os.File) (*blockSource, error) {
	h := windows.Handle(f.Fd())
	var flags uint32
	if err := windows.GetVolumeInformationByHandle(h, nil, 0, nil, nil, &flags, nil, 0); err != nil {
		return nil, err
	}
	if flags&fileSupportsBlockRefcounting == 0 {
		return nil, errors.ErrUnsupported
	}
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &fi); err != nil {
		return nil, err
	}
	integ, err := integrityOf(h)
	if err != nil {
		return nil, err
	}
	return &blockSource{f: f, size: int64(fi.FileSizeHigh)<<32 | int64(fi.FileSizeLow), sparse: fi.FileAttributes&windows.FILE_ATTRIBUTE_SPARSE_FILE != 0, integ: integ}, nil
}

// cloneTo gives out, a new empty file on s's volume open for reading and
// writing, s's content by sharing its clusters. Both must agree on integrity
// streams and sparseness, and the target must be as long as the source before
// a cluster-aligned run, at most 4 GiB less a cluster, is duplicated into it.
func (s *blockSource) cloneTo(out *os.File) error {
	h := windows.Handle(out.Fd())
	var n uint32
	integ, err := integrityOf(h)
	if err != nil {
		return err
	}
	if integ.ChecksumAlgorithm != s.integ.ChecksumAlgorithm || integ.Flags != s.integ.Flags {
		set := setIntegrityInfo{ChecksumAlgorithm: s.integ.ChecksumAlgorithm, Flags: s.integ.Flags}
		if err := windows.DeviceIoControl(h, windows.FSCTL_SET_INTEGRITY_INFORMATION, (*byte)(unsafe.Pointer(&set)), uint32(unsafe.Sizeof(set)), nil, 0, &n, nil); err != nil {
			return err
		}
	}
	if s.sparse {
		if err := windows.DeviceIoControl(h, windows.FSCTL_SET_SPARSE, nil, 0, nil, 0, &n, nil); err != nil {
			return err
		}
	}
	if err := out.Truncate(s.size); err != nil {
		return err
	}
	cs := int64(s.integ.ClusterSize)
	end := (s.size + cs - 1) / cs * cs
	step := int64(1)<<32 - cs
	for off := int64(0); off < end; off += step {
		d := duplicateExtents{File: windows.Handle(s.f.Fd()), SourceOffset: off, TargetOffset: off, ByteCount: min(step, end-off)}
		if err := windows.DeviceIoControl(h, windows.FSCTL_DUPLICATE_EXTENTS_TO_FILE, (*byte)(unsafe.Pointer(&d)), uint32(unsafe.Sizeof(d)), nil, 0, &n, nil); err != nil {
			return err
		}
	}
	return nil
}
