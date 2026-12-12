package hostfs

import (
	"encoding/binary"
	"unicode/utf16"

	"golang.org/x/sys/windows"
)

const symlinkFlagRelative = 1

// liveLink reads the NTFS symlink at p: the guest target of one whose target
// is relative, which host code follows from wherever it is.
func (fs *WinFS) liveLink(p string) (string, bool, error) {
	var t string
	var rel bool
	err := fs.openObj(p, windows.FILE_READ_ATTRIBUTES|windows.FILE_READ_EA, shareAll, 0, func(h windows.Handle, fi *windows.ByHandleFileInformation, _ winPlace) error {
		if fi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT == 0 {
			return nil
		}
		b := make([]byte, windows.MAXIMUM_REPARSE_DATA_BUFFER_SIZE)
		var n uint32
		if err := windows.DeviceIoControl(h, windows.FSCTL_GET_REPARSE_POINT, nil, 0, &b[0], uint32(len(b)), &n, nil); err != nil {
			return err
		}
		t, rel = symlinkData(b[:n])
		return nil
	})
	if err != nil || !rel {
		return "", false, err
	}
	return GuestLink(t), true, nil
}

// symlinkData is the substitute name of an IO_REPARSE_TAG_SYMLINK reparse
// buffer, and whether it is relative.
func symlinkData(b []byte) (string, bool) {
	const head = 20
	if len(b) < head || binary.LittleEndian.Uint32(b) != windows.IO_REPARSE_TAG_SYMLINK {
		return "", false
	}
	off, ln := int(binary.LittleEndian.Uint16(b[8:])), int(binary.LittleEndian.Uint16(b[10:]))
	flags := binary.LittleEndian.Uint32(b[16:])
	if flags&symlinkFlagRelative == 0 || head+off+ln > len(b) || ln%2 != 0 {
		return "", false
	}
	u := make([]uint16, ln/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[head+off+2*i:])
	}
	return string(utf16.Decode(u)), true
}

// unlistedLinks names the reparse points in directory p, which its listing
// leaves out.
func (fs *WinFS) unlistedLinks(p string) ([]string, error) {
	var out []string
	err := fs.openObj(p, windows.FILE_LIST_DIRECTORY, shareAll, windows.FILE_DIRECTORY_FILE, func(h windows.Handle, fi *windows.ByHandleFileInformation, _ winPlace) error {
		ents, err := listHandle(h)
		for name, e := range ents {
			if name != "." && name != ".." && e.attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
				out = append(out, UnescapeName(name))
			}
		}
		return err
	})
	return out, err
}
