package hostfs

import (
	"encoding/binary"
	"strings"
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
		if fi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			t, rel, _ = reparseLink(h)
		}
		return nil
	})
	if err != nil || !rel {
		return "", false, err
	}
	return t, true, nil
}

// reparseLink is the target, as the guest reads it, of the NTFS symlink or
// junction h is open on, and whether it is relative.
func reparseLink(h windows.Handle) (t string, rel, ok bool) {
	b := make([]byte, windows.MAXIMUM_REPARSE_DATA_BUFFER_SIZE)
	var n uint32
	if windows.DeviceIoControl(h, windows.FSCTL_GET_REPARSE_POINT, nil, 0, &b[0], uint32(len(b)), &n, nil) != nil {
		return "", false, false
	}
	t, rel, ok = linkData(b[:n])
	return GuestLink(t), rel, ok
}

// linkData is the target of an IO_REPARSE_TAG_SYMLINK or _MOUNT_POINT reparse
// buffer, and whether it is relative: a relative one's substitute name, an
// absolute one's print name, or its substitute name without the NT prefix.
func linkData(b []byte) (string, bool, bool) {
	head, rel := 16, false
	if len(b) < head {
		return "", false, false
	}
	switch binary.LittleEndian.Uint32(b) {
	case windows.IO_REPARSE_TAG_SYMLINK:
		if head = 20; len(b) < head {
			return "", false, false
		}
		rel = binary.LittleEndian.Uint32(b[16:])&symlinkFlagRelative != 0
	case windows.IO_REPARSE_TAG_MOUNT_POINT:
	default:
		return "", false, false
	}
	name := func(at int) (string, bool) {
		off, ln := int(binary.LittleEndian.Uint16(b[at:])), int(binary.LittleEndian.Uint16(b[at+2:]))
		if head+off+ln > len(b) || ln%2 != 0 {
			return "", false
		}
		u := make([]uint16, ln/2)
		for i := range u {
			u[i] = binary.LittleEndian.Uint16(b[head+off+2*i:])
		}
		return string(utf16.Decode(u)), true
	}
	sub, ok := name(8)
	if !ok || sub == "" {
		return "", false, false
	}
	if rel {
		return sub, true, true
	}
	if pr, ok := name(12); ok && pr != "" {
		return pr, false, true
	}
	return strings.TrimPrefix(sub, `\??\`), false, true
}
