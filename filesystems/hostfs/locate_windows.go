package hostfs

import (
	"os"
	"strings"
	"unsafe"

	"github.com/samyfodil/laboon/core"
	"golang.org/x/sys/windows"
)

// Locate is where the held directory n is now below f's root, whoever moved
// it: the host's own name for the directory, reached by its file id, below
// the root's. false when n was removed, is not held, or is no longer below
// the root.
func (f *HostDirFS) Locate(n core.Node) (string, bool) {
	hn, ok := n.(*HostNode)
	if !ok || hn.fs != f || hn.kind != core.Dir || !f.held.holds(hn.id) {
		return "", false
	}
	var gone bool
	if f.held.file(hn.id, func(pf *os.File) { gone = unlinkedPin(pf) }) && gone {
		return "", false
	}
	p, err := windows.UTF16PtrFromString(f.root)
	if err != nil {
		return "", false
	}
	r, err := windows.CreateFile(p, windows.FILE_READ_ATTRIBUTES, shareAll, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return "", false
	}
	defer windows.CloseHandle(r)
	root, ok := finalPath(r)
	if !ok {
		return "", false
	}
	d, err := openByID(r, hn.id.Ino, windows.FILE_READ_ATTRIBUTES)
	if err != nil {
		return "", false
	}
	var fi windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(d, &fi) != nil || handleKey(&fi) != (fileKey{vol: uint32(hn.id.Dev), id: hn.id.Ino}) {
		windows.CloseHandle(d)
		return "", false
	}
	at, ok := finalPath(d)
	windows.CloseHandle(d)
	if !ok {
		return "", false
	}
	if strings.EqualFold(at, root) {
		return "", true
	}
	root = strings.TrimSuffix(root, `\`) + `\`
	if len(at) <= len(root) || !strings.EqualFold(at[:len(root)], root) {
		return "", false
	}
	names := strings.Split(at[len(root):], `\`)
	for i, c := range names {
		names[i] = UnescapeName(c)
	}
	return strings.Join(names, "/"), true
}

// finalPath is the host's current name for the object h, on its volume's
// device.
func finalPath(h windows.Handle) (string, bool) { return pathOf(h, volumeNameNT) }

// dosPath is the host's current drive-letter path of the object h.
func dosPath(h windows.Handle) (string, bool) {
	p, ok := pathOf(h, 0)
	return strings.TrimPrefix(p, `\\?\`), ok
}

func pathOf(h windows.Handle, flags uint32) (string, bool) {
	buf := make([]uint16, windows.MAX_PATH)
	for {
		n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), flags)
		if err != nil {
			return "", false
		}
		if int(n) < len(buf) {
			return windows.UTF16ToString(buf[:n]), true
		}
		buf = make([]uint16, n+1)
	}
}

// volumeNameNT asks GetFinalPathNameByHandle for the volume's device name.
const volumeNameNT = 0x2

var procOpenFileById = windows.NewLazySystemDLL("kernel32.dll").NewProc("OpenFileById")

// openByID opens the object whose file id is id on vol's volume, with access.
func openByID(vol windows.Handle, id uint64, access uint32) (windows.Handle, error) {
	desc := struct {
		size uint32
		typ  uint32
		id   uint64
		_    uint64
	}{size: 24, id: id}
	h, _, err := procOpenFileById.Call(uintptr(vol), uintptr(unsafe.Pointer(&desc)), uintptr(access), shareAll, 0, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT)
	if windows.Handle(h) == windows.InvalidHandle {
		return 0, err
	}
	return windows.Handle(h), nil
}
