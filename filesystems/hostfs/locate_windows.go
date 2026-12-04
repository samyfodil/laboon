package hostfs

import (
	"os"
	"strings"
	"unsafe"

	"github.com/samyfodil/laboon/core"
	"golang.org/x/sys/windows"
)

// Locate is where the held object n is now below f's root, whoever moved
// it: the host's own name for it below the root's, reached through its pin
// for a regular file, by its file id for a directory. false when n was
// removed, is not held, or is no longer below the root.
func (f *HostDirFS) Locate(n core.Node) (string, bool) {
	hn, ok := n.(*HostNode)
	if !ok || hn.fs != f || !f.held.holds(hn.id) {
		return "", false
	}
	var at string
	var gone bool
	pinned := f.held.file(hn.id, func(pf *os.File) {
		if gone = unlinkedPin(pf); !gone && hn.kind != core.Dir {
			at, ok = finalPath(windows.Handle(pf.Fd()))
		}
	})
	if gone || hn.kind != core.Dir && (!pinned || !ok) {
		return "", false
	}
	if hn.kind == core.Dir {
		return f.locateDir(hn.id)
	}
	return f.below(func(windows.Handle) (string, bool) { return at, true })
}

// Parent is the directory laboon removed the held directory n from, which n
// holds: found by its file id wherever it is now, or, once it is removed too,
// that held node. false for a directory laboon did not remove, which is
// found where it is (Locate).
func (f *HostDirFS) Parent(n core.Node) (core.Node, bool) {
	hn, ok := n.(*HostNode)
	if !ok || hn.fs != f || hn.kind != core.Dir {
		return nil, false
	}
	up, ok := f.held.upOf(hn.id)
	if !ok {
		return nil, false
	}
	if rel, ok := f.locateDir(up.id); ok {
		if pn, err := f.node(rel); err == nil && pn.ID() == up.id {
			return pn, true
		}
	}
	return up, true
}

// locateDir is where the directory id is now below f's root, found by its
// file id.
func (f *HostDirFS) locateDir(id core.NodeID) (string, bool) {
	return f.below(func(r windows.Handle) (string, bool) { return dirPath(r, id) })
}

// below is the path below f's root of the host path find reports, given a
// handle on the root's volume.
func (f *HostDirFS) below(find func(r windows.Handle) (string, bool)) (string, bool) {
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
	at, ok := find(r)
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

// dirPath is the host's current name for the directory id on r's volume,
// reached by its file id.
func dirPath(r windows.Handle, id core.NodeID) (string, bool) {
	d, err := openByID(r, id.Ino, windows.FILE_READ_ATTRIBUTES)
	if err != nil {
		return "", false
	}
	defer windows.CloseHandle(d)
	var fi windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(d, &fi) != nil || handleKey(&fi) != (fileKey{vol: uint32(id.Dev), id: id.Ino}) {
		return "", false
	}
	return finalPath(d)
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
