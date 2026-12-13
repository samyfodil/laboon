//go:build windows

package hostfs

import (
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"

	"github.com/samyfodil/laboon/core"
)

// layerIdents reads the identity of the files under a layer directory from
// handles opened relative to a held handle on it, never by a whole path
// (winwalk_windows.go), so a reparse point swapped in on the way stops the
// read. The os.FileInfo of a walk carries no file id, link count or side-table
// key, which is why a handle is needed at all.
type layerIdents struct{ fs *WinFS }

func newLayerIdents(dir string) layerIdents {
	fs := &WinFS{rootAbs: filepath.Clean(dir)}
	fs.addAnchor(fs.rootAbs, false)
	return layerIdents{fs}
}

func (l layerIdents) close() { l.fs.closeAnchors() }

func (l layerIdents) key(hp string) (fileKey, windows.ByHandleFileInformation, bool) {
	var out windows.ByHandleFileInformation
	err := l.fs.openObj(hp, 0, shareAll, 0, func(_ windows.Handle, fi *windows.ByHandleFileInformation, _ winPlace) error {
		out = *fi
		return nil
	})
	return handleKey(&out), out, err == nil
}

// fileIdent is a file's NTFS file id and link count, for spotting the names
// that share an inode (a hardlink group).
func (l layerIdents) fileIdent(hp string, _ os.FileInfo) (id uint64, nlink uint64, ok bool) {
	k, fi, ok := l.key(hp)
	if !ok {
		return 0, 0, false
	}
	return k.id, uint64(fi.NumberOfLinks), true
}

// pathDevIno is the identity a node of the file at hp reports: its volume
// serial and file id.
func (l layerIdents) pathDevIno(hp string, _ os.FileInfo) (dev, ino uint64) {
	k, _, ok := l.key(hp)
	if !ok {
		return 0, 0
	}
	return uint64(k.vol), k.id
}

// hostTyped is the guest mode, type bits included, WinFS keeps for hp in its
// side table: a symlink, fifo or socket it made, or a mode it was given.
func (l layerIdents) hostTyped(hp string) (uint32, bool) {
	k, _, ok := l.key(hp)
	if !ok {
		return 0, false
	}
	return metaGet(k)
}

// fileIdentOf is fileIdent for an open file, read from its handle.
func fileIdentOf(f *os.File) (id uint64, nlink uint64, ok bool) {
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(windows.Handle(f.Fd()), &fi); err != nil {
		return 0, 0, false
	}
	return handleKey(&fi).id, uint64(fi.NumberOfLinks), true
}

// pathID is the identity of the file at slash path p below the host directory
// root: its volume serial and file id, which an os.FileInfo here does not
// carry.
func pathID(root, p string, _ os.FileInfo) core.NodeID {
	root, err := filepath.Abs(root)
	if err != nil {
		return core.NodeID{}
	}
	l := newLayerIdents(root)
	defer l.close()
	dev, ino := l.pathDevIno(filepath.Join(root, filepath.FromSlash(p)), nil)
	return core.NodeID{Dev: dev, Ino: ino}
}

// hostSymlinks reports that a layer holds a symlink as a host symlink, and
// hostModes that a layer file holds its permission bits. NTFS links need a
// privilege and are not Linux symlinks, so a layer here keeps a placeholder
// file holding the target, typed in its metadata; NTFS has no modes, so every
// mode is metadata too.
const (
	hostSymlinks = false
	hostModes    = false
)

// hostLink and guestLink map a Linux symlink target to the one an NTFS symlink
// holds and back (winfs.go).
func hostLink(t string) string  { return HostLink(t) }
func guestLink(t string) string { return GuestLink(t) }
