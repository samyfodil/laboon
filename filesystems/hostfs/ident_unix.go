//go:build !windows

package hostfs

import (
	"os"

	"github.com/samyfodil/laboon/core"
)

// layerIdents reads the identity of the files under a layer directory. A
// POSIX os.FileInfo carries it all, so the paths are unused.
type layerIdents struct{}

func newLayerIdents(string) layerIdents { return layerIdents{} }

func (layerIdents) close() {}

// fileIdent is a file's inode id and link count, for spotting the names that
// share an inode (a hardlink group).
func (layerIdents) fileIdent(_ string, fi os.FileInfo) (id uint64, nlink uint64, ok bool) {
	return core.FileID(fi)
}

// pathDevIno is the identity a node of the file at hp reports.
func (layerIdents) pathDevIno(_ string, fi os.FileInfo) (dev, ino uint64) {
	return HostDevIno(fi)
}

// pathID is the identity of the file at slash path p below the host directory
// root, which fi, its lstat, describes: the identity an open file's fstat
// reports, its device in Linux's encoding.
func pathID(_, _ string, fi os.FileInfo) core.NodeID {
	dev, ino := HostDevIno(fi)
	return core.NodeID{Dev: dev, Ino: ino}
}

// hostSymlinks reports that a layer holds a symlink as a host symlink, and
// hostModes that a layer file holds its permission bits.
const (
	hostSymlinks = true
	hostModes    = true
)

// hostLink and guestLink map a Linux symlink target to the one a host symlink
// holds and back; a unix symlink holds it as is.
func hostLink(t string) string  { return t }
func guestLink(t string) string { return t }

// hostTyped is the guest mode, type bits included, the host keeps for hp
// beside the file itself; a unix host file carries its own.
func (layerIdents) hostTyped(string) (uint32, bool) { return 0, false }

// fileIdentOf is fileIdent for an open file.
func fileIdentOf(f *os.File) (id uint64, nlink uint64, ok bool) {
	fi, err := f.Stat()
	if err != nil {
		return 0, 0, false
	}
	return core.FileID(fi)
}
