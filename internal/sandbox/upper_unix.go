//go:build darwin || linux

package sandbox

import (
	"github.com/samyfodil/laboon/core"
	"github.com/samyfodil/laboon/filesystems/hostfs"
)

// upperLayer is the image root's writable layer over the run-private
// directory dir: a tree nothing but laboon changes, whose objects its nodes
// hold by handle.
func (fs *dfs) upperLayer(dir string) (core.FileSystem, *hostfs.HostDirFS) {
	o := hostfs.NewOwnedDir(dir)
	return o, o.HostDirFS
}
