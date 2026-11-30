package sandbox

import (
	"github.com/samyfodil/laboon/core"
	"github.com/samyfodil/laboon/filesystems/hostfs"
)

// upperLayer is the image root's writable layer over the run-private
// directory dir, reached through the run's host backend, which keeps the
// upper case-sensitive.
func (fs *dfs) upperLayer(dir string) (core.FileSystem, *hostfs.HostDirFS) {
	d := hostfs.NewHostDirFS(dir, fs.hostFS)
	d.SetConfine(true)
	return d, d
}
