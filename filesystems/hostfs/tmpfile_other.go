//go:build darwin || windows

package hostfs

import (
	"errors"

	"github.com/samyfodil/laboon/core"
)

// hostTmpfile fails: the host links a file here only through a name of it,
// so Tmpfile stages one.
func (f *HostDirFS) hostTmpfile(*HostNode, core.CreateSpec) (core.Node, core.File, error) {
	return nil, nil, errors.ErrUnsupported
}
