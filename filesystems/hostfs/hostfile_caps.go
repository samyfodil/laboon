package hostfs

import "github.com/samyfodil/laboon/core"

// WithMapping runs fn with h's own descriptor (a handle on Windows), held open
// for fn's length: the object a host mapping of the file is made from.
func (h hostFile) WithMapping(write bool, fn func(obj core.MapObject) error) error {
	rc, err := h.File.SyscallConn()
	if err != nil {
		return err
	}
	var ferr error
	if err := rc.Control(func(fd uintptr) { ferr = fn(core.MapObject(fd)) }); err != nil {
		return err
	}
	return ferr
}
