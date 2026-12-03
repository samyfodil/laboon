package hostfs

import (
	"strconv"
	"sync"

	"golang.org/x/sys/unix"
)

// byID runs act on h's object by its identity: the volfs path
// /.vol/<device>/<inode> names the object itself, so no name swapped in
// since the lookup is acted on, and nothing is opened to reach it (an open
// of a fifo would release its waiting opener). act gets AT_FDCWD and that
// path. On a volume volfs does not serve, act goes by the object's name,
// checked to reach it just before (withName). ENOENT is the object having
// no name left.
func byID(h *hostHandle, act func(dir int, name string) error) error {
	dev := darwinDevOf(h.id.Dev)
	if _, no := noVolfs.Load(dev); !no {
		err := act(unix.AT_FDCWD, "/.vol/"+strconv.FormatUint(dev, 10)+"/"+strconv.FormatUint(h.id.Ino, 10))
		if err != unix.ENOENT {
			return err
		}
		if !reachedByName(h) {
			return err
		}
		noVolfs.Store(dev, true)
	}
	return withName(h, func(dir int, name string, _ *HostInfo) error { return act(dir, name) })
}

// noVolfs are the devices whose volume volfs does not serve.
var noVolfs sync.Map

// reachedByName is whether h's name still reaches its object.
func reachedByName(h *hostHandle) bool {
	return withName(h, func(int, string, *HostInfo) error { return nil }) == nil
}

// darwinDevOf is the darwin device number of d, a device as darwinRdev
// reports it.
func darwinDevOf(d uint64) uint64 {
	major := d>>8&0xfff | d>>32&^0xfff
	minor := d&0xff | d>>12&^0xff
	return major<<24 | minor&0xffffff
}
