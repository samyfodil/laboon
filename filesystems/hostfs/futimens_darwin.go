//go:build darwin

package hostfs

import (
	"runtime"
	"sync"
	"syscall"
	"unsafe"

	"github.com/go-webgpu/goffi/ffi"
	"github.com/go-webgpu/goffi/types"
)

// libcFn is a libSystem function prepared for goffi.
type libcFn struct {
	cif types.CallInterface
	fn  unsafe.Pointer
}

func libcPrep(lib unsafe.Pointer, name string, ret *types.TypeDescriptor, args ...*types.TypeDescriptor) (*libcFn, error) {
	fn, err := ffi.GetSymbol(lib, name)
	if err != nil {
		return nil, err
	}
	c := &libcFn{fn: fn}
	if err := ffi.PrepareCallInterface(&c.cif, types.DefaultCall, ret, args); err != nil {
		return nil, err
	}
	return c, nil
}

// futimens sets a descriptor's times to the nanosecond. x/sys wraps only
// futimes on darwin, which holds microseconds.
var futimensFn = sync.OnceValues(func() (*libcFn, error) {
	lib, err := ffi.LoadLibrary("/usr/lib/libSystem.B.dylib")
	if err != nil {
		return nil, err
	}
	return libcPrep(lib, "futimens", types.SInt32TypeDescriptor, types.SInt32TypeDescriptor, types.PointerTypeDescriptor)
})

func futimens(fd int, ts *[2]syscall.Timespec) error {
	fn, err := futimensFn()
	if err != nil {
		return err
	}
	cfd, p := int32(fd), unsafe.Pointer(ts)
	var r int32
	errno, err := ffi.CallFunction(&fn.cif, fn.fn, unsafe.Pointer(&r), []unsafe.Pointer{unsafe.Pointer(&cfd), unsafe.Pointer(&p)})
	runtime.KeepAlive(ts)
	if err != nil {
		return err
	}
	if r != 0 {
		return errno
	}
	return nil
}

// freadlink reads the symbolic link fd (opened O_SYMLINK) is a descriptor
// of, so a link is read as the object a lookup found, not by its name.
var freadlinkFn = sync.OnceValues(func() (*libcFn, error) {
	lib, err := ffi.LoadLibrary("/usr/lib/libSystem.B.dylib")
	if err != nil {
		return nil, err
	}
	return libcPrep(lib, "freadlink", types.SInt64TypeDescriptor, types.SInt32TypeDescriptor, types.PointerTypeDescriptor, types.UInt64TypeDescriptor)
})

func freadlink(fd int, b []byte) (int, error) {
	fn, err := freadlinkFn()
	if err != nil {
		return 0, err
	}
	cfd, p, n := int32(fd), unsafe.Pointer(unsafe.SliceData(b)), uint64(len(b))
	var r int64
	errno, err := ffi.CallFunction(&fn.cif, fn.fn, unsafe.Pointer(&r), []unsafe.Pointer{unsafe.Pointer(&cfd), unsafe.Pointer(&p), unsafe.Pointer(&n)})
	runtime.KeepAlive(b)
	if err != nil {
		return 0, err
	}
	if r < 0 {
		return 0, errno
	}
	return int(r), nil
}
