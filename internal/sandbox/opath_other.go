//go:build darwin || windows

package sandbox

import (
	"os"
)

func reopenReadable(*os.File) (*os.File, lxErrno)  { return nil, lxEACCES }
func reopenMode(*os.File, int) (*os.File, lxErrno) { return nil, lxEACCES }
