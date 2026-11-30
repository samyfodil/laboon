//go:build darwin || windows

package sandbox

import (
	"os"
)

func reopenMode(*os.File, int) (*os.File, lxErrno) { return nil, lxEACCES }
