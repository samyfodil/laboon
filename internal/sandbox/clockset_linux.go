package sandbox

import (
	"errors"
	"math"
	"os"

	"golang.org/x/sys/unix"
)

// watchHostClockSet calls set on each set of the host's realtime clock, until
// the returned stop: a host timerfd armed to cancel on a set, as a guest's
// would be, read until it is closed.
func watchHostClockSet(set func()) (stop func()) {
	fd, err := unix.TimerfdCreate(unix.CLOCK_REALTIME, unix.TFD_NONBLOCK|unix.TFD_CLOEXEC)
	if err != nil {
		return nil
	}
	never := unix.ItimerSpec{Value: unix.Timespec{Sec: math.MaxInt64}}
	if unix.TimerfdSettime(fd, unix.TFD_TIMER_ABSTIME|unix.TFD_TIMER_CANCEL_ON_SET, &never, nil) != nil {
		unix.Close(fd)
		return nil
	}
	f := os.NewFile(uintptr(fd), "clockset")
	go func() {
		var b [8]byte
		for {
			if _, err := f.Read(b[:]); !errors.Is(err, unix.ECANCELED) {
				return
			}
			set()
		}
	}()
	return func() { f.Close() }
}
