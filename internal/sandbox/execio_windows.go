//go:build windows

package sandbox

import (
	"errors"
	"io"
	"os"
	"sync"

	"golang.org/x/sys/windows"
)

// errExecTerminal refuses a console among an exec's standard streams.
var errExecTerminal = errors.New("laboon: exec: a terminal is not supported as an exec's stdio")

// execIO is an exec's standard streams, made as the run's are (stdioFiles)
// but detached rather than stopped when the exec's process ends.
type execIO struct {
	std     [3]*os.File
	mine    []*os.File
	feed    *stdinFeed
	outs    []*outPipe
	flushed []chan struct{}
	stop    windows.Handle // ends the copiers' reading once detached (end)
	copiers sync.WaitGroup
	term    *termConsole
}

func newExecIO(ec ExecConfig) (*execIO, error) {
	stop, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return nil, os.NewSyscallError("CreateEvent", err)
	}
	x := &execIO{stop: stop}
	if ec.Terminal != nil {
		x.term = newTermConsole(ec.Terminal)
		ec.Stdin, ec.Stdout, ec.Stderr = nil, nil, nil
	}
	for i, v := range []any{ec.Stdin, ec.Stdout, ec.Stderr} {
		if f, ok := v.(*os.File); ok && f != nil {
			if hostIsTTY(f) {
				x.finish()
				return nil, errExecTerminal
			}
			x.std[i] = f
			continue
		}
		if v == nil || i > 0 && discarded(v.(io.Writer)) {
			f, err := os.OpenFile(hostNull, os.O_RDWR, 0)
			if err != nil {
				x.finish()
				return nil, err
			}
			x.std[i] = f
			x.mine = append(x.mine, f)
			continue
		}
		if i == 0 {
			r, w, err := hostPipe(copyPipeCap)
			if err != nil {
				x.finish()
				return nil, err
			}
			x.std[0] = r
			x.mine = append(x.mine, r)
			x.feed = newStdinFeed(v.(io.Reader), r, w)
			x.feed.stream()
			continue
		}
		if i == 2 && sameWriter(ec.Stdout, ec.Stderr) {
			x.std[2] = x.std[1] // one pipe keeps the order of the two streams
			continue
		}
		op, w, err := newOutPipe(copyPipeCap)
		if err != nil {
			x.finish()
			return nil, err
		}
		x.std[i] = w
		x.mine = append(x.mine, w)
		x.outs = append(x.outs, op)
		flushed := make(chan struct{})
		x.flushed = append(x.flushed, flushed)
		x.copiers.Add(1)
		go func(dst io.Writer) {
			defer x.copiers.Done()
			op.copyTo(dst, flushed, stop)
		}(v.(io.Writer))
	}
	return x, nil
}

// terminal is the exec's Terminal, if it has one.
func (x *execIO) terminal() *termConsole { return x.term }

// files are new descriptions of the streams, for a child's fds 0-2.
func (x *execIO) files() [3]*dfile {
	var out [3]*dfile
	for fd, f := range x.std {
		out[fd] = stdioFile(f, fd)
	}
	return out
}

// detach closes the supervisor's ends and copies out what the output pipes
// hold once the exec's process is gone; what comes after, from what it left
// running, is read and dropped until every writer is gone or the run ends
// (end).
func (x *execIO) detach() {
	if x.term != nil {
		x.term.close()
	}
	for _, f := range x.mine {
		f.Close()
	}
	x.mine = nil
	if x.feed != nil {
		x.feed.stop()
	}
	for _, op := range x.outs {
		windows.SetEvent(op.final)
	}
	for _, c := range x.flushed {
		<-c
	}
}

// wait waits for the copiers to end.
func (x *execIO) wait() { x.copiers.Wait() }

// release frees what the streams hold once wait and end are done with them.
func (x *execIO) release() { windows.CloseHandle(x.stop) }

// end stops the copiers' reading, now or once detached: the run is gone.
func (x *execIO) end() {
	windows.SetEvent(x.stop)
	x.copiers.Wait()
}

func (x *execIO) finish() {
	x.detach()
	x.wait()
	x.release()
}
