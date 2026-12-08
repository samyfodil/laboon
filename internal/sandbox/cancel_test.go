package sandbox

import (
	"bytes"
	"context"
	"errors"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// onWrite calls fn on the first write it takes.
type onWrite struct {
	fn   func()
	once sync.Once
	mu   sync.Mutex
	buf  bytes.Buffer
}

func (w *onWrite) Write(p []byte) (int, error) {
	w.once.Do(w.fn)
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}

func (w *onWrite) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.String()
}

var errTestCause = errors.New("test cause")

// wantCancelled fails t unless code and err are a run ended by its context:
// 137 and an error wrapping want and errTestCause that does not blame the
// stub.
func wantCancelled(t *testing.T, code int, err, want error) {
	t.Helper()
	if code != cancelCode || !errors.Is(err, want) || !errors.Is(err, errTestCause) {
		t.Fatalf("code=%d err=%v, want %d and an error wrapping %v and %v", code, err, cancelCode, want, errTestCause)
	}
	if strings.Contains(err.Error(), "stub") {
		t.Fatalf("err=%v blames the stub", err)
	}
}

// waitCancelKill makes the next context kill of a run signal the returned
// channel once it has run.
func waitCancelKill(t *testing.T) <-chan struct{} {
	killed := make(chan struct{})
	var once sync.Once
	cancelKillHook = func() { once.Do(func() { close(killed) }) }
	t.Cleanup(func() { cancelKillHook = nil })
	return killed
}

// TestRunCancel cancels a run once its program is waiting.
func TestRunCancel(t *testing.T) {
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	w := &onWrite{fn: func() { cancel(errTestCause) }}
	code, err := Run(ctx, guestPath(t, "readywait"), Config{Args: []string{"readywait"}, Stdout: w, Stderr: w})
	wantCancelled(t, code, err, context.Canceled)
	if w.String() != "ready\n" {
		t.Fatalf("output %q, want ready", w.String())
	}
}

// TestRunDeadline runs a program that never exits under a deadline.
func TestRunDeadline(t *testing.T) {
	ctx, cancel := context.WithTimeoutCause(context.Background(), time.Second, errTestCause)
	defer cancel()
	code, err := Run(ctx, guestPath(t, "readywait"), Config{Args: []string{"readywait"}})
	wantCancelled(t, code, err, context.DeadlineExceeded)
}

// TestRunCancelSetup ends runs whose context ends before Run is called, and
// as the main stub starts, before the program is loaded.
func TestRunCancelSetup(t *testing.T) {
	prog := guestPath(t, "readywait")
	t.Run("before", func(t *testing.T) {
		ctx, cancel := context.WithCancelCause(context.Background())
		cancel(errTestCause)
		code, err := Run(ctx, prog, Config{Args: []string{"readywait"}})
		wantCancelled(t, code, err, context.Canceled)
	})
	t.Run("starting", func(t *testing.T) {
		ctx, cancel := context.WithCancelCause(context.Background())
		defer cancel(nil)
		killed := waitCancelKill(t)
		hooked := false
		stubStartHook = func(func()) {
			stubStartHook = nil
			hooked = true
			cancel(errTestCause)
			<-killed
		}
		t.Cleanup(func() { stubStartHook = nil })
		code, err := Run(ctx, prog, Config{Args: []string{"readywait"}})
		if !hooked {
			t.Fatal("the stub start was never seen")
		}
		wantCancelled(t, code, err, context.Canceled)
	})
}

// TestRunExitBeatsCancel cancels a run, and waits for its kill, once its
// guest has exited on its own: the guest's exit status stands.
func TestRunExitBeatsCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	killed := waitCancelKill(t)
	outcomeHook = func() {
		cancel()
		<-killed
	}
	t.Cleanup(func() { outcomeHook = nil })
	var out bytes.Buffer
	code, err := Run(ctx, guestPath(t, "hello"), Config{Args: []string{"hello"}, Stdout: &out})
	if err != nil || code != 7 {
		t.Fatalf("code=%d err=%v out=%q, want the guest's exit 7", code, err, out.String())
	}
}

// TestStubDeathNotCancel kills the main stub of a waiting program while the
// run's context is live: the run reports the stub's death.
func TestStubDeathNotCancel(t *testing.T) {
	prog := guestPath(t, "readywait")
	kill := make(chan func(), 1)
	stubStartHook = func(k func()) {
		stubStartHook = nil
		kill <- k
	}
	t.Cleanup(func() { stubStartHook = nil })
	ready := make(chan struct{})
	w := &onWrite{fn: func() { close(ready) }}
	type result struct {
		code int
		err  error
	}
	res := make(chan result, 1)
	go func() {
		code, err := Run(context.Background(), prog, Config{Args: []string{"readywait"}, Stdout: w, Stderr: w})
		res <- result{code, err}
	}()
	var r result
	select {
	case <-ready:
		(<-kill)()
		r = <-res
	case r = <-res:
		t.Fatalf("the run ended before its program was ready: code=%d err=%v", r.code, r.err)
	}
	if r.err == nil || errors.Is(r.err, context.Canceled) {
		t.Fatalf("code=%d err=%v, want the stub's death", r.code, r.err)
	}
	died := strings.Contains(r.err.Error(), "stub died") || strings.Contains(r.err.Error(), "stub exited unexpectedly")
	if runtime.GOOS == "darwin" {
		// Darwin's Seatbelt kills with SIGKILL too, so a killed stub reads as
		// the backstop's.
		died = died || errors.Is(r.err, ErrKilled)
	}
	if !died {
		t.Fatalf("code=%d err=%v, want the stub's death", r.code, r.err)
	}
}
