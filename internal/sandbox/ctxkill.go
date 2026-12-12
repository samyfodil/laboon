package sandbox

import (
	"context"
	"errors"
	"fmt"
	"sync"
)

// cancelCode is the exit status Run returns with the error of a run its
// context ended: 128 plus SIGKILL, as for a guest killed by that signal.
const cancelCode = 128 + 9

// Run executes the Linux program prog and returns its exit status. With
// Config.RootFS set, prog and its interpreter are looked up there. A guest
// killed by a signal exits with 128 plus the signal number.
//
// When ctx ends, Run kills the run, its guest and everything the guest
// started. If that kill ends the run, setup included, Run returns 137 (128
// plus SIGKILL) and an error that wraps ctx.Err() and, when one was set,
// context.Cause(ctx). A guest that exits before the kill lands reports its
// own exit status.
func Run(ctx context.Context, prog string, cfg Config) (int, error) {
	var ending func()
	if cfg.Idle {
		cfg = idleConfig(cfg)
		if cfg.RootFS != nil {
			prog = idleInit
		}
		if cfg.Control != nil {
			ending = cfg.Control.ending
		}
	}
	k := watchCtx(ctx, ending)
	cfg.pub = startPublish(cfg.Publish)
	defer cfg.pub.close()
	code, err := runSandbox(prog, cfg, k)
	return k.result(code, err)
}

// ctxKill ends a run when its context ends, and records whether it did.
type ctxKill struct {
	ctx    context.Context
	stop   func() bool
	ending func() // before the kill: what an idle run's execs learn of it

	mu      sync.Mutex
	kill    func() // ends the run; nil until the run has a stub to end
	fired   bool   // the context ended before the run's outcome was known
	killed  bool   // kill ran because of it
	settled bool   // the outcome is known; the context's end no longer counts
}

func watchCtx(ctx context.Context, ending func()) *ctxKill {
	k := &ctxKill{ctx: ctx, ending: ending}
	k.stop = context.AfterFunc(ctx, k.fire)
	return k
}

func (k *ctxKill) fire() {
	k.mu.Lock()
	hook := cancelKillHook
	if !k.settled {
		k.fired = true
		k.end()
	}
	k.mu.Unlock()
	if hook != nil {
		hook()
	}
}

// end runs the kill under mu, so settle sees whether it ran.
func (k *ctxKill) end() {
	if k.kill != nil {
		if k.ending != nil {
			k.ending()
		}
		k.kill()
		k.killed = true
	}
}

// arm sets how to end the run, once it has a stub. A context that already
// ended ends it now. A run arms again when it starts a stub the last kill
// could not reach.
func (k *ctxKill) arm(kill func()) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.kill = kill
	if k.fired && !k.settled {
		k.end()
	}
}

// settle fixes the run's outcome: from here the context's end kills nothing.
// It reports whether the context's end killed the run.
func (k *ctxKill) settle() bool {
	k.stop()
	k.mu.Lock()
	defer k.mu.Unlock()
	k.settled = true
	return k.killed
}

// result is what Run returns for a run that ended with code and err. A run
// the context's end killed failed because of it, whatever step it was in; a
// run that ended without error ended on its own.
func (k *ctxKill) result(code int, err error) (int, error) {
	if !k.settle() || err == nil {
		return code, err
	}
	return cancelCode, cancelled(k.ctx)
}

func cancelled(ctx context.Context) error {
	err, cause := ctx.Err(), context.Cause(ctx)
	if errors.Is(cause, err) {
		return fmt.Errorf("laboon: run stopped: %w", cause)
	}
	return fmt.Errorf("laboon: run stopped: %w: %w", err, cause)
}

// cancelKillHook, when set, sees the end of a context's kill of a run.
// outcomeHook, when set, is called once a run's guest has ended, before the
// run settles its outcome.
var (
	cancelKillHook func()
	outcomeHook    func()
)
