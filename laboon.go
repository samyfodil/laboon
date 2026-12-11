// Package laboon runs Linux programs in a sandbox, embedded in a Go program:
// a binary from a host path or root directory with Run, or a container from an
// OCI image with RunImage.
//
// The guest runs in a stub process whose syscalls are rewritten to trap into
// this process, which serves them; a syscall the rewriter missed reaches the
// host's backstop (seccomp on Linux, Seatbelt on macOS, the instrumentation
// callback on Windows), which kills the guest (ErrKilled).
//
// A run is configured with options. Without any, the guest has no standard
// streams (input is empty, output is discarded), the environment
// PATH=/usr/local/bin:/usr/bin:/bin and HOME=/, no network, no memory cap,
// and writable+executable memory allowed (WithRejectRWX refuses it).
//
// The internal sandbox package and the oci package are the lower layer this
// one is built on.
package laboon

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path"
	"strings"

	"github.com/samyfodil/laboon/core"
	"github.com/samyfodil/laboon/internal/imageuser"
	"github.com/samyfodil/laboon/internal/sandbox"
	"github.com/samyfodil/laboon/oci"
)

// ErrKilled reports that the backstop killed the guest for a syscall the
// rewriter missed.
var ErrKilled = sandbox.ErrKilled

var defaultEnv = []string{"PATH=/usr/local/bin:/usr/bin:/bin", "HOME=/"}

// Run runs program and returns its exit status. The program is a host path,
// or a path inside the root filesystem WithMount("/") gives. A guest killed
// by a signal exits with 128 plus the signal number.
//
// When ctx is cancelled or its deadline passes, Run kills the guest and
// everything it started. A run that kill ends, while starting or running,
// returns 137 (128 plus SIGKILL) and an error that wraps ctx.Err(), and
// context.Cause(ctx) when a cause was set: errors.Is(err, context.Canceled)
// or errors.Is(err, context.DeadlineExceeded) holds. A guest that exits on
// its own before the kill lands reports its own exit status.
func Run(ctx context.Context, program string, opts ...Option) (int, error) {
	o := newOptions(opts)
	prog, cfg, err := programConfig(program, o)
	if err == nil {
		err = o.listen(&cfg)
	}
	if err != nil {
		return 0, err
	}
	return sandbox.Run(ctx, prog, cfg)
}

// RunImage runs a container from the OCI image ref (e.g. alpine:3.20) and
// returns its exit status. The image is pulled unless an earlier pull is
// cached (see WithPull). As with docker run, WithArgs replaces the image's
// CMD, its ENTRYPOINT stays unless WithEntrypoint replaces it, and its
// environment and working directory apply. Cancelling ctx ends the run as it
// does for Run.
func RunImage(ctx context.Context, ref string, opts ...Option) (int, error) {
	o := newOptions(opts)
	prog, cfg, err := imageRun(ctx, ref, o)
	if err == nil {
		err = o.listen(&cfg)
	}
	if err != nil {
		return 0, err
	}
	return sandbox.Run(ctx, prog, cfg)
}

// A Process is a run started by Start or StartImage.
type Process struct {
	cancel  context.CancelFunc
	control *sandbox.Control
	pubs    []sandbox.Publish
	started chan struct{}
	done    chan struct{}
	code    int
	err     error
}

// Start starts program as Run does and returns without waiting for it.
// Cancelling ctx, or Kill, ends the run as cancelling Run's context does.
func Start(ctx context.Context, program string, opts ...Option) (*Process, error) {
	o := newOptions(opts)
	prog, cfg, err := programConfig(program, o)
	if err == nil {
		err = o.listen(&cfg)
	}
	if err != nil {
		return nil, err
	}
	return start(ctx, prog, cfg), nil
}

// StartImage pulls ref as RunImage does, then starts the container and
// returns without waiting for it. Errors pulling or reading the image are
// returned here.
func StartImage(ctx context.Context, ref string, opts ...Option) (*Process, error) {
	o := newOptions(opts)
	prog, cfg, err := imageRun(ctx, ref, o)
	if err == nil {
		err = o.listen(&cfg)
	}
	if err != nil {
		return nil, err
	}
	return start(ctx, prog, cfg), nil
}

func start(ctx context.Context, prog string, cfg sandbox.Config) *Process {
	ctx, cancel := context.WithCancel(ctx)
	ctrl := &sandbox.Control{}
	cfg.Control = ctrl
	p := &Process{cancel: cancel, control: ctrl, pubs: cfg.Publish, started: make(chan struct{}), done: make(chan struct{})}
	go func() {
		defer cancel()
		p.code, p.err = sandbox.Run(ctx, prog, cfg)
		close(p.done)
	}()
	go func() {
		select {
		case <-ctrl.Started():
		case <-p.done:
		}
		close(p.started)
	}()
	return p
}

// Started is closed once the guest is running, from when Pid and Signal
// reach it, or once the run has ended without getting there.
func (p *Process) Started() <-chan struct{} {
	return p.started
}

// Wait waits for the process to exit and returns what Run would: a run that
// Kill or its context ended reports 137 and an error wrapping the context's
// error (context.Canceled after Kill).
func (p *Process) Wait() (int, error) {
	<-p.done
	return p.code, p.err
}

// Kill kills the process and everything it started. Unless the guest
// already exited on its own, Wait then reports 137 and an error wrapping
// context.Canceled.
func (p *Process) Kill() {
	p.cancel()
}

// Pid is the host process id of the running guest's leader, for logging and
// observability. It is 0 before the guest has started, after it has ended, or
// on a host that does not expose it (Windows). It is a host pid, not the
// guest's own pid 1.
func (p *Process) Pid() int {
	return p.control.Pid()
}

// Published is where WithPublish published guestPort: the host addresses
// listened on, in the order of the options, each with the port the host chose
// for a port of 0. It is known from when Start returns, and nil for a port
// not published.
func (p *Process) Published(guestPort int) []netip.AddrPort {
	var out []netip.AddrPort
	for _, q := range p.pubs {
		if int(q.Port) == guestPort {
			out = append(out, q.Listener.Addr().(*net.TCPAddr).AddrPort())
		}
	}
	return out
}

// Signal sends sig to the guest's init process (pid 1) as a signal it can
// handle, so SIGTERM asks the guest to shut down where Kill forces it. It
// returns an error before the guest starts, after it has exited, or for a
// signal the guest's Linux ABI has no number for. A zero signal reports only
// whether the guest is still running.
func (p *Process) Signal(sig os.Signal) error {
	return p.control.Signal(sig)
}

func programConfig(program string, o *options) (string, sandbox.Config, error) {
	if o.entrySet {
		return "", sandbox.Config{}, errors.New("WithEntrypoint applies to an image")
	}
	cfg := o.cfg
	cfg.Args = append([]string{program}, o.args...)
	cfg.Env = o.environ(defaultEnv)
	if o.userSet {
		root, _ := sandbox.HostRootPath(cfg.RootFS)
		if root == "" {
			root = "/"
		}
		user, err := imageuser.Resolve(root, o.user)
		if err != nil {
			return "", sandbox.Config{}, err
		}
		cfg.User = user
	}
	return program, cfg, nil
}

func imageRun(ctx context.Context, ref string, o *options) (string, sandbox.Config, error) {
	if o.cfg.RootFS != nil {
		return "", sandbox.Config{}, errors.New("a root filesystem (WithMount \"/\") does not apply to an image")
	}
	pull := o.pull
	if o.platform != "" {
		arch, ok := strings.CutPrefix(o.platform, "linux/")
		if !ok {
			return "", sandbox.Config{}, fmt.Errorf("bad platform %q: want linux/amd64 or linux/arm64", o.platform)
		}
		pull.Arch = arch
	}
	img, err := oci.Pull(ctx, ref, pull)
	if err != nil {
		return "", sandbox.Config{}, err
	}
	cfg, err := imageConfig(img, o)
	if err != nil {
		return "", sandbox.Config{}, err
	}
	prog, err := oci.LookPath(img.Root, cfg.Args[0], cfg.Env)
	if err != nil {
		return "", sandbox.Config{}, err
	}
	return prog, cfg, nil
}

// imageConfig composes the run of img: its root, ENTRYPOINT followed by CMD
// or by WithArgs (WithEntrypoint replaces both ENTRYPOINT and CMD), its
// environment with HOME=/ unless it sets HOME, and its working directory
// unless WithDir sets one.
func imageConfig(img *oci.Image, o *options) (sandbox.Config, error) {
	cfg := o.cfg
	cfg.RootFS = sandbox.HostRoot(img.Root)
	if cfg.Dir == "" {
		cfg.Dir = img.Config.WorkingDir
	}
	entry, cmd := img.Config.Entrypoint, img.Config.Cmd
	if o.entrySet {
		entry, cmd = o.entry, nil
	}
	if o.argsSet {
		cmd = o.args
	}
	cfg.Args = append(append([]string{}, entry...), cmd...)
	if len(cfg.Args) == 0 {
		return sandbox.Config{}, fmt.Errorf("%s has no entrypoint or command", img.Ref)
	}
	base := img.Config.Env
	if !hasEnv(base, "HOME") {
		base = append(append([]string{}, base...), "HOME=/")
	}
	cfg.Env = o.environ(base)
	spec := img.Config.User
	if o.userSet {
		spec = o.user // --user overrides the image's USER
	}
	user, err := imageuser.Resolve(img.Root, spec)
	if err != nil {
		return sandbox.Config{}, err
	}
	cfg.User = user
	cfg.Mounts = append(cfg.Mounts, runFiles(cfg)...)
	return cfg, nil
}

// runFiles are the files a container runtime generates for a run, as docker
// does: /etc/hosts and /etc/hostname, and with networking /etc/resolv.conf
// naming the DNS proxy. Each is an in-memory file mounted over the image's,
// except where the caller mounted one of its own.
func runFiles(cfg sandbox.Config) []sandbox.Mount {
	files := []struct{ at, data string }{
		{"/etc/hosts", "127.0.0.1\tlocalhost\n" +
			"::1\tlocalhost ip6-localhost ip6-loopback\n" +
			"fe00::\tip6-localnet\n" +
			"ff00::\tip6-mcastprefix\n" +
			"ff02::1\tip6-allnodes\n" +
			"ff02::2\tip6-allrouters\n" +
			"127.0.0.1\t" + sandbox.Hostname + "\n"},
		{"/etc/hostname", sandbox.Hostname + "\n"},
	}
	if cfg.Net {
		// The supervisor answers every guest query to a :53 nameserver.
		files = append(files, struct{ at, data string }{"/etc/resolv.conf", "nameserver 127.0.0.1\n"})
	}
	mem := NewMemFS().(core.WriteFileSystem)
	var mounts []sandbox.Mount
	for _, f := range files {
		if mountedOver(cfg.Mounts, f.at) {
			continue
		}
		n, err := mem.WriteFile(mem.Root(), path.Base(f.at), core.CreateSpec{Kind: core.Reg, Mode: 0o644}, []byte(f.data))
		if err != nil {
			continue // an in-memory write of a new name does not fail
		}
		mounts = append(mounts, sandbox.Mount{Guest: f.at, FS: Bind(mem, n)})
	}
	return mounts
}

// mountedOver reports whether one of mounts covers the guest path p.
func mountedOver(mounts []sandbox.Mount, p string) bool {
	for _, m := range mounts {
		at := path.Clean("/" + m.Guest)
		if at != "/" && (at == p || strings.HasPrefix(p, at+"/")) {
			return true
		}
	}
	return false
}

func hasEnv(env []string, key string) bool {
	for _, e := range env {
		if strings.HasPrefix(e, key+"=") {
			return true
		}
	}
	return false
}
