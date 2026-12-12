package sandbox

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/samyfodil/laboon/filesystems/hostfs"
)

// rtRun is a run of the guest runtimecfg, driven a command at a time while
// its Control reconfigures it.
type rtRun struct {
	ctrl *Control
	in   io.WriteCloser
	out  *bufio.Reader
	done chan error
}

func startRT(t *testing.T, mod func(*Config)) *rtRun {
	t.Helper()
	root, prog := guestRoot(t, "runtimecfg+musl")
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	r := &rtRun{ctrl: &Control{}, in: inW, out: bufio.NewReader(outR), done: make(chan error, 1)}
	cfg := Config{RootFS: HostRoot(root), Args: []string{prog}, Stdin: inR, Stdout: outW, Control: r.ctrl}
	if mod != nil {
		mod(&cfg)
	}
	go func() {
		_, err := Run(ctx, prog, cfg)
		outW.Close()
		r.done <- err
	}()
	t.Cleanup(func() {
		inW.Close()
		cancel()
		<-r.done
	})
	select {
	case <-r.ctrl.Started():
	case err := <-r.done:
		t.Fatalf("the run ended before it started: %v", err)
	}
	return r
}

// do sends the guest one command and returns its answer.
func (r *rtRun) do(t *testing.T, cmd string) string {
	t.Helper()
	if _, err := io.WriteString(r.in, cmd+"\n"); err != nil {
		t.Fatalf("%s: %v", cmd, err)
	}
	line, err := r.out.ReadString('\n')
	if err != nil {
		t.Fatalf("%s: %v", cmd, err)
	}
	return line[:len(line)-1]
}

func (r *rtRun) want(t *testing.T, cmd, want string) {
	t.Helper()
	if got := r.do(t, cmd); got != want {
		t.Fatalf("%s = %q, want %q", cmd, got, want)
	}
}

func hostTree(t *testing.T, content string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "f"), []byte(content+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func wantErrno(t *testing.T, what string, err error, want syscall.Errno) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("%s: %v, want %v", what, err, want)
	}
}

// TestRuntimeMount: a mount made while the guest runs appears on its next
// lookup and goes with the unmount. A mount the guest uses (an open file,
// its working directory) is busy unless detached, and a detached one leaves
// what was open in it readable, as umount2(2) does.
func TestRuntimeMount(t *testing.T) {
	r := startRT(t, nil)
	a, b := hostTree(t, "alpha"), hostTree(t, "beta")
	r.want(t, "read /mnt/f", "ENOENT")
	if err := r.ctrl.Mount("/mnt", hostfs.Dir(a)); err != nil {
		t.Fatal(err)
	}
	r.want(t, "read /mnt/f", "alpha")
	// A second mount stacks on the first and the unmount uncovers it.
	if err := r.ctrl.Mount("/mnt", hostfs.Dir(b)); err != nil {
		t.Fatal(err)
	}
	r.want(t, "read /mnt/f", "beta")
	if err := r.ctrl.Unmount("/mnt", false); err != nil {
		t.Fatal(err)
	}
	r.want(t, "read /mnt/f", "alpha")

	r.want(t, "open /mnt/f", "opened")
	wantErrno(t, "unmount with a file open", r.ctrl.Unmount("/mnt", false), syscall.EBUSY)
	r.want(t, "close", "closed")
	r.want(t, "cd /mnt", "ok")
	wantErrno(t, "unmount under the working directory", r.ctrl.Unmount("/mnt", false), syscall.EBUSY)
	r.want(t, "cd /", "ok")
	if err := r.ctrl.Unmount("/mnt", false); err != nil {
		t.Fatal(err)
	}
	r.want(t, "read /mnt/f", "ENOENT")

	if err := r.ctrl.Mount("/mnt", hostfs.Dir(a)); err != nil {
		t.Fatal(err)
	}
	r.want(t, "open /mnt/f", "opened")
	if err := r.ctrl.Unmount("/mnt", true); err != nil {
		t.Fatal(err)
	}
	r.want(t, "read /mnt/f", "ENOENT")
	r.want(t, "readfd", "alpha")
	r.want(t, "close", "closed")

	wantErrno(t, "unmount of no mount", r.ctrl.Unmount("/mnt", false), syscall.EINVAL)
	wantErrno(t, "mount on a missing path", r.ctrl.Mount("/nowhere", hostfs.Dir(a)), syscall.ENOENT)
	wantErrno(t, "mount on a relative path", r.ctrl.Mount("mnt", hostfs.Dir(a)), syscall.EINVAL)
}

// TestRuntimeUnmountRunning: a mount a running program was executed from is
// busy until the program ends, as Linux's exe_file holds its mount.
func TestRuntimeUnmountRunning(t *testing.T) {
	r := startRT(t, nil)
	dir := t.TempDir()
	copyGuest(t, filepath.Join(dir, "prog"), "runtimecfg+musl")
	if err := r.ctrl.Mount("/mnt", hostfs.Dir(dir)); err != nil {
		t.Fatal(err)
	}
	r.want(t, "spawn /mnt/prog", "spawned")
	wantErrno(t, "unmount under a running program", r.ctrl.Unmount("/mnt", false), syscall.EBUSY)
	r.want(t, "reap", "reaped")
	if err := r.ctrl.Unmount("/mnt", false); err != nil {
		t.Fatal(err)
	}
}

// TestRuntimeMountPropagation: a mount made in the run's first mount
// namespace reaches a namespace the guest moved to only through a shared
// mount, as Linux propagates it, and an open file in the copy there keeps the
// unmount busy.
func TestRuntimeMountPropagation(t *testing.T) {
	r := startRT(t, nil)
	a, b := hostTree(t, "alpha"), hostTree(t, "beta")
	if err := os.Mkdir(filepath.Join(a, "shared"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := r.ctrl.Mount("/mnt", hostfs.Dir(a)); err != nil {
		t.Fatal(err)
	}
	if err := r.ctrl.Mount("/tmp", hostfs.Dir(t.TempDir())); err != nil {
		t.Fatal(err)
	}
	r.want(t, "share /mnt", "ok")
	r.want(t, "unshare", "ok")
	if err := r.ctrl.Mount("/mnt/shared", hostfs.Dir(b)); err != nil {
		t.Fatal(err)
	}
	if err := r.ctrl.Mount("/tmp", hostfs.Dir(b)); err != nil {
		t.Fatal(err)
	}
	r.want(t, "read /mnt/shared/f", "beta")
	r.want(t, "read /tmp/f", "ENOENT")
	r.want(t, "open /mnt/shared/f", "opened")
	wantErrno(t, "unmount of a mount whose copy is in use", r.ctrl.Unmount("/mnt/shared", false), syscall.EBUSY)
	r.want(t, "close", "closed")
	if err := r.ctrl.Unmount("/mnt/shared", false); err != nil {
		t.Fatal(err)
	}
	r.want(t, "read /mnt/shared/f", "ENOENT")
}

// TestRuntimeUnmountConfigMount: a mount the run started with goes with an
// unmount as one made later does.
func TestRuntimeUnmountConfigMount(t *testing.T) {
	a := hostTree(t, "alpha")
	r := startRT(t, func(c *Config) { c.Mounts = []Mount{{Guest: "/mnt", FS: hostfs.Dir(a)}} })
	r.want(t, "read /mnt/f", "alpha")
	if err := r.ctrl.Unmount("/mnt", false); err != nil {
		t.Fatal(err)
	}
	r.want(t, "read /mnt/f", "ENOENT")
}

// TestRuntimePublish: a port published while the guest runs takes
// connections to it, and its unpublishing refuses new ones while a
// connection already made goes on.
func TestRuntimePublish(t *testing.T) {
	r := startRT(t, nil)
	r.want(t, "serve 8080", "serving")
	l, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	at := l.Addr().(*net.TCPAddr).AddrPort()
	if err := r.ctrl.Publish(Publish{Listener: l, Port: 8080}); err != nil {
		t.Fatal(err)
	}
	if got := r.ctrl.Published(); len(got) != 1 || got[0].Listener != l {
		t.Fatalf("Published() = %v", got)
	}
	c, err := net.Dial("tcp", at.String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	echo := func(s string) {
		t.Helper()
		if _, err := c.Write([]byte(s)); err != nil {
			t.Fatal(err)
		}
		b := make([]byte, len(s))
		if _, err := io.ReadFull(c, b); err != nil || string(b) != s {
			t.Fatalf("echo %q: %q, %v", s, b, err)
		}
	}
	echo("before")
	if err := r.ctrl.Unpublish(at); err != nil {
		t.Fatal(err)
	}
	if len(r.ctrl.Published()) != 0 {
		t.Fatalf("Published() after Unpublish = %v", r.ctrl.Published())
	}
	if c2, err := net.Dial("tcp", at.String()); err == nil {
		c2.Close()
		t.Fatal("the unpublished port still takes connections")
	}
	echo("after")
	wantErrno(t, "unpublish again", r.ctrl.Unpublish(at), syscall.ENOENT)
}

// hostAddr4 is a non-loopback IPv4 address of this host, which a guest with
// networking reaches only through an allowed CIDR.
func hostAddr4(t *testing.T) netip.Addr {
	t.Helper()
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && !n.IP.IsLoopback() && n.IP.To4() != nil && !n.IP.IsLinkLocalUnicast() {
			ip, _ := netip.AddrFromSlice(n.IP.To4())
			return ip
		}
	}
	t.Skip("no non-loopback IPv4 address")
	return netip.Addr{}
}

// TestRuntimeEgress: an egress change decides the guest's next connects.
func TestRuntimeEgress(t *testing.T) {
	ip := hostAddr4(t)
	l, err := net.ListenTCP("tcp", net.TCPAddrFromAddrPort(netip.AddrPortFrom(ip, 0)))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	port := l.Addr().(*net.TCPAddr).Port
	connect := "connect " + ip.String() + " " + strconv.Itoa(port)
	r := startRT(t, func(c *Config) { c.Net = true })
	r.want(t, connect, "EPERM")
	if err := r.ctrl.SetEgress(nil, []string{ip.String() + "/32"}, nil); err != nil {
		t.Fatal(err)
	}
	r.want(t, connect, "connected")
	if err := r.ctrl.SetEgress(nil, []string{ip.String() + "/32"}, []int{port + 1}); err != nil {
		t.Fatal(err)
	}
	r.want(t, connect, "EPERM")
	if err := r.ctrl.SetEgress(nil, []string{"10.0.0.0/33"}, nil); err == nil {
		t.Fatal("a CIDR that does not parse was taken")
	}
	r.want(t, connect, "EPERM")
	if err := r.ctrl.SetEgress(nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	r.want(t, connect, "EPERM")
}

// TestRuntimeEgressNoNet: a run without networking has no egress to change.
func TestRuntimeEgressNoNet(t *testing.T) {
	r := startRT(t, nil)
	if err := r.ctrl.SetEgress(nil, []string{"10.0.0.0/8"}, nil); !errors.Is(err, ErrNoNet) {
		t.Fatalf("SetEgress without networking: %v", err)
	}
}

// TestRuntimeEnded: once the run has ended, each change reports ESRCH.
func TestRuntimeEnded(t *testing.T) {
	r := startRT(t, nil)
	r.in.Close()
	<-r.done
	r.done <- nil
	wantErrno(t, "mount", r.ctrl.Mount("/mnt", hostfs.Dir(t.TempDir())), syscall.ESRCH)
	wantErrno(t, "unmount", r.ctrl.Unmount("/mnt", false), syscall.ESRCH)
	wantErrno(t, "egress", r.ctrl.SetEgress(nil, nil, nil), syscall.ESRCH)
	l, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	wantErrno(t, "publish", r.ctrl.Publish(Publish{Listener: l, Port: 80}), syscall.ESRCH)
}
