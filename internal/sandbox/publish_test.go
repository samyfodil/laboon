package sandbox

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
)

// readyOut is a guest's standard output that tells when the guest printed
// READY.
type readyOut struct {
	mu    sync.Mutex
	b     bytes.Buffer
	ready chan struct{}
}

func (w *readyOut) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.b.Write(p)
	if bytes.Contains(w.b.Bytes(), []byte("READY\n")) && !isClosed(w.ready) {
		close(w.ready)
	}
	return len(p), nil
}

func (w *readyOut) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.String()
}

// pubRun is a run whose guest port is published on a host listener.
type pubRun struct {
	l      *net.TCPListener
	out    *readyOut
	stdin  io.WriteCloser
	cancel context.CancelFunc
	done   chan struct{}
	code   int
	err    error
}

// startPub runs prog in root with guest port 8080 published on host, a
// listener on 127.0.0.1 if nil, and returns once the guest printed READY.
func startPub(t *testing.T, root string, host *net.TCPListener, prog string, args ...string) *pubRun {
	t.Helper()
	return startPubCfg(t, root, host, nil, prog, args...)
}

// startPubCfg is startPub with the Config adjusted by mod.
func startPubCfg(t *testing.T, root string, host *net.TCPListener, mod func(*Config), prog string, args ...string) *pubRun {
	t.Helper()
	if host == nil {
		var err error
		if host, err = net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)}); err != nil {
			t.Fatal(err)
		}
	}
	inR, inW := io.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	r := &pubRun{l: host, out: &readyOut{ready: make(chan struct{})}, stdin: inW, cancel: cancel, done: make(chan struct{})}
	var errb bytes.Buffer
	cfg := Config{
		RootFS:  HostRoot(root),
		Args:    args,
		Env:     []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/root"},
		Stdin:   inR,
		Stdout:  r.out,
		Stderr:  &errb,
		Publish: []Publish{{Listener: host, Port: 8080}},
	}
	if mod != nil {
		mod(&cfg)
	}
	go func() {
		defer close(r.done)
		r.code, r.err = Run(ctx, prog, cfg)
	}()
	t.Cleanup(func() {
		cancel()
		inW.Close()
		<-r.done
	})
	select {
	case <-r.out.ready:
	case <-r.done:
		t.Fatalf("%v exited %d before listening: %v (stdout %q stderr %q)", args, r.code, r.err, r.out, errb.String())
	}
	return r
}

// wait waits for the run to end and returns its output.
func (r *pubRun) wait(t *testing.T) string {
	t.Helper()
	r.stdin.Close()
	<-r.done
	if r.err != nil || r.code != 0 {
		t.Fatalf("exit %d, %v: stdout %q", r.code, r.err, r.out)
	}
	return r.out.String()
}

func (r *pubRun) dial(t *testing.T) *net.TCPConn {
	t.Helper()
	c, err := net.DialTCP("tcp", nil, r.l.Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// isReset reports whether err is a connection reset: ECONNRESET, Windows'
// WSAECONNRESET.
func isReset(err error) bool {
	var en syscall.Errno
	return errors.As(err, &en) && (en == syscall.ECONNRESET || en == 10054)
}

// TestPublishNames: a host connection reaches a guest listener on 127.0.0.1,
// the IPv4 wildcard, ::1, and the IPv6 wildcard, dual-stack or IPv6-only,
// through a host listener on IPv4 or IPv6; the guest's accept sees it come
// from an ephemeral port of the loopback address it reached, as Linux names
// a loopback connection, and the bytes and both ends cross.
func TestPublishNames(t *testing.T) {
	root, prog := guestRoot(t, "pubnet+musl")
	hosts := []string{"127.0.0.1:0"}
	if l, err := net.Listen("tcp", "[::1]:0"); err == nil {
		l.Close()
		hosts = append(hosts, "[::1]:0")
	}
	cases := []struct {
		bind, opt, from, at string
	}{
		{"127.0.0.1", "", "127.0.0.1", "127.0.0.1"},
		{"0.0.0.0", "", "127.0.0.1", "127.0.0.1"},
		{"::", "", "[::ffff:127.0.0.1]", "[::ffff:127.0.0.1]"},
		{"::", "v6only", "[::1]", "[::1]"},
		{"::1", "", "[::1]", "[::1]"},
	}
	for _, host := range hosts {
		for _, c := range cases {
			t.Run(host+"/"+c.bind+c.opt, func(t *testing.T) {
				l, err := net.ListenTCP("tcp", net.TCPAddrFromAddrPort(netip.MustParseAddrPort(host)))
				if err != nil {
					t.Fatal(err)
				}
				args := []string{prog, "serve", c.bind, "8080"}
				if c.opt != "" {
					args = append(args, c.opt)
				}
				r := startPub(t, root, l, prog, args...)
				hc := r.dial(t)
				hc.Write([]byte("ping"))
				hc.CloseWrite()
				got, err := io.ReadAll(hc)
				if err != nil || string(got) != "ping" {
					t.Fatalf("echo %q, %v", got, err)
				}
				out := r.wait(t)
				m := regexp.MustCompile(`peer=(.*):(\d+) local=(.*):(\d+)\n`).FindStringSubmatch(out)
				if m == nil || m[1] != c.from || m[3] != c.at || m[4] != "8080" {
					t.Fatalf("guest saw %q, want peer %s and local %s:8080", out, c.from, c.at)
				}
				if p, _ := strconv.Atoi(m[2]); p < 32768 || p > 60999 {
					t.Fatalf("peer port %d is not ephemeral", p)
				}
				if !strings.Contains(out, "echoed=4\n") {
					t.Fatalf("guest: %q", out)
				}
			})
		}
	}
}

// TestPublishWithNet: with networking, a guest listener on a wildcard or the
// loopback is reached through a published port as without.
func TestPublishWithNet(t *testing.T) {
	root, prog := guestRoot(t, "pubnet+musl")
	for _, bind := range []string{"0.0.0.0", "127.0.0.1", "::"} {
		t.Run(bind, func(t *testing.T) {
			// A free host port: with networking a wildcard listener holds
			// the host's port too.
			free := listen4(t)
			port := free.Addr().(*net.TCPAddr).Port
			free.Close()
			r := startPubCfg(t, root, nil, func(c *Config) { c.Net, c.Publish[0].Port = true, uint16(port) }, prog, prog, "serve", bind, strconv.Itoa(port))
			hc := r.dial(t)
			hc.Write([]byte("ping"))
			hc.CloseWrite()
			if got, err := io.ReadAll(hc); err != nil || string(got) != "ping" {
				t.Fatalf("echo %q, %v", got, err)
			}
			if out := r.wait(t); !strings.Contains(out, "echoed=4\n") {
				t.Fatalf("guest: %q", out)
			}
		})
	}
}

// TestPublishTransfer: 32 MiB each way through a published port, the host
// writing while it reads the echo, so each direction fills and waits on the
// other's reader; the host's half-close reaches the guest as the end of its
// input, after which the guest still writes back.
func TestPublishTransfer(t *testing.T) {
	root, prog := guestRoot(t, "pubnet+musl")
	r := startPub(t, root, nil, prog, prog, "serve", "0.0.0.0", "8080")
	hc := r.dial(t)
	data := make([]byte, 32<<20)
	rand.Read(data)
	go func() {
		hc.Write(data)
		hc.CloseWrite()
	}()
	h := sha256.New()
	k, err := io.Copy(h, hc)
	if err != nil || k != int64(len(data)) || !bytes.Equal(h.Sum(nil), sha256Of(data)) {
		t.Fatalf("echoed %d bytes, %v; want the %d sent", k, err, len(data))
	}
	if out := r.wait(t); !strings.Contains(out, fmt.Sprintf("echoed=%d\n", len(data))) {
		t.Fatalf("guest: %q", out)
	}
}

func sha256Of(b []byte) []byte {
	s := sha256.Sum256(b)
	return s[:]
}

// TestPublishHalfClose: the guest shuts its writing; the host reads to the
// end of it and still sends, which the guest reads to the host's end.
func TestPublishHalfClose(t *testing.T) {
	root, prog := guestRoot(t, "pubnet+musl")
	r := startPub(t, root, nil, prog, prog, "halfclose", "127.0.0.1", "8080")
	hc := r.dial(t)
	got, err := io.ReadAll(hc)
	if err != nil || string(got) != "from the guest" {
		t.Fatalf("read %q, %v", got, err)
	}
	if _, err := hc.Write([]byte("from the host")); err != nil {
		t.Fatal(err)
	}
	hc.CloseWrite()
	if out := r.wait(t); !strings.Contains(out, "got=from the host\n") {
		t.Fatalf("guest: %q", out)
	}
}

// TestPublishReset: a reset from the host reaches the guest's socket as
// Linux's RST does: a read takes what came before it, then ECONNRESET once,
// then the end; a write takes ECONNRESET once, after which it is EPIPE; poll
// shows POLLERR and SO_ERROR the error.
func TestPublishReset(t *testing.T) {
	root, prog := guestRoot(t, "pubnet+musl")
	for op, want := range map[string]string{
		"read":    "read1=1 read2=ECONNRESET read3=0 write=EPIPE\n",
		"write":   "pollerr=1 write=ECONNRESET read=0\n",
		"soerror": "soerror=ECONNRESET read=0\n",
	} {
		t.Run(op, func(t *testing.T) {
			r := startPub(t, root, nil, prog, prog, "reset", "127.0.0.1", "8080", op)
			hc := r.dial(t)
			if op == "read" {
				hc.Write([]byte("x"))
				if _, err := io.ReadFull(hc, make([]byte, 1)); err != nil {
					t.Fatal(err)
				}
			}
			resetConn(hc)
			if out := r.wait(t); !strings.Contains(out, want) {
				t.Fatalf("guest: %q, want %q", out, want)
			}
		})
	}
}

// TestPublishAbort: the guest closing its socket with SO_LINGER at 0, or with
// bytes it did not read, resets the host's connection, as Linux's TCP does;
// closed with neither, the host reads its end, and what the host sends after
// that is answered with a reset, which fails the host's writes once it comes
// back.
func TestPublishAbort(t *testing.T) {
	root, prog := guestRoot(t, "pubnet+musl")
	for _, how := range []string{"linger", "unread", "close"} {
		t.Run(how, func(t *testing.T) {
			r := startPub(t, root, nil, prog, prog, "abort", "127.0.0.1", "8080", how)
			hc := r.dial(t)
			switch how {
			case "unread":
				hc.Write([]byte("unread"))
			case "close":
				if _, err := hc.Read(make([]byte, 1)); err != io.EOF {
					t.Fatalf("read after the guest's close: %v, want EOF", err)
				}
				// The host's stack takes writes until the reset reaches it, as
				// much as its buffers hold, then fails one.
				var err error
				buf := make([]byte, 1<<20)
				for sent := 0; err == nil && sent < 1<<30; sent += len(buf) {
					_, err = hc.Write(buf)
				}
				var en syscall.Errno
				if !isReset(err) && !(errors.As(err, &en) && (en == syscall.EPIPE || en == 10053)) {
					t.Fatalf("writes after the guest's close: %v, want a reset", err)
				}
				r.wait(t)
				return
			}
			if _, err := hc.Read(make([]byte, 1)); !isReset(err) {
				t.Fatalf("read after the guest's abortive close: %v, want a reset", err)
			}
			r.wait(t)
		})
	}
}

// TestPublishNoListener: a connection to a published port the guest does not
// listen on is reset, as Docker's proxy ends a connection it has nowhere to
// forward.
func TestPublishNoListener(t *testing.T) {
	root, prog := guestRoot(t, "pubnet+musl")
	r := startPub(t, root, nil, prog, prog, "idle")
	// The reset can come before the dial returns.
	c, err := net.Dial("tcp", r.l.Addr().String())
	if err == nil {
		_, err = c.Read(make([]byte, 1))
		c.Close()
	}
	if !isReset(err) {
		t.Fatalf("%v, want a reset", err)
	}
	r.wait(t)
}

// TestPublishDropped: a connection the guest's listener held unaccepted as it
// closed is reset, as Linux resets those a closing listener held.
func TestPublishDropped(t *testing.T) {
	root, prog := guestRoot(t, "pubnet+musl")
	r := startPub(t, root, nil, prog, prog, "drop", "127.0.0.1", "8080")
	hc := r.dial(t)
	if _, err := hc.Read(make([]byte, 1)); !isReset(err) {
		t.Fatalf("read: %v, want a reset (guest: %q)", err, r.out)
	}
	if out := r.wait(t); !strings.Contains(out, "dropped\n") {
		t.Fatalf("guest: %q", out)
	}
}

// TestPublishRunEnd: as the run ends, a connection in flight ends and the
// host listener closes.
func TestPublishRunEnd(t *testing.T) {
	root, prog := guestRoot(t, "pubnet+musl")
	r := startPub(t, root, nil, prog, prog, "serve", "127.0.0.1", "8080")
	hc := r.dial(t)
	if _, err := hc.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(hc, make([]byte, 4)); err != nil {
		t.Fatal(err)
	}
	r.cancel()
	<-r.done
	if _, err := hc.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("read after the run ended: %v, want EOF", err)
	}
	if _, err := r.l.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("accept after the run ended: %v, want the listener closed", err)
	}
	if c, err := net.Dial("tcp", r.l.Addr().String()); err == nil {
		c.Close()
		t.Fatal("the published address still takes connections after the run")
	}
}

// TestPublishNoEgress: publishing a port gives the guest no network: an
// outside address stays unreachable, and 127.0.0.1 at the published host
// port is the guest's own loopback, where nothing listens.
func TestPublishNoEgress(t *testing.T) {
	root, prog := guestRoot(t, "pubnet+musl")
	l := listen4(t)
	_, port, _ := net.SplitHostPort(l.Addr().String())
	var out bytes.Buffer
	code, err := Run(context.Background(), prog, Config{
		RootFS: HostRoot(root), Args: []string{prog, "egress", port}, Stdout: &out,
		Publish: []Publish{{Listener: l, Port: 80}},
	})
	if err != nil || code != 0 || strings.Contains(out.String(), "connected") || !strings.Contains(out.String(), "hostport=ECONNREFUSED") {
		t.Fatalf("exit %d, %v: %q", code, err, out.String())
	}
	t.Log(strings.TrimSpace(out.String()))
}

func listen4(t *testing.T) *net.TCPListener {
	l, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// TestPublishHTTPD: busybox httpd in Alpine, without networking, serves the
// host through a published port, many connections at once.
func TestPublishHTTPD(t *testing.T) {
	root := alpineRoot(t)
	r := startPub(t, root, nil, "/bin/sh", "sh", "-c",
		"mkdir -p /tmp/www && echo served > /tmp/www/index.html && busybox-extras httpd -p 8080 -h /tmp/www && echo READY && exec cat")
	url := "http://" + r.l.Addr().String() + "/index.html"
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	const conns = 64
	errs := make(chan error, conns)
	for range conns {
		go func() {
			resp, err := client.Get(url)
			if err != nil {
				errs <- err
				return
			}
			b, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if err == nil && (resp.StatusCode != 200 || string(b) != "served\n") {
				err = fmt.Errorf("%s: %q", resp.Status, b)
			}
			errs <- err
		}()
	}
	for range conns {
		if err := <-errs; err != nil {
			t.Error(err)
		}
	}
	r.wait(t)
}
