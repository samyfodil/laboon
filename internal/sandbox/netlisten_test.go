package sandbox

import (
	"bufio"
	"context"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

// A run with networking keeps what its guest binds and listens on to
// itself: neither the host's loopback nor its other addresses reach the
// guest's TCP listener or datagram socket, which a client in the run does
// reach.
func TestNetListenStaysInside(t *testing.T) {
	port := freeTCPUDPPort(t)
	root, exe := guestRoot(t, "netlisten")
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	var out strings.Builder
	ready, scanned := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(scanned)
		sc := bufio.NewScanner(outR)
		for sc.Scan() {
			out.WriteString(sc.Text() + "\n")
			if sc.Text() == "READY" {
				close(ready)
			}
		}
	}()
	type result struct {
		code int
		err  error
	}
	done := make(chan result, 1)
	go func() {
		code, err := Run(ctx, exe, Config{Args: []string{exe, strconv.Itoa(port)}, Net: true, RootFS: HostRoot(root), Stdin: inR, Stdout: outW, Stderr: outW})
		outW.Close()
		<-scanned
		done <- result{code, err}
	}()
	select {
	case <-ready:
	case r := <-done:
		t.Fatalf("ended before READY: code %d err %v\n%s", r.code, r.err, out.String())
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range addrs {
		ip, ok := a.(*net.IPNet)
		if !ok || ip.IP.To4() == nil {
			continue
		}
		at := net.JoinHostPort(ip.IP.String(), strconv.Itoa(port))
		if c, err := net.DialTimeout("tcp4", at, 5*time.Second); err == nil {
			c.Close()
			t.Errorf("the host reached the guest's listener at %s", at)
		}
		if u, err := net.Dial("udp4", at); err == nil {
			u.Write([]byte("out"))
			u.Close()
		}
	}
	inW.Close()
	r := <-done
	if r.err != nil || r.code != 0 || !strings.Contains(out.String(), "ALL OK") {
		t.Fatalf("code %d err %v\n%s", r.code, r.err, out.String())
	}
}

// freeTCPUDPPort is a port nothing on the host holds, for TCP and UDP both.
func freeTCPUDPPort(t *testing.T) int {
	t.Helper()
	// Each protocol picks the port in turn: a host may reserve ranges of one
	// protocol's ports that the other's picks fall in.
	tcp := func(port string) (io.Closer, int, error) {
		l, err := net.Listen("tcp4", ":"+port)
		if err != nil {
			return nil, 0, err
		}
		return l, l.Addr().(*net.TCPAddr).Port, nil
	}
	udp := func(port string) (io.Closer, int, error) {
		u, err := net.ListenPacket("udp4", ":"+port)
		if err != nil {
			return nil, 0, err
		}
		return u, u.LocalAddr().(*net.UDPAddr).Port, nil
	}
	var last error
	for i := range 100 {
		pick, other := tcp, udp
		if i%2 == 1 {
			pick, other = udp, tcp
		}
		a, p, err := pick("0")
		if err != nil {
			t.Fatal(err)
		}
		b, _, err := other(strconv.Itoa(p))
		a.Close()
		if err == nil {
			b.Close()
			return p
		}
		last = err
	}
	t.Fatalf("no port free for both TCP and UDP: %v", last)
	return 0
}
