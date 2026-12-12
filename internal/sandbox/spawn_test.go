package sandbox

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// execEnv is the environment the exec tests give their programs.
var execEnv = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/root"}

// idleSandbox is an idle run over the Alpine root, ended with the test.
type idleSandbox struct {
	*Control
	stop context.CancelFunc
	done chan error
	end  sync.Once
	err  error
}

func startIdle(t *testing.T, mod func(*Config)) *idleSandbox {
	t.Helper()
	root := alpineRoot(t)
	ctx, stop := context.WithCancel(context.Background())
	s := &idleSandbox{Control: &Control{}, stop: stop, done: make(chan error, 1)}
	cfg := Config{RootFS: HostRoot(root), Idle: true, Control: s.Control}
	if mod != nil {
		mod(&cfg)
	}
	go func() {
		_, err := Run(ctx, "", cfg)
		s.done <- err
	}()
	select {
	case <-s.Started():
	case err := <-s.done:
		t.Fatalf("the idle run ended before it started: %v", err)
	}
	t.Cleanup(func() { s.close() })
	return s
}

// close ends the run and returns Run's error.
func (s *idleSandbox) close() error {
	s.end.Do(func() {
		s.stop()
		s.err = <-s.done
	})
	return s.err
}

// testCtx bounds a test's execs, so a program that should end but hangs
// fails the test.
func testCtx(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	t.Cleanup(cancel)
	return ctx
}

// sh runs script under sh in s and returns its status and output.
func (s *idleSandbox) sh(t *testing.T, script string, mod func(*ExecConfig)) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	ec := ExecConfig{Args: []string{"sh", "-c", script}, Env: execEnv, Stdout: &out, Stderr: &errb}
	if mod != nil {
		mod(&ec)
	}
	e, err := s.Exec(testCtx(t), ec)
	if err != nil {
		t.Fatalf("exec %q: %v", script, err)
	}
	code, err := e.Wait()
	if err != nil {
		t.Fatalf("%q: Wait: %v (stdout %q stderr %q)", script, err, out.String(), errb.String())
	}
	return code, out.String(), errb.String()
}

// TestExecStdio runs execs at once, each with its own standard streams: what
// each writes reaches its writers only, in order, and stdin reaches its
// program.
func TestExecStdio(t *testing.T) {
	s := startIdle(t, nil)
	const n, lines = 8, 200
	outs, errs := make([]bytes.Buffer, n), make([]bytes.Buffer, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			script := fmt.Sprintf(`i=0; while [ $i -lt %d ]; do echo out%d.$i; echo err%d.$i >&2; i=$((i+1)); done; exit %d`, lines, i, i, i)
			e, err := s.Exec(testCtx(t), ExecConfig{Args: []string{"sh", "-c", script}, Env: execEnv, Stdout: &outs[i], Stderr: &errs[i]})
			if err != nil {
				t.Error(err)
				return
			}
			if code, err := e.Wait(); code != i || err != nil {
				t.Errorf("exec %d: exit %d, %v", i, code, err)
			}
		}()
	}
	wg.Wait()
	for i := range n {
		var wantOut, wantErr strings.Builder
		for k := range lines {
			fmt.Fprintf(&wantOut, "out%d.%d\n", i, k)
			fmt.Fprintf(&wantErr, "err%d.%d\n", i, k)
		}
		if outs[i].String() != wantOut.String() || errs[i].String() != wantErr.String() {
			t.Errorf("exec %d: stdout %q\nstderr %q", i, outs[i].String(), errs[i].String())
		}
	}

	var out bytes.Buffer
	e, err := s.Exec(testCtx(t), ExecConfig{Args: []string{"cat"}, Env: execEnv, Stdin: strings.NewReader("one\ntwo\n"), Stdout: &out})
	if err != nil {
		t.Fatal(err)
	}
	if code, err := e.Wait(); code != 0 || err != nil || out.String() != "one\ntwo\n" {
		t.Fatalf("cat: exit %d, %v, stdout %q", code, err, out.String())
	}
	out.Reset()
	if code, _, _ := s.sh(t, "echo a; echo b >&2; echo c", func(ec *ExecConfig) { ec.Stderr = &out; ec.Stdout = &out }); code != 0 || out.String() != "a\nb\nc\n" {
		t.Fatalf("one writer for both streams: exit %d, %q", code, out.String())
	}
}

// TestExecStatus checks an exec reports its program's exit status, and 128
// plus the signal for one a signal ended.
func TestExecStatus(t *testing.T) {
	s := startIdle(t, nil)
	for script, want := range map[string]int{"true": 0, "exit 3": 3, "kill -TERM $$": 143, "kill -KILL $$": 137} {
		if code, out, errs := s.sh(t, script, nil); code != want {
			t.Errorf("%q: exit %d, want %d (stdout %q stderr %q)", script, code, want, out, errs)
		}
	}
	pr, pw := io.Pipe()
	e, err := s.Exec(testCtx(t), ExecConfig{Args: []string{"sh", "-c", "trap 'echo term; exit 5' TERM; echo ready; while :; do sleep 1; done"}, Env: execEnv, Stdout: pw})
	if err != nil {
		t.Fatal(err)
	}
	r := bufio.NewReader(pr)
	if l, err := r.ReadString('\n'); l != "ready\n" {
		t.Fatalf("read %q, %v", l, err)
	}
	if err := e.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	go io.Copy(io.Discard, r)
	defer pw.Close()
	if code, err := e.Wait(); code != 5 || err != nil {
		t.Fatalf("after SIGTERM: exit %d, %v; want its handler's 5", code, err)
	}
	if err := e.Signal(syscall.SIGTERM); !errors.Is(err, syscall.ESRCH) {
		t.Fatalf("Signal after the exit: %v, want ESRCH", err)
	}
}

// TestExecInit checks a signal from inside an idle run leaves its init be, as
// a container's init, so the run goes on.
func TestExecInit(t *testing.T) {
	s := startIdle(t, nil)
	if code, out, errs := s.sh(t, "kill -TERM 1; kill -STOP 1; kill -KILL 1; echo sent", nil); code != 0 || out != "sent\n" {
		t.Fatalf("exit %d stdout %q stderr %q", code, out, errs)
	}
	if code, out, errs := s.sh(t, "ps -o pid,comm | grep '^ *1 '", nil); code != 0 || strings.Fields(out)[1] != ".laboon-init" {
		t.Fatalf("exit %d stdout %q stderr %q", code, out, errs)
	}
}

// TestExecDirEnv checks an exec starts in its directory with its environment,
// as no child of the init but a session of its own, and that a program that
// cannot start is an error from Exec.
func TestExecDirEnv(t *testing.T) {
	s := startIdle(t, nil)
	code, out, errs := s.sh(t, `pwd; echo "$FOO $HOME"; echo $PPID; [ "$(ps -o pid,pgid,sid | awk -v p=$$ '$1 == p { print $2, $3 }')" = "$$ $$" ] && echo leader`,
		func(ec *ExecConfig) { ec.Dir, ec.Env = "/etc", append(execEnv, "FOO=bar") })
	if code != 0 || out != "/etc\nbar /root\n0\nleader\n" {
		t.Fatalf("exit %d stdout %q stderr %q", code, out, errs)
	}
	ctx := testCtx(t)
	for _, c := range []struct {
		ec   ExecConfig
		is   error
		text string
	}{
		{ExecConfig{Args: []string{"no-such-program"}, Env: execEnv}, fs.ErrNotExist, "exec no-such-program"},
		{ExecConfig{Args: []string{"/etc/passwd"}, Env: execEnv, User: &UserID{Uid: 65534, Gid: 65534}}, fs.ErrPermission, "exec /etc/passwd: permission denied"},
		{ExecConfig{Args: []string{"true"}, Env: execEnv, Dir: "/no/such/dir"}, fs.ErrNotExist, "chdir /no/such/dir"},
		{ExecConfig{Args: []string{"true"}, Env: execEnv, Dir: "/etc/passwd"}, fs.ErrNotExist, "chdir /etc/passwd: not a directory"},
	} {
		if _, err := s.Exec(ctx, c.ec); !errors.Is(err, c.is) || err == nil || !strings.Contains(err.Error(), c.text) {
			t.Errorf("%q in %q: %v, want %v naming %q", c.ec.Args, c.ec.Dir, err, c.is, c.text)
		}
	}
}

// TestExecKill ends one exec's process group through its context: what it
// started in its group goes with it, and nothing else does, neither another
// exec nor what an ended exec left running.
func TestExecKill(t *testing.T) {
	s := startIdle(t, nil)
	if code, _, errs := s.sh(t, "mkfifo /tmp/a /tmp/c1 /tmp/c2", nil); code != 0 {
		t.Fatal(errs)
	}
	ctx := testCtx(t)
	var rout bytes.Buffer
	reader, err := s.Exec(ctx, ExecConfig{Args: []string{"sh", "-c", "cat /tmp/a; echo eof"}, Env: execEnv, Stdout: &rout})
	if err != nil {
		t.Fatal(err)
	}
	// A leaves a process in its group holding /tmp/a open: the reader sees
	// end of file once that process is gone.
	actx, kill := context.WithCancel(ctx)
	apr, apw := io.Pipe()
	a, err := s.Exec(actx, ExecConfig{Args: []string{"sh", "-c", "(exec 3>/tmp/a; echo opened; exec sleep 1000) & wait"}, Env: execEnv, Stdout: apw})
	if err != nil {
		t.Fatal(err)
	}
	ar := bufio.NewReader(apr)
	if l, err := ar.ReadString('\n'); l != "opened\n" {
		t.Fatalf("a: %q, %v", l, err)
	}
	go io.Copy(io.Discard, ar)
	defer apw.Close()
	// B runs until told; C leaves a process running that answers on /tmp/c2.
	bin, bw := io.Pipe()
	var bout bytes.Buffer
	b, err := s.Exec(ctx, ExecConfig{Args: []string{"sh", "-c", "read x; echo got $x"}, Env: execEnv, Stdin: bin, Stdout: &bout})
	if err != nil {
		t.Fatal(err)
	}
	if code, _, errs := s.sh(t, "(read x < /tmp/c1; echo alive > /tmp/c2) & echo started", nil); code != 0 {
		t.Fatal(errs)
	}

	kill()
	if code, err := a.Wait(); code != 137 || !errors.Is(err, context.Canceled) {
		t.Fatalf("a: exit %d, %v; want 137 and context.Canceled", code, err)
	}
	if code, err := reader.Wait(); code != 0 || err != nil || rout.String() != "eof\n" {
		t.Fatalf("reader: exit %d, %v, %q: a's group lives on", code, err, rout.String())
	}
	if _, err := io.WriteString(bw, "go\n"); err != nil {
		t.Fatal(err)
	}
	bw.Close()
	if code, err := b.Wait(); code != 0 || err != nil || bout.String() != "got go\n" {
		t.Fatalf("b: exit %d, %v, %q", code, err, bout.String())
	}
	if code, out, errs := s.sh(t, "echo go > /tmp/c1; cat /tmp/c2", nil); code != 0 || out != "alive\n" {
		t.Fatalf("what c left: exit %d stdout %q stderr %q", code, out, errs)
	}
}

// TestExecShared checks execs share the run: /tmp, its processes, and its
// loopback, where a server one exec leaves running answers another.
func TestExecShared(t *testing.T) {
	s := startIdle(t, func(c *Config) { c.Net = true })
	if code, _, errs := s.sh(t, "echo kept > /tmp/shared", nil); code != 0 {
		t.Fatal(errs)
	}
	if code, out, errs := s.sh(t, "cat /tmp/shared", nil); code != 0 || out != "kept\n" {
		t.Fatalf("exit %d stdout %q stderr %q", code, out, errs)
	}
	if code, _, errs := s.sh(t, "mkdir -p /tmp/www && echo served > /tmp/www/index.html && busybox-extras httpd -p 127.0.0.1:8080 -h /tmp/www", nil); code != 0 {
		t.Fatalf("httpd: exit %d, %s", code, errs)
	}
	if code, out, errs := s.sh(t, "wget -q -O - http://127.0.0.1:8080/index.html && ps -o args | grep -c '[h]ttpd -p'", nil); code != 0 || out != "served\n1\n" {
		t.Fatalf("exit %d stdout %q stderr %q", code, out, errs)
	}
}

// TestExecUser checks an exec runs as its user.
func TestExecUser(t *testing.T) {
	s := startIdle(t, nil)
	script := "id -u; id -g; touch /tmp/mine; stat -c %u:%g /tmp/mine; rm /tmp/mine"
	if code, out, errs := s.sh(t, script, func(ec *ExecConfig) { ec.User = &UserID{Uid: 65534, Gid: 65534} }); code != 0 || out != "65534\n65534\n65534:65534\n" {
		t.Fatalf("exit %d stdout %q stderr %q", code, out, errs)
	}
	if code, out, errs := s.sh(t, "id -u", nil); code != 0 || out != "0\n" {
		t.Fatalf("no user: exit %d stdout %q stderr %q", code, out, errs)
	}
}

// TestExecClose ends an idle run with an exec running and one that left a
// process behind: both end with the run, and the run takes no exec after.
func TestExecClose(t *testing.T) {
	s := startIdle(t, nil)
	ctx := testCtx(t)
	pr, pw := io.Pipe()
	e, err := s.Exec(ctx, ExecConfig{Args: []string{"sh", "-c", "echo up; exec sleep 1000"}, Env: execEnv, Stdout: pw})
	if err != nil {
		t.Fatal(err)
	}
	r := bufio.NewReader(pr)
	if l, err := r.ReadString('\n'); l != "up\n" {
		t.Fatalf("%q, %v", l, err)
	}
	go io.Copy(io.Discard, r)
	defer pw.Close()
	if code, _, errs := s.sh(t, "setsid sleep 1000 & echo left", nil); code != 0 {
		t.Fatal(errs)
	}
	if err := s.close(); !errors.Is(err, context.Canceled) {
		t.Fatalf("run: %v", err)
	}
	if code, err := e.Wait(); code != 137 || !errors.Is(err, errRunEnded) {
		t.Fatalf("exec: exit %d, %v; want 137 and the run's end", code, err)
	}
	if _, err := s.Exec(ctx, ExecConfig{Args: []string{"true"}}); !errors.Is(err, errRunEnded) {
		t.Fatalf("exec after the end: %v", err)
	}
}

// TestExecFds checks an exec's program holds its three standard streams and
// nothing else: no descriptor of the init's or the caller's.
func TestExecFds(t *testing.T) {
	s := startIdle(t, nil)
	code, out, errs := s.sh(t, "ls /proc/self/fd; for f in 0 1 2; do readlink /proc/self/fd/$f; done", nil)
	if code != 0 {
		t.Fatal(errs)
	}
	l := strings.Split(out, "\n")
	if len(l) < 7 || strings.Join(l[:4], " ") != "0 1 2 3" || l[4] != "/dev/null" || !strings.HasPrefix(l[5], "pipe:") || !strings.HasPrefix(l[6], "pipe:") {
		t.Fatalf("fds:\n%s", out)
	}
}

// TestExecNoRoot starts an idle run with no root, where the program it names
// is all there is, at its host path, and runs that program in it.
func TestExecNoRoot(t *testing.T) {
	prog := guestPath(t, "m4proc+musl")
	abs, err := filepath.Abs(prog)
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(context.Background())
	ctrl := &Control{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		Run(ctx, prog, Config{Idle: true, Control: ctrl})
	}()
	defer func() { stop(); <-done }()
	<-ctrl.Started()
	var out bytes.Buffer
	e, err := ctrl.Exec(testCtx(t), ExecConfig{Args: []string{path.Clean("/" + filepath.ToSlash(abs)), "fork"}, Stdout: &out, Stderr: &out})
	if err != nil {
		t.Fatal(err)
	}
	if code, err := e.Wait(); code != 0 || err != nil || !strings.Contains(out.String(), "fork OK") {
		t.Fatalf("exit %d, %v, %q", code, err, out.String())
	}
}

// TestExecNotIdle checks Exec refuses a run that is not idle.
func TestExecNotIdle(t *testing.T) {
	root := alpineRoot(t)
	ctrl := &Control{}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		Run(ctx, "/bin/sleep", Config{RootFS: HostRoot(root), Args: []string{"sleep", "1000"}, Control: ctrl})
	}()
	<-ctrl.Started()
	if _, err := ctrl.Exec(ctx, ExecConfig{Args: []string{"true"}}); !errors.Is(err, ErrNotIdle) {
		t.Errorf("exec into a run with a program: %v", err)
	}
	cancel()
	<-done
}
