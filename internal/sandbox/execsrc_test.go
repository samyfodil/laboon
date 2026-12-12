package sandbox

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/samyfodil/laboon/core"
	"github.com/samyfodil/laboon/filesystems/memfs"
)

// TestExecSources: a static, a static PIE, a dynamic program and a #! script
// run when exec'd by path, by execveat(AT_EMPTY_PATH) of a descriptor, by that
// descriptor's /proc/self/fd link and from a memfd copy, from a host-backed
// root and from an in-memory one, whose programs have no host file behind
// them.
func TestExecSources(t *testing.T) {
	dir := dynRoot(t)
	copyGuest(t, filepath.Join(dir, "execsrc"), "execsrc")
	copyGuest(t, filepath.Join(dir, "shello"), "hello")
	copyGuest(t, filepath.Join(dir, "nhello"), "hello_nopie")
	if err := os.WriteFile(filepath.Join(dir, "script"), []byte("#!/shello scriptarg\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	mem := memfs.NewMemFS()
	mirrorToMem(t, mem, dir)
	roots := []struct {
		name string
		fs   core.FileSystem
	}{{"host", HostRoot(dir)}, {"mem", mem}}
	progs := []struct{ path, arg1 string }{
		{"/nhello", ""}, {"/shello", ""}, {"/hello", ""}, {"/script", "scriptarg"},
	}
	for _, r := range roots {
		for _, p := range progs {
			for _, mode := range []string{"path", "fd", "procfd", "memfd", "memfdmap", "livemap"} {
				t.Run(r.name+p.path+"/"+mode, func(t *testing.T) {
					if p.path == "/nhello" {
						needLowGuest(t)
					}
					ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
					defer cancel()
					var out bytes.Buffer
					code, err := Run(ctx, "/execsrc", Config{
						Args:   []string{"execsrc", mode, p.path},
						RootFS: r.fs,
						Stdout: &out, Stderr: &out,
					})
					want := p.arg1
					if want == "" {
						want = "via-" + mode
					}
					if err != nil || code != 7 || !strings.Contains(out.String(), "argv[1]="+want+"\n") {
						t.Fatalf("code=%d err=%v out=%q", code, err, out.String())
					}
				})
			}
		}
	}
}
